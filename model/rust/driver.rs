// Included in the same module as src/daemon.rs for private-state access.
// Inputs select a canonical Linux environment. Outputs come from observing
// daemon tables, generations and attempted I/O after running production code.
use crate::{
    check::State,
    fixtures as f,
    platform::{self, Handle, with_io},
};
use serde_json::Value;

fn create() -> Daemon {
    Daemon::new(PathBuf::new(), false, SignalFd).unwrap()
}
pub fn initial() -> State {
    State {
        phase: "boot".into(),
        up: false,
        ready: "none".into(),
        learned: false,
        routes: true,
        route: false,
        repair: false,
        protocol: initial_protocol(&create()),
    }
}
fn halted() -> State {
    State {
        phase: "halt".into(),
        ..initial()
    }
}
fn later() -> Instant {
    Instant::now() + Duration::from_secs(3600)
}
fn due() -> Instant {
    Instant::now()
}

fn listener(d: &Daemon, id: u32) -> Option<u64> {
    d.interfaces[&format!("if{id}")]
        .listeners
        .as_ref()
        .map(|l| l.generation)
}

fn poll_one(d: &Daemon, fd: Handle) -> Ready {
    with_io(|io| io.selected = fd);
    let mut actions = d.poll_ready().unwrap();
    assert_eq!(actions.len(), 1);
    actions.pop().unwrap()
}

fn drive(d: &mut Daemon, fd: Handle) -> bool {
    let action = poll_one(d, fd);
    d.process_batch(vec![action]).unwrap()
}

fn notify(d: &mut Daemon, events: Vec<Event>) {
    with_io(|io| io.events = events);
    assert!(drive(d, platform::NETLINK));
    assert!(with_io(|io| io.events.is_empty()));
}

fn signal(d: &mut Daemon, sig: i32) -> bool {
    with_io(|io| io.signal = Some(sig as u32));
    let keep_running = drive(d, platform::SIGNAL);
    assert!(with_io(|io| io.signal.is_none()));
    keep_running
}

fn observe(d: &mut Daemon, phase: &str, queued: Option<(u32, u64)>) -> State {
    let up = listener(d, 1).is_some();
    for &index in f::INTERFACES {
        assert_eq!(listener(d, index).is_some(), up);
    }
    let ready = match queued {
        None => "none",
        Some((id, gen_id)) if listener(d, id) == Some(gen_id) => "current",
        _ => "old",
    };
    let (route, repair) = (with_io(|io| io.route), d.reconcile_at.is_some());
    State {
        phase: phase.into(),
        up,
        ready: ready.into(),
        route,
        repair,
        routes: d.interfaces["if1"].learn_routes,
        learned: mirror::learned(&mut d.mirrors).contains(&f::peer()),
        protocol: project_protocol(d),
    }
}

// Reserve the first listener generation for a retired descriptor.
const RETIRED: u64 = 1;

fn restore(s: &State) -> Daemon {
    with_io(|io| {
        *io = platform::Io {
            up: s.up,
            routes: s.routes,
            notify: s.protocol.notify,
            ..Default::default()
        }
    });
    let mut d = create();
    d.generation = RETIRED;
    d.reload().unwrap();
    with_io(|io| {
        io.route = s.route;
        io.peer = s.learned;
    });
    if s.learned {
        mirror::learned(&mut d.mirrors).insert(f::peer());
    }
    d.reconcile_at = s.repair.then(later);
    d.next_sweep = later();
    restore_protocol(&mut d, &s.protocol);
    d
}

fn configure_reload(event: &Value) {
    let op = event[0].as_str().unwrap();
    let flag = || event[1].as_bool().unwrap();
    with_io(|io| match op {
        "rollback" => {
            io.replaced = true;
            io.up = true;
            io.bind_failed = true;
        }
        "replace" => {
            io.replaced = true;
            io.up = flag();
        }
        _ => {
            io.routes = flag();
            io.notify = event[2].as_bool().unwrap();
        }
    });
}

// Carry a real pending packet through a reload and termination without
// reconstructing the daemon between steps. An invalid datagram makes the
// read observable without introducing an independent protocol effect.
pub fn mixed_batch_reads(s: &State, event: &Value) -> bool {
    let mut d = restore(s);
    let reload = s.phase == "stage";
    if reload {
        configure_reload(event);
    }
    with_io(|io| {
        io.selected = (1, 547);
        io.data = Some(vec![0]);
        let mut script = std::collections::VecDeque::new();
        if reload {
            script.push_back(libc::SIGHUP);
        }
        script.push_back(libc::SIGTERM);
        io.batches = Some(script);
    });
    d.run().unwrap();
    with_io(|io| {
        assert!(io.batches.as_ref().unwrap().is_empty() && io.signal.is_none());
        io.data.is_none()
    })
}

pub fn execute(s: &State, event: &Value) -> (State, Value) {
    let op = event[0].as_str().unwrap();
    let flag = || event[1].as_bool().unwrap();
    // These two labels are program-counter boundaries, not network operations.
    if op == "halt" || op == "exit" {
        return (halted(), f::silent());
    }
    if s.phase == "boot" {
        with_io(|io| {
            *io = platform::Io {
                up: op == "startup failure" || flag(),
                bind_failed: op == "startup failure",
                routes: true,
                notify: true,
                ..Default::default()
            }
        });
        let mut d = create();
        let state = if d.reload().is_err() {
            halted()
        } else {
            observe(&mut d, "run", None)
        };
        return (state, effect());
    }
    let mut d = restore(s);
    let id = if op == "wan" {
        event[1].as_u64().unwrap() as u32 + 2
    } else {
        1
    };
    let mut queued = match s.ready.as_str() {
        "current" => Some((id, listener(&d, id).unwrap())),
        "old" => Some((id, RETIRED)),
        "none" => None,
        _ => unreachable!(),
    };
    assert_eq!(
        &observe(&mut d, &s.phase, queued),
        s,
        "concretization must round-trip"
    );
    let mut phase = "run";
    match op {
        "stage" => phase = "stage",
        "stop" => {
            assert!(!signal(&mut d, libc::SIGTERM));
            phase = "stopping";
        }
        "rollback" | "reuse" | "replace" => {
            let generation_before = d.generation;
            configure_reload(event);
            assert!(signal(&mut d, libc::SIGHUP));
            if op == "rollback" {
                assert!(
                    d.generation > generation_before,
                    "must exercise staging before bind failure"
                );
                for &index in f::INTERFACES {
                    assert_eq!(d.interfaces[&format!("if{index}")].link.index, index);
                }
            }
        }
        "link up" | "link down" | "retire" => {
            let up = if op == "retire" {
                flag()
            } else {
                op == "link up"
            };
            let events = f::INTERFACES
                .iter()
                .map(|&id| Event::Link(kernel::link(id, up, op == "retire"), false))
                .collect();
            notify(&mut d, events);
        }
        "wan" => notify(
            &mut d,
            vec![Event::Link(kernel::link(id, true, true), false)],
        ),
        "poll" => {
            let Ready::Packet {
                name, generation, ..
            } = poll_one(&d, (1, 547))
            else {
                panic!("packet not polled")
            };
            assert_eq!(name, "if1");
            queued = Some((1, generation));
        }
        "packet" => {
            dispatch_packet(&mut d, &event[1], s.ready == "current");
            queued = None;
        }
        "neighbor" => notify(
            &mut d,
            vec![Event::Neighbor(kernel::entry(f::peer(), flag()))],
        ),
        "route deletion" => {
            with_io(|io| io.route = false);
            notify(&mut d, vec![Event::RouteDeleted(1)]);
        }
        "reconcile" => {
            d.reconcile_at = Some(due());
            d.run_timers();
        }
        "sweep" => {
            with_io(|io| io.peer &= !flag());
            d.next_sweep = due();
            d.run_timers();
        }
        "timer" => fire_timer(&mut d, &event[1]),
        _ => panic!("unknown event {event}"),
    }
    (observe(&mut d, phase, queued), effect())
}

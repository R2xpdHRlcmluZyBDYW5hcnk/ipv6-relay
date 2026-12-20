fn initial_protocol(d: &Daemon) -> f::Protocol {
    f::Protocol {
        notify: d.notify_prefix,
        leases: std::array::from_fn(|_| router::project(&Wan::default())),
        watch: 0,
        attempts: 0,
    }
}
fn restore_protocol(d: &mut Daemon, p: &f::Protocol) {
    for (i, lease) in p.leases.iter().enumerate() {
        let name = format!("if{}", 3 + i);
        let iface = d.interfaces.get_mut(&name).unwrap();
        router::restore(&mut iface.wan, lease);
        iface.solicit = if i == 0 && p.attempts != 0 {
            Some(Solicitations {
                remaining: p.attempts,
                at: later(),
            })
        } else {
            None
        };
    }
    if p.watch != 0 {
        d.withdrawals.insert(
            router::tracked(),
            Withdrawal {
                master: format!("if{}", p.watch + 2),
                at: later(),
            },
        );
    }
}
fn project_protocol(d: &Daemon) -> f::Protocol {
    assert_eq!(d.miss_limit, 3);
    let leases =
        std::array::from_fn(|i| router::project(&d.interfaces[&format!("if{}", i + 3)].wan));
    let attempts = d.interfaces["if3"]
        .solicit
        .as_ref()
        .map_or(0, |rs| rs.remaining);
    let watch =
        d.withdrawals
            .get(&router::tracked())
            .map_or(0, |entry| match entry.master.as_str() {
                "if3" => 1,
                "if4" => 2,
                other => panic!("unknown WAN {other}"),
            });
    f::Protocol {
        notify: d.notify_prefix,
        leases,
        watch,
        attempts,
    }
}
fn dispatch_packet(d: &mut Daemon, m: &Value, current: bool) {
    let op = m["op"].as_str().unwrap();
    let (index, kind, port, data) = f::packet(m);
    if op == "known" || op == "dad" {
        d.interfaces
            .get_mut("if3")
            .unwrap()
            .addresses
            .push(Address {
                ip: f::target(),
                tentative: false,
                preferred_until: None,
                valid_until: None,
            });
    }
    with_io(|io| {
        io.port = port;
        io.data = Some(data);
        io.bad_hop = op == "invalidRA";
    });
    let mut ready = if listener(d, index).is_some() {
        poll_one(d, (index, kind))
    } else {
        Ready::Packet {
            name: format!("if{index}"),
            generation: RETIRED,
            kind: SocketKind::Dhcp,
        }
    };
    if !current && let Ready::Packet { generation, .. } = &mut ready {
        *generation = RETIRED;
    }
    assert!(d.process_batch(vec![ready]).unwrap());
    assert_eq!(
        with_io(|io| io.data.is_none()),
        current,
        "stale descriptor read"
    );
}

fn fire_timer(d: &mut Daemon, event: &Value) {
    match event.as_str().unwrap() {
        "expire1" => router::expire(&mut d.interfaces.get_mut("if3").unwrap().wan),
        "expire2" => router::expire(&mut d.interfaces.get_mut("if4").unwrap().wan),
        "rsOK" | "rsFail" => {
            if let Some(mut_timer) = d.interfaces.get_mut("if3").unwrap().solicit.as_mut() {
                mut_timer.at = due();
            }
            with_io(|io| io.send_failed = event == "rsFail");
        }
        "users" | "empty" | "queryFail" => {
            with_io(|io| {
                io.users = event == "users";
                io.query_error = event == "queryFail";
            });
            if let Some(watch) = d.withdrawals.get_mut(&router::tracked()) {
                watch.at = due();
            }
        }
        _ => unreachable!(),
    }
    d.run_timers();
}
fn effect() -> Value {
    with_io(|io| {
        Value::from(match (io.sent.as_slice(), io.proxy) {
            ([], false) => "none",
            ([(3, 547, 12), (4, 547, 12)], false) => "wan547",
            ([(1, 546, 7)], false) => "lan546",
            ([(1, 547, 13)], false) => "lan547",
            ([(1, 58, 134)], false) if io.users => "withdraw",
            ([(1, 58, 134)], false) => "forwardRA",
            ([(3, 58, 133), (4, 58, 133)], false) => "solicitWAN",
            ([(3, 58, 133)], false) => "sendRS",
            ([(3, 58, 128), (4, 58, 128)], true) => "proxyAndProbe",
            ([(3, 58, 128), (4, 58, 128)], false) => "probeOnly",
            other => panic!("unexpected egress {other:?}"),
        })
    })
}

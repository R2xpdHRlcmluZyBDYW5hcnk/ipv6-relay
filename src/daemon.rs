use std::collections::{BTreeMap, HashMap, HashSet};
use std::io;
use std::net::Ipv6Addr;
use std::path::PathBuf;
use std::time::{Duration, Instant};

use crate::platform::Socket;
use crate::platform::{AsFd, PollFd, SignalFd, poll};
use anyhow::{Context, Result, ensure};
use log::{debug, error, warn};
use nix::errno::Errno;
use nix::libc;
use nix::poll::{PollFlags, PollTimeout};

use crate::kernel::{self, Address, Event, Kernel, Link, NeighborKey};
use crate::mirror::{self, Mirrors};
use crate::policy::allow_withdrawal;
use crate::router::{self, Prefix, Wan};
use crate::sockets::{self, Datagram, Listeners};
use crate::{config, dhcp, logging};

const DEFAULT_INTERVAL: Duration = Duration::from_secs(300);
const RECONCILE_DELAY: Duration = Duration::from_secs(2);
const RS_INITIAL_DELAY: Duration = Duration::from_millis(100);
const RS_INTERVAL: Duration = Duration::from_secs(4);
const RS_ATTEMPTS: u8 = 3;
const PROBE_METRIC: u32 = 128;

pub struct Interface {
    pub link: Link,
    pub upstream: bool,
    pub enabled: bool,
    pub learn_routes: bool,
    pub addresses: Vec<Address>,
    pub listeners: Option<Listeners>,
    probe_from_link_local: bool,
    wan: Wan,
    solicit: Option<Solicitations>,
}

impl Interface {
    fn same_link(&self, other: &Self) -> bool {
        self.link.index == other.link.index
            && self.link.name == other.link.name
            && self.upstream == other.upstream
    }

    pub fn has_address(&self, address: Ipv6Addr) -> bool {
        self.addresses.iter().any(|local| local.ip == address)
    }

    fn link_local(&self) -> Option<Ipv6Addr> {
        let now = Instant::now();
        self.addresses
            .iter()
            .find(|address| {
                address.ip.is_unicast_link_local()
                    && !address.tentative
                    && address.valid_until.is_none_or(|deadline| deadline > now)
            })
            .map(|address| address.ip)
    }

    fn dhcp_link_address(&self, now: Instant) -> Ipv6Addr {
        let mut fallback: Option<&Address> = None;
        for address in &self.addresses {
            if address.tentative
                || address.ip.is_unicast_link_local()
                || !router::neighbor_address(address.ip)
                || address.valid_until.is_some_and(|deadline| deadline <= now)
            {
                continue;
            }
            if address
                .preferred_until
                .is_none_or(|deadline| deadline > now)
            {
                return address.ip;
            }
            if fallback.is_none_or(|best| {
                address.valid_until.is_none()
                    || best
                        .valid_until
                        .is_some_and(|until| address.valid_until > Some(until))
            }) {
                fallback = Some(address);
            }
        }
        fallback.map_or(Ipv6Addr::UNSPECIFIED, |address| address.ip)
    }

    fn start_soliciting(&mut self) {
        self.solicit = (self.upstream && self.listeners.is_some()).then(|| Solicitations {
            at: Instant::now() + RS_INITIAL_DELAY,
            remaining: RS_ATTEMPTS,
        });
    }

    fn send_dhcp(&self, destination: Ipv6Addr, port: u16, data: &[u8]) {
        if let Some(listeners) = &self.listeners
            && let Err(err) = sockets::send(
                &listeners.dhcp,
                self.link.index,
                None,
                destination,
                port,
                data,
            )
        {
            warn!(
                "send DHCPv6 to {destination}%{}:{port}: {err}",
                self.link.name
            );
        }
    }

    fn send_router(&self, destination: Ipv6Addr, packet: &[u8]) -> bool {
        let (Some(listeners), Some(source)) = (&self.listeners, self.link_local()) else {
            return false;
        };
        match sockets::send(
            &listeners.router,
            self.link.index,
            Some(source),
            destination,
            libc::IPPROTO_ICMPV6 as u16,
            packet,
        ) {
            Ok(()) => true,
            Err(err) => {
                debug!(
                    "send router message to {destination}%{}: {err}",
                    self.link.name
                );
                false
            }
        }
    }

    fn send_solicitation(&self) -> bool {
        self.send_router(router::ALL_ROUTERS, &router::solicitation(self.link.mac))
    }
}

struct Solicitations {
    at: Instant,
    remaining: u8,
}

struct Withdrawal {
    master: String,
    at: Instant,
}

#[derive(Clone, Copy)]
enum SocketKind {
    Dhcp,
    Router,
    Neighbor,
}

impl SocketKind {
    fn socket(self, listeners: &Listeners) -> &Socket {
        match self {
            Self::Dhcp => &listeners.dhcp,
            Self::Router => &listeners.router,
            Self::Neighbor => &listeners.capture,
        }
    }
}

enum Ready {
    Signal,
    Netlink,
    Packet {
        name: String,
        generation: u64,
        kind: SocketKind,
    },
}

pub struct Daemon {
    config_path: PathBuf,
    log_level_override: bool,
    signals: SignalFd,
    kernel: Kernel,
    interfaces: BTreeMap<String, Interface>,
    mirrors: Mirrors,
    generation: u64,
    sweep_interval: Duration,
    next_sweep: Instant,
    reconcile_at: Option<Instant>,
    notify_prefix: bool,
    miss_limit: u64,
    withdrawal_interval: Duration,
    withdrawals: HashMap<Prefix, Withdrawal>,
}

impl Daemon {
    pub fn new(config_path: PathBuf, log_level_override: bool, signals: SignalFd) -> Result<Self> {
        Ok(Self {
            config_path,
            log_level_override,
            signals,
            kernel: Kernel::new()?,
            interfaces: BTreeMap::new(),
            mirrors: Mirrors::default(),
            generation: 0,
            sweep_interval: DEFAULT_INTERVAL,
            next_sweep: Instant::now() + DEFAULT_INTERVAL,
            reconcile_at: None,
            notify_prefix: true,
            miss_limit: 3,
            withdrawal_interval: DEFAULT_INTERVAL,
            withdrawals: HashMap::new(),
        })
    }

    pub fn reload(&mut self) -> Result<()> {
        let config::Config { global, interfaces } = config::read(&self.config_path)?;
        let have_lan = interfaces.values().any(|value| {
            !value
                .as_ref()
                .and_then(|iface| iface.master)
                .unwrap_or(false)
        });
        let links: HashMap<_, _> = self
            .kernel
            .links()?
            .into_iter()
            .map(|link| (link.name.clone(), link))
            .collect();
        let mut used = HashSet::new();
        let mut next = BTreeMap::new();
        for (name, entry) in interfaces {
            let entry = entry.unwrap_or_default();
            let device = entry
                .ifname
                .or_else(|| self.interfaces.get(&name).map(|old| old.link.name.clone()))
                .unwrap_or_default();
            ensure!(
                config::valid_ifname(&device),
                "interface {name:?} has an invalid or missing ifname"
            );
            let link = links
                .get(&device)
                .with_context(|| format!("interface {name:?} ({device}) not found"))?
                .clone();
            ensure!(
                used.insert(link.index),
                "device {device:?} assigned more than once"
            );
            let upstream = entry.master.unwrap_or(false);
            let addresses = self
                .kernel
                .addresses(link.index)
                .with_context(|| format!("list addresses on {device}"))?;
            next.insert(
                name,
                Interface {
                    link,
                    addresses,
                    upstream,
                    enabled: !upstream || have_lan,
                    learn_routes: entry.ndproxy_routing.unwrap_or(true),
                    probe_from_link_local: entry.ndp_from_link_local.unwrap_or(true),
                    listeners: None,
                    wan: Wan::default(),
                    solicit: None,
                },
            );
        }

        // Stage all required listeners before changing any existing socket or kernel state.
        for (name, iface) in &mut next {
            let reusable = self
                .interfaces
                .get(name)
                .is_some_and(|old| old.same_link(iface) && old.listeners.is_some());
            if iface.enabled && iface.link.running && !reusable {
                self.generation += 1;
                iface.listeners = Some(
                    Listeners::open(
                        &iface.link.name,
                        iface.link.index,
                        iface.upstream,
                        self.generation,
                    )
                    .with_context(|| format!("open relay on {}", iface.link.name))?,
                );
                iface.start_soliciting();
            }
        }

        for (name, old) in &self.interfaces {
            let replacement = next.get(name).filter(|iface| old.same_link(iface));
            if replacement.is_none_or(|iface| {
                old.enabled != iface.enabled || old.learn_routes != iface.learn_routes
            }) {
                self.mirrors.clear(&self.kernel, &self.interfaces, old);
            } else if let Some(iface) = replacement {
                let retained: HashSet<_> = mirror::local_keys(iface).collect();
                for expired in mirror::local_keys(old).filter(|key| !retained.contains(key)) {
                    mirror::apply(&self.kernel, &self.interfaces, old, expired, false);
                }
            }
            if replacement.is_none_or(|iface| !iface.enabled || !iface.link.running) {
                disable_proxy(old);
            }
            if replacement.is_none() {
                self.withdrawals.retain(|_, watch| watch.master != *name);
            }
        }
        for (name, iface) in &mut next {
            if let Some(old) = self
                .interfaces
                .get_mut(name)
                .filter(|old| old.same_link(iface))
            {
                iface.wan = std::mem::take(&mut old.wan);
                if iface.enabled && iface.link.running && iface.listeners.is_none() {
                    iface.listeners = old.listeners.take();
                    iface.solicit = old.solicit.take();
                }
            }
        }
        self.interfaces = next;
        for iface in self.interfaces.values() {
            if iface.listeners.is_some() {
                self.mirrors.seed(&self.kernel, &self.interfaces, iface);
            } else {
                disable_proxy(iface);
            }
        }
        self.mirrors.reassert(&self.kernel, &self.interfaces);

        if let Some(global) = global {
            if let Some(enabled) = global.send_prefix_deprecation {
                self.notify_prefix = enabled;
                if !enabled {
                    self.withdrawals.clear();
                }
            }
            if let Some(value) = global
                .prefix_mismatch_packet_threshold
                .filter(|&value| value > 0)
            {
                self.miss_limit = value as u64;
            }
            if let Some(interval) =
                config::interval(global.send_prefix_deprecation_interval_seconds)
            {
                self.withdrawal_interval = interval;
            }
            if let Some(interval) = config::interval(global.stale_client_sweep_interval_seconds)
                && interval != self.sweep_interval
            {
                self.sweep_interval = interval;
                self.next_sweep = Instant::now() + interval;
            }
            if !self.log_level_override
                && let Some(level) = global.log_level
            {
                logging::set_level(level);
            }
        }
        Ok(())
    }

    pub fn run(&mut self) -> Result<()> {
        loop {
            let batch = self.poll_ready().context("wait for relay input")?;
            if !self.process_batch(batch)? {
                return Ok(());
            }
            self.run_timers();
        }
    }

    // Process one poll snapshot. A signal or netlink event can retire a
    // listener before a later packet in this same snapshot is dispatched.
    fn process_batch(&mut self, batch: Vec<Ready>) -> Result<bool> {
        for action in batch {
            match action {
                Ready::Signal => {
                    while let Some(signal) = self.signals.read_signal()? {
                        match signal.ssi_signo as libc::c_int {
                            libc::SIGINT | libc::SIGTERM => return Ok(false),
                            libc::SIGHUP => {
                                if let Err(err) = self.reload() {
                                    error!("Keeping previous configuration: {err:#}");
                                }
                            }
                            _ => {}
                        }
                    }
                }
                Ready::Netlink => {
                    for event in self.kernel.events().context("read netlink events")? {
                        self.handle_event(event);
                    }
                }
                Ready::Packet {
                    name,
                    generation,
                    kind,
                } => self.read_packets(&name, generation, kind),
            }
        }
        Ok(true)
    }

    fn poll_ready(&self) -> nix::Result<Vec<Ready>> {
        let mut fds = vec![
            PollFd::new(self.signals.as_fd(), PollFlags::POLLIN),
            PollFd::new(self.kernel.monitor_fd(), PollFlags::POLLIN),
        ];
        let mut actions = vec![Ready::Signal, Ready::Netlink];
        for (name, iface) in &self.interfaces {
            let Some(listeners) = &iface.listeners else {
                continue;
            };
            for kind in [SocketKind::Dhcp, SocketKind::Router, SocketKind::Neighbor] {
                fds.push(PollFd::new(
                    kind.socket(listeners).as_fd(),
                    PollFlags::POLLIN,
                ));
                actions.push(Ready::Packet {
                    name: name.clone(),
                    generation: listeners.generation,
                    kind,
                });
            }
        }
        let deadline = self
            .reconcile_at
            .into_iter()
            .chain(
                self.interfaces
                    .values()
                    .filter_map(|iface| iface.solicit.as_ref().map(|timer| timer.at)),
            )
            .chain(self.withdrawals.values().map(|watch| watch.at))
            .fold(self.next_sweep, Instant::min);
        let millis = deadline
            .saturating_duration_since(Instant::now())
            .as_millis()
            .saturating_add(1)
            .min(i32::MAX as u128);
        let timeout = PollTimeout::try_from(millis).expect("clamped poll timeout");
        match poll(&mut fds, timeout) {
            Err(Errno::EINTR) => Ok(Vec::new()),
            result => {
                result?;
                Ok(actions
                    .into_iter()
                    .zip(fds)
                    .filter_map(|(action, fd)| {
                        fd.revents()
                            .is_some_and(|events| !events.is_empty())
                            .then_some(action)
                    })
                    .collect())
            }
        }
    }

    fn read_packets(&mut self, name: &str, generation: u64, kind: SocketKind) {
        let mut buffer = [0; 8192];
        let mut control = nix::cmsg_space!(libc::in6_pktinfo, libc::c_int);
        for _ in 0..32 {
            let Some(iface) = self.interfaces.get(name) else {
                return;
            };
            let Some(listeners) = iface
                .listeners
                .as_ref()
                .filter(|listeners| listeners.generation == generation)
            else {
                return;
            };
            let socket = kind.socket(listeners);
            let read = match kind {
                SocketKind::Neighbor => sockets::recv_neighbor(socket, &mut buffer).map(|packet| {
                    if let Some((size, mac)) = packet {
                        self.neighbor_solicitation(name, mac, &buffer[..size]);
                    }
                }),
                SocketKind::Dhcp | SocketKind::Router => {
                    sockets::recv_ipv6(socket, &mut buffer, &mut control).map(|packet| {
                        if let Some(packet) = packet {
                            let data = &buffer[..packet.size];
                            if matches!(kind, SocketKind::Dhcp) {
                                self.dhcp_message(name, packet, data);
                            } else {
                                self.router_message(name, packet, data);
                            }
                        }
                    })
                }
            };
            if let Err(err) = read {
                if err.kind() != io::ErrorKind::WouldBlock {
                    debug!("read relay packet on {name}: {err}");
                }
                return;
            }
        }
    }

    fn dhcp_message(&self, name: &str, packet: Datagram, data: &[u8]) {
        let iface = &self.interfaces[name];
        if iface.upstream {
            if !router::neighbor_address(*packet.source.ip()) {
                return;
            }
            if let Some(reply) = dhcp::relay_reply(data, packet.source.port())
                && let Some(downstream) = self
                    .interface_at(reply.index)
                    .filter(|iface| !iface.upstream)
            {
                downstream.send_dhcp(reply.peer, reply.port, reply.payload);
            }
        } else if let Some(envelope) = dhcp::relay_forward(
            data,
            *packet.source.ip(),
            packet.source.port(),
            iface.dhcp_link_address(Instant::now()),
            iface.link.index,
        ) {
            for upstream in self.interfaces.values().filter(|iface| iface.upstream) {
                upstream.send_dhcp(dhcp::SERVER_GROUP, dhcp::SERVER_PORT, &envelope);
            }
        }
    }

    fn router_message(&mut self, name: &str, packet: Datagram, data: &[u8]) {
        let iface = &self.interfaces[name];
        if packet.hop_limit != Some(255) || packet.interface != Some(iface.link.index) {
            return;
        }
        match data {
            [router::ROUTER_SOLICITATION, 0, ..] if !iface.upstream && data.len() >= 8 => {
                for upstream in self.interfaces.values().filter(|iface| iface.upstream) {
                    upstream.send_solicitation();
                }
            }
            [router::ROUTER_ADVERTISEMENT, 0, ..]
                if iface.upstream && packet.source.ip().is_unicast_link_local() =>
            {
                self.router_advertisement(name, data);
            }
            _ => {}
        }
    }

    fn router_advertisement(&mut self, name: &str, data: &[u8]) {
        let now = Instant::now();
        let interface = self.interfaces.get_mut(name).expect("known interface");
        let Some(changes) = interface.wan.observe(data, now, self.miss_limit) else {
            return;
        };
        for prefix in changes.renewed {
            self.withdrawals.remove(&prefix);
        }
        for prefix in changes.withdrawn {
            if allow_withdrawal(self.notify_prefix, self.prefix_live(prefix, now))
                && !self.withdrawals.contains_key(&prefix)
            {
                self.withdrawals.insert(
                    prefix,
                    Withdrawal {
                        master: name.to_owned(),
                        at: now,
                    },
                );
            }
        }
        for downstream in self
            .interfaces
            .values()
            .filter(|iface| !iface.upstream && iface.listeners.is_some())
        {
            let mut forwarded = data.to_vec();
            if let Some(mac) = downstream.link.mac {
                router::rewrite_source_option(&mut forwarded, mac);
            }
            downstream.send_router(router::ALL_NODES, &forwarded);
        }
    }

    fn prefix_live(&self, prefix: Prefix, now: Instant) -> bool {
        self.interfaces
            .values()
            .any(|iface| iface.upstream && iface.wan.valid(prefix, now))
    }

    fn send_withdrawal(&self, entry: &Withdrawal, prefix: Prefix) -> bool {
        let Some(wan) = self.interfaces.get(&entry.master) else {
            return false;
        };
        let Some(packet) = wan.wan.withdrawal(prefix) else {
            return false;
        };
        let mut repeat = false;
        for iface in self
            .interfaces
            .values()
            .filter(|iface| !iface.upstream && iface.listeners.is_some())
        {
            match self.kernel.neighbors(iface.link.index, false) {
                Ok(neighbors)
                    if neighbors.iter().any(|neighbor| {
                        router::trackable(neighbor.key.address)
                            && prefix.contains(neighbor.key.address)
                    }) =>
                {
                    repeat = true;
                    iface.send_router(router::ALL_NODES, &packet);
                }
                Err(err) => {
                    repeat = true;
                    debug!("check prefix neighbors on {}: {err}", iface.link.name);
                }
                _ => {}
            }
        }
        repeat
    }

    fn run_timers(&mut self) {
        let now = Instant::now();
        if self.reconcile_at.is_some_and(|deadline| now >= deadline) {
            self.reconcile_at = None;
            self.mirrors.reassert(&self.kernel, &self.interfaces);
        }
        if now >= self.next_sweep {
            self.mirrors.sweep(&self.kernel, &self.interfaces);
            self.next_sweep = Instant::now() + self.sweep_interval;
        }
        for iface in self.interfaces.values_mut() {
            if iface.solicit.as_ref().is_some_and(|timer| timer.at <= now) {
                let mut timer = iface.solicit.take().expect("due solicitation");
                if iface.send_solicitation() {
                    timer.remaining -= 1;
                }
                if timer.remaining > 0 {
                    timer.at = now + RS_INTERVAL;
                    iface.solicit = Some(timer);
                }
            }
        }
        let due: Vec<_> = self
            .withdrawals
            .iter()
            .filter(|(_, watch)| watch.at <= now)
            .map(|(&prefix, _)| prefix)
            .collect();
        for prefix in due {
            let mut watch = self.withdrawals.remove(&prefix).expect("due withdrawal");
            if allow_withdrawal(self.notify_prefix, self.prefix_live(prefix, now))
                && self.send_withdrawal(&watch, prefix)
            {
                watch.at = now + self.withdrawal_interval;
                self.withdrawals.insert(prefix, watch);
            }
        }
    }

    fn neighbor_solicitation(&self, name: &str, mac: [u8; 6], data: &[u8]) {
        let iface = &self.interfaces[name];
        let Some(packet) = router::neighbor_solicitation(data) else {
            return;
        };
        if (!iface.upstream && iface.link.mac == Some(mac)) || iface.has_address(packet.target) {
            return;
        }
        let key = NeighborKey {
            index: iface.link.index,
            address: packet.target,
        };
        if self
            .kernel
            .neighbors(key.index, false)
            .is_ok_and(|neighbors| {
                neighbors
                    .iter()
                    .any(|neighbor| neighbor.key == key && neighbor.resolved())
            })
        {
            return;
        }
        if !packet.dad && self.mirrors.known_elsewhere(&self.interfaces, key) {
            mirror::proxy(&self.kernel, iface, key, true);
        }
        for peer in self
            .interfaces
            .values()
            .filter(|peer| peer.link.index != key.index && peer.listeners.is_some())
        {
            let probe = NeighborKey {
                index: peer.link.index,
                ..key
            };
            if self.kernel.route(probe, PROBE_METRIC, true).is_err() {
                continue;
            }
            let source = peer
                .probe_from_link_local
                .then(|| peer.link_local())
                .flatten();
            let echo = [128, 0, 0, 0, 0, 0, 0, 0];
            let socket = &peer.listeners.as_ref().expect("active peer").probe;
            if let Err(err) = sockets::send(
                socket,
                probe.index,
                source,
                probe.address,
                libc::IPPROTO_ICMPV6 as u16,
                &echo,
            ) {
                debug!("probe {}%{}: {err}", probe.address, peer.link.name);
            }
            if let Err(err) = self.kernel.route(probe, PROBE_METRIC, false) {
                debug!(
                    "remove probe route {}%{}: {err}",
                    probe.address, peer.link.name
                );
            }
        }
    }

    fn interface_at(&self, index: u32) -> Option<&Interface> {
        self.interfaces
            .values()
            .find(|iface| index != 0 && iface.link.index == index)
    }

    fn handle_event(&mut self, event: Event) {
        match event {
            Event::Link(link, removed) => self.link_event(link, removed),
            Event::Address(index) => self.address_event(index),
            Event::Neighbor(neighbor) => {
                let index = neighbor.key.index;
                if let Some(iface) = self
                    .interfaces
                    .values()
                    .find(|iface| iface.link.index == index)
                {
                    self.mirrors
                        .neighbor(&self.kernel, &self.interfaces, iface, neighbor);
                }
            }
            Event::RouteDeleted(index) => {
                if self
                    .interface_at(index)
                    .is_some_and(|iface| iface.listeners.is_some())
                {
                    self.reconcile_at
                        .get_or_insert_with(|| Instant::now() + RECONCILE_DELAY);
                }
            }
        }
    }

    fn link_event(&mut self, link: Link, removed: bool) {
        let configured = self
            .interfaces
            .iter()
            .find_map(|(name, iface)| (iface.link.name == link.name).then(|| name.clone()));
        let renamed = self.interfaces.iter().find_map(|(name, iface)| {
            (iface.link.index == link.index && iface.link.name != link.name).then(|| name.clone())
        });
        if let Some(name) = renamed {
            self.retire_link(&name);
        }
        let Some(name) = configured else {
            return;
        };
        let old = &self.interfaces[&name];
        if removed {
            if old.link.index == link.index {
                self.retire_link(&name);
            }
            return;
        }
        let was_running = old.link.running;
        let replaced = old.link.index != link.index;
        if replaced {
            self.retire_link(&name);
        }
        let new_addresses = if link.running && (replaced || !was_running) {
            self.kernel.addresses(link.index).ok()
        } else {
            None
        };
        let iface = self.interfaces.get_mut(&name).expect("known interface");
        iface.link = link;
        if let Some(addresses) = new_addresses {
            iface.addresses = addresses;
        }
        if !iface.link.running || !iface.enabled {
            if iface.listeners.take().is_some() {
                disable_proxy(iface);
            }
            iface.solicit = None;
            return;
        }
        if iface.listeners.is_some() {
            return;
        }
        self.generation += 1;
        match Listeners::open(
            &iface.link.name,
            iface.link.index,
            iface.upstream,
            self.generation,
        ) {
            Ok(listeners) => {
                iface.listeners = Some(listeners);
                iface.start_soliciting();
                self.mirrors
                    .seed(&self.kernel, &self.interfaces, &self.interfaces[&name]);
                self.mirrors.reassert(&self.kernel, &self.interfaces);
            }
            Err(err) => error!("open relay on {}: {err:#}", iface.link.name),
        }
    }

    fn retire_link(&mut self, name: &str) {
        let iface = &self.interfaces[name];
        self.mirrors.clear(&self.kernel, &self.interfaces, iface);
        disable_proxy(iface);
        let iface = self.interfaces.get_mut(name).expect("known interface");
        iface.link.index = 0;
        iface.link.running = false;
        iface.addresses.clear();
        iface.listeners = None;
        iface.solicit = None;
        iface.wan = Wan::default();
        self.withdrawals.retain(|_, watch| watch.master != name);
    }

    fn address_event(&mut self, index: u32) {
        let Some(name) = self
            .interfaces
            .iter()
            .find_map(|(name, iface)| (iface.link.index == index).then(|| name.clone()))
        else {
            return;
        };
        let addresses = match self.kernel.addresses(index) {
            Ok(addresses) => addresses,
            Err(err) => {
                debug!("refresh IPv6 addresses on {name}: {err}");
                return;
            }
        };
        let iface = self.interfaces.get_mut(&name).expect("known interface");
        let previous: HashSet<_> = mirror::local_keys(iface).collect();
        iface.addresses = addresses;
        if iface.enabled {
            let iface = &self.interfaces[&name];
            let current: HashSet<_> = mirror::local_keys(iface).collect();
            for &key in previous.difference(&current) {
                mirror::apply(&self.kernel, &self.interfaces, iface, key, false);
            }
            if iface.listeners.is_some() {
                for &key in current.difference(&previous) {
                    mirror::apply(&self.kernel, &self.interfaces, iface, key, true);
                }
            }
        }
    }
}

fn disable_proxy(iface: &Interface) {
    if iface.link.index != 0
        && let Err(err) = kernel::set_proxy_ndp(&iface.link.name, false)
        && err.kind() != io::ErrorKind::NotFound
    {
        debug!("disable proxy_ndp on {}: {err}", iface.link.name);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn dhcp_link_address_prefers_a_live_non_tentative_address() {
        let now = Instant::now();
        let later = now + Duration::from_secs(60);
        let mut iface = Interface {
            link: Link {
                name: "lan0".into(),
                index: 3,
                running: true,
                mac: None,
            },
            upstream: false,
            enabled: true,
            learn_routes: true,
            probe_from_link_local: true,
            addresses: Vec::new(),
            listeners: None,
            wan: Wan::default(),
            solicit: None,
        };
        for (text, tentative, preferred_until, valid_until) in [
            ("fe80::1", false, None, None),
            ("fe80::2", true, None, None),
            ("2001:db8::1", true, None, None),
            ("2001:db8::2", false, Some(now), Some(now)),
            ("2001:db8::3", false, Some(now), Some(later)),
            ("2001:db8::4", false, Some(now), None),
            ("2001:db8::5", false, Some(later), Some(later)),
        ] {
            iface.addresses.push(Address {
                ip: text.parse().unwrap(),
                tentative,
                preferred_until,
                valid_until,
            });
        }
        assert_eq!(iface.link_local(), Some("fe80::1".parse().unwrap()));
        assert_eq!(
            iface.dhcp_link_address(now),
            "2001:db8::5".parse::<Ipv6Addr>().unwrap()
        );
        assert_eq!(
            iface.dhcp_link_address(later),
            "2001:db8::4".parse::<Ipv6Addr>().unwrap()
        );
    }
}

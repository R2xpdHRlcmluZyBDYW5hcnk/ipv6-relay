use std::cell::Cell;
use std::fs;
use std::io;
use std::net::{IpAddr, Ipv6Addr};
use std::os::fd::{AsFd, BorrowedFd};
use std::time::{Duration, Instant};

use anyhow::{Context, Result};
use netlink_packet_core::{
    NLM_F_ACK, NLM_F_CREATE, NLM_F_DUMP, NLM_F_DUMP_INTR, NLM_F_EXCL, NLM_F_REPLACE, NLM_F_REQUEST,
    NetlinkBuffer, NetlinkMessage, NetlinkPayload,
};
use netlink_packet_route::address::{
    AddressAttribute, AddressFlags, AddressHeaderFlags, AddressMessage,
};
use netlink_packet_route::link::{LinkAttribute, LinkFlags, LinkMessage};
use netlink_packet_route::neighbour::{
    NeighbourAddress, NeighbourAttribute, NeighbourFlags, NeighbourMessage, NeighbourState,
};
use netlink_packet_route::route::{
    RouteAddress, RouteAttribute, RouteHeader, RouteMessage, RouteProtocol, RouteScope, RouteType,
};
use netlink_packet_route::{AddressFamily, RouteNetlinkMessage as Message};
use netlink_sys::{Socket, SocketAddr, protocols::NETLINK_ROUTE};
use nix::libc;
use socket2::SockRef;

pub const ROUTE_METRIC: u32 = 1024;
const RELAY_PROTOCOL: RouteProtocol = RouteProtocol::Other(196);

#[derive(Clone)]
pub struct Link {
    pub name: String,
    pub index: u32,
    pub running: bool,
    pub mac: Option<[u8; 6]>,
}

impl Link {
    fn parse(message: LinkMessage) -> Option<Self> {
        let mut name = None;
        let mut mac = None;
        for item in message.attributes {
            match item {
                LinkAttribute::IfName(value) => name = Some(value),
                LinkAttribute::Address(value) => {
                    mac = value.get(..6).and_then(|bytes| bytes.try_into().ok())
                }
                _ => {}
            }
        }
        Some(Self {
            name: name?,
            index: message.header.index,
            running: message.header.flags.contains(LinkFlags::Running),
            mac,
        })
    }
}

#[derive(Clone, Copy, Debug, Hash, PartialEq, Eq)]
pub struct NeighborKey {
    pub index: u32,
    pub address: Ipv6Addr,
}

pub struct Neighbor {
    pub key: NeighborKey,
    state: u16,
}

impl Neighbor {
    fn parse(message: NeighbourMessage, proxy: bool) -> Option<Self> {
        if message.header.family != AddressFamily::Inet6
            || message.header.flags.contains(NeighbourFlags::Proxy) != proxy
        {
            return None;
        }
        let address = message.attributes.into_iter().find_map(|item| match item {
            NeighbourAttribute::Destination(NeighbourAddress::Inet6(address)) => Some(address),
            _ => None,
        })?;
        Some(Self {
            key: NeighborKey {
                index: message.header.ifindex,
                address,
            },
            state: message.header.state.into(),
        })
    }

    pub fn resolved(&self) -> bool {
        let states = libc::NUD_REACHABLE
            | libc::NUD_STALE
            | libc::NUD_DELAY
            | libc::NUD_PROBE
            | libc::NUD_PERMANENT
            | libc::NUD_NOARP;
        self.state & states != 0
    }

    pub fn failed(&self) -> bool {
        self.state & libc::NUD_FAILED != 0
    }
    pub fn stale(&self) -> bool {
        self.state & libc::NUD_STALE != 0
    }
}

#[derive(Clone, Copy)]
pub struct Address {
    pub ip: Ipv6Addr,
    pub tentative: bool,
    pub preferred_until: Option<Instant>,
    pub valid_until: Option<Instant>,
}

impl Address {
    fn parse(message: AddressMessage, now: Instant) -> Option<Self> {
        if message.header.family != AddressFamily::Inet6 {
            return None;
        }
        let unusable = AddressFlags::Tentative | AddressFlags::Dadfailed;
        let mut tentative = message
            .header
            .flags
            .intersects(AddressHeaderFlags::Tentative | AddressHeaderFlags::Dadfailed);
        let mut local = None;
        let mut address = None;
        let mut preferred_until = None;
        let mut valid_until = None;
        let deadline =
            |seconds| (seconds != u32::MAX).then(|| now + Duration::from_secs(u64::from(seconds)));
        for item in message.attributes {
            match item {
                AddressAttribute::Local(IpAddr::V6(ip)) => local = Some(ip),
                AddressAttribute::Address(IpAddr::V6(ip)) => address = Some(ip),
                AddressAttribute::Flags(flags) => tentative |= flags.intersects(unusable),
                AddressAttribute::CacheInfo(info) => {
                    preferred_until = deadline(info.ifa_preferred);
                    valid_until = deadline(info.ifa_valid);
                }
                _ => {}
            }
        }
        let ip = local.or(address)?;
        ip.to_ipv4_mapped().is_none().then_some(Self {
            ip,
            tentative,
            preferred_until,
            valid_until,
        })
    }
}

pub enum Event {
    Link(Link, bool),
    Address(u32),
    Neighbor(Neighbor),
    RouteDeleted(u32),
}

pub struct Kernel {
    command: Socket,
    monitor: Socket,
    sequence: Cell<u32>,
}

impl Kernel {
    pub fn new() -> Result<Self> {
        let mut command = Socket::new(NETLINK_ROUTE).context("open netlink request socket")?;
        command.bind_auto()?;
        command.connect(&SocketAddr::new(0, 0))?;
        SockRef::from(&command).set_read_timeout(Some(Duration::from_secs(3)))?;

        let mut monitor = Socket::new(NETLINK_ROUTE).context("open netlink event socket")?;
        monitor.bind_auto()?;
        SockRef::from(&monitor).set_recv_buffer_size(512 * 1024)?;
        for group in [
            libc::RTNLGRP_LINK,
            libc::RTNLGRP_IPV6_IFADDR,
            libc::RTNLGRP_NEIGH,
            libc::RTNLGRP_IPV6_ROUTE,
        ] {
            monitor
                .add_membership(group)
                .with_context(|| format!("subscribe to netlink group {group}"))?;
        }
        monitor.set_non_blocking(true)?;
        Ok(Self {
            command,
            monitor,
            sequence: Cell::new(0),
        })
    }

    pub fn monitor_fd(&self) -> BorrowedFd<'_> {
        self.monitor.as_fd()
    }

    pub fn events(&self) -> io::Result<Vec<Event>> {
        let (data, source) = match self.monitor.recv_from_full() {
            Err(err) if err.kind() == io::ErrorKind::WouldBlock => return Ok(Vec::new()),
            result => result?,
        };
        if source.port_number() != 0 {
            return Ok(Vec::new());
        }
        let mut events = Vec::new();
        for message in parse_messages(&data)? {
            let event = match message.payload {
                NetlinkPayload::InnerMessage(Message::NewLink(link)) => {
                    Link::parse(link).map(|link| Event::Link(link, false))
                }
                NetlinkPayload::InnerMessage(Message::DelLink(link)) => {
                    Link::parse(link).map(|link| Event::Link(link, true))
                }
                NetlinkPayload::InnerMessage(
                    Message::NewAddress(address) | Message::DelAddress(address),
                ) if address.header.family == AddressFamily::Inet6 => {
                    Some(Event::Address(address.header.index))
                }
                NetlinkPayload::InnerMessage(Message::NewNeighbour(neighbor)) => {
                    Neighbor::parse(neighbor, false).map(Event::Neighbor)
                }
                NetlinkPayload::InnerMessage(Message::DelRoute(route)) => {
                    owned_route(&route).map(|key| Event::RouteDeleted(key.index))
                }
                NetlinkPayload::Overrun(_) => {
                    return Err(io::Error::from_raw_os_error(libc::ENOBUFS));
                }
                _ => None,
            };
            events.extend(event);
        }
        Ok(events)
    }

    fn request(&self, message: Message, flags: u16) -> io::Result<Vec<Message>> {
        let sequence = self.sequence.get().wrapping_add(1);
        self.sequence.set(sequence);
        let mut message = NetlinkMessage::from(message);
        message.header.flags = NLM_F_REQUEST | flags;
        message.header.sequence_number = sequence;
        message.finalize();
        let mut data = vec![0; message.buffer_len()];
        message.serialize(&mut data);
        self.command.send(&data, 0)?;

        let mut response = Vec::new();
        let mut interrupted = false;
        loop {
            let (data, source) = self.command.recv_from_full()?;
            if source.port_number() != 0 {
                continue;
            }
            for message in parse_messages(&data)? {
                if message.header.sequence_number != sequence {
                    continue;
                }
                interrupted |= message.header.flags & NLM_F_DUMP_INTR != 0;
                match message.payload {
                    NetlinkPayload::InnerMessage(message) => response.push(message),
                    NetlinkPayload::Error(error) if error.code.is_some() => {
                        return Err(error.to_io());
                    }
                    NetlinkPayload::Error(_) => return Ok(response),
                    NetlinkPayload::Done(done) if done.code != 0 => {
                        return Err(io::Error::from_raw_os_error(done.code.saturating_abs()));
                    }
                    NetlinkPayload::Done(_) if interrupted => {
                        return Err(io::Error::other("interrupted netlink dump"));
                    }
                    NetlinkPayload::Done(_) => return Ok(response),
                    NetlinkPayload::Overrun(_) => {
                        return Err(io::Error::from_raw_os_error(libc::ENOBUFS));
                    }
                    _ => {}
                }
            }
        }
    }

    pub fn links(&self) -> io::Result<Vec<Link>> {
        Ok(self
            .request(Message::GetLink(LinkMessage::default()), NLM_F_DUMP)?
            .into_iter()
            .filter_map(|message| match message {
                Message::NewLink(link) => Link::parse(link),
                _ => None,
            })
            .collect())
    }

    pub fn addresses(&self, index: u32) -> io::Result<Vec<Address>> {
        let mut query = AddressMessage::default();
        query.header.family = AddressFamily::Inet6;
        query.header.index = index;
        let now = Instant::now();
        Ok(self
            .request(Message::GetAddress(query), NLM_F_DUMP)?
            .into_iter()
            .filter_map(|message| match message {
                Message::NewAddress(address) if address.header.index == index => {
                    Address::parse(address, now)
                }
                _ => None,
            })
            .collect())
    }

    pub fn neighbors(&self, index: u32, proxy: bool) -> io::Result<Vec<Neighbor>> {
        let mut query = NeighbourMessage::default();
        query.header.family = AddressFamily::Inet6;
        query.header.ifindex = index;
        if proxy {
            query.header.flags = NeighbourFlags::Proxy;
        }
        Ok(self
            .request(Message::GetNeighbour(query), NLM_F_DUMP)?
            .into_iter()
            .filter_map(|message| match message {
                Message::NewNeighbour(neighbor) if neighbor.header.ifindex == index => {
                    Neighbor::parse(neighbor, proxy)
                }
                _ => None,
            })
            .collect())
    }

    pub fn owned_routes(&self, index: u32) -> io::Result<Vec<NeighborKey>> {
        let mut query = RouteMessage::default();
        query.header.address_family = AddressFamily::Inet6;
        Ok(self
            .request(Message::GetRoute(query), NLM_F_DUMP)?
            .iter()
            .filter_map(|message| match message {
                Message::NewRoute(route) => owned_route(route).filter(|key| key.index == index),
                _ => None,
            })
            .collect())
    }

    pub fn route(&self, key: NeighborKey, metric: u32, add: bool) -> io::Result<()> {
        let mut route = RouteMessage::default();
        route.header.address_family = AddressFamily::Inet6;
        route.header.destination_prefix_length = 128;
        route.header.table = RouteHeader::RT_TABLE_MAIN;
        route.header.protocol = RELAY_PROTOCOL;
        route.header.scope = RouteScope::Link;
        route.header.kind = RouteType::Unicast;
        route.attributes = vec![
            RouteAttribute::Destination(RouteAddress::Inet6(key.address)),
            RouteAttribute::Oif(key.index),
            RouteAttribute::Priority(metric),
        ];
        if add {
            self.request(
                Message::NewRoute(route),
                NLM_F_ACK | NLM_F_CREATE | NLM_F_EXCL,
            )?;
        } else {
            ignore_missing(self.request(Message::DelRoute(route), NLM_F_ACK))?;
        }
        Ok(())
    }

    pub fn proxy_neighbor(&self, key: NeighborKey, add: bool) -> io::Result<()> {
        self.write_neighbor(key, NeighbourFlags::Proxy, NeighbourState::None, add)
    }

    pub fn probe_neighbor(&self, key: NeighborKey) -> io::Result<()> {
        ignore_missing(self.write_neighbor(
            key,
            NeighbourFlags::empty(),
            NeighbourState::Probe,
            true,
        ))
    }

    pub fn delete_neighbor(&self, key: NeighborKey) -> io::Result<()> {
        self.write_neighbor(key, NeighbourFlags::empty(), NeighbourState::None, false)
    }

    fn write_neighbor(
        &self,
        key: NeighborKey,
        flags: NeighbourFlags,
        state: NeighbourState,
        add: bool,
    ) -> io::Result<()> {
        let mut message = NeighbourMessage::default();
        message.header.family = AddressFamily::Inet6;
        message.header.ifindex = key.index;
        message.header.flags = flags;
        message.header.state = state;
        message
            .attributes
            .push(NeighbourAttribute::Destination(NeighbourAddress::Inet6(
                key.address,
            )));
        if add {
            self.request(
                Message::NewNeighbour(message),
                NLM_F_ACK | NLM_F_CREATE | NLM_F_REPLACE,
            )?;
        } else {
            ignore_missing(self.request(Message::DelNeighbour(message), NLM_F_ACK))?;
        }
        Ok(())
    }
}

pub fn set_proxy_ndp(ifname: &str, enabled: bool) -> io::Result<()> {
    write_sysctl(
        &format!("/proc/sys/net/ipv6/conf/{ifname}/proxy_ndp"),
        if enabled { "1" } else { "0" },
    )
}

fn parse_messages(mut data: &[u8]) -> io::Result<Vec<NetlinkMessage<Message>>> {
    let mut messages = Vec::new();
    while !data.is_empty() {
        let header = NetlinkBuffer::new_checked(&data).map_err(io::Error::other)?;
        let length = header.length() as usize;
        // Netlink datagrams may contain several aligned messages.
        if length < 16 || length > data.len() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "invalid netlink message length",
            ));
        }
        messages.push(NetlinkMessage::deserialize(&data[..length]).map_err(io::Error::other)?);
        data = &data[length.next_multiple_of(4).min(data.len())..];
    }
    Ok(messages)
}

fn owned_route(route: &RouteMessage) -> Option<NeighborKey> {
    let header = &route.header;
    // IPv6 route notifications may report scope differently from the add request.
    if header.address_family != AddressFamily::Inet6
        || header.destination_prefix_length != 128
        || header.protocol != RELAY_PROTOCOL
    {
        return None;
    }
    let mut table = u32::from(header.table);
    let mut address = None;
    let mut index = None;
    let mut metric = None;
    for attribute in &route.attributes {
        match attribute {
            RouteAttribute::Table(value) => table = *value,
            RouteAttribute::Destination(RouteAddress::Inet6(value)) => address = Some(*value),
            RouteAttribute::Oif(value) => index = Some(*value),
            RouteAttribute::Priority(value) => metric = Some(*value),
            _ => {}
        }
    }
    if table != u32::from(RouteHeader::RT_TABLE_MAIN) || metric != Some(ROUTE_METRIC) {
        return None;
    }
    Some(NeighborKey {
        index: index?,
        address: address?,
    })
}

fn ignore_missing<T: Default>(result: io::Result<T>) -> io::Result<T> {
    match result {
        Err(error)
            if matches!(
                error.raw_os_error(),
                Some(libc::ENOENT | libc::ESRCH | libc::ENODEV)
            ) =>
        {
            Ok(T::default())
        }
        other => other,
    }
}

fn write_sysctl(path: &str, value: &str) -> io::Result<()> {
    if fs::read_to_string(path).is_ok_and(|current| current.trim() == value) {
        return Ok(());
    }
    fs::write(path, format!("{value}\n"))
}

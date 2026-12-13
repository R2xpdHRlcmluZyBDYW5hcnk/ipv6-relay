use std::io::{self, IoSlice, IoSliceMut};
use std::mem::size_of;
use std::net::{Ipv6Addr, SocketAddrV6};
use std::os::fd::AsRawFd;

use nix::libc;
use nix::sys::socket::{
    ControlMessage, ControlMessageOwned, LinkAddr, MsgFlags, SockaddrIn6, recvfrom, recvmsg,
    sendmsg, setsockopt, sockopt,
};
use socket2::{Domain, Protocol, SockFilter, Socket, Type};

use crate::{dhcp, router};

pub struct Listeners {
    pub generation: u64,
    pub dhcp: Socket,
    pub router: Socket,
    pub capture: Socket,
    pub probe: Socket,
}

impl Listeners {
    pub fn open(name: &str, index: u32, upstream: bool, generation: u64) -> anyhow::Result<Self> {
        use anyhow::Context;
        let dhcp = dhcp_socket(name, index).context("DHCPv6 socket")?;
        let router = router_socket(name, index, upstream).context("ICMPv6 router socket")?;
        let probe = icmp_socket(name, &[]).context("ICMPv6 probe socket")?;
        let capture = capture_socket(index).context("neighbor solicitation packet socket")?;
        Ok(Self {
            generation,
            dhcp,
            router,
            capture,
            probe,
        })
    }
}

fn dhcp_socket(name: &str, index: u32) -> io::Result<Socket> {
    let socket = Socket::new(Domain::IPV6, Type::DGRAM, Some(Protocol::UDP))?;
    socket.bind_device(Some(name.as_bytes()))?;
    socket.set_nonblocking(true)?;
    socket.set_only_v6(true)?;
    socket.set_reuse_address(true)?;
    socket.set_multicast_hops_v6(u32::from(dhcp::HOP_LIMIT))?;
    socket.set_multicast_loop_v6(false)?;
    socket.bind(&SocketAddrV6::new(Ipv6Addr::UNSPECIFIED, dhcp::SERVER_PORT, 0, 0).into())?;
    socket.join_multicast_v6(&dhcp::RELAY_GROUP, index)?;
    Ok(socket)
}

fn icmp_socket(name: &str, allowed: &[u8]) -> io::Result<Socket> {
    let socket = Socket::new(Domain::IPV6, Type::RAW, Some(Protocol::ICMPV6))?;
    socket.bind_device(Some(name.as_bytes()))?;
    socket.set_nonblocking(true)?;
    socket.set_unicast_hops_v6(255)?;
    socket.set_multicast_hops_v6(255)?;
    set_option(&socket, libc::IPPROTO_RAW, libc::IPV6_CHECKSUM, &2i32)?;
    let mut filter = [u32::MAX; 8];
    for &kind in allowed {
        filter[usize::from(kind) / 32] &= !(1 << (kind % 32));
    }
    // ICMP6_FILTER in the Linux UAPI.
    set_option(&socket, libc::IPPROTO_ICMPV6, 1, &filter)?;
    Ok(socket)
}

fn router_socket(name: &str, index: u32, upstream: bool) -> io::Result<Socket> {
    let socket = icmp_socket(
        name,
        &[router::ROUTER_ADVERTISEMENT, router::ROUTER_SOLICITATION],
    )?;
    socket.set_multicast_loop_v6(false)?;
    set_option(&socket, libc::IPPROTO_IPV6, libc::IPV6_RECVPKTINFO, &1i32)?;
    setsockopt(&socket, sockopt::Ipv6RecvHopLimit, &true)?;
    let group = if upstream {
        router::ALL_NODES
    } else {
        router::ALL_ROUTERS
    };
    socket.join_multicast_v6(&group, index)?;
    Ok(socket)
}

fn capture_socket(index: u32) -> io::Result<Socket> {
    // A protocol of zero receives nothing until bind selects IPv6. Install the filter first.
    let socket = Socket::new(Domain::PACKET, Type::DGRAM, None)?;
    socket.set_nonblocking(true)?;
    socket.attach_filter(&[
        SockFilter::new(0x30, 0, 0, 6), // load next header from the IPv6 header
        SockFilter::new(0x15, 0, 3, libc::IPPROTO_ICMPV6 as u32),
        SockFilter::new(0x30, 0, 0, 40), // load ICMPv6 type
        SockFilter::new(0x15, 0, 1, u32::from(router::NEIGHBOR_SOLICITATION)),
        SockFilter::new(0x06, 0, 0, u32::MAX),
        SockFilter::new(0x06, 0, 0, 0),
    ])?;
    let ifindex = i32::try_from(index).map_err(io::Error::other)?;
    let address = libc::sockaddr_ll {
        sll_family: libc::AF_PACKET as libc::sa_family_t,
        sll_protocol: (libc::ETH_P_IPV6 as u16).to_be(),
        sll_ifindex: ifindex,
        sll_hatype: 0,
        sll_pkttype: 0,
        sll_halen: 0,
        sll_addr: [0; 8],
    };
    // SAFETY: address is a fully initialized sockaddr_ll and the kernel copies it during bind.
    let status = unsafe {
        libc::bind(
            socket.as_raw_fd(),
            (&raw const address).cast(),
            size_of::<libc::sockaddr_ll>() as libc::socklen_t,
        )
    };
    if status != 0 {
        return Err(io::Error::last_os_error());
    }
    let membership = libc::packet_mreq {
        mr_ifindex: ifindex,
        mr_type: libc::PACKET_MR_ALLMULTI as u16,
        mr_alen: 0,
        mr_address: [0; 8],
    };
    set_option(
        &socket,
        libc::SOL_PACKET,
        libc::PACKET_ADD_MEMBERSHIP,
        &membership,
    )?;
    Ok(socket)
}

fn set_option<T>(
    socket: &Socket,
    level: libc::c_int,
    option: libc::c_int,
    value: &T,
) -> io::Result<()> {
    // SAFETY: callers supply the Linux ABI value for the named option; setsockopt copies it.
    let status = unsafe {
        libc::setsockopt(
            socket.as_raw_fd(),
            level,
            option,
            (value as *const T).cast(),
            size_of::<T>() as libc::socklen_t,
        )
    };
    if status == 0 {
        Ok(())
    } else {
        Err(io::Error::last_os_error())
    }
}

pub struct Datagram {
    pub size: usize,
    pub source: SocketAddrV6,
    pub hop_limit: Option<i32>,
    pub interface: Option<u32>,
}

pub fn recv_ipv6(
    socket: &Socket,
    buffer: &mut [u8],
    control: &mut [u8],
) -> io::Result<Option<Datagram>> {
    let mut slices = [IoSliceMut::new(buffer)];
    let message = recvmsg::<SockaddrIn6>(
        socket.as_raw_fd(),
        &mut slices,
        Some(control),
        MsgFlags::empty(),
    )?;
    if message
        .flags
        .intersects(MsgFlags::MSG_TRUNC | MsgFlags::MSG_CTRUNC)
    {
        return Ok(None);
    }
    let Some(source) = message.address else {
        return Ok(None);
    };
    let mut datagram = Datagram {
        size: message.bytes,
        source: source.into(),
        hop_limit: None,
        interface: None,
    };
    for info in message.cmsgs()? {
        match info {
            ControlMessageOwned::Ipv6HopLimit(hops) => datagram.hop_limit = Some(hops),
            ControlMessageOwned::Ipv6PacketInfo(info) => {
                datagram.interface = Some(info.ipi6_ifindex)
            }
            _ => {}
        }
    }
    Ok(Some(datagram))
}

pub fn recv_neighbor(socket: &Socket, buffer: &mut [u8]) -> io::Result<Option<(usize, [u8; 6])>> {
    let (size, from) = recvfrom::<LinkAddr>(socket.as_raw_fd(), buffer)?;
    let Some(from) = from else {
        return Ok(None);
    };
    if from.pkttype() == libc::PACKET_OUTGOING {
        return Ok(None);
    }
    Ok(from.addr().map(|mac| (size, mac)))
}

pub fn send(
    socket: &Socket,
    index: u32,
    source: Option<Ipv6Addr>,
    destination: Ipv6Addr,
    port: u16,
    packet: &[u8],
) -> io::Result<()> {
    let scope = if destination.is_unicast_link_local() || destination.is_multicast() {
        index
    } else {
        0
    };
    let address = SockaddrIn6::from(SocketAddrV6::new(destination, port, 0, scope));
    let info = libc::in6_pktinfo {
        ipi6_addr: libc::in6_addr {
            s6_addr: source.unwrap_or(Ipv6Addr::UNSPECIFIED).octets(),
        },
        ipi6_ifindex: index,
    };
    sendmsg(
        socket.as_raw_fd(),
        &[IoSlice::new(packet)],
        &[ControlMessage::Ipv6PacketInfo(&info)],
        MsgFlags::empty(),
        Some(&address),
    )?;
    Ok(())
}

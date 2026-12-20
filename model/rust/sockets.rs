use crate::platform::{self, Socket, with_io};
use std::io;
use std::net::{Ipv6Addr, SocketAddrV6};

pub struct Listeners {
    pub generation: u64,
    pub dhcp: Socket,
    pub router: Socket,
    pub capture: Socket,
    pub probe: Socket,
}
impl Listeners {
    pub fn open(_: &str, id: u32, _: bool, generation: u64) -> anyhow::Result<Self> {
        platform::bind(id)?;
        Ok(Self {
            generation,
            dhcp: Socket((id, 547)),
            router: Socket((id, 58)),
            capture: Socket((id, 135)),
            probe: Socket((id, 128)),
        })
    }
}
pub struct Datagram {
    pub size: usize,
    pub source: SocketAddrV6,
    pub hop_limit: Option<i32>,
    pub interface: Option<u32>,
}
pub fn recv_ipv6(socket: &Socket, dst: &mut [u8], _: &mut [u8]) -> io::Result<Option<Datagram>> {
    let size = platform::receive(socket, dst)?;
    let (port, bad) = with_io(|io| (io.port, io.bad_hop));
    Ok(Some(Datagram {
        size,
        source: SocketAddrV6::new("fe80::2".parse().unwrap(), port, 0, 0),
        hop_limit: Some(if bad { 64 } else { 255 }),
        interface: Some(socket.0.0),
    }))
}
pub fn recv_neighbor(socket: &Socket, dst: &mut [u8]) -> io::Result<Option<(usize, [u8; 6])>> {
    Ok(Some((platform::receive(socket, dst)?, [1; 6])))
}
pub fn send(
    socket: &Socket,
    index: u32,
    _: Option<Ipv6Addr>,
    destination: Ipv6Addr,
    port: u16,
    data: &[u8],
) -> io::Result<()> {
    assert_eq!(socket.0.0, index);
    if port == 58 && data[0] == 134 {
        assert_eq!(destination, crate::router::ALL_NODES);
        if with_io(|io| io.users) {
            assert_eq!(data, crate::fixtures::advertisement("zero"));
        }
    }
    if port == 547 && data[0] == 12 {
        assert!(data[1] <= crate::dhcp::HOP_LIMIT);
    }
    platform::send(index, port, data[0])
}

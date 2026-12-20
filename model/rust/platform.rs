//! Scripted inputs and a recording sink. There is no access to TLC's
//! expected successor or expected effects here.
use crate::kernel::Event;
use nix::poll::{PollFlags, PollTimeout};
use std::{cell::RefCell, io};

pub type Handle = (u32, u16);
pub const SIGNAL: Handle = (0, 1);
pub const NETLINK: Handle = (0, 2);

#[derive(Default)]
pub struct Io {
    pub up: bool,
    pub routes: bool,
    pub notify: bool,
    pub replaced: bool,
    pub bind_failed: bool,
    pub selected: Handle,
    pub signal: Option<u32>,
    pub batches: Option<std::collections::VecDeque<i32>>,
    pub events: Vec<Event>,
    pub route: bool,
    pub peer: bool,
    pub data: Option<Vec<u8>>,
    pub port: u16,
    pub send_failed: bool,
    pub sent: Vec<(u32, u16, u8)>,
    pub bad_hop: bool,
    pub query_error: bool,
    pub users: bool,
    pub proxy: bool,
}
thread_local! {
    static ENV: RefCell<Io> = RefCell::new(Io::default());
}
pub fn with_io<T>(f: impl FnOnce(&mut Io) -> T) -> T {
    ENV.with(|io| f(&mut io.borrow_mut()))
}

pub trait AsFd {
    fn as_fd(&self) -> Handle;
}
pub struct SignalFd;
impl AsFd for SignalFd {
    fn as_fd(&self) -> Handle {
        SIGNAL
    }
}
pub struct Signal {
    pub ssi_signo: u32,
}
impl SignalFd {
    pub fn read_signal(&self) -> io::Result<Option<Signal>> {
        Ok(with_io(|io| {
            io.signal.take().map(|ssi_signo| Signal { ssi_signo })
        }))
    }
}

pub struct PollFd(Handle, bool);
impl PollFd {
    pub fn new(id: Handle, _: PollFlags) -> Self {
        Self(id, false)
    }
    pub fn revents(&self) -> Option<PollFlags> {
        Some(if self.1 {
            PollFlags::POLLIN
        } else {
            PollFlags::empty()
        })
    }
}
pub fn poll(fds: &mut [PollFd], _: PollTimeout) -> nix::Result<i32> {
    let (selected, mixed) = with_io(|io| {
        if let Some(script) = &mut io.batches {
            assert!(io.signal.is_none());
            io.signal = Some(script.pop_front().expect("unexpected extra poll") as u32);
        }
        (io.selected, io.batches.is_some())
    });
    let mut hits = 0;
    for fd in fds {
        fd.1 = fd.0 == selected || (mixed && fd.0 == SIGNAL);
        if fd.1 {
            hits += 1;
        }
    }
    Ok(hits)
}
pub struct Socket(pub Handle);
impl AsFd for Socket {
    fn as_fd(&self) -> Handle {
        self.0
    }
}

pub fn bind(id: u32) -> io::Result<()> {
    if with_io(|io| io.bind_failed) && id % 10 == 3 {
        return Err(io::ErrorKind::AddrInUse.into());
    }
    Ok(())
}

pub fn receive(socket: &Socket, dst: &mut [u8]) -> io::Result<usize> {
    with_io(|io| {
        assert_eq!(socket.0, io.selected);
        let data = io.data.take().ok_or(io::ErrorKind::WouldBlock)?;
        dst[..data.len()].copy_from_slice(&data);
        Ok(data.len())
    })
}

pub fn send(id: u32, port: u16, kind: u8) -> io::Result<()> {
    with_io(|io| {
        if io.send_failed {
            return Err(io::ErrorKind::NetworkUnreachable.into());
        }
        io.sent.push((id, port, kind));
        Ok(())
    })
}

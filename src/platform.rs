//! Linux bindings used at the event loop boundary.
pub use nix::poll::{PollFd, poll};
pub use nix::sys::signalfd::SignalFd;
pub use socket2::Socket;
pub use std::os::fd::AsFd;

//! Real event and neighbor types, with netlink/sysctl effects in memory.
use crate::{
    fixtures as f,
    platform::{Handle, NETLINK, with_io},
};
use std::io;
mod native {
    include!("../../src/kernel.rs");
    pub fn entry(key: NeighborKey, found: bool) -> Neighbor {
        Neighbor {
            key,
            state: if found {
                libc::NUD_REACHABLE
            } else {
                libc::NUD_FAILED
            },
        }
    }
}
pub use native::{Address, Event, Link, Neighbor, NeighborKey, ROUTE_METRIC, entry};

pub struct Kernel;
pub fn link(id: u32, up: bool, changed: bool) -> Link {
    Link {
        name: format!("if{id}"),
        index: if changed { id + 10 } else { id },
        running: up,
        mac: None,
    }
}
impl Kernel {
    pub fn new() -> anyhow::Result<Self> {
        Ok(Kernel)
    }
    pub fn links(&self) -> io::Result<Vec<Link>> {
        Ok(with_io(|io| {
            f::INTERFACES
                .iter()
                .map(|&id| link(id, io.up, io.replaced))
                .collect()
        }))
    }
    pub fn monitor_fd(&self) -> Handle {
        NETLINK
    }
    pub fn events(&self) -> io::Result<Vec<Event>> {
        Ok(with_io(|io| std::mem::take(&mut io.events)))
    }
    pub fn route(&self, key: NeighborKey, metric: u32, add: bool) -> io::Result<()> {
        if metric == ROUTE_METRIC && key == f::peer() {
            with_io(|io| io.route = add);
        }
        Ok(())
    }
    pub fn owned_routes(&self, index: u32) -> io::Result<Vec<NeighborKey>> {
        Ok(if index == 1 && with_io(|io| io.route) {
            vec![f::peer()]
        } else {
            vec![]
        })
    }
    pub fn probe_neighbor(&self, _: NeighborKey) -> io::Result<()> {
        Ok(())
    }
    pub fn delete_neighbor(&self, _: NeighborKey) -> io::Result<()> {
        Ok(())
    }
    pub fn neighbors(&self, index: u32, proxy: bool) -> io::Result<Vec<Neighbor>> {
        if index != 1 || proxy {
            return Ok(vec![]);
        }
        with_io(|io| {
            let mut entries = vec![];
            if io.peer {
                entries.push(entry(f::peer(), true));
            }
            if io.query_error {
                return Err(io::ErrorKind::Interrupted.into());
            }
            if io.users {
                entries.push(entry(
                    NeighborKey {
                        index: 1,
                        address: f::user(),
                    },
                    true,
                ));
            }
            Ok(entries)
        })
    }
    pub fn addresses(&self, _: u32) -> io::Result<Vec<Address>> {
        Ok(vec![Address {
            ip: "fe80::1".parse().unwrap(),
            tentative: false,
            preferred_until: None,
            valid_until: None,
        }])
    }
    pub fn proxy_neighbor(&self, key: NeighborKey, add: bool) -> io::Result<()> {
        if key.index == 1 && key.address == f::target() {
            with_io(|io| io.proxy = add);
        }
        Ok(())
    }
}
pub fn set_proxy_ndp(_: &str, _: bool) -> io::Result<()> {
    Ok(())
}

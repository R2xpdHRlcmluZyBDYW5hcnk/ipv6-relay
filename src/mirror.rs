use std::collections::{BTreeMap, HashSet};

use log::{debug, warn};
use nix::libc;

use crate::daemon::Interface;
use crate::kernel::{self, Kernel, Neighbor, NeighborKey, ROUTE_METRIC};
use crate::router::{neighbor_address, trackable};

#[derive(Default)]
pub struct Mirrors {
    learned: HashSet<NeighborKey>,
}

impl Mirrors {
    pub fn known_elsewhere(
        &self,
        interfaces: &BTreeMap<String, Interface>,
        key: NeighborKey,
    ) -> bool {
        self.learned
            .iter()
            .any(|other| other.address == key.address && other.index != key.index)
            || interfaces.values().any(|other| {
                other.link.index != 0
                    && other.link.index != key.index
                    && other.has_address(key.address)
            })
    }

    pub fn seed(
        &mut self,
        kernel: &Kernel,
        interfaces: &BTreeMap<String, Interface>,
        iface: &Interface,
    ) {
        let neighbors = match kernel.neighbors(iface.link.index, false) {
            Ok(neighbors) => neighbors,
            Err(err) => {
                debug!("seed neighbors on {}: {err}", iface.link.name);
                return;
            }
        };
        for neighbor in neighbors.into_iter().filter(Neighbor::resolved) {
            self.neighbor(kernel, interfaces, iface, neighbor);
        }
    }

    pub fn neighbor(
        &mut self,
        kernel: &Kernel,
        interfaces: &BTreeMap<String, Interface>,
        iface: &Interface,
        neighbor: Neighbor,
    ) {
        let key = neighbor.key;
        if !iface.enabled || !neighbor_address(key.address) {
            return;
        }
        if neighbor.failed() {
            if self.learned.remove(&key) {
                apply(kernel, interfaces, iface, key, false);
            }
            if let Err(err) = kernel.delete_neighbor(key) {
                debug!("delete failed neighbor {key:?}: {err}");
            }
        } else if neighbor.resolved()
            && !key.address.is_unicast_link_local()
            && self.learned.insert(key)
        {
            apply(kernel, interfaces, iface, key, true);
        }
    }

    pub fn clear(
        &mut self,
        kernel: &Kernel,
        interfaces: &BTreeMap<String, Interface>,
        iface: &Interface,
    ) {
        let index = iface.link.index;
        if index == 0 {
            return;
        }
        let mut retired: HashSet<_> = self
            .learned
            .iter()
            .filter(|key| key.index == index)
            .copied()
            .collect();
        retired.extend(local_keys(iface));
        match kernel.owned_routes(index) {
            Ok(routes) => retired.extend(routes),
            Err(err) => debug!("list retired routes on {}: {err}", iface.link.name),
        }
        for key in retired {
            self.learned.remove(&key);
            apply(kernel, interfaces, iface, key, false);
        }
        if iface.upstream {
            for key in self
                .learned
                .iter()
                .copied()
                .chain(interfaces.values().flat_map(local_keys))
            {
                if key.index != index {
                    proxy(kernel, iface, NeighborKey { index, ..key }, false);
                }
            }
        }
    }

    pub fn reassert(&self, kernel: &Kernel, interfaces: &BTreeMap<String, Interface>) {
        for iface in interfaces
            .values()
            .filter(|iface| iface.listeners.is_some())
        {
            if let Err(err) = kernel::set_proxy_ndp(&iface.link.name, true) {
                warn!("proxy_ndp on {}: {err}", iface.link.name);
            }
            for key in local_keys(iface).chain(
                self.learned
                    .iter()
                    .filter(|key| key.index == iface.link.index)
                    .copied(),
            ) {
                apply(kernel, interfaces, iface, key, true);
            }
        }
    }

    pub fn sweep(&mut self, kernel: &Kernel, interfaces: &BTreeMap<String, Interface>) {
        for iface in interfaces
            .values()
            .filter(|iface| iface.enabled && iface.link.index != 0)
        {
            let index = iface.link.index;
            let neighbors = match kernel.neighbors(index, false) {
                Ok(values) => values,
                Err(err) => {
                    debug!("sweep neighbors on {}: {err}", iface.link.name);
                    continue;
                }
            };
            let mut live = HashSet::new();
            for neighbor in neighbors {
                let key = neighbor.key;
                if !neighbor_address(key.address) {
                    continue;
                }
                if neighbor.failed() {
                    self.neighbor(kernel, interfaces, iface, neighbor);
                } else if !key.address.is_unicast_link_local() {
                    live.insert(key);
                    if neighbor.stale()
                        && let Err(err) = kernel.probe_neighbor(key)
                    {
                        debug!("probe stale neighbor {key:?}: {err}");
                    }
                }
            }
            // An interface can mirror peers with host routes disabled.
            let orphaned: Vec<_> = self
                .learned
                .iter()
                .filter(|key| key.index == index && !live.contains(key))
                .copied()
                .collect();
            for key in orphaned {
                self.learned.remove(&key);
                apply(kernel, interfaces, iface, key, false);
            }
            match kernel.owned_routes(index) {
                Ok(routes) => {
                    for key in routes
                        .into_iter()
                        .filter(|key| !live.contains(key) && !iface.has_address(key.address))
                    {
                        apply(kernel, interfaces, iface, key, false);
                    }
                }
                Err(err) => debug!("sweep routes on {}: {err}", iface.link.name),
            }
        }

        // Downstream proxy entries are created in response to solicitations for remote targets.
        for iface in interfaces
            .values()
            .filter(|iface| !iface.upstream && iface.enabled && iface.link.index != 0)
        {
            match kernel.neighbors(iface.link.index, true) {
                Ok(proxies) => {
                    for entry in proxies {
                        if !iface.has_address(entry.key.address)
                            && !self.known_elsewhere(interfaces, entry.key)
                        {
                            proxy(kernel, iface, entry.key, false);
                        }
                    }
                }
                Err(err) => debug!("sweep proxy neighbors on {}: {err}", iface.link.name),
            }
        }
    }
}

pub fn local_keys(iface: &Interface) -> impl Iterator<Item = NeighborKey> + '_ {
    iface
        .addresses
        .iter()
        .filter(|address| !iface.upstream && !address.tentative && trackable(address.ip))
        .map(|address| NeighborKey {
            index: iface.link.index,
            address: address.ip,
        })
}

pub fn apply(
    kernel: &Kernel,
    interfaces: &BTreeMap<String, Interface>,
    iface: &Interface,
    key: NeighborKey,
    add: bool,
) {
    for upstream in interfaces.values().filter(|upstream| {
        upstream.upstream
            && upstream.enabled
            && upstream.link.index != 0
            && upstream.link.index != key.index
            && (!add || upstream.listeners.is_some())
    }) {
        if add && let Err(err) = kernel::set_proxy_ndp(&upstream.link.name, true) {
            debug!("proxy_ndp on {}: {err}", upstream.link.name);
        }
        proxy(
            kernel,
            upstream,
            NeighborKey {
                index: upstream.link.index,
                ..key
            },
            add,
        );
    }
    if (!add || iface.learn_routes)
        && !key.address.is_unicast_link_local()
        && let Err(err) = kernel.route(key, ROUTE_METRIC, add)
        && !(add && err.raw_os_error() == Some(libc::EEXIST))
    {
        warn!("route {}/128 via {}: {err}", key.address, iface.link.name);
    }
}

pub fn proxy(kernel: &Kernel, iface: &Interface, key: NeighborKey, add: bool) {
    if let Err(err) = kernel.proxy_neighbor(key, add) {
        warn!(
            "proxy neighbor {} on {}: {err}",
            key.address, iface.link.name
        );
    }
}

//! Compare actual daemon batches with an independent, finite TLC oracle.
//! This executable has no kernel privileges or network dependencies.
#![allow(dead_code)] // Only the event path is exercised, not the CLI.

mod check;
mod config;
#[path = "../../src/dhcp.rs"]
mod dhcp;
mod fixtures;
mod kernel;
#[path = "../../src/logging.rs"]
mod logging;
mod platform;
#[path = "../../src/policy.rs"]
mod policy;

mod sockets;
mod router {
    include!("../../src/router.rs");
    include!("leases.rs");
}
mod mirror {
    include!("../../src/mirror.rs");
    pub fn learned(m: &mut Mirrors) -> &mut std::collections::HashSet<NeighborKey> {
        &mut m.learned
    }
}

mod daemon {
    include!("../../src/daemon.rs");
    include!("driver.rs");
    include!("protocol.rs");
}

fn main() {
    check::check(&std::env::args().nth(1).expect("path to TLC edge file"));
}

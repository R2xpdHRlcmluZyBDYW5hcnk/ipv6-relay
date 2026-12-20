use crate::platform::with_io;
mod native {
    include!("../../src/config.rs");
}
pub use native::{Config, interval, valid_ifname};

pub fn read(_: &std::path::Path) -> anyhow::Result<Config> {
    let (routes, notify) = with_io(|io| (io.routes, io.notify));
    let mut interfaces = std::collections::BTreeMap::new();
    for &id in crate::fixtures::INTERFACES {
        let name = format!("if{id}");
        interfaces.insert(
            name.clone(),
            Some(native::InterfaceConfig {
                ifname: Some(name),
                master: Some(id >= 3),
                ndproxy_routing: Some(routes),
                ndp_from_link_local: Some(true),
            }),
        );
    }

    Ok(Config {
        interfaces,
        global: Some(native::Global {
            log_level: None,
            send_prefix_deprecation: Some(notify),
            prefix_mismatch_packet_threshold: None,
            send_prefix_deprecation_interval_seconds: None,
            stale_client_sweep_interval_seconds: None,
        }),
    })
}

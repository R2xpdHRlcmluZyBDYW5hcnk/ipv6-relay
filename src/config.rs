use std::collections::BTreeMap;
use std::fs;
use std::path::Path;
use std::time::Duration;

use anyhow::{Context, Result};
use serde::Deserialize;

#[derive(Deserialize)]
pub struct Config {
    pub global: Option<Global>,
    pub interfaces: BTreeMap<String, Option<InterfaceConfig>>,
}

#[derive(Deserialize)]
pub struct Global {
    pub log_level: Option<i64>,
    pub send_prefix_deprecation: Option<bool>,
    pub prefix_mismatch_packet_threshold: Option<i64>,
    pub send_prefix_deprecation_interval_seconds: Option<i64>,
    pub stale_client_sweep_interval_seconds: Option<i64>,
}

#[derive(Default, Deserialize)]
pub struct InterfaceConfig {
    pub ifname: Option<String>,
    pub master: Option<bool>,
    pub ndproxy_routing: Option<bool>,
    pub ndp_from_link_local: Option<bool>,
}

pub fn read(path: &Path) -> Result<Config> {
    let bytes = fs::read(path).with_context(|| format!("read {}", path.display()))?;
    serde_json::from_slice(&bytes).with_context(|| format!("parse {}", path.display()))
}

pub fn valid_ifname(name: &str) -> bool {
    !name.is_empty()
        && name.len() < nix::libc::IFNAMSIZ
        && name != "."
        && name != ".."
        && !name.contains(['/', ':', '\0'])
        && !name.chars().any(char::is_whitespace)
}

pub fn interval(seconds: Option<i64>) -> Option<Duration> {
    // The configuration historically accepts signed seconds and ignores zero or negative values.
    let seconds = seconds?;
    (1..=i64::MAX / 1_000_000_000)
        .contains(&seconds)
        .then(|| Duration::from_secs(seconds as u64))
}

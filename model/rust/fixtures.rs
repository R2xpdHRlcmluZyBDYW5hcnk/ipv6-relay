use crate::kernel::NeighborKey;
use serde::Deserialize;
use serde_json::{Value, json};
use std::net::Ipv6Addr;

pub const INTERFACES: &[u32] = &[1, 3, 4];
pub fn peer() -> NeighborKey {
    NeighborKey {
        index: 1,
        address: "2001:db8:40::44".parse().unwrap(),
    }
}
pub fn prefix() -> Ipv6Addr {
    "2001:db8:10::".parse().unwrap()
}
pub fn user() -> Ipv6Addr {
    "2001:db8:10::1".parse().unwrap()
}
pub fn target() -> Ipv6Addr {
    "2001:db8:20::1".parse().unwrap()
}

#[derive(Clone, Debug, Hash, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct LeaseView {
    pub status: String,
    pub misses: u64,
}
#[derive(Clone, Debug, Hash, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Protocol {
    pub notify: bool,
    pub leases: [LeaseView; 2],
    pub watch: u32,
    pub attempts: u8,
}
pub fn silent() -> Value {
    json!("none")
}
pub fn inputs(queued: bool) -> Vec<Value> {
    let mut events = Vec::new();
    for timer in [
        "expire1",
        "expire2",
        "rsOK",
        "rsFail",
        "users",
        "empty",
        "queryFail",
    ] {
        events.push(json!(["timer", timer]));
    }
    if queued {
        for op in ["renew", "zero", "omit"] {
            for wan in 1..=2 {
                events.push(json!(["packet",{"wan":wan,"op":op}]));
            }
        }
        for op in [
            "client",
            "reply",
            "relayReply",
            "badDhcp",
            "wrongLan",
            "solicit",
            "invalidRA",
            "dad",
            "known",
            "unknown",
        ] {
            events.push(json!(["packet",{"op":op}]));
        }
    }
    events
}
pub fn advertisement(op: &str) -> Vec<u8> {
    let mut data = vec![0; 16];
    data[0] = 134;
    if op != "omit" {
        data.extend([3, 4, 64, 192]);
        data.extend(if op == "zero" { 0u32 } else { 3600 }.to_be_bytes());
        data.extend([0; 8]);
        data.extend(prefix().octets());
    }
    data
}
fn reply(op: &str) -> Vec<u8> {
    let mut data = vec![0; 34];
    data[0] = 13;
    data[18..34].copy_from_slice(&user().octets());
    data.extend([0, 18, 0, 4]);
    data.extend(if op == "wrongLan" { 3u32 } else { 1 }.to_le_bytes());
    data.extend([0, 9]);
    let mut payload = vec![7, 1, 2, 3];
    if op == "relayReply" {
        payload.resize(34, 0);
        payload[0] = 13;
    }
    data.extend((payload.len() as u16).to_be_bytes());
    data.extend(payload);
    data
}
fn solicitation(dad: bool) -> Vec<u8> {
    let mut data = vec![0; 64];
    data[0] = 0x60;
    data[5..8].copy_from_slice(&[24, 58, 255]);
    if !dad {
        data[8..24].copy_from_slice(&user().octets());
    }
    data[40] = 135;
    data[48..64].copy_from_slice(&target().octets());
    data
}
pub fn packet(m: &Value) -> (u32, u16, u16, Vec<u8>) {
    let op = m["op"].as_str().unwrap();
    match op {
        "client" => (1, 547, 546, vec![1, 1, 2, 3]),
        "reply" | "relayReply" | "wrongLan" => (3, 547, 547, reply(op)),
        "badDhcp" => (1, 547, 546, vec![1, 2]),
        "solicit" => (1, 58, 0, vec![133, 0, 0, 0, 0, 0, 0, 0]),
        "dad" | "known" | "unknown" => (1, 135, 0, solicitation(op == "dad")),
        "invalidRA" => (3, 58, 0, advertisement("renew")),
        "zero" | "renew" | "omit" => (
            2 + m["wan"].as_u64().unwrap() as u32,
            58,
            0,
            advertisement(op),
        ),
        _ => unreachable!(),
    }
}

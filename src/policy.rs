//! Protocol decisions shared by the daemon and the standalone Verus check.

#[cfg(verus_keep_ghost)]
use vstd::prelude::*;

// For a tracked prefix, return its new miss counter or None to withdraw it.
// An omitted PIO and an explicit lifetime of zero have different semantics.
#[cfg_attr(verus_keep_ghost, verus_spec(next =>
    ensures
        (lifetime == Some(0) ==> next.is_none()),
        (lifetime.is_some() && lifetime != Some(0) ==> next == Some(0)),
        (lifetime.is_none() ==> (
            (next.is_none() <==> !valid && misses + 1 >= limit)
            && (next.is_some() ==> next.unwrap() ==
                if misses == u64::MAX { misses as int } else { misses + 1 })
        )),
))]
pub fn next_misses(lifetime: Option<u32>, valid: bool, misses: u64, limit: u64) -> Option<u64> {
    match lifetime {
        Some(0) => None,
        Some(_) => Some(0),
        None => {
            let next = misses.saturating_add(1);
            if valid || next < limit {
                Some(next)
            } else {
                None
            }
        }
    }
}

// Applied both when scheduling and when firing a synthetic withdrawal.
#[cfg_attr(verus_keep_ghost, verus_spec(allow =>
    ensures allow == (enabled && !any_wan_live),
))]
pub fn allow_withdrawal(enabled: bool, any_wan_live: bool) -> bool {
    enabled && !any_wan_live
}

// ND option lengths are in units of eight bytes. Every accepted option
// must advance the parser and fit completely in the remaining packet.
#[cfg_attr(verus_keep_ghost, verus_spec(size =>
    ensures
        size.is_some() == (options.len() >= 2 && options[1] > 0 && options[1] * 8 <= options.len()),
        size.is_some() ==> 8 <= size.unwrap() <= options.len(),
        size.is_some() ==> size.unwrap() == options[1] * 8,
))]
pub fn option_size(options: &[u8]) -> Option<usize> {
    if options.len() < 2 {
        return None;
    }
    let size = options[1] as usize * 8;
    if size == 0 || size > options.len() {
        None
    } else {
        Some(size)
    }
}

#[cfg_attr(verus_keep_ghost, verus_verify)]
pub const CLIENT_PORT: u16 = 546;
#[cfg_attr(verus_keep_ghost, verus_verify)]
pub const SERVER_PORT: u16 = 547;
#[cfg_attr(verus_keep_ghost, verus_verify)]
pub const HOP_LIMIT: u8 = 32;
#[cfg_attr(verus_keep_ghost, verus_verify)]
pub const RELAY_FORWARD: u8 = 12;
#[cfg_attr(verus_keep_ghost, verus_verify)]
pub const RELAY_REPLY: u8 = 13;
#[cfg_attr(verus_keep_ghost, verus_verify)]
pub const RELAY_HEADER: usize = 34;

#[cfg_attr(verus_keep_ghost, verus_spec(hops =>
    ensures
        hops.is_some() == (
            data.len() >= 4 && data[0] != 2 && data[0] != 7 && data[0] != 10 && data[0] != 13
            && (if data[0] == 12 {
                port == 547 && data.len() >= 34 && data[1] < 32
            } else {
                port == 546
            })
        ),
        hops.is_some() ==> hops.unwrap() <= 32,
        hops.is_some() && data[0] == 12 ==> hops.unwrap() == data[1] + 1,
        hops.is_some() && data[0] != 12 ==> hops == Some(0),
))]
pub fn forward_hops(data: &[u8], port: u16) -> Option<u8> {
    if data.len() < 4 {
        return None;
    }
    let kind = data[0];
    if kind == RELAY_FORWARD {
        if port != SERVER_PORT || data.len() < RELAY_HEADER || data[1] >= HOP_LIMIT {
            return None;
        }
        return Some(data[1] + 1);
    }
    if port != CLIENT_PORT || matches!(kind, 2 | 7 | 10 | RELAY_REPLY) {
        return None;
    }
    Some(0)
}

#[cfg_attr(verus_keep_ghost, verus_spec(port =>
    ensures
        (port == Some(547)) == (payload.len() >= 34 && payload[0] == 13),
        (port == Some(546)) == (payload.len() >= 4 && payload[0] != 13),
        port.is_some() ==> port == Some(547) || port == Some(546),
))]
pub fn reply_port(payload: &[u8]) -> Option<u16> {
    if payload.len() < 4 {
        return None;
    }
    if payload[0] != RELAY_REPLY {
        return Some(CLIENT_PORT);
    }
    if payload.len() < RELAY_HEADER {
        return None;
    }
    Some(SERVER_PORT)
}

// Preserve exactly the leading prefix bits and clear every host bit.
#[cfg_attr(verus_keep_ghost, verus_spec(net =>
    ensures
        bits == 0 || bits > 128 ==> net == 0,
        0 < bits <= 128 ==> (net >> ((128 - bits) as u8)) == (address >> ((128 - bits) as u8)),
        0 < bits < 128 ==> (net << bits) == 0,
))]
pub fn network_address(address: u128, bits: u8) -> u128 {
    if bits == 0 || bits > 128 {
        return 0;
    }
    let mask = u128::MAX << (128 - bits);
    let net = address & mask;
    #[cfg(verus_keep_ghost)]
    proof! {
        assert((net >> ((128 - bits) as u8)) == (address >> ((128 - bits) as u8))
               && (bits < 128 ==> (net << bits) == 0)) by (bit_vector)
            requires 0 < bits <= 128, net == (address & (u128::MAX << ((128 - bits) as u8)));
    }
    net
}

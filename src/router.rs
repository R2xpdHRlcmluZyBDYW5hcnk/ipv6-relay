use std::collections::HashMap;
use std::fmt;
use std::net::Ipv6Addr;
use std::time::{Duration, Instant};

use crate::policy::{network_address, next_misses, option_size};

pub const ROUTER_SOLICITATION: u8 = 133;
pub const ROUTER_ADVERTISEMENT: u8 = 134;
pub const NEIGHBOR_SOLICITATION: u8 = 135;
pub const ALL_NODES: Ipv6Addr = Ipv6Addr::new(0xff02, 0, 0, 0, 0, 0, 0, 1);
pub const ALL_ROUTERS: Ipv6Addr = Ipv6Addr::new(0xff02, 0, 0, 0, 0, 0, 0, 2);

const RA_HEADER: usize = 16;
const PREFIX_INFO: u8 = 3;
const PREFIX_INFO_LEN: usize = 32;
const SOURCE_LL: u8 = 1;

pub fn neighbor_address(addr: Ipv6Addr) -> bool {
    !addr.is_unspecified()
        && !addr.is_loopback()
        && !addr.is_multicast()
        && addr.to_ipv4_mapped().is_none()
}

pub fn trackable(addr: Ipv6Addr) -> bool {
    neighbor_address(addr) && !addr.is_unicast_link_local() && !addr.is_unique_local()
}

#[derive(Clone, Copy, Debug, Hash, PartialEq, Eq)]
pub struct Prefix {
    address: Ipv6Addr,
    bits: u8,
}

impl Prefix {
    fn new(address: Ipv6Addr, bits: u8) -> Self {
        Self {
            address: Ipv6Addr::from(network_address(address.into(), bits)),
            bits,
        }
    }

    pub fn contains(self, address: Ipv6Addr) -> bool {
        Self::new(address, self.bits) == self
    }
}

impl fmt::Display for Prefix {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}/{}", self.address, self.bits)
    }
}

#[derive(Default)]
struct Lease {
    deadline: Option<Instant>,
    misses: u64,
}

impl Lease {
    fn valid(&self, now: Instant) -> bool {
        self.deadline.is_none_or(|time| time > now)
    }
}

#[derive(Default)]
pub struct Wan {
    leases: HashMap<Prefix, Lease>,
    header: Option<[u8; RA_HEADER]>,
}

pub struct Changes {
    pub renewed: Vec<Prefix>,
    pub withdrawn: Vec<Prefix>,
}

impl Wan {
    pub fn observe(&mut self, packet: &[u8], now: Instant, miss_limit: u64) -> Option<Changes> {
        let pios = read_pios(packet)?;
        self.header = Some(packet[..RA_HEADER].try_into().unwrap());
        let mut changes = Changes {
            renewed: Vec::new(),
            withdrawn: Vec::new(),
        };
        for (&prefix, &seconds) in &pios {
            if seconds == 0 {
                continue;
            }
            let deadline =
                (seconds != u32::MAX).then(|| now + Duration::from_secs(u64::from(seconds)));
            self.leases.entry(prefix).or_default().deadline = deadline;
            changes.renewed.push(prefix);
        }
        self.leases.retain(|prefix, lease| {
            let lifetime = pios.get(prefix).copied();
            if let Some(misses) = next_misses(lifetime, lease.valid(now), lease.misses, miss_limit)
            {
                lease.misses = misses;
                true
            } else {
                changes.withdrawn.push(*prefix);
                false
            }
        });
        Some(changes)
    }

    pub fn valid(&self, prefix: Prefix, now: Instant) -> bool {
        self.leases
            .get(&prefix)
            .is_some_and(|lease| lease.valid(now))
    }

    pub fn withdrawal(&self, prefix: Prefix) -> Option<[u8; RA_HEADER + PREFIX_INFO_LEN]> {
        let mut packet = [0; RA_HEADER + PREFIX_INFO_LEN];
        packet[..RA_HEADER].copy_from_slice(&self.header?);
        packet[2..4].fill(0); // the kernel supplies the new checksum
        packet[16..20].copy_from_slice(&[PREFIX_INFO, 4, prefix.bits, 0xc0]);
        packet[32..48].copy_from_slice(&prefix.address.octets());
        Some(packet)
    }
}

fn read_pios(packet: &[u8]) -> Option<HashMap<Prefix, u32>> {
    let mut options = packet.get(RA_HEADER..)?;
    let mut pios = HashMap::new();
    while !options.is_empty() {
        let size = option_size(options)?;
        let opt = &options[..size];
        if opt[0] == PREFIX_INFO && size == PREFIX_INFO_LEN {
            let valid = u32::from_be_bytes(opt[4..8].try_into().unwrap());
            let preferred = u32::from_be_bytes(opt[8..12].try_into().unwrap());
            let address = Ipv6Addr::from(<[u8; 16]>::try_from(&opt[16..32]).unwrap());
            if opt[2] <= 128 && preferred <= valid && trackable(address) {
                pios.insert(Prefix::new(address, opt[2]), valid);
            }
        }
        options = &options[size..];
    }
    Some(pios)
}

pub fn rewrite_source_option(packet: &mut [u8], mac: [u8; 6]) {
    let Some(mut options) = packet.get_mut(RA_HEADER..) else {
        return;
    };
    while let Some(size) = option_size(options) {
        if options[0] == SOURCE_LL {
            options[2..8].copy_from_slice(&mac);
        }
        options = &mut options[size..];
    }
}

pub fn solicitation(mac: Option<[u8; 6]>) -> Vec<u8> {
    let mut packet = vec![ROUTER_SOLICITATION, 0, 0, 0, 0, 0, 0, 0];
    if let Some(mac) = mac {
        packet.extend([SOURCE_LL, 1]);
        packet.extend(mac);
    }
    packet
}

pub struct NeighborSolicitation {
    pub target: Ipv6Addr,
    pub dad: bool,
}

pub fn neighbor_solicitation(packet: &[u8]) -> Option<NeighborSolicitation> {
    if packet.len() < 64
        || packet[0] >> 4 != 6
        || packet[6] != 58
        || packet[7] != 255
        || packet[40] != NEIGHBOR_SOLICITATION
        || packet[41] != 0
    {
        return None;
    }
    let size = usize::from(u16::from_be_bytes([packet[4], packet[5]]));
    if !(24..=packet.len() - 40).contains(&size) {
        return None;
    }
    let source = Ipv6Addr::from(<[u8; 16]>::try_from(&packet[8..24]).ok()?);
    let target = Ipv6Addr::from(<[u8; 16]>::try_from(&packet[48..64]).ok()?);
    if !neighbor_address(target) || target.is_unicast_link_local() || source.is_multicast() {
        return None;
    }
    let dad = source.is_unspecified();
    let mut options = &packet[64..40 + size];
    while !options.is_empty() {
        let length = option_size(options)?;
        if dad && options[0] == SOURCE_LL {
            return None;
        }
        options = &options[length..];
    }
    Some(NeighborSolicitation { target, dad })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn advertisement(prefix: Ipv6Addr, seconds: u32) -> [u8; 48] {
        let mut packet = [0; 48];
        packet[0] = ROUTER_ADVERTISEMENT;
        packet[4..8].copy_from_slice(&[64, 0x80, 0x07, 0x08]);
        packet[16..20].copy_from_slice(&[PREFIX_INFO, 4, 64, 0xc0]);
        packet[20..24].copy_from_slice(&seconds.to_be_bytes());
        packet[32..48].copy_from_slice(&prefix.octets());
        packet
    }

    #[test]
    fn omitted_pio_must_expire_and_reach_miss_threshold() {
        let mut wan = Wan::default();
        let now = Instant::now();
        let address = "2001:db8:1::1".parse().unwrap();
        let ra = advertisement(address, 10);
        let prefix = Prefix::new(address, 64);
        assert_eq!(wan.observe(&ra, now, 3).unwrap().renewed, [prefix]);
        for seconds in [1, 3, 5] {
            assert!(
                wan.observe(&ra[..16], now + Duration::from_secs(seconds), 3)
                    .unwrap()
                    .withdrawn
                    .is_empty()
            );
        }
        assert!(wan.valid(prefix, now + Duration::from_secs(9)));
        assert_eq!(
            wan.observe(&ra[..16], now + Duration::from_secs(10), 3)
                .unwrap()
                .withdrawn,
            [prefix]
        );
        let withdrawal = wan.withdrawal(prefix).unwrap();
        assert_eq!(&withdrawal[4..16], &ra[4..16]);
        assert_eq!(&withdrawal[20..28], &[0; 8]);
    }

    #[test]
    fn renewal_restarts_the_miss_window_even_after_expiry() {
        let mut wan = Wan::default();
        let now = Instant::now();
        let address = "2001:db8:4::1".parse().unwrap();
        let prefix = Prefix::new(address, 64);
        let ra = advertisement(address, 1);
        let omitted = &ra[..16];
        let later = now + Duration::from_secs(1);
        wan.observe(&ra, now, 2).unwrap();
        assert!(wan.observe(omitted, later, 2).unwrap().withdrawn.is_empty());
        assert_eq!(wan.observe(&ra, later, 2).unwrap().renewed, [prefix]);
        let expired = later + Duration::from_secs(1);
        assert!(
            wan.observe(omitted, expired, 2)
                .unwrap()
                .withdrawn
                .is_empty()
        );
        assert_eq!(
            wan.observe(omitted, expired, 2).unwrap().withdrawn,
            [prefix]
        );
        assert!(
            wan.observe(omitted, expired, 2)
                .unwrap()
                .withdrawn
                .is_empty()
        );
    }

    #[test]
    fn prefix_membership_uses_only_the_network_bits() {
        let addr = "2001:db8:1::1".parse().unwrap();
        let other = "2001:db8:1::2".parse().unwrap();
        assert!(Prefix::new(addr, 0).contains(Ipv6Addr::LOCALHOST));
        assert!(Prefix::new(addr, 126).contains(other));
        assert!(!Prefix::new(addr, 127).contains(other));
        assert!(Prefix::new(addr, 128).contains(addr));
        assert!(!Prefix::new(addr, 128).contains(other));
    }

    #[test]
    fn explicit_zero_only_withdraws_the_receiving_wans_lease() {
        let now = Instant::now();
        let address = "2001:db8:2::".parse().unwrap();
        let prefix = Prefix::new(address, 64);
        let mut a = Wan::default();
        let mut b = Wan::default();
        for wan in [&mut a, &mut b] {
            wan.observe(&advertisement(address, u32::MAX), now, 3)
                .unwrap();
        }
        assert_eq!(
            a.observe(&advertisement(address, 0), now, 3)
                .unwrap()
                .withdrawn,
            [prefix]
        );
        assert!(!a.valid(prefix, now));
        assert!(b.valid(prefix, now));
    }

    #[test]
    fn malformed_options_leave_the_prefix_state_untouched() {
        let now = Instant::now();
        let address = "2001:db8:3::".parse().unwrap();
        let mut wan = Wan::default();
        wan.observe(&advertisement(address, u32::MAX), now, 3)
            .unwrap();
        let mut broken = advertisement(address, 0).to_vec();
        broken.extend([7, 0]);
        assert!(wan.observe(&broken, now, 3).is_none());
        assert!(wan.valid(Prefix::new(address, 64), now));
        assert!(
            read_pios(&advertisement("fd00::".parse().unwrap(), 900))
                .unwrap()
                .is_empty()
        );
    }
}

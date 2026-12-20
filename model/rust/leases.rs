// Read/write the concrete private lease representation only at the
// abstraction boundary. Every advertisement goes through Wan::observe.
use crate::fixtures::{self as f, LeaseView};
pub fn tracked() -> Prefix {
    Prefix::new(f::prefix(), 64)
}
pub fn restore(wan: &mut Wan, s: &LeaseView) {
    wan.header = Some(f::advertisement("omit").try_into().unwrap());
    if s.status != "absent" {
        let now = Instant::now();
        let at = if s.status == "live" {
            now + Duration::from_secs(3600)
        } else {
            now
        };
        wan.leases.insert(
            tracked(),
            Lease {
                deadline: Some(at),
                misses: s.misses,
            },
        );
    }
}
pub fn expire(wan: &mut Wan) {
    if let Some(lease) = wan.leases.get_mut(&tracked()) {
        lease.deadline = Some(Instant::now());
    }
}
pub fn project(wan: &Wan) -> LeaseView {
    match wan.leases.get(&tracked()) {
        None => LeaseView {
            status: "absent".into(),
            misses: 0,
        },
        Some(lease) => LeaseView {
            status: if lease.valid(Instant::now()) {
                "live"
            } else {
                "expired"
            }
            .into(),
            misses: lease.misses.min(3),
        },
    }
}

//! Derivations for transports that rotate or rank a pool: 24-hour epochs, a
//! keyed ranking and a seed per role, epoch and address. Their bytes are
//! pinned now (specs/doorbell-nostr.md, "Derivations already pinned"); the
//! machine does not use them yet, since the relay's doorbell does not rotate
//! (specs/doorbell-relay.md §2).

use alloc::vec::Vec;

use siggy_proto::{Role, UnixTime};

use crate::keys::{expand, hmac};

/// Seconds in one epoch.
pub const EPOCH_PERIOD: u64 = 86_400;

/// `E("doorbell epoch offset", 8)` and `u64be` of it mod 86 400.
pub fn epoch_offset(master: &[u8; 32]) -> ([u8; 8], u64) {
    let mut b = [0u8; 8];
    expand(master, &[b"doorbell epoch offset"], &mut b);
    (b, u64::from_be_bytes(b) % EPOCH_PERIOD)
}

/// `epoch(t) = floor((t + epoch_offset) / 86 400)`.
pub fn epoch(offset: u64, t: UnixTime) -> u64 {
    t.saturating_add(offset) / EPOCH_PERIOD
}

/// `K_rank = E("doorbell rank key", 32)`.
pub fn rank_key(master: &[u8; 32]) -> [u8; 32] {
    let mut k = [0u8; 32];
    expand(master, &[b"doorbell rank key"], &mut k);
    k
}

/// `score(e, addr) = HMAC(K_rank, u64be(e) ‖ addr)`.
pub fn score(rank_key: &[u8; 32], epoch: u64, address: &[u8]) -> [u8; 32] {
    hmac(rank_key, &[&epoch.to_be_bytes(), address])
}

/// The pool in ranked order: scores descending, compared as unsigned
/// big-endian numbers (addresses break ties, which distinct addresses never need).
pub fn rank<'a>(rank_key: &[u8; 32], epoch: u64, pool: &[&'a str]) -> Vec<&'a str> {
    let mut scored: Vec<([u8; 32], &'a str)> = pool.iter().map(|a| (score(rank_key, epoch, a.as_bytes()), *a)).collect();
    scored.sort_by(|x, y| y.0.cmp(&x.0).then(x.1.cmp(y.1)));
    scored.into_iter().map(|(_, a)| a).collect()
}

/// `seed(r, e, addr) = E("doorbell transport key" ‖ u8(r) ‖ u64be(e) ‖ addr, 48)`.
pub fn transport_seed(master: &[u8; 32], role: Role, epoch: u64, address: &[u8]) -> [u8; 48] {
    let mut s = [0u8; 48];
    expand(master, &[b"doorbell transport key", &[role.as_u8()], &epoch.to_be_bytes(), address], &mut s);
    s
}

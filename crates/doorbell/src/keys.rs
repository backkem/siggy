//! Ring keys, the tag and the receiver's checks (specs/doorbell.md §4.1,
//! §4.2, §5.3).

use core::fmt;

use hmac::{Hmac, Mac};
use sha2::Sha256;
use siggy_proto::ring::{RING_TAG_LEN, RING_VERSION};
use siggy_proto::{Ring, Role, UnixTime};
use subtle::ConstantTimeEq;
use zeroize::{Zeroize, ZeroizeOnDrop};

use crate::replay::ReplayMemory;

/// `E(info, L) = HKDF-Expand(PRK = master, info, L)` (specs/doorbell.md §1).
/// `out` is at most 64 bytes everywhere in this crate, far below RFC 5869's
/// limit, so the expansion cannot fail; it zeroes `out` if it ever did.
pub(crate) fn expand(master: &[u8; 32], info: &[&[u8]], out: &mut [u8]) {
    let ok = hkdf::Hkdf::<Sha256>::from_prk(master).map(|hk| hk.expand_multi_info(info, out).is_ok()).unwrap_or(false);
    if !ok {
        out.zeroize();
    }
}

/// HMAC-SHA256 over the concatenation of `parts`.
pub(crate) fn hmac(key: &[u8], parts: &[&[u8]]) -> [u8; 32] {
    // HMAC accepts keys of any length.
    let Ok(mut mac) = <Hmac<Sha256> as Mac>::new_from_slice(key) else {
        return [0; 32];
    };
    for p in parts {
        mac.update(p);
    }
    mac.finalize().into_bytes().into()
}

/// `tag_input = "siggy-ring" ‖ u8(1) ‖ u8(sender_role) ‖ u64be(created_at)`
/// (specs/doorbell.md §4.2).
pub fn tag_input(sender_role: Role, created_at: UnixTime) -> [u8; 20] {
    let mut t = [0u8; 20];
    t[..10].copy_from_slice(b"siggy-ring");
    t[10] = RING_VERSION as u8;
    t[11] = sender_role.as_u8();
    t[12..].copy_from_slice(&created_at.to_be_bytes());
    t
}

/// Both ring keys of a room: `K_ring(r) = E("doorbell ring key" ‖ u8(r), 32)`
/// (specs/doorbell.md §4.1). Zeroized on drop; `Debug` is redacted.
#[derive(Zeroize, ZeroizeOnDrop)]
pub struct RingKeys {
    initiator: [u8; 32],
    responder: [u8; 32],
}

impl fmt::Debug for RingKeys {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("RingKeys(..)")
    }
}

impl RingKeys {
    /// Derives both keys from the room's E2E master key (core §10.2).
    pub fn from_master(master: &[u8; 32]) -> Self {
        let mut k = RingKeys { initiator: [0; 32], responder: [0; 32] };
        expand(master, &[b"doorbell ring key", &[Role::Initiator.as_u8()]], &mut k.initiator);
        expand(master, &[b"doorbell ring key", &[Role::Responder.as_u8()]], &mut k.responder);
        k
    }

    /// `K_ring(role)`.
    pub fn key(&self, role: Role) -> &[u8; 32] {
        match role {
            Role::Initiator => &self.initiator,
            Role::Responder => &self.responder,
        }
    }

    /// The tag of a ring by `sender_role` at `created_at` (specs/doorbell.md §4.2).
    pub fn tag(&self, sender_role: Role, created_at: UnixTime) -> [u8; RING_TAG_LEN] {
        let mac = hmac(self.key(sender_role), &[&tag_input(sender_role, created_at)]);
        let mut t = [0u8; RING_TAG_LEN];
        t.copy_from_slice(&mac[..RING_TAG_LEN]);
        t
    }

    /// A ring by `sender_role` at `created_at`.
    pub fn ring(&self, sender_role: Role, created_at: UnixTime) -> Ring {
        Ring { sender_role, created_at, tag: self.tag(sender_role, created_at) }
    }

    /// Whether `ring`'s tag is right, compared in constant time.
    pub fn verify(&self, ring: &Ring) -> bool {
        self.tag(ring.sender_role, ring.created_at).ct_eq(&ring.tag).into()
    }
}

/// Why a delivered ring was dropped (specs/doorbell.md §5.3), named after the
/// first check that failed.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
#[non_exhaustive]
pub enum Reject {
    /// Checks 1 and 2: too long, or not a canonical version-1 `Ring`.
    Malformed,
    /// Check 3: the receiver's own role.
    WrongRole,
    /// Check 4: `created_at` more than the tolerance from now.
    Stale,
    /// Check 5: seen before, or at or below the replay memory's floor.
    Replay,
    /// Check 6: the tag does not verify.
    BadTag,
}

impl Reject {
    /// The name the vectors use (`ring_check`).
    pub fn name(self) -> &'static str {
        match self {
            Reject::Malformed => "malformed",
            Reject::WrongRole => "wrong_role",
            Reject::Stale => "stale",
            Reject::Replay => "replay",
            Reject::BadTag => "bad_tag",
        }
    }
}

/// The receiver's checks of specs/doorbell.md §5.3, in order. With a replay
/// memory, check 5 reads it and check 7 writes it, the latter only after the
/// tag verified; without one, checks 5 and 7 are skipped (the vectors'
/// `ring_check`). Never panics, whatever `bytes` hold.
pub fn validate(
    keys: &RingKeys,
    receiver: Role,
    now: UnixTime,
    tolerance: u64,
    bytes: &[u8],
    memory: Option<(&mut ReplayMemory, u64)>,
) -> Result<Ring, Reject> {
    let ring = Ring::decode(bytes).map_err(|_| Reject::Malformed)?;
    if ring.sender_role == receiver {
        return Err(Reject::WrongRole);
    }
    if ring.created_at.abs_diff(now) > tolerance {
        return Err(Reject::Stale);
    }
    let mut memory = memory;
    if let Some((m, _)) = memory.as_mut()
        && m.contains(ring.created_at)
    {
        return Err(Reject::Replay);
    }
    if !keys.verify(&ring) {
        return Err(Reject::BadTag);
    }
    if let Some((m, now_ms)) = memory {
        m.insert(ring.created_at, now_ms);
    }
    Ok(ring)
}

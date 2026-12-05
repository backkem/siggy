//! Fixed inputs shared by several vector files. Nothing here uses OS
//! randomness: every value is a byte pattern or derived from one.

use siggy_proto::{Permissions, Role, RoomRef, UnixTime};
use siggy_room_client::SessionKey;
use siggy_room_client::pk::RoomAuthority;

use crate::json::J;

/// `n` bytes `tag, tag+1, tag+2, …` (mod 256).
pub fn pattern(tag: u8, n: usize) -> Vec<u8> {
    (0..n).map(|i| tag.wrapping_add(i as u8)).collect()
}

/// A fixed-size [`pattern`].
pub fn arr<const N: usize>(tag: u8) -> [u8; N] {
    pattern(tag, N).try_into().expect("length N")
}

/// Deterministic pseudo-random bytes: SHA-256 in counter mode over `label`.
pub fn stream(label: &str, n: usize) -> Vec<u8> {
    let mut out = Vec::with_capacity(n + 32);
    let mut counter = 0u32;
    while out.len() < n {
        let mut input = label.as_bytes().to_vec();
        input.extend_from_slice(&counter.to_be_bytes());
        out.extend_from_slice(&siggy_proto::hash::sha256(&input));
        counter += 1;
    }
    out.truncate(n);
    out
}

pub const ROOM_SEED: u8 = 0x10;
pub const INITIATOR_SEED: u8 = 0x20;
pub const RESPONDER_SEED: u8 = 0x30;
pub const SECRET: u8 = 0x40;
/// Ephemeral X25519 secrets (spec §10.1), fixed for the vectors only.
pub const INITIATOR_EPHEMERAL: u8 = 0x50;
pub const RESPONDER_EPHEMERAL: u8 = 0x60;
/// The ephemeral secret of the initiator's second session (a restart).
pub const RESTARTED_EPHEMERAL: u8 = 0xb0;
pub const INITIATOR_CAP_NONCE: u8 = 0x70;
pub const RESPONDER_CAP_NONCE: u8 = 0x80;
pub const REQUEST_NONCE: u8 = 0xa0;
pub const K_CHANNEL: u8 = 0xc0;

pub const EXPIRY: UnixTime = 2_000_000_000;
pub const TIMESTAMP: UnixTime = 1_700_000_000;

pub fn authority() -> RoomAuthority {
    RoomAuthority::from_seed(arr(ROOM_SEED))
}

pub fn pk_room() -> RoomRef {
    authority().room_ref()
}

pub fn peer(role: Role) -> SessionKey {
    SessionKey::from_seed(arr(match role {
        Role::Initiator => INITIATOR_SEED,
        Role::Responder => RESPONDER_SEED,
    }))
}

pub fn cap_nonce(role: Role) -> [u8; 16] {
    arr(match role {
        Role::Initiator => INITIATOR_CAP_NONCE,
        Role::Responder => RESPONDER_CAP_NONCE,
    })
}

/// The fixed ephemeral X25519 secret of `role` (spec §10.1).
pub fn ephemeral_secret(role: Role) -> [u8; 32] {
    arr(match role {
        Role::Initiator => INITIATOR_EPHEMERAL,
        Role::Responder => RESPONDER_EPHEMERAL,
    })
}

/// The fixed ephemeral key pair of `role`.
pub fn ephemeral(role: Role) -> siggy_e2e::EphemeralKeyPair {
    siggy_e2e::EphemeralKeyPair::from_secret_bytes(ephemeral_secret(role))
}

/// The fixed ephemeral public key of `role`.
pub fn ephemeral_public(role: Role) -> [u8; 32] {
    siggy_e2e::x25519_base(&ephemeral_secret(role))
}

/// The fixed `pk` capability of `role`, encoded as a `SignedCapability`.
pub fn pk_capability(role: Role) -> Vec<u8> {
    authority().issue_with_nonce(peer(role).public(), role, Permissions::ALL, EXPIRY, cap_nonce(role))
}

pub fn role_name(role: Role) -> &'static str {
    match role {
        Role::Initiator => "initiator",
        Role::Responder => "responder",
    }
}

/// `{"scheme": …, "room_id": hex}`.
pub fn room_json(room: &RoomRef) -> J {
    crate::json::obj([("scheme", room.scheme.as_str().into()), ("room_id", crate::json::h(&room.room_id))])
}

/// A second `pk` room, and a room of `x-test`, a scheme name reserved for
/// tests, for cross-scheme cases. These cases need only a `RoomRef` of
/// another scheme, whose `room_id` is opaque bytes to them.
pub fn other_rooms() -> Vec<RoomRef> {
    vec![RoomRef::new("pk", pattern(0xe0, 32)), RoomRef::new("x-test", pattern(0xd0, 40))]
}

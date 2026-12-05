//! Hashes derived from protocol structures.

use alloc::string::String;
use alloc::vec;
use alloc::vec::Vec;
use sha2::{Digest, Sha256};

use crate::cbor::{self, Value};
use crate::room::RoomRef;
use crate::types::Role;

/// SHA-256 of `data`.
pub fn sha256(data: &[u8]) -> [u8; 32] {
    Sha256::digest(data).into()
}

/// `message_id = base64url(SHA-256("siggy-msg" ‖ canonical(RoomRef) ‖ envelope)[0..16])` (spec §9).
pub fn message_id(room: &RoomRef, envelope: &[u8]) -> String {
    let mut h = Sha256::new();
    h.update(b"siggy-msg");
    h.update(room.encode());
    h.update(envelope);
    let d = h.finalize();
    crate::b64::encode(&d[..16])
}

/// The HMAC input for channel derivation (spec §8):
/// `"webrtc-signal-v1" ‖ canonical([room, receiver_role])`.
pub fn channel_input(room: &RoomRef, receiver_role: Role) -> Vec<u8> {
    let mut out = b"webrtc-signal-v1".to_vec();
    cbor::encode_into(&Value::Array(vec![room.to_value(), receiver_role.to_value()]), &mut out);
    out
}

/// The HMAC input for a doorbell channel (specs/doorbell-relay.md §3):
/// `"siggy-doorbell-v1" ‖ canonical([room, receiver_role])`.
pub fn doorbell_channel_input(room: &RoomRef, receiver_role: Role) -> Vec<u8> {
    let mut out = b"siggy-doorbell-v1".to_vec();
    cbor::encode_into(&Value::Array(vec![room.to_value(), receiver_role.to_value()]), &mut out);
    out
}

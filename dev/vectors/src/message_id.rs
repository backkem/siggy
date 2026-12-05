//! `message-id.json`: message IDs (spec §9) and channel derivation (spec §8).
//!
//! Case kinds (field `"kind"`):
//! - `message_id`: room and envelope → `message_id` (22 base64url characters).
//! - `channel`: room and receiver role → `channel_input`
//!   (`"webrtc-signal-v1" ‖ canonical([room, receiver_role])`), and with the
//!   test `k_channel`, `channel_id = HMAC-SHA256(k_channel, channel_input)`
//!   and its textual `channel_name = base64url(channel_id)`.

use hmac::{Hmac, Mac};
use sha2::Sha256;
use siggy_proto::hash::{channel_input, message_id};
use siggy_proto::{Role, RoomRef, b64};

use crate::VectorFile;
use crate::fixtures::{self, pattern, pk_room, role_name, room_json};
use crate::json::{J, h, obj};

fn rooms() -> Vec<RoomRef> {
    let mut r = vec![pk_room()];
    r.extend(fixtures::other_rooms());
    r
}

pub fn file() -> VectorFile {
    let mut cases: Vec<J> = Vec::new();
    let envelopes = [
        (
            "minimal envelope",
            siggy_proto::Envelope {
                sender_role: Role::Initiator,
                sender_ephemeral: fixtures::ephemeral_public(Role::Initiator),
                receiver_ephemeral: None,
                sequence: 0,
                ciphertext: pattern(0, 144),
            }
            .encode(),
        ),
        (
            "responder envelope",
            siggy_proto::Envelope {
                sender_role: Role::Responder,
                sender_ephemeral: fixtures::ephemeral_public(Role::Responder),
                receiver_ephemeral: Some(fixtures::ephemeral_public(Role::Initiator)),
                sequence: 1000,
                ciphertext: pattern(0x80, 300),
            }
            .encode(),
        ),
    ];
    for (ri, room) in rooms().iter().enumerate() {
        for (label, env) in &envelopes {
            let id = message_id(room, env);
            assert_eq!(id.len(), 22);
            cases.push(obj([
                ("name", format!("message_id room {ri} {} {}", room.scheme, label).into()),
                ("kind", "message_id".into()),
                ("room", room_json(room)),
                ("room_ref", h(room.encode())),
                ("envelope", h(env)),
                ("message_id", id.into()),
            ]));
        }
    }
    // Same bytes, different room: different ID.
    assert_ne!(message_id(&rooms()[0], &envelopes[0].1), message_id(&rooms()[1], &envelopes[0].1));

    let k = pattern(fixtures::K_CHANNEL, 32);
    for (ri, room) in rooms().iter().enumerate() {
        for role in [Role::Initiator, Role::Responder] {
            let input = channel_input(room, role);
            let mut mac = <Hmac<Sha256> as Mac>::new_from_slice(&k).unwrap();
            mac.update(&input);
            let id: [u8; 32] = mac.finalize().into_bytes().into();
            cases.push(obj([
                ("name", format!("channel room {ri} {} receiver {}", room.scheme, role_name(role)).into()),
                ("kind", "channel".into()),
                ("room", room_json(room)),
                ("receiver_role", u64::from(role.as_u8()).into()),
                ("channel_input", h(&input)),
                ("k_channel", h(&k)),
                ("channel_id", h(id)),
                ("channel_name", b64::encode(&id).into()),
            ]));
        }
    }
    VectorFile { name: "message-id.json", cases }
}

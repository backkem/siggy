//! `vectors/v1/passkey-keys.json` read back: the derivation, the labels, the
//! refusals and the fingerprints agree with the shared vectors that the
//! TypeScript SDK also checks (specs/passkey-keys.md §8).
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use serde_json::Value;
use siggy_passkey::{LabelError, Root, home_label, pair_room};
use siggy_proto::Role;

fn cases() -> Vec<Value> {
    let path = concat!(env!("CARGO_MANIFEST_DIR"), "/../../vectors/v1/passkey-keys.json");
    let text = std::fs::read_to_string(path).expect("the vector file");
    serde_json::from_str::<Value>(&text).unwrap().as_array().unwrap().clone()
}

fn s<'a>(c: &'a Value, k: &str) -> &'a str {
    c[k].as_str().unwrap_or_else(|| panic!("{k} in {}", c["name"]))
}

fn bytes<const N: usize>(c: &Value, k: &str) -> [u8; N] {
    hex::decode(s(c, k)).unwrap().try_into().unwrap()
}

fn role(name: &str) -> Role {
    match name {
        "initiator" => Role::Initiator,
        "responder" => Role::Responder,
        other => panic!("role {other}"),
    }
}

fn error(e: LabelError) -> &'static str {
    match e {
        LabelError::Empty => "empty",
        LabelError::TooLong => "too_long",
        LabelError::Slash => "slash",
        LabelError::SameDevice => "same_device",
        LabelError::Generation => "generation",
        other => panic!("{other:?}"),
    }
}

#[test]
fn every_case_agrees() {
    let cases = cases();
    assert!(cases.len() >= 20);
    for c in &cases {
        let name = s(c, "name");
        match s(c, "kind") {
            "derive" => {
                let room = Root::from_bytes(bytes(c, "root")).room(s(c, "label"), c["generation"].as_u64().unwrap()).unwrap();
                assert_eq!(room.authority().seed(), bytes::<32>(c, "room_seed"), "{name}");
                assert_eq!(room.room_pk(), bytes::<32>(c, "room_pk"), "{name}");
                assert_eq!(room.peer_key(Role::Initiator).seed(), bytes::<32>(c, "initiator_seed"), "{name}");
                assert_eq!(room.peer_pk(Role::Initiator), bytes::<32>(c, "initiator_pk"), "{name}");
                assert_eq!(room.peer_key(Role::Responder).seed(), bytes::<32>(c, "responder_seed"), "{name}");
                assert_eq!(room.peer_pk(Role::Responder), bytes::<32>(c, "responder_pk"), "{name}");
                assert_eq!(room.signaling_secret().as_bytes(), &bytes::<32>(c, "signaling_secret"), "{name}");
            }
            "bundle" => {
                let room = Root::from_bytes(bytes(c, "root")).room(s(c, "label"), c["generation"].as_u64().unwrap()).unwrap();
                let bundle = room.bundle(role(s(c, "role")), c["expiry"].as_u64().unwrap(), bytes(c, "capability_nonce"), Vec::new());
                assert_eq!(hex::encode(bundle.encode()), s(c, "bundle"), "{name}");
            }
            "pair" => {
                let pair = pair_room(s(c, "app"), s(c, "own"), s(c, "other")).unwrap();
                assert_eq!(pair.label(), s(c, "label"), "{name}");
                assert_eq!(pair.role(), role(s(c, "role")), "{name}");
            }
            "home" => assert_eq!(home_label(s(c, "app"), s(c, "device")).unwrap(), s(c, "label"), "{name}"),
            "invalid" => {
                let e = match s(c, "of") {
                    "pair" => pair_room(s(c, "app"), s(c, "own"), s(c, "other")).unwrap_err(),
                    "home" => home_label(s(c, "app"), s(c, "device")).unwrap_err(),
                    "derive" => {
                        let g = match &c["generation"] {
                            Value::String(g) => g.parse().unwrap(),
                            g => g.as_u64().unwrap(),
                        };
                        Root::from_bytes([1; 32]).room(s(c, "label"), g).unwrap_err()
                    }
                    other => panic!("{other}"),
                };
                assert_eq!(error(e), s(c, "error"), "{name}");
            }
            "fingerprint" => {
                let fp = Root::from_bytes(bytes(c, "root")).fingerprint(s(c, "app")).unwrap();
                assert_eq!(hex::encode(fp.as_bytes()), s(c, "fingerprint"), "{name}");
                assert_eq!(fp.to_string(), s(c, "text"), "{name}");
            }
            other => panic!("unknown kind {other} in {name}"),
        }
    }
}

use proptest::prelude::*;
use siggy_proto::{Op, Permissions, RequestProof, Role};
use siggy_room::{ClientRoomScheme, RoomScheme};
use siggy_room_client::Ed25519Client;
use siggy_room_pk::PkScheme;

use super::*;

const ROOT: [u8; 32] = [7; 32];

fn name() -> impl Strategy<Value = String> {
    "[a-z0-9.]{1,12}"
}

#[test]
fn a_derived_bundle_is_accepted_by_the_relay() {
    let root = Root::from_bytes(ROOT);
    let pair = pair_room("com.example.notes", "laptop", "phone").unwrap();
    let room = root.room(pair.label(), 0).unwrap();
    for role in [Role::Initiator, Role::Responder] {
        let bundle = room.bundle(role, 1_900_000_000, [role as u8; 16], Vec::new());
        assert_eq!(bundle.signaling_secret.as_bytes(), room.signaling_secret().as_bytes());
        let client = Ed25519Client::from_bundle(&bundle).unwrap();
        assert_eq!(client.room(), room.room_ref());
        assert_eq!(client.role(), role);
        assert_eq!(client.peer_pk(), room.peer_pk(role));
        assert_eq!(client.permissions(), Permissions::ALL);
        assert_eq!(client.expiry(), 1_900_000_000);

        let request = RequestProof::new(Op::Connect, "pk", client.credential(), 1_800_000_000, [3; 16], b"").encode();
        let proof = client.prove(&request);
        let claim = PkScheme.claim(client.credential()).unwrap();
        assert_eq!(claim.room_id, room.room_pk().to_vec());
        PkScheme.verify(&claim, client.credential(), &proof, &request).unwrap();
    }
}

#[test]
fn the_two_roles_and_the_room_have_distinct_keys() {
    let room = Root::from_bytes(ROOT).room("app/home/box", 0).unwrap();
    let keys = [room.room_pk(), room.peer_pk(Role::Initiator), room.peer_pk(Role::Responder)];
    assert_ne!(keys[0], keys[1]);
    assert_ne!(keys[0], keys[2]);
    assert_ne!(keys[1], keys[2]);
}

#[test]
fn labels_and_generations_are_checked() {
    let root = Root::from_bytes(ROOT);
    assert_eq!(root.room("", 0).unwrap_err(), LabelError::Empty);
    assert!(root.room(&"x".repeat(MAX_LABEL), 0).is_ok());
    assert_eq!(root.room(&"x".repeat(MAX_LABEL + 1), 0).unwrap_err(), LabelError::TooLong);
    // Bytes, not characters: 128 two-byte characters are 256 bytes.
    assert!(root.room(&"é".repeat(128), 0).is_ok());
    assert_eq!(root.room(&"é".repeat(129), 0).unwrap_err(), LabelError::TooLong);
    assert!(root.room("a", MAX_GENERATION).is_ok());
    assert_eq!(root.room("a", MAX_GENERATION + 1).unwrap_err(), LabelError::Generation);
    assert_eq!(root.room("a", u64::MAX).unwrap_err(), LabelError::Generation);
}

#[test]
fn pair_rooms() {
    let a = pair_room("com.example.notes", "laptop", "phone").unwrap();
    assert_eq!(a.label(), "com.example.notes/pair/laptop/phone");
    assert_eq!(a.role(), Role::Initiator);
    let b = pair_room("com.example.notes", "phone", "laptop").unwrap();
    assert_eq!(b.label(), a.label());
    assert_eq!(b.role(), Role::Responder);
    // Bytewise order: uppercase sorts before lowercase.
    assert_eq!(pair_room("app", "b", "B").unwrap().role(), Role::Responder);

    assert_eq!(pair_room("app", "x", "x").unwrap_err(), LabelError::SameDevice);
    assert_eq!(pair_room("", "x", "y").unwrap_err(), LabelError::Empty);
    assert_eq!(pair_room("app", "", "y").unwrap_err(), LabelError::Empty);
    assert_eq!(pair_room("app", "x/1", "y").unwrap_err(), LabelError::Slash);
    assert_eq!(pair_room("a/b", "x", "y").unwrap_err(), LabelError::Slash);
    assert_eq!(pair_room("app", "x", &"y".repeat(250)).unwrap_err(), LabelError::TooLong);
}

#[test]
fn home_labels() {
    assert_eq!(home_label("com.example.notes", "box").unwrap(), "com.example.notes/home/box");
    assert_eq!(home_label("app", "").unwrap_err(), LabelError::Empty);
    assert_eq!(home_label("app", "a/b").unwrap_err(), LabelError::Slash);
    assert_eq!(home_label("app", &"d".repeat(MAX_LABEL)).unwrap_err(), LabelError::TooLong);
}

#[test]
fn the_fingerprint_is_the_room_key_of_the_fingerprint_label() {
    let root = Root::from_bytes(ROOT);
    let fp = root.fingerprint("com.example.notes").unwrap();
    let room = root.room("com.example.notes/fingerprint", 0).unwrap();
    assert_eq!(fp.as_bytes()[..], Sha256::digest(room.room_pk())[..8]);
    let text = fp.to_string();
    assert_eq!(text.len(), 19);
    let groups: Vec<&str> = text.split(' ').collect();
    assert_eq!(groups.len(), 4);
    assert!(groups.iter().all(|g| g.len() == 4 && g.chars().all(|c| c.is_ascii_hexdigit() && !c.is_ascii_uppercase())));
    assert_eq!(root.fingerprint("a/b").unwrap_err(), LabelError::Slash);
}

#[test]
fn secrets_stay_out_of_debug() {
    let root = Root::from_bytes([0xab; 32]);
    assert_eq!(format!("{root:?}"), "Root(<redacted>)");
    let room = root.room("app/home/box", 0).unwrap();
    let shown = format!("{room:?}");
    assert!(shown.starts_with("RoomKeys { room_pk:"), "{shown}");
    assert!(!shown.contains("signaling"), "{shown}");
}

#[test]
fn info_is_canonical_passkey_info() {
    let bytes = info(Purpose::Signaling, "a", 0);
    assert_eq!(
        cbor::decode(&bytes).unwrap(),
        Value::Array(vec![Value::text("siggy-passkey"), Value::Uint(1), Value::text("signaling"), Value::text("a"), Value::Uint(0)])
    );
    assert_eq!(cbor::encode(&cbor::decode(&bytes).unwrap()), bytes);
}

proptest! {
    /// Two devices compute one pair room, in opposite roles.
    #[test]
    fn a_pair_room_is_the_same_from_both_sides(app in name(), a in name(), b in name()) {
        prop_assume!(a != b);
        let x = pair_room(&app, &a, &b).unwrap();
        let y = pair_room(&app, &b, &a).unwrap();
        prop_assert_eq!(x.label(), y.label());
        prop_assert_eq!(x.role(), y.role().peer());
    }

    /// The derivation is a function of the root, the label and the
    /// generation, and each of them changes the room.
    #[test]
    fn each_input_changes_the_room(root in any::<[u8; 32]>(), other in any::<[u8; 32]>(), label in "[ -~]{1,40}", g in 0u64..1000) {
        prop_assume!(root != other);
        let r = Root::from_bytes(root);
        let room = r.room(&label, g).unwrap();
        prop_assert_eq!(room.room_pk(), Root::from_bytes(root).room(&label, g).unwrap().room_pk());
        prop_assert_ne!(room.room_pk(), Root::from_bytes(other).room(&label, g).unwrap().room_pk());
        prop_assert_ne!(room.room_pk(), r.room(&label, g + 1).unwrap().room_pk());
        let longer = [label.as_str(), "x"].concat();
        prop_assert_ne!(room.room_pk(), r.room(&longer, g).unwrap().room_pk());
        let next = r.room(&label, g + 1).unwrap();
        prop_assert_ne!(room.signaling_secret().as_bytes(), next.signaling_secret().as_bytes());
    }

    /// A pair room's label splits back into its parts: names without `/`
    /// never make two pairs share a label.
    #[test]
    fn distinct_pairs_have_distinct_labels(app in name(), a in name(), b in name(), c in name(), d in name()) {
        prop_assume!(a != b && c != d);
        let x = pair_room(&app, &a, &b).unwrap();
        let y = pair_room(&app, &c, &d).unwrap();
        let same_pair = (a.as_str().min(b.as_str()), a.as_str().max(b.as_str())) == (c.as_str().min(d.as_str()), c.as_str().max(d.as_str()));
        prop_assert_eq!(x.label() == y.label(), same_pair);
    }
}

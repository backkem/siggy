use super::*;
use siggy_e2e::{BINDING_WSPOST, RelayHint};
use siggy_proto::b64;
use siggy_proto::cbor::{self, Value};
use siggy_proto::{Op, RequestProof};
use siggy_room_pk::PkScheme;

const EXPIRY: UnixTime = 2_000_000_000;
/// The relay's clock in these tests.
const NOW: UnixTime = 1_700_000_000;

fn relays() -> Vec<RelayHint> {
    vec![RelayHint { binding: BINDING_WSPOST, base_url: "https://relay.example".into(), ticket: None }]
}

/// Builds and verifies a request the way the relay does (spec §6.3).
fn relay_accepts(scheme: &dyn RoomScheme, client: &dyn ClientRoomScheme, op: Op, body: &[u8]) -> Result<siggy_room::RoomAuth, RoomError> {
    let proof_bytes = RequestProof::new(op, client.id(), client.credential(), NOW, [7; 16], body).encode();
    let proof = client.prove(&proof_bytes);
    let claim = scheme.claim(client.credential())?;
    scheme.verify(&claim, client.credential(), &proof, &proof_bytes)?;
    Ok(claim)
}

#[test]
fn session_key_basics() {
    let k = SessionKey::from_seed([1; 32]);
    assert_eq!(k.seed(), [1; 32]);
    assert_eq!(SessionKey::from_seed(k.seed()).public(), k.public());
    assert_ne!(SessionKey::generate().public(), SessionKey::generate().public());
    let d = format!("{k:?}");
    assert!(d.contains(&b64::encode(&k.public())));
    assert!(!d.contains(&b64::encode(&[1; 32])), "{d}");
    let sig = k.sign(b"m");
    let vk = siggy_room::ed25519::parse_public_key(&k.public()).unwrap();
    siggy_room::ed25519::verify(&vk, b"m", &sig).unwrap();
}

#[test]
fn create_room_bundles_verify_at_the_relay() {
    let (a, b) = pk::create_room(EXPIRY, relays());
    assert_eq!(a.signaling_secret, b.signaling_secret);
    assert_eq!(a.relays, b.relays);
    assert_eq!(a.room_scheme, "pk");
    // Round trip through the text form, as an invitation would.
    let b = CredentialBundle::from_text(&b.to_text()).unwrap();
    let ca = Ed25519Client::from_bundle(&a).unwrap();
    let cb = Ed25519Client::from_bundle(&b).unwrap();
    assert_eq!(ca.room(), cb.room());
    assert_eq!(ca.role(), Role::Initiator);
    assert_eq!(cb.role(), Role::Responder);
    assert_eq!(ca.id(), "pk");
    assert_eq!(ca.permissions(), Permissions::ALL);
    assert_eq!(ca.expiry(), EXPIRY);
    for (client, role) in [(&ca, Role::Initiator), (&cb, Role::Responder)] {
        for op in [Op::Connect, Op::Send, Op::Admit] {
            let claim = relay_accepts(&PkScheme, client, op, b"body").unwrap();
            assert_eq!(claim.role, role);
            assert_eq!(claim.room_ref("pk"), client.room());
            assert_eq!(claim.peer_id, client.peer_pk());
        }
    }
    assert!(!format!("{ca:?}").contains("credential"));
}

#[test]
fn authority_issue_and_room_ref() {
    let auth = pk::RoomAuthority::from_seed([2; 32]);
    assert_eq!(auth.room_ref(), RoomRef::new("pk", auth.room_pk().to_vec()));
    assert_eq!(pk::RoomAuthority::from_seed(auth.seed()).room_pk(), auth.room_pk());
    let peer = SessionKey::from_seed([3; 32]);
    let a = auth.issue(peer.public(), Role::Responder, Permissions::CONNECT, EXPIRY);
    let b = auth.issue(peer.public(), Role::Responder, Permissions::CONNECT, EXPIRY);
    assert_ne!(a, b, "random capability nonces");
    let fixed = auth.issue_with_nonce(peer.public(), Role::Responder, Permissions::CONNECT, EXPIRY, [4; 16]);
    assert_eq!(fixed, auth.issue_with_nonce(peer.public(), Role::Responder, Permissions::CONNECT, EXPIRY, [4; 16]));
    let claim = PkScheme.claim(&fixed).unwrap();
    assert_eq!(claim.permissions, Permissions::CONNECT);
    assert_eq!(claim.room_id, auth.room_pk());
    assert!(!format!("{auth:?}").contains(&b64::encode(&[2; 32])));
}

#[test]
fn pk_credential_codec() {
    let auth = pk::RoomAuthority::generate();
    let peer = SessionKey::generate();
    let cap = auth.issue(peer.public(), Role::Initiator, Permissions::ALL, EXPIRY);
    let cred = pk::PkClientCredential { peer_sk: SessionKey::from_seed(peer.seed()), capability: cap.clone() };
    let enc = cred.encode();
    let v = cbor::decode(&enc).unwrap().into_array("c").unwrap();
    assert_eq!(v, vec![Value::bytes(&peer.seed()), Value::bytes(&cap)]);
    let back = pk::PkClientCredential::decode(&enc).unwrap();
    assert_eq!(back.peer_sk.public(), peer.public());
    assert_eq!(back.capability, cap);
}

#[test]
fn pk_credential_rejects_mismatch_and_malformed() {
    let auth = pk::RoomAuthority::generate();
    let peer = SessionKey::generate();
    let cap = auth.issue(peer.public(), Role::Initiator, Permissions::ALL, EXPIRY);
    let wrong = pk::PkClientCredential { peer_sk: SessionKey::generate(), capability: cap.clone() };
    assert_eq!(pk::PkClientCredential::decode(&wrong.encode()).unwrap_err(), ClientCredentialError::KeyMismatch);
    let bad_cap = pk::PkClientCredential { peer_sk: SessionKey::from_seed(peer.seed()), capability: vec![0x80] };
    assert!(matches!(pk::PkClientCredential::decode(&bad_cap.encode()), Err(ClientCredentialError::Capability(_))));
    let cases = [
        cbor::encode(&Value::Array(vec![Value::bytes(&[0; 31]), Value::bytes(&cap)])),
        cbor::encode(&Value::Array(vec![Value::bytes(&[0; 32])])),
        cbor::encode(&Value::Array(vec![Value::bytes(&[0; 32]), Value::bytes(&cap), Value::Null])),
        cbor::encode(&Value::Array(vec![Value::text("k"), Value::bytes(&cap)])),
    ];
    for c in cases {
        assert!(matches!(pk::PkClientCredential::decode(&c), Err(ClientCredentialError::Decode(_))));
    }
    let mut trailing = pk::PkClientCredential { peer_sk: SessionKey::from_seed(peer.seed()), capability: cap }.encode();
    trailing.push(0);
    assert!(matches!(pk::PkClientCredential::decode(&trailing), Err(ClientCredentialError::Decode(_))));
}

#[test]
fn from_bundle_rejects_unknown_scheme_and_bad_credentials() {
    let (mut a, _) = pk::create_room(EXPIRY, relays());
    a.room_scheme = "zk".into();
    assert_eq!(Ed25519Client::from_bundle(&a).unwrap_err(), ClientCredentialError::UnknownScheme);
    a.room_scheme = "pk".into();
    a.client_credential = vec![1, 2, 3];
    assert!(Ed25519Client::from_bundle(&a).is_err());
}

#[test]
fn forged_capability_is_rejected_by_the_relay() {
    // A capability naming someone else's room, signed by the wrong key: the
    // client-side claim accepts it, the relay's verify does not.
    let victim = pk::RoomAuthority::generate();
    let attacker = pk::RoomAuthority::generate();
    let peer = SessionKey::generate();
    let good = victim.issue_with_nonce(peer.public(), Role::Initiator, Permissions::ALL, EXPIRY, [0; 16]);
    let mut signed = siggy_room_pk::SignedCapability::decode(&good).unwrap();
    signed.signature = SigningKey::from_bytes(&attacker.seed()).sign(&signed.capability).to_bytes();
    let client = Ed25519Client::from_pk(pk::PkClientCredential { peer_sk: peer, capability: signed.encode() }).unwrap();
    assert_eq!(relay_accepts(&PkScheme, &client, Op::Connect, b"").unwrap_err(), RoomError::BadSignature);
}

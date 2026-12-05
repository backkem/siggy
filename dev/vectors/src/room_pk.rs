//! `room-pk.json`: `pk` capabilities, signatures, client credentials and
//! strict-verification edge cases (room-pk.md §1–§8).
//!
//! Case kinds (field `"kind"`):
//! - `capability`: room and peer seeds plus capability fields → the
//!   `RoomCapability` encoding, `cap_signature`, `SignedCapability`
//!   encoding, `room_ref` encoding and the claim.
//! - `client_credential`: `PkClientCredential` encoding (room-pk.md §5).
//! - `verify`: a credential, request proof and proof → `result`: `"ok"`, or
//!   the rejecting step (`claim` / `verify`) and error (`malformed`,
//!   `weak_key`, `bad_signature`, `binding`).

use ed25519_dalek::{Signer, SigningKey};
use siggy_proto::{Op, Permissions, RequestProof, Role};
use siggy_room::{RoomError, RoomScheme};
use siggy_room_client::SessionKey;
use siggy_room_client::pk::{PkClientCredential, RoomAuthority};
use siggy_room_pk::{PkScheme, RoomCapability, SignedCapability};

use crate::VectorFile;
use crate::fixtures::{self, EXPIRY, TIMESTAMP, arr, role_name};
use crate::json::{J, h, obj};

pub fn room_error_name(e: RoomError) -> &'static str {
    match e {
        RoomError::Malformed(_) => "malformed",
        RoomError::WeakKey => "weak_key",
        RoomError::BadSignature => "bad_signature",
        RoomError::Binding(_) => "binding",
        other => panic!("no vector name for {other:?}"),
    }
}

fn capability_case(
    name: &str,
    room_seed: [u8; 32],
    peer_seed: [u8; 32],
    role: Role,
    permissions: Permissions,
    expiry: u64,
    nonce: [u8; 16],
) -> J {
    let authority = RoomAuthority::from_seed(room_seed);
    let peer = SessionKey::from_seed(peer_seed);
    let signed_bytes = authority.issue_with_nonce(peer.public(), role, permissions, expiry, nonce);
    let signed = SignedCapability::decode(&signed_bytes).unwrap();
    let cap = RoomCapability::decode(&signed.capability).unwrap();
    assert_eq!(cap.room_pk, authority.room_pk());
    let claim = PkScheme.claim(&signed_bytes).unwrap();
    obj([
        ("name", name.into()),
        ("kind", "capability".into()),
        ("room_seed", h(room_seed)),
        ("room_pk", h(authority.room_pk())),
        ("peer_seed", h(peer_seed)),
        ("peer_pk", h(peer.public())),
        ("role", u64::from(role.as_u8()).into()),
        ("permissions", u64::from(permissions.bits()).into()),
        ("expiry", expiry.into()),
        ("capability_nonce", h(nonce)),
        ("capability", h(&signed.capability)),
        ("cap_signature", h(signed.signature)),
        ("signed_capability", h(&signed_bytes)),
        ("room_ref", h(authority.room_ref().encode())),
        (
            "claim",
            obj([
                ("room_id", h(&claim.room_id)),
                ("peer_id", h(&claim.peer_id)),
                ("role", u64::from(claim.role.as_u8()).into()),
                ("permissions", u64::from(claim.permissions.bits()).into()),
                ("expiry", claim.expiry.into()),
            ]),
        ),
    ])
}

fn verify_case(name: &str, credential: &[u8], request_proof: &[u8], proof: &[u8], expected: Result<(), (&str, RoomError)>) -> J {
    let result = PkScheme
        .claim(credential)
        .map_err(|e| ("claim", e))
        .and_then(|claim| PkScheme.verify(&claim, credential, proof, request_proof).map_err(|e| ("verify", e)));
    assert_eq!(result, expected, "{name}");
    let base = obj([
        ("name", name.into()),
        ("kind", "verify".into()),
        ("credential", h(credential)),
        ("request_proof", h(request_proof)),
        ("proof", h(proof)),
    ]);
    match result {
        Ok(()) => base.with("result", "ok"),
        Err((step, e)) => base.with("result", "reject").with("step", step).with("error", room_error_name(e)),
    }
}

/// Adds the group order L to the S half of a signature: same equation,
/// non-canonical scalar (room-pk.md §8: reject S ≥ L).
fn high_s(sig: &[u8; 64]) -> [u8; 64] {
    const L: [u8; 32] = [
        0xed, 0xd3, 0xf5, 0x5c, 0x1a, 0x63, 0x12, 0x58, 0xd6, 0x9c, 0xf7, 0xa2, 0xde, 0xf9, 0xde, 0x14, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
        0, 0, 0, 0x10,
    ];
    let mut out = *sig;
    let mut carry = 0u16;
    for i in 0..32 {
        let s = u16::from(out[32 + i]) + u16::from(L[i]) + carry;
        out[32 + i] = s as u8;
        carry = s >> 8;
    }
    out
}

pub fn file() -> VectorFile {
    let room = arr(fixtures::ROOM_SEED);
    let mut cases = Vec::new();
    for role in [Role::Initiator, Role::Responder] {
        let seed = arr(if role == Role::Initiator { fixtures::INITIATOR_SEED } else { fixtures::RESPONDER_SEED });
        cases.push(capability_case(
            &format!("capability {}", role_name(role)),
            room,
            seed,
            role,
            Permissions::ALL,
            EXPIRY,
            fixtures::cap_nonce(role),
        ));
    }
    cases.push(capability_case(
        "capability connect only",
        room,
        arr(0x21),
        Role::Responder,
        Permissions::CONNECT,
        1_800_000_000,
        arr(0x01),
    ));
    cases.push(capability_case("capability send only, zero expiry", room, arr(0x22), Role::Initiator, Permissions::SEND, 0, [0; 16]));
    cases.push(capability_case(
        "capability no permissions",
        arr(0x11),
        arr(0x23),
        Role::Initiator,
        Permissions::NONE,
        u32::MAX as u64 + 1,
        [0xff; 16],
    ));

    for role in [Role::Initiator, Role::Responder] {
        let cred = PkClientCredential { peer_sk: fixtures::peer(role), capability: fixtures::pk_capability(role) };
        let enc = cred.encode();
        PkClientCredential::decode(&enc).unwrap();
        cases.push(obj([
            ("name", format!("client credential {}", role_name(role)).into()),
            ("kind", "client_credential".into()),
            ("peer_seed", h(cred.peer_sk.seed())),
            ("capability", h(&cred.capability)),
            ("encoding", h(enc)),
        ]));
    }

    // Verification edge cases.
    let credential = fixtures::pk_capability(Role::Initiator);
    let peer = SigningKey::from_bytes(&arr(fixtures::INITIATOR_SEED));
    let rp = RequestProof::new(Op::Connect, "pk", &credential, TIMESTAMP, arr(fixtures::REQUEST_NONCE), b"").encode();
    let proof = peer.sign(&rp).to_bytes();
    cases.push(verify_case("valid request", &credential, &rp, &proof, Ok(())));
    cases.push(verify_case(
        "proof over other bytes",
        &credential,
        &rp,
        &peer.sign(b"other").to_bytes(),
        Err(("verify", RoomError::BadSignature)),
    ));
    cases.push(verify_case("proof with S + L", &credential, &rp, &high_s(&proof), Err(("verify", RoomError::BadSignature))));
    cases.push(verify_case("proof 63 bytes", &credential, &rp, &proof[..63], Err(("verify", RoomError::Malformed("signature length")))));

    let mut signed = SignedCapability::decode(&credential).unwrap();
    let room_key = SigningKey::from_bytes(&room);
    signed.signature = high_s(&signed.signature);
    cases.push(verify_case("cap_signature with S + L", &signed.encode(), &rp, &proof, Err(("verify", RoomError::BadSignature))));

    let mut forged = SignedCapability::decode(&credential).unwrap();
    forged.signature = SigningKey::from_bytes(&arr(0x99)).sign(&forged.capability).to_bytes();
    cases.push(verify_case("capability signed by another key", &forged.encode(), &rp, &proof, Err(("verify", RoomError::BadSignature))));

    let mut cap = RoomCapability::decode(&SignedCapability::decode(&credential).unwrap().capability).unwrap();
    cap.room_pk = [0; 32];
    cap.room_pk[0] = 1; // identity point: small order
    let c = cap.encode();
    let small = SignedCapability { signature: room_key.sign(&c).to_bytes(), capability: c }.encode();
    cases.push(verify_case("small-order room_pk", &small, &rp, &proof, Err(("claim", RoomError::WeakKey))));

    let mut cap = RoomCapability::decode(&SignedCapability::decode(&credential).unwrap().capability).unwrap();
    // y = p + 1 ≡ 1: a non-canonical encoding of the identity.
    cap.peer_pk = [0xff; 32];
    cap.peer_pk[0] = 0xee;
    cap.peer_pk[31] = 0x7f;
    let c = cap.encode();
    let noncanon = SignedCapability { signature: room_key.sign(&c).to_bytes(), capability: c }.encode();
    cases.push(verify_case("non-canonical peer_pk", &noncanon, &rp, &proof, Err(("claim", RoomError::WeakKey))));

    // y + p for the smallest y that is the y of a point not of small order:
    // a non-canonical encoding that decompresses, so only the encoding check
    // refuses it.
    let y = (2..19u8)
        .find(|&y| {
            let mut b = [0; 32];
            b[0] = y;
            ed25519_dalek::VerifyingKey::from_bytes(&b).is_ok_and(|k| !k.is_weak())
        })
        .expect("a small y on the curve");
    let mut cap = RoomCapability::decode(&SignedCapability::decode(&credential).unwrap().capability).unwrap();
    cap.room_pk = [0xff; 32];
    cap.room_pk[0] = 0xed + y;
    cap.room_pk[31] = 0x7f;
    let c = cap.encode();
    let noncanon = SignedCapability { signature: room_key.sign(&c).to_bytes(), capability: c }.encode();
    cases.push(verify_case("non-canonical room_pk, not of small order", &noncanon, &rp, &proof, Err(("claim", RoomError::WeakKey))));

    let mut trailing = credential.clone();
    trailing.push(0);
    cases.push(verify_case(
        "credential with trailing byte",
        &trailing,
        &rp,
        &proof,
        Err(("claim", RoomError::Malformed("SignedCapability"))),
    ));

    VectorFile { name: "room-pk.json", cases }
}

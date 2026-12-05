//! `request.json`: `RequestAuth` and `RequestProof` encodings and `pk`
//! request proofs (spec §6, room-pk.md §6).
//!
//! Case kinds (field `"kind"`):
//! - `request_proof`: inputs of `RequestProof::new` → `body_hash`,
//!   `credential_hash`, `encoding`.
//! - `request_auth`: fields → `encoding` (canonical `RequestAuth`).
//! - `pk_proof`: a full `pk` request: the peer seed signs the encoded
//!   `RequestProof`; `signature` is the proof, `request_auth` the encoded
//!   `RequestAuth`. `valid` says whether the relay accepts it.

use ed25519_dalek::{Signer, SigningKey};
use siggy_proto::hash::sha256;
use siggy_proto::{Admission, Op, RequestAuth, RequestProof};
use siggy_room::RoomScheme;
use siggy_room_pk::PkScheme;

use crate::VectorFile;
use crate::fixtures::{self, TIMESTAMP, arr, pattern, pk_capability};
use crate::json::{J, h, obj};

fn op_name(op: Op) -> &'static str {
    op.segment()
}

fn proof_case(name: &str, op: Op, scheme: &str, credential: &[u8], timestamp: u64, nonce: [u8; 16], body: &[u8]) -> J {
    let p = RequestProof::new(op, scheme, credential, timestamp, nonce, body);
    obj([
        ("name", name.into()),
        ("kind", "request_proof".into()),
        ("op", op_name(op).into()),
        ("method", p.method.as_str().into()),
        ("scheme", scheme.into()),
        ("canonical_path", p.canonical_path.as_str().into()),
        ("timestamp", timestamp.into()),
        ("request_nonce", h(nonce)),
        ("body", h(body)),
        ("credential", h(credential)),
        ("body_hash", h(p.body_hash)),
        ("credential_hash", h(p.credential_hash)),
        ("encoding", h(p.encode())),
    ])
}

fn admission_json(a: &Option<Admission>) -> J {
    match a {
        None => J::Null,
        Some(a) => obj([("scheme", a.scheme.as_str().into()), ("credential", h(&a.credential))]),
    }
}

fn auth_case(name: &str, auth: &RequestAuth) -> J {
    let enc = auth.encode();
    assert_eq!(&RequestAuth::decode(&enc).unwrap(), auth);
    obj([
        ("name", name.into()),
        ("kind", "request_auth".into()),
        ("credential", h(&auth.credential)),
        ("timestamp", auth.timestamp.into()),
        ("request_nonce", h(auth.request_nonce)),
        ("proof", h(&auth.proof)),
        ("admission", admission_json(&auth.admission)),
        ("encoding", h(enc)),
    ])
}

/// A complete `pk` request signed by `signer_seed`.
fn pk_proof_case(name: &str, role: siggy_proto::Role, op: Op, body: &[u8], signer_seed: [u8; 32], expect_valid: bool) -> J {
    let credential = pk_capability(role);
    let nonce = arr(fixtures::REQUEST_NONCE);
    let proof = RequestProof::new(op, "pk", &credential, TIMESTAMP, nonce, body).encode();
    let signer = SigningKey::from_bytes(&signer_seed);
    let signature = signer.sign(&proof).to_bytes();
    let auth = RequestAuth {
        credential: credential.clone(),
        timestamp: TIMESTAMP,
        request_nonce: nonce,
        proof: signature.to_vec(),
        admission: None,
    };
    let claim = PkScheme.claim(&credential).unwrap();
    let valid = PkScheme.verify(&claim, &credential, &signature, &proof).is_ok();
    assert_eq!(valid, expect_valid, "{name}");
    obj([
        ("name", name.into()),
        ("kind", "pk_proof".into()),
        ("op", op_name(op).into()),
        ("body", h(body)),
        ("signer_seed", h(signer_seed)),
        ("signer_public_key", h(signer.verifying_key().to_bytes())),
        ("credential", h(&credential)),
        ("request_proof", h(&proof)),
        ("signature", h(signature)),
        ("request_auth", h(auth.encode())),
        ("valid", valid.into()),
    ])
}

pub fn file() -> VectorFile {
    use siggy_proto::Role::*;
    let cred = pattern(0x01, 40);
    let nonce = arr(fixtures::REQUEST_NONCE);
    let envelope = pattern(0x33, 200);
    let mut cases = vec![
        proof_case("proof connect pk", Op::Connect, "pk", &cred, TIMESTAMP, nonce, b""),
        proof_case("proof send pk", Op::Send, "pk", &cred, TIMESTAMP, nonce, &envelope),
        proof_case("proof admit pk", Op::Admit, "pk", &cred, TIMESTAMP, nonce, b"admit-request"),
        proof_case("proof connect x-test", Op::Connect, "x-test", &cred, TIMESTAMP, nonce, b""),
        proof_case("proof send large timestamp", Op::Send, "pk", &cred, 4_294_967_296, nonce, &envelope),
        proof_case("proof empty credential", Op::Connect, "pk", b"", 0, [0; 16], b""),
    ];
    let base =
        RequestAuth { credential: cred.clone(), timestamp: TIMESTAMP, request_nonce: nonce, proof: pattern(0x90, 64), admission: None };
    cases.push(auth_case("auth without admission", &base));
    let pow = RequestAuth { admission: Some(Admission { scheme: "pow".into(), credential: pattern(0x07, 8) }), ..base.clone() };
    cases.push(auth_case("auth with pow admission", &pow));
    let ticket = RequestAuth { admission: Some(Admission { scheme: "ticket".into(), credential: pattern(0x55, 120) }), ..base.clone() };
    cases.push(auth_case("auth with ticket admission", &ticket));

    let init = fixtures::arr(fixtures::INITIATOR_SEED);
    let resp = fixtures::arr(fixtures::RESPONDER_SEED);
    cases.push(pk_proof_case("pk connect initiator", Initiator, Op::Connect, b"", init, true));
    cases.push(pk_proof_case("pk send responder", Responder, Op::Send, &envelope, resp, true));
    cases.push(pk_proof_case("pk admit initiator", Initiator, Op::Admit, b"admit-request", init, true));
    cases.push(pk_proof_case("pk proof by wrong key", Initiator, Op::Connect, b"", resp, false));
    cases.push(pk_proof_case("pk proof by room key", Initiator, Op::Connect, b"", arr(fixtures::ROOM_SEED), false));
    // Sanity: body hash of the empty body.
    assert_eq!(sha256(b""), RequestProof::new(Op::Connect, "pk", b"", 0, [0; 16], b"").body_hash);
    VectorFile { name: "request.json", cases }
}

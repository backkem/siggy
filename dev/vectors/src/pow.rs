//! `pow.json`: the `pow` admission scheme, inline form (specs/admission-pow.md).
//!
//! Case kinds (field `"kind"`):
//! - `params`: `bits` → `encoding` = `canonical(PowParams)` (§1).
//! - `params_invalid`: an `encoding` that `decode_params` must reject.
//! - `solution`: a fixed `request_proof` (canonical `RequestProof` of a real
//!   `pk` request, core §6.2) and `bits` → the deterministic solver's
//!   `credential` (the first `u64be(n)`, n = 0, 1, … that verifies),
//!   `hash = SHA-256("siggy-pow" ‖ request_proof ‖ credential)` and its
//!   `leading_zero_bits`. `valid` is true.
//! - `near_miss`: a credential that does not verify at `bits`: the counter
//!   just below the solution (which the solver skipped), the solution checked
//!   against another request's proof, or a difficulty just above what the
//!   hash offers. `valid` is false; `hash` and `leading_zero_bits` are given.
//! - `difficulty_invalid`: a difficulty outside `1..=32`, which verification
//!   refuses whatever the credential (§1).

use siggy_admission_pow::{decode_params, encode_params, inline_hash, leading_zero_bits, solve, verify};
use siggy_proto::cbor::{self, Value};
use siggy_proto::{Op, RequestProof, Role};

use crate::VectorFile;
use crate::fixtures::{self, TIMESTAMP, arr, pattern, pk_capability};
use crate::json::{J, h, obj};

fn proof(role: Role, op: Op, body: &[u8], nonce: [u8; 16]) -> Vec<u8> {
    RequestProof::new(op, "pk", &pk_capability(role), TIMESTAMP, nonce, body).encode()
}

fn check(name: &str, kind: &str, request_proof: &[u8], bits: u8, credential: [u8; 8], expect: bool) -> J {
    let hash = inline_hash(request_proof, &credential);
    let valid = verify(request_proof, &credential, bits);
    assert_eq!(valid, expect, "{name}");
    obj([
        ("name", name.into()),
        ("kind", kind.into()),
        ("request_proof", h(request_proof)),
        ("bits", u64::from(bits).into()),
        ("credential", h(credential)),
        ("hash", h(hash)),
        ("leading_zero_bits", u64::from(leading_zero_bits(&hash)).into()),
        ("valid", valid.into()),
    ])
}

pub fn file() -> VectorFile {
    let mut cases = Vec::new();
    for bits in [1u8, 8, 10, 18, 22, 32] {
        let enc = encode_params(bits);
        assert_eq!(decode_params(&enc).unwrap(), bits);
        cases.push(obj([
            ("name", format!("params {bits}").into()),
            ("kind", "params".into()),
            ("bits", u64::from(bits).into()),
            ("encoding", h(enc)),
        ]));
    }
    let invalid: Vec<(&str, Vec<u8>)> = vec![
        ("params zero", cbor::encode(&Value::Array(vec![Value::Uint(0)]))),
        ("params 33", cbor::encode(&Value::Array(vec![Value::Uint(33)]))),
        ("params 256", cbor::encode(&Value::Array(vec![Value::Uint(256)]))),
        ("params bare uint", cbor::encode(&Value::Uint(8))),
        ("params two fields", cbor::encode(&Value::Array(vec![Value::Uint(8), Value::Uint(8)]))),
        ("params non-canonical uint", vec![0x81, 0x18, 0x08]),
        ("params trailing byte", vec![0x81, 0x08, 0x00]),
    ];
    for (name, enc) in invalid {
        assert!(decode_params(&enc).is_err(), "{name}");
        cases.push(obj([("name", name.into()), ("kind", "params_invalid".into()), ("encoding", h(enc))]));
    }

    let connect = proof(Role::Initiator, Op::Connect, b"", arr(fixtures::REQUEST_NONCE));
    let send = proof(Role::Responder, Op::Send, &pattern(0x33, 200), arr(fixtures::REQUEST_NONCE));
    let other = proof(Role::Initiator, Op::Connect, b"", pattern(0xb0, 16).try_into().unwrap());
    for (label, p) in [("connect", &connect), ("send", &send)] {
        for bits in [1u8, 4, 8, 10, 12, 16] {
            let credential = solve(p, bits);
            cases.push(check(&format!("{label} solution {bits}"), "solution", p, bits, credential, true));
            let n = u64::from_be_bytes(credential);
            if n > 0 {
                cases.push(check(&format!("{label} counter below solution {bits}"), "near_miss", p, bits, (n - 1).to_be_bytes(), false));
            }
            // The same credential on another request (admission-pow.md §4: bound to one request).
            if !verify(&other, &credential, bits) {
                cases.push(check(&format!("{label} solution on another request {bits}"), "near_miss", &other, bits, credential, false));
            }
            // One bit harder than the hash offers.
            let lz = leading_zero_bits(&inline_hash(p, &credential));
            if lz < 32 {
                cases.push(check(&format!("{label} solution one bit short {bits}"), "near_miss", p, (lz + 1) as u8, credential, false));
            }
        }
    }
    for bits in [0u8, 33] {
        let credential = [0u8; 8];
        assert!(!verify(&connect, &credential, bits));
        cases.push(obj([
            ("name", format!("difficulty {bits}").into()),
            ("kind", "difficulty_invalid".into()),
            ("request_proof", h(&connect)),
            ("bits", u64::from(bits).into()),
            ("credential", h(credential)),
            ("valid", false.into()),
        ]));
    }
    VectorFile { name: "pow.json", cases }
}

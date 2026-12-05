use super::*;
use alloc::vec;
use siggy_admission::{List, Policy, PolicyEntry};
use siggy_proto::{Admission, ErrorCode, Op, Permissions, RequestProof, Role};
use siggy_room::RoomAuth;

/// canonical(RequestProof) for a fixed Connect request; the vectors below were
/// computed independently (Python hashlib + hand-rolled CBOR).
fn proof_a() -> Vec<u8> {
    RequestProof::new(Op::Connect, "pk", b"credential", 1_700_000_000, [7; 16], b"").encode()
}

const PROOF_A_HEX: &str = "886973696767792d7265710163474554702f76312f722f706b2f636f6e6e6563741a6553f1005007070707070707070707070707070707\
5820e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b8555820e265b6f564601a1fe8dc42785cd18a868bd8013eb5899560e79248767a683e6b";

/// (bits, first solving counter, leading zeros of its hash, first counter with exactly bits-1 zeros)
const VECTORS: [(u8, u64, u32, u64); 6] =
    [(1, 2, 2, 0), (4, 8, 4, 11), (8, 99, 8, 441), (12, 6916, 12, 8549), (16, 8442, 20, 55775), (20, 8442, 20, 198_027)];

fn hex(b: &[u8]) -> alloc::string::String {
    b.iter().map(|x| alloc::format!("{x:02x}")).collect()
}

#[test]
fn request_proof_fixture_is_pinned() {
    assert_eq!(hex(&proof_a()), PROOF_A_HEX);
}

#[test]
fn known_solutions_verify_and_solver_finds_them() {
    let p = proof_a();
    for (bits, counter, zeros, _) in VECTORS {
        let cred = counter.to_be_bytes();
        assert_eq!(leading_zero_bits(&inline_hash(&p, &cred)), zeros, "bits {bits}");
        assert!(verify(&p, &cred, bits), "bits {bits}");
        assert_eq!(solve(&p, bits), cred, "solver is deterministic, bits {bits}");
    }
}

#[test]
fn solution_does_not_meet_a_higher_difficulty() {
    let p = proof_a();
    for (_, counter, zeros, _) in VECTORS {
        let cred = counter.to_be_bytes();
        assert!(!verify(&p, &cred, (zeros + 1) as u8));
    }
}

#[test]
fn near_misses_are_rejected() {
    let p = proof_a();
    for (bits, _, _, near) in VECTORS {
        let cred = near.to_be_bytes();
        assert_eq!(leading_zero_bits(&inline_hash(&p, &cred)), u32::from(bits) - 1);
        assert!(!verify(&p, &cred, bits), "near miss accepted at {bits}");
        assert!(bits == 1 || verify(&p, &cred, bits - 1));
    }
}

#[test]
fn solution_is_bound_to_one_request_proof() {
    let a = proof_a();
    let others = [
        RequestProof::new(Op::Send, "pk", b"credential", 1_700_000_000, [7; 16], b"").encode(),
        RequestProof::new(Op::Connect, "pk", b"credential", 1_700_000_001, [7; 16], b"").encode(),
        RequestProof::new(Op::Connect, "pk", b"credential", 1_700_000_000, [8; 16], b"").encode(),
        RequestProof::new(Op::Connect, "pk", b"credentiaL", 1_700_000_000, [7; 16], b"").encode(),
        RequestProof::new(Op::Connect, "x-test", b"credential", 1_700_000_000, [7; 16], b"").encode(),
    ];
    let cred = solve(&a, 16);
    assert!(verify(&a, &cred, 16));
    for o in &others {
        // A 16-bit solution carries over by chance with probability 2^-16.
        assert!(!verify(o, &cred, 16));
    }
}

#[test]
fn leading_zero_bit_counting() {
    assert_eq!(leading_zero_bits(&[0xff]), 0);
    assert_eq!(leading_zero_bits(&[0x80]), 0);
    assert_eq!(leading_zero_bits(&[0x7f]), 1);
    assert_eq!(leading_zero_bits(&[0x01]), 7);
    assert_eq!(leading_zero_bits(&[0x00, 0x80]), 8);
    assert_eq!(leading_zero_bits(&[0x00, 0x00, 0x0f]), 20);
    assert_eq!(leading_zero_bits(&[0; 32]), 256);
}

#[test]
fn difficulty_bounds() {
    let p = proof_a();
    let cred = 8442u64.to_be_bytes(); // 20 leading zero bits
    assert!(!verify(&p, &cred, 0), "difficulty 0 would accept anything");
    assert!(!verify(&p, &[0xff; 8], 33));
    assert!(!verify(&p, &[0; 8], 255));
    assert_eq!(solve(&p, 0), [0; 8]);
    assert_eq!(solve(&p, 33), [0; 8]);
    assert!(PowScheme::new(0).is_none());
    assert!(PowScheme::new(33).is_none());
    assert_eq!(PowScheme::new(18), Some(PowScheme { bits: 18 }));
}

#[test]
fn params_roundtrip_and_strictness() {
    for bits in [1u8, 10, 18, 23, 24, 32] {
        assert_eq!(decode_params(&encode_params(bits)), Ok(bits));
    }
    assert_eq!(encode_params(18), [0x81, 0x12]);
    assert_eq!(encode_params(24), [0x81, 0x18, 0x18]);
    assert_eq!(PowScheme { bits: 10 }.params(), [0x81, 0x0a]);
    // Out of range.
    assert!(decode_params(&[0x81, 0x00]).is_err());
    assert!(decode_params(&[0x81, 0x18, 0x21]).is_err());
    assert!(decode_params(&[0x81, 0x19, 0x01, 0x00]).is_err());
    // Wrong shapes and non-canonical encodings.
    assert!(decode_params(&[0x80]).is_err());
    assert!(decode_params(&[0x82, 0x01, 0x01]).is_err());
    assert!(decode_params(&[0x12]).is_err());
    assert!(decode_params(&[0x81, 0x41, 0x12]).is_err());
    assert!(decode_params(&[0x81, 0x18, 0x12]).is_err());
    assert!(decode_params(&[0x81, 0x12, 0x00]).is_err());
    assert!(decode_params(&[]).is_err());
}

fn claim() -> RoomAuth {
    RoomAuth { room_id: vec![1; 32], peer_id: vec![2; 32], role: Role::Initiator, permissions: Permissions::ALL, expiry: u64::MAX }
}

fn check(scheme: &PowScheme, proof: &[u8], credential: &[u8]) -> Result<(), AdmissionError> {
    let claim = claim();
    let room = claim.room_ref("pk");
    let ctx = InlineCtx { op: Op::Connect, request_proof: proof, room: &room, claim: &claim, now: 1_700_000_000 };
    scheme.check_inline(credential, &ctx)
}

#[test]
fn scheme_checks_inline_credentials() {
    let p = proof_a();
    let s = PowScheme { bits: 12 };
    assert_eq!(s.id(), "pow");
    assert_eq!(check(&s, &p, &6916u64.to_be_bytes()), Ok(()));
    assert!(matches!(check(&s, &p, &8549u64.to_be_bytes()), Err(AdmissionError::Rejected(_))));
    // The relay's difficulty decides, not the credential: a 12-bit solution fails at 13.
    assert!(matches!(check(&PowScheme { bits: 13 }, &p, &6916u64.to_be_bytes()), Err(AdmissionError::Rejected(_))));
}

#[test]
fn wrong_credential_length_is_rejected() {
    let p = proof_a();
    let s = PowScheme { bits: 1 };
    let good = 2u64.to_be_bytes();
    assert_eq!(check(&s, &p, &good), Ok(()));
    for bad in [&[][..], &good[..7], &[0, 0, 0, 0, 0, 0, 0, 2, 0][..], &[0; 32][..]] {
        assert!(matches!(check(&s, &p, bad), Err(AdmissionError::Malformed(_))), "len {}", bad.len());
    }
}

#[test]
fn misconfigured_difficulty_fails_closed() {
    let p = proof_a();
    assert!(matches!(check(&PowScheme { bits: 0 }, &p, &[0; 8]), Err(AdmissionError::Misconfigured(_))));
    assert!(matches!(check(&PowScheme { bits: 40 }, &p, &[0; 8]), Err(AdmissionError::Misconfigured(_))));
}

#[test]
fn works_through_policy() {
    use alloc::sync::Arc;
    let p = proof_a();
    let policy =
        Policy { connect: vec![PolicyEntry::new(Arc::new(PowScheme { bits: 8 })).with_max_connection_age(30)], ..Default::default() };
    let claim = claim();
    let room = claim.room_ref("pk");
    let ctx = InlineCtx { op: Op::Connect, request_proof: &p, room: &room, claim: &claim, now: 0 };
    let adm = |c: &[u8]| Admission { scheme: SCHEME.into(), credential: c.to_vec() };
    assert_eq!(policy.evaluate(List::Connect, Some(&adm(&99u64.to_be_bytes())), &ctx), Ok(Some(30)));
    assert_eq!(policy.evaluate(List::Connect, Some(&adm(&441u64.to_be_bytes())), &ctx), Err(ErrorCode::AdmissionRejected));
    assert_eq!(policy.evaluate(List::Connect, Some(&adm(&[0; 7])), &ctx), Err(ErrorCode::AdmissionRejected));
    assert_eq!(policy.evaluate(List::Connect, None, &ctx), Err(ErrorCode::AdmissionRequired));
    let offers = policy.offers(List::Connect);
    assert_eq!(decode_params(&offers[0].params), Ok(8));
}

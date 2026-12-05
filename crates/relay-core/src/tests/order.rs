//! Check order (spec §6.3, docs/implementation.md §6): when a request fails several checks,
//! the cheapest one reports.

use super::*;
use siggy_proto::ErrorCode;

#[test]
fn size_before_scheme_lookup() {
    let h = harness();
    let (a, _) = pk_pair("room-order");
    let mut r = req(&a, Op::Send, &vec![0; 50_000]);
    r.scheme = "nope".into();
    assert_eq!(h.send(&r).unwrap_err(), ErrorCode::TooLarge);
}

#[test]
fn scheme_lookup_before_timestamp() {
    let h = harness();
    let (a, _) = pk_pair("room-order");
    let mut r = req_at(&a, Op::Connect, b"", 0, None);
    r.scheme = "nope".into();
    assert_eq!(h.connect(&r).unwrap_err(), ErrorCode::NotFound);
}

#[test]
fn timestamp_before_claim() {
    let h = harness();
    let (a, _) = pk_pair("room-order");
    let mut r = req_at(&a, Op::Connect, b"", NOW + 1000, None);
    r.auth.credential = b"garbage".to_vec();
    assert_eq!(h.connect(&r).unwrap_err(), ErrorCode::ClockSkew);
    assert_eq!(h.pk.claims(), 0);
}

#[test]
fn claim_before_permission() {
    let h = harness();
    let mut r = req(&pk_peer("room-order", "p", Role::Initiator, Permissions::NONE, EXPIRY), Op::Connect, b"");
    r.auth.credential.push(0);
    assert_eq!(h.connect(&r).unwrap_err(), ErrorCode::Unauthorized);
}

#[test]
fn permission_before_expiry_and_admission() {
    let h = harness_with(Config::default(), super::admission::pow_policy(8, 4), KEY);
    let expired_no_perm = pk_peer("room-order", "p", Role::Initiator, Permissions::SEND, NOW - 10);
    assert_eq!(h.connect(&req(&expired_no_perm, Op::Connect, b"")).unwrap_err(), ErrorCode::Forbidden);
}

#[test]
fn expiry_before_admission() {
    let h = harness_with(Config::default(), super::admission::pow_policy(8, 4), KEY);
    let expired = pk_peer("room-order", "p", Role::Initiator, Permissions::ALL, NOW - 10);
    assert_eq!(h.connect(&req(&expired, Op::Connect, b"")).unwrap_err(), ErrorCode::Unauthorized);
    assert_eq!(h.pk.verifies(), 0);
}

#[test]
fn admission_before_verify() {
    let h = harness_with(Config::default(), super::admission::pow_policy(8, 4), KEY);
    let (a, _) = pk_pair("room-order");
    let mut r = req(&a, Op::Send, &envelope(Role::Initiator, 200));
    r.auth.proof = vec![0; 64];
    assert_eq!(h.send(&r).unwrap_err(), ErrorCode::AdmissionRequired);
    assert_eq!(h.pk.verifies(), 0);
}

#[test]
fn verify_before_room_gate_and_envelope() {
    let h = harness();
    h.refuse(GateKind::RoomPublish);
    let (a, _) = pk_pair("room-order");
    let mut r = req(&a, Op::Send, &envelope(Role::Responder, 143));
    r.auth.proof = vec![0; 64];
    assert_eq!(h.send(&r).unwrap_err(), ErrorCode::Unauthorized);
}

#[test]
fn structure_before_role_before_guard() {
    let h = harness();
    let (a, _) = pk_pair("room-order");
    // Wrong role and too short: structure first.
    assert_eq!(h.send(&req(&a, Op::Send, &envelope(Role::Responder, 143))).unwrap_err(), ErrorCode::BadRequest);
    // Wrong role and plaintext: role first.
    assert_eq!(h.send(&req(&a, Op::Send, &envelope_with(Role::Responder, vec![0; 200]))).unwrap_err(), ErrorCode::Forbidden);
    // Oversize ciphertext with the wrong role: too_large.
    assert_eq!(h.send(&req(&a, Op::Send, &envelope(Role::Responder, 49_153))).unwrap_err(), ErrorCode::TooLarge);
}

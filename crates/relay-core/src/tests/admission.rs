//! Inline admission in the pipelines (spec §6.3, §7.3, §15), with `pow`.

use super::*;
use siggy_admission::{List, PolicyEntry};
use siggy_admission_pow::PowScheme;
use siggy_proto::{ErrorCode, Offer};

pub const POW_AGE: u64 = 35;

/// `pow` on Connect (with a 35 s age) and on Send.
pub fn pow_policy(connect_bits: u8, send_bits: u8) -> Policy {
    Policy {
        connect: vec![PolicyEntry::new(Arc::new(PowScheme { bits: connect_bits })).with_max_connection_age(POW_AGE)],
        send: vec![PolicyEntry::new(Arc::new(PowScheme { bits: send_bits }))],
        admit: Vec::new(),
        ticket_ttl: 600,
    }
}

fn pow_harness() -> Harness {
    harness_with(Config { max_connection_age: 120, ..Config::default() }, pow_policy(8, 4), KEY)
}

/// The first credential that does not solve `r` at `bits`.
fn bad_solution(r: &LogicalRequest, bits: u8) -> Vec<u8> {
    let proof = r.proof().encode();
    (0u64..).map(u64::to_be_bytes).find(|c| !siggy_admission_pow::verify(&proof, c, bits)).unwrap().to_vec()
}

fn adm(scheme: &str, credential: &[u8]) -> Option<Admission> {
    Some(Admission { scheme: scheme.into(), credential: credential.to_vec() })
}

#[test]
fn missing_credential_requires_admission() {
    let h = pow_harness();
    let (a, _) = pk_pair("room-pow");
    assert_eq!(h.connect(&req(&a, Op::Connect, b"")).unwrap_err(), ErrorCode::AdmissionRequired);
    assert_eq!(h.send(&req(&a, Op::Send, &envelope(Role::Initiator, 200))).unwrap_err(), ErrorCode::AdmissionRequired);
}

#[test]
fn unlisted_scheme_requires_admission() {
    let h = pow_harness();
    let (a, _) = pk_pair("room-pow");
    for scheme in ["ticket", "bearer", "POW", ""] {
        let r = req_at(&a, Op::Connect, b"", NOW, adm(scheme, &[0; 8]));
        assert_eq!(h.connect(&r).unwrap_err(), ErrorCode::AdmissionRequired, "{scheme:?}");
    }
}

#[test]
fn bad_solution_is_rejected() {
    let h = pow_harness();
    let (a, _) = pk_pair("room-pow");
    let mut r = req(&a, Op::Connect, b"");
    r.auth.admission = adm("pow", &bad_solution(&r, 8));
    assert_eq!(h.connect(&r).unwrap_err(), ErrorCode::AdmissionRejected);
    // Wrong length.
    r.auth.admission = adm("pow", &[0; 7]);
    assert_eq!(h.connect(&r).unwrap_err(), ErrorCode::AdmissionRejected);
    r.auth.admission = adm("pow", &[]);
    assert_eq!(h.connect(&r).unwrap_err(), ErrorCode::AdmissionRejected);

    let mut s = req(&a, Op::Send, &envelope(Role::Initiator, 200));
    s.auth.admission = adm("pow", &bad_solution(&s, 4));
    assert_eq!(h.send(&s).unwrap_err(), ErrorCode::AdmissionRejected);
    assert!(h.published().is_empty());
}

#[test]
fn valid_solution_is_accepted_with_the_offer_age() {
    let h = pow_harness();
    let (a, b) = pk_pair("room-pow");
    let sub = h.connect(&with_pow(req(&b, Op::Connect, b""), 8)).unwrap();
    assert_eq!(sub.expires_at, NOW + POW_AGE, "offer age, not the 120 s default");
    let body = envelope(Role::Initiator, 200);
    h.send(&with_pow(req(&a, Op::Send, &body), 4)).unwrap();
    assert_eq!(h.published()[0].channel, sub.channel);
    assert_eq!(h.published()[0].envelope, body);

    let (w, _) = x_pair("passkey-pow/label", Permissions::ALL, EXPIRY);
    assert_eq!(h.connect(&with_pow(req(&w, Op::Connect, b""), 8)).unwrap().expires_at, NOW + POW_AGE);
}

#[test]
fn offer_age_is_still_capped_by_authorization_expiry() {
    let h = pow_harness();
    let a = pk_peer("room-pow-cap", "p", Role::Initiator, Permissions::ALL, NOW + 20);
    assert_eq!(h.connect(&with_pow(req(&a, Op::Connect, b""), 8)).unwrap().expires_at, NOW + 20);
}

#[test]
fn offer_without_age_uses_the_default() {
    let policy = Policy { connect: vec![PolicyEntry::new(Arc::new(PowScheme { bits: 4 }))], ..Default::default() };
    let h = harness_with(Config { max_connection_age: 90, ..Config::default() }, policy, KEY);
    let (a, _) = pk_pair("room-pow-default");
    assert_eq!(h.connect(&with_pow(req(&a, Op::Connect, b""), 4)).unwrap().expires_at, NOW + 90);
}

#[test]
fn solution_is_bound_to_its_request() {
    let h = harness_with(Config::default(), pow_policy(16, 16), KEY);
    let (a, _) = pk_pair("room-pow-bound");
    let solved = with_pow(req(&a, Op::Connect, b""), 16);
    // The same solution on another request of the same peer.
    let mut other = req(&a, Op::Connect, b"");
    other.auth.admission = solved.auth.admission.clone();
    assert_eq!(h.connect(&other).unwrap_err(), ErrorCode::AdmissionRejected);
    // A Connect solution does not carry over to a Send.
    let mut send = req(&a, Op::Send, &envelope(Role::Initiator, 200));
    send.auth.admission = solved.auth.admission.clone();
    assert_eq!(h.send(&send).unwrap_err(), ErrorCode::AdmissionRejected);
    assert!(h.connect(&solved).is_ok());
}

#[test]
fn admission_does_not_replace_authentication() {
    let h = pow_harness();
    let (a, _) = pk_pair("room-pow-auth");
    // Valid work, bad room proof.
    let mut r = with_pow(req(&a, Op::Connect, b""), 8);
    r.auth.proof = ed_key("stranger").sign(&r.proof().encode()).to_bytes().to_vec();
    assert_eq!(h.connect(&r).unwrap_err(), ErrorCode::Unauthorized);
    // Valid work, missing permission.
    let send_only = pk_peer("room-pow-auth", "s", Role::Initiator, Permissions::SEND, EXPIRY);
    assert_eq!(h.connect(&with_pow(req(&send_only, Op::Connect, b""), 8)).unwrap_err(), ErrorCode::Forbidden);
}

#[test]
fn admission_runs_before_signature_verification() {
    // spec §6.3, §17.1: a request without admission costs no signature check.
    let h = pow_harness();
    let (a, _) = pk_pair("room-pow-order");
    let mut r = req(&a, Op::Connect, b"");
    r.auth.proof = vec![0; 64];
    assert_eq!(h.connect(&r).unwrap_err(), ErrorCode::AdmissionRequired);
    r.auth.admission = adm("pow", &bad_solution(&r, 8));
    assert_eq!(h.connect(&r).unwrap_err(), ErrorCode::AdmissionRejected);
    assert_eq!(h.pk.claims(), 2);
    assert_eq!(h.pk.verifies(), 0);
}

#[test]
fn offers_follow_the_policy() {
    let h = pow_harness();
    assert_eq!(h.relay.offers(Op::Connect), [Offer { scheme: "pow".into(), params: vec![0x81, 8], max_connection_age: Some(POW_AGE) }]);
    assert_eq!(h.relay.offers(Op::Send), [Offer { scheme: "pow".into(), params: vec![0x81, 4], max_connection_age: None }]);
    assert!(h.relay.offers(Op::Admit).is_empty());
    assert_eq!(h.relay.offers(Op::Connect), h.relay.policy().offers(List::Connect));
}

#[test]
fn empty_lists_ignore_credentials() {
    let h = harness();
    let (a, _) = pk_pair("room-nopolicy");
    let r = req_at(&a, Op::Connect, b"", NOW, adm("pow", b"garbage"));
    assert_eq!(h.connect(&r).unwrap().expires_at, NOW + 60);
}

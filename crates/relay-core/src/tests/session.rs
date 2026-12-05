//! Sends on a verified connection (binding-webtransport.md §6; TM-F-05):
//! the Connect's credential is verified once, each Send's proof every time,
//! and every other check of spec §6.3 still runs per request. Also the
//! two-step Send ([`Relay::admit_send`], [`Relay::send_admitted`]).

use super::*;
use crate::VerifiedCredential;
use siggy_proto::ErrorCode;

fn send_on(h: &Harness, r: &LogicalRequest, session: &VerifiedCredential) -> Result<crate::Receipt, ErrorCode> {
    let admission = h.relay.admit_send(&src())?;
    h.relay.send_admitted(admission, r, Some(session))
}

#[test]
fn session_credential_is_verified_once() {
    let h = harness();
    let (a, _) = pk_pair("room-session");
    let sub = h.connect(&req(&a, Op::Connect, b"")).unwrap();
    assert_eq!((h.pk.credentials(), h.pk.proofs()), (1, 1));
    assert_eq!(sub.credential.scheme(), "pk");
    assert_eq!(sub.credential.credential(), a.credential());
    for _ in 0..3 {
        send_on(&h, &req(&a, Op::Send, &envelope(Role::Initiator, 200)), &sub.credential).unwrap();
    }
    // Three more proofs, no more capability signatures.
    assert_eq!((h.pk.credentials(), h.pk.proofs()), (1, 4));
    assert_eq!(h.published().len(), 3);
}

#[test]
fn session_credential_works_for_the_second_scheme() {
    let h = harness();
    let (a, _) = x_pair("passkey-session/com.example/session", Permissions::ALL, EXPIRY);
    let sub = h.connect(&req(&a, Op::Connect, b"")).unwrap();
    send_on(&h, &req(&a, Op::Send, &envelope(Role::Initiator, 200)), &sub.credential).unwrap();
    send_on(&h, &req(&a, Op::Send, &envelope(Role::Initiator, 300)), &sub.credential).unwrap();
    // One ECDSA and JSON check for the connection, one Ed25519 per request.
    assert_eq!((h.xtest.credentials(), h.xtest.proofs()), (1, 3));
}

#[test]
fn session_credential_still_checks_every_request() {
    let h = harness_with(Config::default(), super::admission::pow_policy(4, 4), KEY);
    let (a, _) = pk_pair("room-session-checks");
    let sub = h.connect(&with_pow(req(&a, Op::Connect, b""), 4)).unwrap();
    let env = envelope(Role::Initiator, 200);

    // A bad request proof.
    let mut bad = with_pow(req(&a, Op::Send, &env), 4);
    bad.auth.proof = a.prove(b"something else");
    assert_eq!(send_on(&h, &bad, &sub.credential).unwrap_err(), ErrorCode::Unauthorized);
    // A proof over another body (admitted for the body it carries).
    let mut other = req(&a, Op::Send, &env);
    other.body = envelope(Role::Initiator, 201);
    assert_eq!(send_on(&h, &with_pow(other, 4), &sub.credential).unwrap_err(), ErrorCode::Unauthorized);
    // The timestamp window.
    let old = with_pow(req_at(&a, Op::Send, &env, NOW - 120, None), 4);
    assert_eq!(send_on(&h, &old, &sub.credential).unwrap_err(), ErrorCode::ClockSkew);
    // Admission.
    assert_eq!(send_on(&h, &req(&a, Op::Send, &env), &sub.credential).unwrap_err(), ErrorCode::AdmissionRequired);
    // Expiry of the authorization.
    h.clock.set(EXPIRY);
    let late = with_pow(req_at(&a, Op::Send, &env, EXPIRY, None), 4);
    assert_eq!(send_on(&h, &late, &sub.credential).unwrap_err(), ErrorCode::Unauthorized);
    assert!(h.published().is_empty());
    assert_eq!(h.pk.credentials(), 1, "no request re-verified the capability");
}

#[test]
fn session_credential_still_checks_permissions() {
    let h = harness();
    let connect_only = pk_peer("room-session-perm", "p", Role::Initiator, Permissions::CONNECT, EXPIRY);
    let sub = h.connect(&req(&connect_only, Op::Connect, b"")).unwrap();
    let r = req(&connect_only, Op::Send, &envelope(Role::Initiator, 200));
    assert_eq!(send_on(&h, &r, &sub.credential).unwrap_err(), ErrorCode::Forbidden);
}

#[test]
fn session_credential_covers_only_its_exact_bytes() {
    let h = harness();
    let (a, b) = pk_pair("room-session-exact");
    let sub = h.connect(&req(&a, Op::Connect, b"")).unwrap();
    assert_eq!(h.pk.verifies(), 1);

    // Another valid credential: fully verified, and accepted.
    send_on(&h, &req(&b, Op::Send, &envelope(Role::Responder, 200)), &sub.credential).unwrap();
    assert_eq!(h.pk.verifies(), 2);

    // A forged capability for the same room and key: fully verified, refused.
    let forged = PkPeer {
        key: ed_key("room-session-exact/initiator"),
        credential: pk_capability(
            &ed_key("attacker"),
            a.room_pk,
            ed_key("room-session-exact/initiator").verifying_key().to_bytes(),
            Role::Initiator,
            Permissions::ALL,
            EXPIRY + 1,
        ),
        role: Role::Initiator,
        room_pk: a.room_pk,
    };
    assert_eq!(
        send_on(&h, &req(&forged, Op::Send, &envelope(Role::Initiator, 200)), &sub.credential).unwrap_err(),
        ErrorCode::Unauthorized
    );
    assert_eq!(h.pk.verifies(), 3);

    // The same bytes under another scheme identifier: not covered.
    let mut wrong_scheme = req(&a, Op::Send, &envelope(Role::Initiator, 200));
    wrong_scheme.scheme = "x-test".into();
    resign(&a, &mut wrong_scheme);
    assert_eq!(send_on(&h, &wrong_scheme, &sub.credential).unwrap_err(), ErrorCode::Unauthorized);
    assert_eq!(h.xtest.claims(), 1);
    assert_eq!(h.xtest.proofs(), 0, "no shortcut under another scheme");
}

#[test]
fn verified_credential_debug_hides_the_credential() {
    let h = harness();
    let (a, _) = pk_pair("room-session-debug");
    let sub = h.connect(&req(&a, Op::Connect, b"")).unwrap();
    let d = std::format!("{:?}", sub.credential);
    assert!(d.contains("credential_len"));
    assert!(!d.contains(&std::format!("{:?}", &a.credential()[..8])), "{d}");
}

#[test]
fn admit_send_runs_only_the_source_gate() {
    let h = harness();
    let (a, _) = pk_pair("room-admit-send");
    let admission = h.relay.admit_send(&src()).unwrap();
    assert_eq!(admission.source(), &src());
    assert_eq!(h.gates(), [GateKind::SourcePublish]);
    assert_eq!(h.live_permits(), 1, "the admission holds the source permit");
    assert_eq!(h.pk.claims(), 0);
    h.relay.send_admitted(admission, &req(&a, Op::Send, &envelope(Role::Initiator, 200)), None).unwrap();
    assert_eq!(h.gates(), [GateKind::SourcePublish, GateKind::RoomPublish], "the source gate is not charged twice");
    assert_eq!(h.live_permits(), 0);

    // A refused source gate refuses before anything is read.
    h.refuse(GateKind::SourcePublish);
    assert_eq!(h.relay.admit_send(&src()).unwrap_err(), ErrorCode::RateLimited);

    // Dropping an admission (a body that never arrived) releases its permit.
    let h = harness();
    drop(h.relay.admit_send(&src()).unwrap());
    assert_eq!(h.live_permits(), 0);
}

#[test]
fn send_admitted_checks_size_and_releases_on_failure() {
    let h = harness();
    let (a, _) = pk_pair("room-admitted-size");
    let admission = h.relay.admit_send(&src()).unwrap();
    let r = req(&a, Op::Send, &vec![0; 50_000]);
    assert_eq!(h.relay.send_admitted(admission, &r, None).unwrap_err(), ErrorCode::TooLarge);
    assert_eq!(h.live_permits(), 0);
    assert_eq!(h.pk.claims(), 0);
}

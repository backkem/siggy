//! Connect: authentication, permission, expiry and connection age
//! (spec §6.3, §12.1, §15).

use super::*;
use siggy_proto::ErrorCode;

#[test]
fn pk_connect_happy_path() {
    let h = harness();
    let (a, b) = pk_pair("room-1");
    let sa = h.connect(&req(&a, Op::Connect, b"")).unwrap();
    assert_eq!(sa.room, a.room());
    assert_eq!(sa.role, Role::Initiator);
    assert_eq!(sa.expires_at, NOW + 60);
    let sb = h.connect(&req(&b, Op::Connect, b"")).unwrap();
    assert_eq!(sb.room, a.room());
    assert_eq!(sb.role, Role::Responder);
    assert_ne!(sa.channel, sb.channel);
    assert!(h.published().is_empty());
    assert_eq!((h.pk.claims(), h.pk.verifies()), (2, 2));
}

#[test]
fn second_scheme_connect_happy_path() {
    let h = harness();
    let (a, b) = x_pair("passkey-1/com.example/pair", Permissions::ALL, EXPIRY);
    let sa = h.connect(&req(&a, Op::Connect, b"")).unwrap();
    let sb = h.connect(&req(&b, Op::Connect, b"")).unwrap();
    assert_eq!(sa.room, a.room());
    assert_eq!(sa.room.scheme, "x-test");
    assert_eq!(sb.room, sa.room);
    assert_eq!((sa.role, sb.role), (Role::Initiator, Role::Responder));
    assert_ne!(sa.channel, sb.channel);
    assert_eq!(sa.expires_at, NOW + 60);
    assert_eq!((h.xtest.claims(), h.xtest.verifies()), (2, 2));
    assert_eq!(h.pk.claims(), 0);
}

#[test]
fn config_connection_age_is_used() {
    let h = harness_with(Config { max_connection_age: 120, ..Config::default() }, Policy::default(), KEY);
    let (a, _) = pk_pair("room-age");
    assert_eq!(h.connect(&req(&a, Op::Connect, b"")).unwrap().expires_at, NOW + 120);
}

#[test]
fn expires_at_is_capped_by_authorization_expiry() {
    let h = harness();
    let a = pk_peer("room-cap", "peer", Role::Initiator, Permissions::ALL, NOW + 10);
    assert_eq!(h.connect(&req(&a, Op::Connect, b"")).unwrap().expires_at, NOW + 10);
    let (w, _) = x_pair("passkey-cap/label", Permissions::ALL, NOW + 45);
    assert_eq!(h.connect(&req(&w, Op::Connect, b"")).unwrap().expires_at, NOW + 45);
}

#[test]
fn unknown_scheme_is_not_found() {
    let h = harness();
    let (a, _) = pk_pair("room-unknown");
    for scheme in ["nope", "PK", "", "pk ", "ticket"] {
        let mut r = req(&a, Op::Connect, b"");
        r.scheme = scheme.into();
        resign(&a, &mut r);
        assert_eq!(h.connect(&r).unwrap_err(), ErrorCode::NotFound, "{scheme:?}");
    }
    assert_eq!(h.pk.claims(), 0);
}

#[test]
fn credential_of_another_scheme_is_unauthorized() {
    let h = harness();
    let (a, _) = pk_pair("room-cross");
    let mut r = req(&a, Op::Connect, b"");
    r.scheme = "x-test".into();
    resign(&a, &mut r);
    assert_eq!(h.connect(&r).unwrap_err(), ErrorCode::Unauthorized);

    let (w, _) = x_pair("passkey-cross/label", Permissions::ALL, EXPIRY);
    let mut r = req(&w, Op::Connect, b"");
    r.scheme = "pk".into();
    resign(&w, &mut r);
    assert_eq!(h.connect(&r).unwrap_err(), ErrorCode::Unauthorized);
}

#[test]
fn clock_skew_window_edges() {
    // now − W ≤ timestamp ≤ now + F, with W = 30 and F = 10 (spec §9).
    let h = harness();
    let (a, _) = pk_pair("room-skew");
    for ts in [NOW - 30, NOW - 29, NOW, NOW + 9, NOW + 10] {
        assert!(h.connect(&req_at(&a, Op::Connect, b"", ts, None)).is_ok(), "ts {ts}");
    }
    for ts in [NOW - 31, NOW + 11, NOW + 30, NOW - 3600, NOW + 3600, 0, u64::MAX] {
        assert_eq!(h.connect(&req_at(&a, Op::Connect, b"", ts, None)).unwrap_err(), ErrorCode::ClockSkew, "ts {ts}");
    }
    // Sends too.
    let env = envelope(Role::Initiator, 200);
    assert!(h.send(&req_at(&a, Op::Send, &env, NOW + 10, None)).is_ok());
    assert_eq!(h.send(&req_at(&a, Op::Send, &env, NOW + 11, None)).unwrap_err(), ErrorCode::ClockSkew);
}

#[test]
fn configured_window_is_honoured() {
    let h = harness_with(Config { timestamp_window: 5, future_skew: 2, ..Config::default() }, Policy::default(), KEY);
    let (a, _) = pk_pair("room-window");
    assert!(h.connect(&req_at(&a, Op::Connect, b"", NOW + 2, None)).is_ok());
    assert!(h.connect(&req_at(&a, Op::Connect, b"", NOW - 5, None)).is_ok());
    assert_eq!(h.connect(&req_at(&a, Op::Connect, b"", NOW + 3, None)).unwrap_err(), ErrorCode::ClockSkew);
    assert_eq!(h.connect(&req_at(&a, Op::Connect, b"", NOW - 6, None)).unwrap_err(), ErrorCode::ClockSkew);
    // F = 0 accepts no timestamp ahead of the relay; F = W is symmetric.
    let h = harness_with(Config { future_skew: 0, ..Config::default() }, Policy::default(), KEY);
    assert!(h.connect(&req_at(&a, Op::Connect, b"", NOW, None)).is_ok());
    assert_eq!(h.connect(&req_at(&a, Op::Connect, b"", NOW + 1, None)).unwrap_err(), ErrorCode::ClockSkew);
    let h = harness_with(Config { future_skew: 30, ..Config::default() }, Policy::default(), KEY);
    assert!(h.connect(&req_at(&a, Op::Connect, b"", NOW + 30, None)).is_ok());
    assert_eq!(h.connect(&req_at(&a, Op::Connect, b"", NOW + 31, None)).unwrap_err(), ErrorCode::ClockSkew);
}

#[test]
fn skew_is_relative_to_the_relay_clock() {
    let h = harness();
    let (a, _) = pk_pair("room-clock");
    let r = req(&a, Op::Connect, b"");
    h.clock.set(NOW + 31);
    assert_eq!(h.connect(&r).unwrap_err(), ErrorCode::ClockSkew, "31 s old");
    h.clock.set(NOW - 11);
    assert_eq!(h.connect(&r).unwrap_err(), ErrorCode::ClockSkew, "11 s ahead");
    h.clock.set(NOW - 10);
    assert!(h.connect(&r).is_ok(), "10 s ahead");
    // The window edges near the ends of the clock's range do not overflow.
    h.clock.set(u64::MAX);
    assert_eq!(h.connect(&req_at(&a, Op::Connect, b"", u64::MAX - 31, None)).unwrap_err(), ErrorCode::ClockSkew);
    h.clock.set(5);
    assert_eq!(h.connect(&req_at(&a, Op::Connect, b"", 16, None)).unwrap_err(), ErrorCode::ClockSkew);
}

#[test]
fn expired_capability_is_unauthorized() {
    let h = harness();
    // Valid while now < expiry (spec §3.1).
    let at_now = pk_peer("room-exp", "p1", Role::Initiator, Permissions::ALL, NOW);
    assert_eq!(h.connect(&req(&at_now, Op::Connect, b"")).unwrap_err(), ErrorCode::Unauthorized);
    let past = pk_peer("room-exp", "p2", Role::Initiator, Permissions::ALL, NOW - 1);
    assert_eq!(h.connect(&req(&past, Op::Connect, b"")).unwrap_err(), ErrorCode::Unauthorized);
    let next = pk_peer("room-exp", "p3", Role::Initiator, Permissions::ALL, NOW + 1);
    assert_eq!(h.connect(&req(&next, Op::Connect, b"")).unwrap().expires_at, NOW + 1);

    // The same capability once the clock passes its expiry.
    let later = pk_peer("room-exp", "p4", Role::Initiator, Permissions::ALL, NOW + 100);
    h.clock.set(NOW + 100);
    assert_eq!(h.connect(&req_at(&later, Op::Connect, b"", NOW + 100, None)).unwrap_err(), ErrorCode::Unauthorized);

    let (w, _) = x_pair("passkey-exp/label", Permissions::ALL, NOW + 50);
    assert_eq!(h.connect(&req_at(&w, Op::Connect, b"", NOW + 100, None)).unwrap_err(), ErrorCode::Unauthorized);
}

#[test]
fn missing_connect_permission_is_forbidden() {
    let h = harness();
    let send_only = pk_peer("room-perm", "p", Role::Initiator, Permissions::SEND, EXPIRY);
    assert_eq!(h.connect(&req(&send_only, Op::Connect, b"")).unwrap_err(), ErrorCode::Forbidden);
    let none = pk_peer("room-perm", "q", Role::Initiator, Permissions::NONE, EXPIRY);
    assert_eq!(h.connect(&req(&none, Op::Connect, b"")).unwrap_err(), ErrorCode::Forbidden);
    let (w, _) = x_pair("passkey-perm/label", Permissions::SEND, EXPIRY);
    assert_eq!(h.connect(&req(&w, Op::Connect, b"")).unwrap_err(), ErrorCode::Forbidden);
    let connect_only = pk_peer("room-perm", "r", Role::Initiator, Permissions::CONNECT, EXPIRY);
    assert!(h.connect(&req(&connect_only, Op::Connect, b"")).is_ok());
}

#[test]
fn forged_capability_is_unauthorized() {
    let h = harness();
    let victim = ed_key("victim-room");
    let attacker = ed_key("attacker");
    let peer = ed_key("attacker-peer");
    // Names the victim's room but is signed by the attacker's key.
    let credential = pk_capability(
        &attacker,
        victim.verifying_key().to_bytes(),
        peer.verifying_key().to_bytes(),
        Role::Initiator,
        Permissions::ALL,
        EXPIRY,
    );
    let forged = PkPeer { key: peer, credential, role: Role::Initiator, room_pk: victim.verifying_key().to_bytes() };
    assert_eq!(h.connect(&req(&forged, Op::Connect, b"")).unwrap_err(), ErrorCode::Unauthorized);
    assert_eq!(h.pk.verifies(), 1);
}

#[test]
fn escalated_capability_is_unauthorized() {
    // A valid capability with its role flipped: the room signature breaks.
    let h = harness();
    let a = pk_peer("room-esc", "p", Role::Initiator, Permissions::CONNECT, EXPIRY);
    let signed = SignedCapability::decode(&a.credential).unwrap();
    let mut cap = RoomCapability::decode(&signed.capability).unwrap();
    cap.role = Role::Responder;
    cap.permissions = Permissions::ALL;
    cap.expiry = u64::MAX;
    let tampered = SignedCapability { capability: cap.encode(), signature: signed.signature }.encode();
    let mut forged = a;
    forged.credential = tampered;
    assert_eq!(h.connect(&req(&forged, Op::Connect, b"")).unwrap_err(), ErrorCode::Unauthorized);
}

#[test]
fn wrong_request_signer_is_unauthorized() {
    let h = harness();
    let (a, b) = pk_pair("room-signer");
    let mut r = req(&a, Op::Connect, b"");
    r.auth.proof = ed_key("stranger").sign(&r.proof().encode()).to_bytes().to_vec();
    assert_eq!(h.connect(&r).unwrap_err(), ErrorCode::Unauthorized);
    // The room key itself is not the peer key either.
    r.auth.proof = ed_key("room-signer").sign(&r.proof().encode()).to_bytes().to_vec();
    assert_eq!(h.connect(&r).unwrap_err(), ErrorCode::Unauthorized);
    // The other peer of the same room.
    r.auth.proof = b.prove(&r.proof().encode());
    assert_eq!(h.connect(&r).unwrap_err(), ErrorCode::Unauthorized);
    // Empty and truncated proofs.
    r.auth.proof = Vec::new();
    assert_eq!(h.connect(&r).unwrap_err(), ErrorCode::Unauthorized);
    r.auth.proof = a.prove(&r.proof().encode())[..63].to_vec();
    assert_eq!(h.connect(&r).unwrap_err(), ErrorCode::Unauthorized);

    let (w, _) = x_pair("passkey-signer/label", Permissions::ALL, EXPIRY);
    let mut r = req(&w, Op::Connect, b"");
    r.auth.proof = ed_key("stranger").sign(&r.proof().encode()).to_bytes().to_vec();
    assert_eq!(h.connect(&r).unwrap_err(), ErrorCode::Unauthorized);
}

#[test]
fn malformed_credential_is_unauthorized() {
    let h = harness();
    let (a, _) = pk_pair("room-junk");
    for credential in [Vec::new(), b"junk".to_vec(), [a.credential.clone(), vec![0]].concat()] {
        let mut r = req(&a, Op::Connect, b"");
        r.auth.credential = credential;
        resign(&a, &mut r);
        assert_eq!(h.connect(&r).unwrap_err(), ErrorCode::Unauthorized);
    }
}

#[test]
fn proof_does_not_replay_across_operations_or_fields() {
    let h = harness();
    let (a, b) = pk_pair("room-replay");

    // A Send proof relabelled as Connect: the proof covers POST .../send.
    let mut r = req(&a, Op::Send, b"");
    r.op = Op::Connect;
    assert_eq!(h.connect(&r).unwrap_err(), ErrorCode::Unauthorized);

    // A proof for another scheme's path, presented at /v1/r/pk/connect.
    let mut r = req(&a, Op::Connect, b"");
    r.scheme = "x-test".into();
    resign(&a, &mut r);
    r.scheme = "pk".into();
    assert_eq!(h.connect(&r).unwrap_err(), ErrorCode::Unauthorized);

    // Timestamp, nonce or credential changed after signing.
    let base = req(&a, Op::Connect, b"");
    let mut r = base.clone();
    r.auth.timestamp += 1;
    assert_eq!(h.connect(&r).unwrap_err(), ErrorCode::Unauthorized);
    let mut r = base.clone();
    r.auth.request_nonce[0] ^= 1;
    assert_eq!(h.connect(&r).unwrap_err(), ErrorCode::Unauthorized);
    let mut r = base.clone();
    r.auth.credential = b.credential.clone();
    assert_eq!(h.connect(&r).unwrap_err(), ErrorCode::Unauthorized);
    assert!(h.connect(&base).is_ok());
}

#[test]
fn operation_mismatch_is_bad_request() {
    let h = harness();
    let (a, _) = pk_pair("room-op");
    assert_eq!(h.connect(&req(&a, Op::Send, b"")).unwrap_err(), ErrorCode::BadRequest);
    assert_eq!(h.connect(&req(&a, Op::Admit, b"")).unwrap_err(), ErrorCode::BadRequest);
    assert_eq!(h.send(&req(&a, Op::Connect, b"")).unwrap_err(), ErrorCode::BadRequest);
    assert_eq!(h.pk.claims(), 0);
}

#[test]
fn connect_with_body_is_bad_request() {
    let h = harness();
    let (a, _) = pk_pair("room-body");
    assert_eq!(h.connect(&req(&a, Op::Connect, b"x")).unwrap_err(), ErrorCode::BadRequest);
}

#[test]
fn oversized_request_auth_is_too_large() {
    let h = harness();
    let (a, _) = pk_pair("room-big");
    let base = req(&a, Op::Connect, b"");
    let fixed = crate::authz::encoded_request_auth_len(&RequestAuth { proof: Vec::new(), ..base.auth.clone() });
    // Pad the proof so the encoding lands exactly on the limit, then one over.
    // `fixed` counts a 1-byte head for the empty proof; a padded proof has a 3-byte head.
    let at_limit = |extra: usize| {
        let mut r = base.clone();
        r.auth.proof = vec![0; crate::MAX_REQUEST_AUTH - (fixed - 1) - 3 + extra];
        r
    };
    let ok = at_limit(0);
    assert_eq!(ok.auth.encode().len(), crate::MAX_REQUEST_AUTH);
    assert_eq!(h.connect(&ok).unwrap_err(), ErrorCode::Unauthorized, "at the limit: reaches verification");
    let over = at_limit(1);
    assert_eq!(over.auth.encode().len(), crate::MAX_REQUEST_AUTH + 1);
    assert_eq!(h.connect(&over).unwrap_err(), ErrorCode::TooLarge);
    // Checked before the scheme is resolved.
    let mut r = over.clone();
    r.scheme = "nope".into();
    assert_eq!(h.connect(&r).unwrap_err(), ErrorCode::TooLarge);
    let mut r = base.clone();
    r.auth.credential = vec![0; 13 * 1024];
    assert_eq!(h.connect(&r).unwrap_err(), ErrorCode::TooLarge);
}

#[test]
fn oversized_admission_is_too_large() {
    let h = harness();
    let (a, _) = pk_pair("room-bigadm");
    let r = req_at(&a, Op::Connect, b"", NOW, Some(Admission { scheme: "pow".into(), credential: vec![0; 8200] }));
    assert_eq!(h.connect(&r).unwrap_err(), ErrorCode::TooLarge);
    // Under the limit, and no policy: the credential is ignored.
    let r = req_at(&a, Op::Connect, b"", NOW, Some(Admission { scheme: "pow".into(), credential: vec![0; 8000] }));
    assert!(h.connect(&r).is_ok());
}

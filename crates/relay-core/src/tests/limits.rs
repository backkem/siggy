//! Limiter gates (spec §16, §17; docs/implementation.md §5, §6): source gates before any
//! authentication, room gates only for authenticated requests.

use super::*;
use siggy_proto::ErrorCode;

#[test]
fn refusal_at_each_gate_is_rate_limited() {
    let (a, b) = pk_pair("room-limits");
    for kind in ALL_GATES {
        let h = harness();
        let _sub = h.connect(&req(&b, Op::Connect, b"")).unwrap();
        h.refuse(kind);
        let connect = h.connect(&req(&a, Op::Connect, b""));
        let send = h.send(&req(&a, Op::Send, &envelope(Role::Initiator, 200)));
        match kind {
            GateKind::SourceConnect | GateKind::RoomConnect => {
                assert_eq!(connect.unwrap_err(), ErrorCode::RateLimited, "{kind:?}");
                assert!(send.is_ok());
            }
            GateKind::SourcePublish | GateKind::RoomPublish => {
                assert!(connect.is_ok());
                assert_eq!(send.unwrap_err(), ErrorCode::RateLimited, "{kind:?}");
                assert!(h.published().is_empty());
            }
        }
    }
}

#[test]
fn source_gate_runs_before_any_scheme_work() {
    let h = harness();
    h.refuse(GateKind::SourceConnect);
    h.refuse(GateKind::SourcePublish);
    let (a, _) = pk_pair("room-src");
    assert_eq!(h.connect(&req(&a, Op::Connect, b"")).unwrap_err(), ErrorCode::RateLimited);
    assert_eq!(h.send(&req(&a, Op::Send, &envelope(Role::Initiator, 200))).unwrap_err(), ErrorCode::RateLimited);
    // Even malformed requests stop at the source gate.
    let mut r = req(&a, Op::Send, &vec![0; 60_000]);
    r.scheme = "nope".into();
    assert_eq!(h.send(&r).unwrap_err(), ErrorCode::RateLimited);
    assert_eq!((h.pk.claims(), h.pk.verifies()), (0, 0));
    assert_eq!(h.gates(), [GateKind::SourceConnect, GateKind::SourcePublish, GateKind::SourcePublish]);
}

/// Connect and Send requests that fail authentication.
fn unauthenticated() -> Vec<LogicalRequest> {
    let (a, _) = pk_pair("room-unauth");
    let mut out = Vec::new();
    for op in [Op::Connect, Op::Send] {
        let body = if op == Op::Send { envelope(Role::Initiator, 200) } else { Vec::new() };
        // Bad signature.
        let mut r = req(&a, op, &body);
        r.auth.proof = ed_key("stranger").sign(&r.proof().encode()).to_bytes().to_vec();
        out.push(r);
        // Forged capability.
        let forger = ed_key("forger");
        let credential = pk_capability(&forger, a.room_pk, a.key.verifying_key().to_bytes(), Role::Initiator, Permissions::ALL, EXPIRY);
        let forged = PkPeer { key: ed_key("room-unauth/initiator"), credential, role: Role::Initiator, room_pk: a.room_pk };
        out.push(req(&forged, op, &body));
        // Clock skew, unknown scheme, missing permission, expired.
        out.push(req_at(&a, op, &body, NOW - 3600, None));
        let mut r = req(&a, op, &body);
        r.scheme = "nope".into();
        out.push(r);
        out.push(req(&pk_peer("room-unauth", "x", Role::Initiator, Permissions::NONE, EXPIRY), op, &body));
        out.push(req(&pk_peer("room-unauth", "y", Role::Initiator, Permissions::ALL, NOW - 1), op, &body));
        // Garbage credential.
        let mut r = req(&a, op, &body);
        r.auth.credential = b"garbage".to_vec();
        resign(&a, &mut r);
        out.push(r);
    }
    out
}

#[test]
fn room_gates_never_see_unauthenticated_requests() {
    let h = harness();
    for r in unauthenticated() {
        let result = match r.op {
            Op::Connect => h.connect(&r).map(|_| ()),
            _ => h.send(&r).map(|_| ()),
        };
        assert!(result.is_err());
    }
    let gates = h.gates();
    assert!(!gates.is_empty());
    assert!(gates.iter().all(|g| matches!(g, GateKind::SourceConnect | GateKind::SourcePublish)), "{gates:?}");
    assert!(h.published().is_empty());
}

#[test]
fn room_gates_never_see_unadmitted_requests() {
    use crate::tests::admission::pow_policy;
    let h = harness_with(Config::default(), pow_policy(8, 4), KEY);
    let (a, _) = pk_pair("room-unadmitted");
    assert_eq!(h.connect(&req(&a, Op::Connect, b"")).unwrap_err(), ErrorCode::AdmissionRequired);
    assert_eq!(h.send(&req(&a, Op::Send, &envelope(Role::Initiator, 200))).unwrap_err(), ErrorCode::AdmissionRequired);
    assert_eq!(h.gates(), [GateKind::SourceConnect, GateKind::SourcePublish]);
}

#[test]
fn room_gate_receives_the_authenticated_room_and_source() {
    let h = harness();
    let (a, _) = pk_pair("room-gate");
    let _sub = h.connect(&req(&a, Op::Connect, b"")).unwrap();
    h.send(&req(&a, Op::Send, &envelope(Role::Initiator, 200))).unwrap();
    let log = h.limiter.log.lock().unwrap().clone();
    let kinds: Vec<GateKind> = log.iter().map(|(k, ..)| *k).collect();
    assert_eq!(kinds, [GateKind::SourceConnect, GateKind::RoomConnect, GateKind::SourcePublish, GateKind::RoomPublish]);
    for (kind, source, room, bytes, role) in log {
        assert_eq!(source, src());
        match kind {
            GateKind::RoomConnect | GateKind::RoomPublish => assert_eq!(room, Some(a.room())),
            _ => assert_eq!(room, None),
        }
        // The connect gate carries the authorized role, for slots per role.
        assert_eq!(role, (kind == GateKind::RoomConnect).then_some(Role::Initiator), "{kind:?}");
        // The publish gate carries the envelope size, for byte-rate limits.
        let want = if kind == GateKind::RoomPublish { envelope(Role::Initiator, 200).len() } else { 0 };
        assert_eq!(bytes, want, "{kind:?}");
    }
}

#[test]
fn permits_are_scoped() {
    let h = harness();
    let (a, b) = pk_pair("room-permits");
    let sub_a = h.connect(&req(&a, Op::Connect, b"")).unwrap();
    // The source permit is released; the room permit lives in the subscription.
    assert_eq!(h.live_permits(), 1);
    let sub_b = h.connect(&req(&b, Op::Connect, b"")).unwrap();
    assert_eq!(h.live_permits(), 2);
    h.send(&req(&a, Op::Send, &envelope(Role::Initiator, 200))).unwrap();
    assert_eq!(h.live_permits(), 2, "send permits are released on return");
    let _ = h.send(&req(&a, Op::Send, &envelope(Role::Initiator, 143)));
    assert_eq!(h.live_permits(), 2, "and on failure");
    drop(sub_a);
    assert_eq!(h.live_permits(), 1);
    drop(sub_b);
    assert_eq!(h.live_permits(), 0);
}

#[test]
fn room_gate_runs_before_envelope_checks() {
    let h = harness();
    h.refuse(GateKind::RoomPublish);
    let (a, _) = pk_pair("room-before-env");
    assert_eq!(h.send(&req(&a, Op::Send, &envelope(Role::Initiator, 143))).unwrap_err(), ErrorCode::RateLimited);
    assert_eq!(h.send(&req(&a, Op::Send, &envelope_with(Role::Initiator, vec![0; 200]))).unwrap_err(), ErrorCode::RateLimited);
}

#[test]
fn no_limits_admits_everything() {
    let rooms: Vec<Box<dyn RoomScheme>> = vec![Box::new(PkScheme)];
    let clock = TestClock(Arc::new(AtomicU64::new(NOW)));
    let publisher = RecPublisher::default();
    let relay =
        Relay::new(Config::default(), rooms, Policy::default(), StaticChannelKey::new(KEY), clock, publisher.clone(), crate::NoLimits);
    let (a, b) = pk_pair("room-nolimits");
    let sub: crate::Subscription<()> = relay.connect(&req(&b, Op::Connect, b""), &src()).unwrap();
    relay.send(&req(&a, Op::Send, &envelope(Role::Initiator, 200)), &src()).unwrap();
    assert_eq!(publisher.log.lock().unwrap()[0].channel, sub.channel);
}

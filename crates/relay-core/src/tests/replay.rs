//! Repeated requests (spec §9): the replay cache records a request only
//! once it passed every other check, just before its effect, as one atomic
//! insert-if-absent; a repeat is `unauthorized`.

use super::*;
use crate::{NoLimits, NoReplayCache};
use siggy_proto::ErrorCode;

#[test]
fn a_repeated_connect_is_refused() {
    let h = harness();
    let (a, _) = pk_pair("room-replay-connect");
    let r = req(&a, Op::Connect, b"");
    let _sub = h.connect(&r).unwrap();
    assert!(h.replay.contains(&r));
    assert_eq!(h.connect(&r).unwrap_err(), ErrorCode::Unauthorized);
    // A fresh nonce is a new request.
    assert!(h.connect(&req(&a, Op::Connect, b"")).is_ok());
}

#[test]
fn a_repeated_send_is_refused_and_not_published() {
    let h = harness();
    let (a, _) = pk_pair("room-replay-send");
    let r = req(&a, Op::Send, &envelope(Role::Initiator, 200));
    h.send(&r).unwrap();
    assert_eq!(h.send(&r).unwrap_err(), ErrorCode::Unauthorized);
    assert_eq!(h.published().len(), 1);
    // The same for the second scheme, and for sends on a verified connection.
    let (w, _) = x_pair("passkey-replay/label", Permissions::ALL, EXPIRY);
    let sub = h.connect(&req(&w, Op::Connect, b"")).unwrap();
    let r = req(&w, Op::Send, &envelope(Role::Initiator, 200));
    let on_session = |r: &LogicalRequest| {
        let admission = h.relay.admit_send(&src()).unwrap();
        h.relay.send_admitted(admission, r, Some(&sub.credential))
    };
    on_session(&r).unwrap();
    assert_eq!(on_session(&r).unwrap_err(), ErrorCode::Unauthorized);
    assert_eq!(h.send(&r).unwrap_err(), ErrorCode::Unauthorized, "the cache spans connections");
    assert_eq!(h.published().len(), 2);
}

#[test]
fn the_key_is_credential_hash_and_nonce_for_w_plus_f() {
    let h = harness();
    let (a, b) = pk_pair("room-replay-key");
    let r = req(&a, Op::Connect, b"");
    let _sub = h.connect(&r).unwrap();
    let calls = h.replay.calls.lock().unwrap().clone();
    assert_eq!(calls, [(replay_key(&r), ReplayCall::Insert { until: NOW + 40, now: NOW, ok: true })]);
    assert_eq!(replay_key(&r).credential_hash(), &sha256(a.credential()));
    // Same nonce, another credential: another key.
    let mut other = req(&b, Op::Connect, b"");
    other.auth.request_nonce = r.auth.request_nonce;
    resign(&b, &mut other);
    assert!(h.connect(&other).is_ok());
    // The horizon follows the configuration.
    let h = harness_with(Config { timestamp_window: 60, future_skew: 5, ..Config::default() }, Policy::default(), KEY);
    let _sub = h.connect(&req(&a, Op::Connect, b"")).unwrap();
    assert_eq!(h.replay.calls(), [ReplayCall::Insert { until: NOW + 65, now: NOW, ok: true }]);
}

#[test]
fn an_entry_outlives_the_window() {
    // A request is acceptable until now = timestamp + W; its entry lives
    // until at least the time of acceptance + W + F.
    let h = harness();
    let (a, _) = pk_pair("room-replay-horizon");
    let r = req_at(&a, Op::Connect, b"", NOW + 10, None);
    let _sub = h.connect(&r).unwrap();
    for t in [NOW + 1, NOW + 20, NOW + 40] {
        h.clock.set(t);
        assert_eq!(h.connect(&r).unwrap_err(), ErrorCode::Unauthorized, "at {t}");
    }
    h.clock.set(NOW + 41);
    assert_eq!(h.connect(&r).unwrap_err(), ErrorCode::ClockSkew, "the window refuses it by now");
}

#[test]
fn refused_requests_are_not_recorded() {
    let h = harness_with(Config::default(), super::admission::pow_policy(8, 4), KEY);
    let (a, _) = pk_pair("room-replay-refused");
    let env = envelope(Role::Initiator, 200);
    let refused = [
        // Clock skew, a bad proof, missing admission.
        req_at(&a, Op::Connect, b"", NOW + 11, None),
        {
            let mut r = with_pow(req(&a, Op::Connect, b""), 8);
            r.auth.proof = vec![0; 64];
            r
        },
        req(&a, Op::Connect, b""),
        req(&a, Op::Send, &env),
        // Envelope checks and the guard.
        with_pow(req(&a, Op::Send, &envelope(Role::Initiator, 143)), 4),
        with_pow(req(&a, Op::Send, &envelope(Role::Responder, 200)), 4),
        with_pow(req(&a, Op::Send, &envelope_with(Role::Initiator, vec![0; 200])), 4),
    ];
    for r in &refused {
        let result = match r.op {
            Op::Connect => h.connect(r).map(|_| ()),
            _ => h.send(r).map(|_| ()),
        };
        assert!(result.is_err());
    }
    assert_eq!(h.replay.len(), 0);
    assert!(h.replay.calls().is_empty(), "no refused request reached the cache");
    // Refused at the room gates: not recorded either.
    h.refuse(GateKind::RoomConnect);
    h.refuse(GateKind::RoomPublish);
    let c = with_pow(req(&a, Op::Connect, b""), 8);
    let s = with_pow(req(&a, Op::Send, &env), 4);
    assert_eq!(h.connect(&c).unwrap_err(), ErrorCode::RateLimited);
    assert_eq!(h.send(&s).unwrap_err(), ErrorCode::RateLimited);
    assert!(h.replay.calls().is_empty());
    // Once the limits lift, the same requests pass unchanged.
    h.limiter.refuse.lock().unwrap().clear();
    let _sub = h.connect(&c).unwrap();
    h.send(&s).unwrap();
    assert_eq!(h.replay.len(), 2);
}

#[test]
fn a_retry_after_admission_required_is_not_a_repeat() {
    // The client is told `admission_required`, attaches a solution, and
    // retries with the same timestamp, nonce and proof (spec §9).
    let h = harness_with(Config::default(), super::admission::pow_policy(8, 4), KEY);
    let (a, _) = pk_pair("room-replay-402");
    let first = req(&a, Op::Connect, b"");
    assert_eq!(h.connect(&first).unwrap_err(), ErrorCode::AdmissionRequired);
    let retry = with_pow(first.clone(), 8);
    assert_eq!(retry.auth.request_nonce, first.auth.request_nonce);
    assert_eq!(retry.auth.proof, first.auth.proof);
    let _sub = h.connect(&retry).unwrap();
    // A wrong solution is admission_rejected, and not recorded either.
    let send = req(&a, Op::Send, &envelope(Role::Initiator, 200));
    let proof = send.proof().encode();
    let miss = (0u64..).map(u64::to_be_bytes).find(|c| !siggy_admission_pow::verify(&proof, c, 4)).unwrap();
    let mut wrong = send.clone();
    wrong.auth.admission = Some(siggy_proto::Admission { scheme: "pow".into(), credential: miss.to_vec() });
    assert_eq!(h.send(&wrong).unwrap_err(), ErrorCode::AdmissionRejected);
    h.send(&with_pow(send, 4)).unwrap();
    // Once accepted, the retry itself cannot be repeated.
    assert_eq!(h.connect(&retry).unwrap_err(), ErrorCode::Unauthorized);
}

#[test]
fn the_repeat_check_runs_last() {
    let h = harness();
    let (a, _) = pk_pair("room-replay-last");
    let r = req(&a, Op::Send, &envelope(Role::Initiator, 200));
    h.send(&r).unwrap();
    // A repeat that also fails an earlier check reports that check.
    h.refuse(GateKind::RoomPublish);
    assert_eq!(h.send(&r).unwrap_err(), ErrorCode::RateLimited);
    h.limiter.refuse.lock().unwrap().clear();
    h.clock.set(NOW + 31);
    assert_eq!(h.send(&r).unwrap_err(), ErrorCode::ClockSkew);
    h.clock.set(NOW);
    assert_eq!(h.send(&r).unwrap_err(), ErrorCode::Unauthorized);
    // The repeat check comes after verification: a forged request never
    // reaches the cache, so it cannot poison a victim's nonce.
    let mut forged = req(&a, Op::Connect, b"");
    forged.auth.proof = ed_key("mallory").sign(&forged.proof().encode()).to_bytes().to_vec();
    assert_eq!(h.connect(&forged).unwrap_err(), ErrorCode::Unauthorized);
    assert!(!h.replay.contains(&forged));
    resign(&a, &mut forged);
    assert!(h.connect(&forged).is_ok(), "the real peer's request with that nonce still passes");
}

#[test]
fn concurrent_identical_requests_succeed_once() {
    let h = harness();
    let (a, b) = pk_pair("room-replay-race");
    let connect = req(&b, Op::Connect, b"");
    let send = req(&a, Op::Send, &envelope(Role::Initiator, 200));
    let (subs, sends) = std::thread::scope(|s| {
        let connects: Vec<_> = (0..16).map(|_| s.spawn(|| h.connect(&connect).is_ok())).collect();
        let sends: Vec<_> = (0..16).map(|_| s.spawn(|| h.send(&send).is_ok())).collect();
        let c = connects.into_iter().map(|t| t.join().unwrap_or(false)).filter(|ok| *ok).count();
        let n = sends.into_iter().map(|t| t.join().unwrap_or(false)).filter(|ok| *ok).count();
        (c, n)
    });
    assert_eq!((subs, sends), (1, 1));
    assert_eq!(h.published().len(), 1);
}

#[test]
fn a_failed_publish_is_forgotten() {
    let h = harness();
    let (a, _) = pk_pair("room-replay-publish");
    let r = req(&a, Op::Send, &envelope(Role::Initiator, 200));
    h.publisher.fail.store(true, Ordering::SeqCst);
    assert_eq!(h.send(&r).unwrap_err(), ErrorCode::Internal);
    assert!(!h.replay.contains(&r));
    assert_eq!(h.replay.calls(), [ReplayCall::Insert { until: NOW + 40, now: NOW, ok: true }, ReplayCall::Remove]);
    // The client's retry of the same request goes through.
    h.publisher.fail.store(false, Ordering::SeqCst);
    h.send(&r).unwrap();
    assert_eq!(h.send(&r).unwrap_err(), ErrorCode::Unauthorized);
}

#[test]
fn a_full_cache_refuses_new_requests() {
    let h = harness();
    let (a, _) = pk_pair("room-replay-full");
    h.replay.full.store(true, Ordering::SeqCst);
    assert_eq!(h.connect(&req(&a, Op::Connect, b"")).unwrap_err(), ErrorCode::RateLimited);
    assert_eq!(h.send(&req(&a, Op::Send, &envelope(Role::Initiator, 200))).unwrap_err(), ErrorCode::RateLimited);
    assert!(h.published().is_empty());
    assert_eq!(h.live_permits(), 0, "the room permit is dropped with the refusal");
}

#[test]
fn without_a_cache_repeats_pass() {
    // Hosts without counters (spec §9): an identical request can be
    // replayed within the window.
    let rooms: Vec<Box<dyn RoomScheme>> = vec![Box::new(PkScheme)];
    let clock = TestClock(Arc::new(AtomicU64::new(NOW)));
    let publisher = RecPublisher::default();
    let relay: Relay<_, _, _, _, NoReplayCache> =
        Relay::try_new(Config::default(), rooms, Policy::default(), StaticChannelKey::new(KEY), clock, publisher.clone(), NoLimits)
            .unwrap();
    let (a, _) = pk_pair("room-replay-none");
    let r = req(&a, Op::Send, &envelope(Role::Initiator, 200));
    relay.send(&r, &src()).unwrap();
    relay.send(&r, &src()).unwrap();
    assert_eq!(publisher.log.lock().unwrap().len(), 2);
    assert_eq!(std::format!("{:?}", replay_key(&r)), "ReplayKey(<redacted>)");
}

#[test]
fn room_slots_are_asked_per_role() {
    let h = harness();
    let (a, b) = pk_pair("room-slots");
    let _sa = h.connect(&req(&a, Op::Connect, b"")).unwrap();
    let _sb = h.connect(&req(&b, Op::Connect, b"")).unwrap();
    let roles: Vec<Option<Role>> =
        h.limiter.log.lock().unwrap().iter().filter(|(k, ..)| *k == GateKind::RoomConnect).map(|(.., role)| *role).collect();
    assert_eq!(roles, [Some(Role::Initiator), Some(Role::Responder)]);
}

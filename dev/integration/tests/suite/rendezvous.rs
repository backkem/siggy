//! Positive paths: full rendezvous through the real relay (spec §13, §14).

use std::sync::Arc;
use std::time::Duration;

use siggy_client::{
    Client, ClientError, Event, FailReason, FakePeerPair, NoAdmission, PowProvider, Presence, RelayTransport, SessionConfig,
};
use siggy_e2e::{BINDING_WEBTRANSPORT, BINDING_WSPOST, RelayHint};
use siggy_proto::{ErrorCode, Permissions, RelayEvent, Role};

use crate::common::*;

async fn over(bi: B, br: B) {
    let server = start(|_| {}).await;
    let room = pk_room();
    let (mut a, mut b) = meet_over(&server, &room, bi, br).await;
    assert!(a.session().is_done() && b.session().is_done());
    // Spec §14: both relay connections close after handover, while the data
    // channel keeps working.
    assert_idle(&server).await;
    talk(&mut a, &mut b).await;
    assert!(a.peer().is_open() && b.peer().is_open());
    server.shutdown().await;
}

#[tokio::test]
async fn rendezvous_ws_ws() {
    over(B::Ws, B::Ws).await;
}

#[tokio::test]
async fn rendezvous_wt_wt() {
    over(B::Wt, B::Wt).await;
}

#[tokio::test]
async fn rendezvous_ws_wt() {
    over(B::Ws, B::Wt).await;
}

#[tokio::test]
async fn rendezvous_wt_ws() {
    over(B::Wt, B::Ws).await;
}

#[tokio::test]
async fn passkey_room_across_bindings() {
    let server = start(|_| {}).await;
    for (bi, br) in [(B::Ws, B::Wt), (B::Wt, B::Ws)] {
        let room = passkey_room();
        assert_eq!(room.room.scheme, "pk");
        let (mut a, mut b) = meet_over(&server, &room, bi, br).await;
        talk(&mut a, &mut b).await;
    }
    assert_idle(&server).await;
}

#[tokio::test]
async fn pow_admission_from_info() {
    let server = start(|c| c.pow_bits = 10).await;
    let room = pk_room();
    let ti = Recorder::new(transport(&server, B::Ws));
    let tr = Recorder::new(transport(&server, B::Wt));
    let ci = client(room.bundle(Role::Initiator), ti.clone(), cont(), PowProvider::from_offers());
    let cr = client(room.bundle(Role::Responder), tr.clone(), cont(), PowProvider::from_offers());
    let (pa, pb) = FakePeerPair::new();
    let (mut a, mut b) = meet(ci, cr, Duration::from_millis(300), pa, pb).await;
    talk(&mut a, &mut b).await;
    // Pow-admitted connections get the offer's short age (spec §15): the
    // Subscribed expiry the clients saw is at most 30 s away.
    for t in [&ti, &tr] {
        let seen = t.seen.lock().unwrap();
        let expiry = seen.iter().find_map(|v| {
            let s = String::from_utf8_lossy(v);
            s.strip_prefix("Subscribed { expires_at: ").and_then(|r| r.trim_end_matches(" }").parse::<u64>().ok())
        });
        assert!(expiry.unwrap() <= now() + 30);
    }
}

#[tokio::test]
async fn pow_admission_without_info_uses_configured_difficulty() {
    let server = start(|c| {
        c.pow_bits = 10;
        c.info = false;
    })
    .await;
    let room = pk_room();
    let p = PowProvider::with_fallback(Some(10), None);
    let ci = client(room.bundle(Role::Initiator), transport(&server, B::Wt), cont(), p);
    let cr = client(room.bundle(Role::Responder), transport(&server, B::Ws), cont(), p);
    let (pa, pb) = FakePeerPair::new();
    let (mut a, mut b) = meet(ci, cr, Duration::from_millis(300), pa, pb).await;
    talk(&mut a, &mut b).await;
}

#[tokio::test]
async fn subprotocol_auth_form() {
    let server = start(|_| {}).await;
    let room = pk_room();
    let opts = siggy_client::transport::ws::WsOptions { auth_in_subprotocol: true, ..ws_options(&server) };
    let ci = client(room.bundle(Role::Initiator), ws_transport(&server, opts.clone()), cont(), NoAdmission);
    let cr = client(room.bundle(Role::Responder), ws_transport(&server, opts), cont(), NoAdmission);
    let (pa, pb) = FakePeerPair::new();
    let (mut a, mut b) = meet(ci, cr, Duration::from_millis(300), pa, pb).await;
    talk(&mut a, &mut b).await;
    assert_idle(&server).await;
}

/// Connections last 30 s; negotiation stalls for 40 s, so both peers roll
/// over (spec §13.4) on their bindings and still meet.
#[tokio::test]
async fn rollover_during_a_long_negotiation() {
    let server = start(|c| c.relay.max_connection_age = 30).await;
    let room = pk_room();
    let ti = Recorder::new(transport(&server, B::Ws));
    let tr = Recorder::new(transport(&server, B::Wt));
    let ci = client(room.bundle(Role::Initiator), ti.clone(), cont(), NoAdmission);
    let cr = client(room.bundle(Role::Responder), tr.clone(), cont(), NoAdmission);
    let (pa, pb) = FakePeerPair::new();
    pa.set_reachable(false);
    let net = pa.clone();
    tokio::spawn(async move {
        tokio::time::sleep(Duration::from_secs(38)).await;
        net.set_reachable(true);
    });
    let started = std::time::Instant::now();
    let (mut a, mut b) = meet(ci, cr, Duration::from_millis(300), pa, pb).await;
    assert!(started.elapsed() >= Duration::from_secs(38));
    talk(&mut a, &mut b).await;
    assert!(ti.connects() >= 2, "initiator connects: {}", ti.connects());
    assert!(tr.connects() >= 2, "responder connects: {}", tr.connects());
    assert_idle(&server).await;
}

/// A capability that expires soon bounds the connection (spec §15) and ends
/// the wait (spec §6.3).
#[tokio::test]
async fn short_capability_expiry() {
    let server = start(|_| {}).await;
    let expiry = now() + 5;
    let room = pk_room_with(expiry, Vec::new());
    // The relay closes the connection at the capability's expiry, on both
    // bindings at once.
    let watch = |b: B| {
        let t = transport(&server, b);
        let peer = room.peer(Role::Responder, Permissions::ALL, expiry);
        async move {
            let mut l = listen(&t, &peer).await;
            assert_eq!(l.expires_at, expiry, "{b:?}");
            let ev = l.next_event(Duration::from_secs(10)).await;
            assert_eq!(ev, Some(RelayEvent::Closing(ErrorCode::SessionExpired)), "{b:?}");
        }
    };
    tokio::join!(watch(B::Ws), watch(B::Wt));
    // The SDK stops waiting once the authorization expires.
    let expiry = now() + 4;
    let room = pk_room_with(expiry, Vec::new());
    let (pa, _pb) = FakePeerPair::new();
    let c = client(room.bundle(Role::Initiator), transport(&server, B::Wt), cont(), NoAdmission);
    let err = tokio::time::timeout(Duration::from_secs(15), c.run(pa)).await.unwrap().unwrap_err();
    assert!(now() >= expiry);
    assert_eq!(err, ClientError::Failed(FailReason::AuthorizationExpired));
    assert_idle(&server).await;
}

/// The presence schedule in real time (specs/presence-schedule.md): the
/// relay reads the system clock and request timestamps must be current, so
/// the schedule cannot be fast-forwarded here. Level-0 windows touch, so a
/// peer arriving 10 s later meets the waiting one on its first connection.
/// Late arrivals over minutes and hours are covered by the sans-IO scenarios
/// in siggy-client (a real relay-core relay on a simulated clock).
#[tokio::test]
async fn presence_schedule_with_a_later_peer() {
    let server = start(|_| {}).await;
    let room = pk_room();
    let sched = SessionConfig { presence: Presence::Schedule { max_level: 5 }, ..SessionConfig::default() };
    let ti = Recorder::new(transport(&server, B::Ws));
    let tr = Recorder::new(transport(&server, B::Wt));
    let ci = client(room.bundle(Role::Initiator), ti.clone(), sched, NoAdmission);
    let cr = client(room.bundle(Role::Responder), tr.clone(), sched, NoAdmission);
    let (pa, pb) = FakePeerPair::new();
    let (mut a, mut b) = meet(ci, cr, Duration::from_secs(10), pa, pb).await;
    talk(&mut a, &mut b).await;
    assert_eq!(ti.connects(), 1);
    assert_eq!(tr.connects(), 1);
}

#[tokio::test]
async fn info_over_both_bindings() {
    let server = start(|c| c.pow_bits = 18).await;
    for b in BINDINGS {
        let info = transport(&server, b).info().await.unwrap();
        assert_eq!(info, server.info(), "{b:?}");
        assert_eq!(info.room_schemes, vec!["pk".to_owned()]);
        assert_eq!(info.admission.connect.len(), 1);
        assert_eq!(info.admission.connect[0].scheme, "pow");
        assert_eq!(siggy_admission_pow::decode_params(&info.admission.connect[0].params).unwrap(), 18);
        assert!(info.admission.grants.is_empty());
    }
    let off = start(|c| c.info = false).await;
    for b in BINDINGS {
        let e = transport(&off, b).info().await.unwrap_err();
        assert_eq!(e.code(), Some(ErrorCode::NotFound), "{b:?}");
    }
}

/// Spec §13: a client uses the first relay hint whose binding it supports.
#[tokio::test]
async fn bundle_relay_hints_pick_the_transport() {
    let server = start(|_| {}).await;
    let ws = RelayHint { binding: BINDING_WSPOST, base_url: server.ws_url().unwrap(), ticket: None };
    let wt = RelayHint { binding: BINDING_WEBTRANSPORT, base_url: server.wt_url().unwrap(), ticket: None };
    let unknown = RelayHint { binding: 7, base_url: "https://unknown.example".into(), ticket: None };
    let room = pk_room_with(now() + 3600, vec![unknown, wt, ws]);
    let build = |role| {
        Client::builder()
            .bundle(room.bundle(role))
            .ws_options(ws_options(&server))
            .wt_options(wt_options(&server))
            .presence(Presence::Continuous)
            .build()
            .unwrap()
    };
    let (ci, cr) = (build(Role::Initiator), build(Role::Responder));
    assert!(format!("{ci:?}").contains("WtTransport"));
    let (pa, pb) = FakePeerPair::new();
    let (mut a, mut b) = meet(ci, cr, Duration::from_millis(300), pa, pb).await;
    talk(&mut a, &mut b).await;
}

/// Spec §10.6, §14: after handover both peers run the short authentication
/// string on the data channel and show the same code, on every binding pair.
#[tokio::test]
async fn sas_completes_after_handover() {
    let server = start(|_| {}).await;
    let mut codes = Vec::new();
    for (bi, br) in [(B::Ws, B::Ws), (B::Wt, B::Wt), (B::Ws, B::Wt), (B::Wt, B::Ws)] {
        let room = pk_room();
        let (mut a, mut b) = meet_over(&server, &room, bi, br).await;
        // The relay is closed: the exchange runs on the data channel only.
        assert_idle(&server).await;
        let (sa, sb) = tokio::time::timeout(T, async { tokio::join!(a.wait_sas(), b.wait_sas()) }).await.expect("in time");
        let (ca, cb) = (sa.unwrap().unwrap(), sb.unwrap().unwrap());
        assert_eq!(ca, cb, "{bi:?}/{br:?}: both peers show the same code");
        assert!(a.take_events().contains(&Event::Sas(ca)));
        assert!(b.take_events().contains(&Event::Sas(cb)));
        codes.push(ca);
        talk(&mut a, &mut b).await;
    }
    // Every session has its own code.
    codes.sort_by_key(|c| c.bytes());
    codes.dedup();
    assert_eq!(codes.len(), 4);
}

/// Spec §13 hint fallback: a network that blocks one binding (here the
/// deployment has no TCP listener) makes the client try the next hint of the
/// same deployment, one with the same `base_url`.
#[tokio::test]
async fn hint_fallback_within_one_deployment() {
    let server = start(|c| c.ws_listen = None).await;
    let base = server.wt_url().unwrap();
    // The same base URL for both bindings: WebSocket first, which fails.
    let ws = RelayHint { binding: BINDING_WSPOST, base_url: base.clone(), ticket: None };
    let wt = RelayHint { binding: BINDING_WEBTRANSPORT, base_url: base.clone(), ticket: None };
    // A later deployment is never tried.
    let other = RelayHint { binding: BINDING_WSPOST, base_url: "https://127.0.0.1:9".into(), ticket: None };
    let room = pk_room_with(now() + 3600, vec![ws, other, wt]);
    let build = |role| {
        Client::builder()
            .bundle(room.bundle(role))
            .ws_options(ws_options(&server))
            .wt_options(wt_options(&server))
            .presence(Presence::Continuous)
            .build()
            .unwrap()
    };
    let (ci, cr) = (build(Role::Initiator), build(Role::Responder));
    let (pa, pb) = FakePeerPair::new();
    let (mut a, mut b) = meet(ci, cr, Duration::from_millis(300), pa, pb).await;
    assert_eq!(a.hint(), 1, "the WebTransport hint, second of its deployment");
    assert_eq!(b.hint(), 1);
    talk(&mut a, &mut b).await;
}

/// Spec §13: an error code is not a connection failure. Every hint of the
/// deployment would answer the same, so the client does not try the next.
#[tokio::test]
async fn no_hint_fallback_after_an_error_code() {
    let server = start(|c| c.pow_bits = 10).await;
    let room = pk_room();
    let wt = Recorder::new(transport(&server, B::Wt));
    let ws = Recorder::new(transport(&server, B::Ws));
    let c = Client::builder()
        .bundle(room.bundle(Role::Initiator))
        .transports(vec![wt.clone(), ws.clone()])
        .session_config(cont())
        .build()
        .unwrap();
    let (pa, _pb) = FakePeerPair::new();
    let err = tokio::time::timeout(Duration::from_secs(15), c.run(pa)).await.unwrap().unwrap_err();
    assert_eq!(err, ClientError::Failed(FailReason::Relay(ErrorCode::AdmissionRequired)));
    assert_eq!(wt.connects(), 2, "retried once on the same hint");
    assert_eq!(ws.connects(), 0);
}

/// Spec §4.1: `base_url` must be `https:`; plain `http:` only for loopback
/// during development.
#[tokio::test]
async fn plain_http_hints_are_refused() {
    let hint = |url: &str| RelayHint { binding: BINDING_WSPOST, base_url: url.into(), ticket: None };
    let room = pk_room_with(now() + 3600, vec![hint("http://relay.example"), hint("ws://relay.example")]);
    assert_eq!(Client::builder().bundle(room.bundle(Role::Initiator)).build().unwrap_err(), ClientError::NoRelay);
    // Loopback over plain HTTP needs an explicit opt-in.
    let room = pk_room_with(now() + 3600, vec![hint("http://127.0.0.1:1")]);
    assert_eq!(Client::builder().bundle(room.bundle(Role::Initiator)).build().unwrap_err(), ClientError::NoRelay);
    let opts = siggy_client::transport::ws::WsOptions { allow_plain: true, ..Default::default() };
    assert!(Client::builder().bundle(room.bundle(Role::Initiator)).ws_options(opts.clone()).build().is_ok());
    let room = pk_room_with(now() + 3600, vec![hint("http://relay.example")]);
    assert_eq!(Client::builder().bundle(room.bundle(Role::Initiator)).ws_options(opts).build().unwrap_err(), ClientError::NoRelay);
}

/// Relay shutdown closes connections with `unavailable` (spec §12.2).
#[tokio::test]
async fn shutdown_closes_with_unavailable() {
    let server = start(|_| {}).await;
    let room = pk_room();
    let mut listeners = Vec::new();
    for b in BINDINGS {
        let t: Arc<dyn RelayTransport> = transport(&server, b);
        listeners.push((b, listen(&t, &room.peer(Role::Responder, Permissions::ALL, now() + 3600)).await));
    }
    let stop = tokio::spawn(server.shutdown());
    for (b, l) in &mut listeners {
        assert_eq!(l.next_event(Duration::from_secs(10)).await, Some(RelayEvent::Closing(ErrorCode::Unavailable)), "{b:?}");
    }
    stop.await.unwrap();
}

/// Spec §11.5: a relay with a lower ciphertext limit. The clients read it
/// from `Info.max_ciphertext` and fragment their candidate batches (here
/// about 10 kB each) against it, over both bindings.
#[tokio::test]
async fn a_lower_ciphertext_limit_is_read_from_info_and_respected() {
    let server = start(|c| c.relay.max_ciphertext = 2_000).await;
    for (bi, br) in [(B::Ws, B::Ws), (B::Wt, B::Wt), (B::Ws, B::Wt)] {
        let room = pk_room();
        let ci = client(room.bundle(Role::Initiator), transport(&server, bi), cont(), NoAdmission);
        let cr = client(room.bundle(Role::Responder), transport(&server, br), cont(), NoAdmission);
        let (pa, pb) = FakePeerPair::with_options(150, true);
        let (mut a, mut b) = meet(ci, cr, Duration::from_millis(300), pa, pb).await;
        assert_eq!(a.session().max_ciphertext(), 2_000, "{bi:?}");
        assert_eq!(b.session().max_ciphertext(), 2_000, "{br:?}");
        talk(&mut a, &mut b).await;
    }
    assert_idle(&server).await;
    server.shutdown().await;
}

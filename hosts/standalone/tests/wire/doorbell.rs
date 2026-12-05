//! The doorbell over HTTPS + WebSocket (specs/doorbell-relay.md §7): Listen
//! and Ring against the in-process relay, with the browser's keepalive.
//!
//! The `pub async fn` cases take any [`Target`] with the doorbell's default
//! options, solving the `pow` the target asks ([`Target::pow_bits`]);
//! `remote.rs` runs them against another host.

use futures::{SinkExt, StreamExt};
use siggy_binding::wspost::{self, ControlFrame, ListenFrame};
use siggy_host_standalone::{DoorbellOptions, ServerConfig};
use siggy_proto::{DoorbellInfo, Op, Ring, Role};
use tokio_tungstenite::tungstenite::Message;

use crate::common::*;

/// A relay with the doorbell on, tweaked by `f`.
async fn bell(f: impl FnOnce(&mut ServerConfig)) -> siggy_host_standalone::RunningServer {
    start(|c| {
        c.doorbell = Some(DoorbellOptions::default());
        f(c);
    })
    .await
}

/// A ring by `peer` at `t`; the tag is arbitrary (the relay cannot check it).
pub fn ring_at(peer: &Peer, t: u64) -> Vec<u8> {
    Ring { sender_role: peer.role, created_at: t, tag: [7; 16] }.encode()
}

pub async fn post_ring(server: &impl Target, peer: &Peer, body: &[u8], t: u64) -> reqwest::Response {
    http(server)
        .post(format!("{}/v1/r/pk/ring", ws_base(server)))
        .header(wspost::AUTH_HEADER, wspost::encode_auth(&peer.auth_at_for(server, Op::Ring, body, t)))
        .header("content-type", wspost::CONTENT_TYPE_CBOR)
        .body(body.to_vec())
        .send()
        .await
        .expect("request")
}

pub async fn listen(server: &impl Target, peer: &Peer, carrier: Carrier) -> (Ws, u64) {
    let req = ws_request(server, "/v1/r/pk/listen", &peer.auth_for(server, Op::Listen, b""), carrier);
    let (mut ws, _) = ws_open(server, req).await.expect("listen");
    let expires_at = match tokio::time::timeout(T, ws.next()).await.expect("subscribed in time") {
        Some(Ok(Message::Text(t))) => match ListenFrame::from_json(t.as_str()).expect("listen frame") {
            ListenFrame::Subscribed { expires_at } => expires_at,
            other => panic!("unexpected {other:?}"),
        },
        other => panic!("expected subscribed, got {other:?}"),
    };
    (ws, expires_at)
}

pub async fn case_a_listener_hears_a_ring_byte_for_byte(server: &impl Target) {
    let (i, r) = room_until(now() + 86_400);
    for carrier in [Carrier::Header, Carrier::Subprotocol] {
        let (mut ws, expires_at) = listen(&server, &r, carrier).await;
        // Four hours by default, at most the credential (specs/doorbell-relay.md §5.2).
        assert!(expires_at >= now() + 14_400 - 5 && expires_at <= now() + 14_400 + 5, "{expires_at}");
        let t = now();
        let ring = ring_at(&i, t);
        let resp = post_ring(&server, &i, &ring, t).await;
        assert_eq!(resp.status(), 202);
        assert!(resp.bytes().await.unwrap().is_empty());
        assert_eq!(ws_next_binary(&mut ws, T).await, Some(ring), "{carrier:?}");
        ws.close(None).await.ok();
        // One ring per second at most per sender: wait for the next second.
        tokio::time::sleep(std::time::Duration::from_millis(1100)).await;
    }
}

#[tokio::test]
async fn a_listener_hears_a_ring_byte_for_byte() {
    let server = bell(|_| {}).await;
    case_a_listener_hears_a_ring_byte_for_byte(&server).await;
    assert_eq!(server.stats().subscriptions, 0, "no Connect was ever held");
}

pub async fn case_the_browser_keepalive_is_answered_on_listen_only(server: &impl Target) {
    let (i, r) = room();
    let (mut ws, _) = listen(&server, &r, Carrier::Subprotocol).await;
    ws_send_text(&mut ws, &ControlFrame::Ping.to_json()).await;
    match tokio::time::timeout(T, ws.next()).await.expect("pong in time") {
        Some(Ok(Message::Text(t))) => assert_eq!(t.as_str(), wspost::PONG_FRAME),
        other => panic!("expected pong, got {other:?}"),
    }
    // A native client's protocol ping is answered by a protocol pong.
    ws.send(Message::Ping(b"k".to_vec().into())).await.unwrap();
    match tokio::time::timeout(T, ws.next()).await.expect("pong in time") {
        Some(Ok(Message::Pong(p))) => assert_eq!(&p[..], b"k"),
        other => panic!("expected a protocol pong, got {other:?}"),
    }
    // On a Connect the same text ping stays unanswered (binding-https-ws.md §5).
    let (mut conn, _) = ws_subscribe(&server, &i).await;
    ws_send_text(&mut conn, &ControlFrame::Ping.to_json()).await;
    assert!(tokio::time::timeout(std::time::Duration::from_millis(500), conn.next()).await.is_err(), "no answer on Connect");
    // Any other client frame on a Listen closes it with bad_request.
    ws_send_text(&mut ws, "{\"type\":\"pong\"}").await;
    assert_eq!(ws_close_code(&mut ws, T).await, Some(4400));
}

#[tokio::test]
async fn the_browser_keepalive_is_answered_on_listen_only() {
    case_the_browser_keepalive_is_answered_on_listen_only(&bell(|_| {}).await).await;
}

pub async fn case_bad_rings_are_refused_with_their_codes(server: &impl Target) {
    let (i, r) = room();
    let (mut ws, _) = listen(&server, &r, Carrier::Header).await;
    let t = now();
    let good = ring_at(&i, t);
    let mut trailing = good.clone();
    trailing.push(0);
    assert_eq!(post_ring(&server, &i, &trailing, t).await.status(), 400, "not canonical");
    assert_eq!(post_ring(&server, &i, &[0u8; 33], t).await.status(), 413, "over 32 bytes");
    assert_eq!(post_ring(&server, &r, &good, t).await.status(), 403, "another role's ring");
    assert_eq!(post_ring(&server, &i, &ring_at(&i, t + 1), t).await.status(), 400, "created_at is not the timestamp");
    assert_eq!(ws_next_binary(&mut ws, std::time::Duration::from_millis(300)).await, None, "nothing delivered");
    // No query string on a doorbell path (core §3.2).
    let q = http(&server).post(format!("{}/v1/r/pk/ring?room=x", ws_base(&server))).body(good.clone()).send().await.unwrap();
    assert_eq!(q.status(), 400);
}

#[tokio::test]
async fn bad_rings_are_refused_with_their_codes() {
    case_bad_rings_are_refused_with_their_codes(&bell(|_| {}).await).await;
}

/// `GET /v1/doorbell` with the default options, and the admission the target
/// asks on Listen and Ring. A query string there is ignored
/// (doorbell-relay.md §7.1).
pub async fn case_doorbell_info(server: &impl Target) {
    let resp = http(&server).get(format!("{}/v1/doorbell", ws_base(&server))).send().await.unwrap();
    assert_eq!(resp.status(), 200);
    assert_eq!(resp.headers()["content-type"], wspost::CONTENT_TYPE_CBOR);
    assert_eq!(resp.headers()["cache-control"], "no-store");
    let body = resp.bytes().await.unwrap();
    let info = DoorbellInfo::decode(&body).unwrap();
    assert_eq!(info.protocols, vec!["signaller".to_string(), "doorbell".to_string()]);
    assert_eq!((info.max_listen_age, info.ring_rate), (14_400, 6));
    for (offers, op) in [(&info.policy.listen, Op::Listen), (&info.policy.ring, Op::Ring)] {
        assert_eq!(offers.is_empty(), server.pow_bits(op) == 0, "{op:?}: {offers:?}");
    }
    let q = http(&server).get(format!("{}/v1/doorbell?cachebust=1", ws_base(&server))).send().await.unwrap();
    assert_eq!(q.status(), 200, "a query string on DoorbellInfo is ignored");
    assert_eq!(q.bytes().await.unwrap(), body);
}

#[tokio::test]
async fn doorbell_info_and_its_absence() {
    case_doorbell_info(&bell(|_| {}).await).await;

    // Without the doorbell: not_found for all three, the signaller unchanged.
    let plain = start(|_| {}).await;
    let (i, r) = room();
    let d = http(&plain).get(format!("{}/v1/doorbell", ws_base(&plain))).send().await.unwrap();
    assert_eq!(d.status(), 404);
    let t = now();
    assert_eq!(post_ring(&plain, &i, &ring_at(&i, t), t).await.status(), 404);
    let (status, _) = refused(ws_open(&plain, ws_request(&plain, "/v1/r/pk/listen", &r.auth(Op::Listen, b""), Carrier::Header)).await);
    assert_eq!(status, 404);
}

/// `listeners` Listens on one doorbell channel and no more; `rings` rings a
/// minute from one sender role, duplicates counted, and no more. Returns
/// the open Listens.
pub async fn case_listener_and_ring_limits_hold(server: &impl Target, listeners: usize, rings: usize) -> Vec<Ws> {
    let (i, r) = room();
    let mut open = Vec::new();
    for _ in 0..listeners {
        open.push(listen(&server, &r, Carrier::Header).await.0);
    }
    let (status, _) =
        refused(ws_open(&server, ws_request(&server, "/v1/r/pk/listen", &r.auth_for(&server, Op::Listen, b""), Carrier::Header)).await);
    assert_eq!(status, 429, "{listeners} listeners per channel");
    let t = now();
    assert_eq!(post_ring(&server, &i, &ring_at(&i, t), t).await.status(), 202);
    for _ in 1..rings {
        assert_eq!(post_ring(&server, &i, &ring_at(&i, t), t).await.status(), 202, "a duplicate, still within the rate");
    }
    assert_eq!(post_ring(&server, &i, &ring_at(&i, t), t).await.status(), 429, "{rings} rings a minute");
    open
}

#[tokio::test]
async fn listener_and_ring_limits_hold_and_the_allowance_says_unavailable() {
    let server =
        bell(|c| c.doorbell = Some(DoorbellOptions { listeners_per_channel: 2, rings_per_minute: 2, ..DoorbellOptions::default() })).await;
    let _open = case_listener_and_ring_limits_hold(&server, 2, 2).await;
    assert_eq!(server.stats().listeners, 2);

    let spent = bell(|c| c.daily_allowance = Some(2)).await;
    let (i, r) = room();
    let (_c, _) = listen(&spent, &r, Carrier::Header).await;
    let t = now();
    assert_eq!(post_ring(&spent, &i, &ring_at(&i, t), t).await.status(), 202);
    assert_eq!(post_ring(&spent, &i, &ring_at(&i, t), t).await.status(), 503, "over the allowance");
    let resp = post_send(&http(&spent), &spent, &i, &i.envelope(200)).await;
    assert_eq!(resp.status(), 503, "for the signaller too");
    assert_eq!(resp.text().await.unwrap(), "unavailable");
    let d = http(&spent).get(format!("{}/v1/doorbell", ws_base(&spent))).send().await.unwrap();
    assert_eq!(d.status(), 503, "and DoorbellInfo, so a browser can tell why its Listen failed");
}

#[tokio::test]
async fn listen_refuses_admission_failures_before_the_upgrade() {
    let server = bell(|c| c.pow_bits = 8).await;
    let (_, r) = room();
    let (status, body) = refused(ws_open(&server, ws_request(&server, "/v1/r/pk/listen", &r.auth(Op::Listen, b""), Carrier::Header)).await);
    assert_eq!(status, 402);
    let challenge = siggy_proto::AdmissionChallenge::decode(&body).unwrap();
    assert_eq!(challenge.offers.len(), 1);
    assert_eq!(challenge.offers[0].max_connection_age, Some(14_400), "the listen offer confers the Listen age");
    let auth = r.auth_pow(Op::Listen, b"", 8);
    let (mut ws, _) = ws_open(&server, ws_request(&server, "/v1/r/pk/listen", &auth, Carrier::Header)).await.expect("admitted");
    assert!(matches!(tokio::time::timeout(T, ws.next()).await, Ok(Some(Ok(Message::Text(_))))));
    assert_eq!(r.role, Role::Responder);
}

/// A repeated Connect, and a repeated Listen, are refused with
/// `unauthorized` while the first is remembered (spec §9;
/// specs/doorbell-relay.md §4.1): on the standalone host by its nonce cache,
/// on the Workers host by the channel object (host-cloudflare.md §3.2).
pub async fn case_a_repeated_connect_or_listen_is_refused(server: &impl Target) {
    let (i, r) = room_until(now() + 86_400);
    let auth = i.auth_for(server, Op::Connect, b"");
    let (mut ws, _) = ws_connect_with(&server, &auth, Carrier::Header).await.expect("connect");
    ws_subscribed(&mut ws).await;
    // The status only: a WebSocket client does not always see the body of a
    // refused upgrade (the Workers runtime's, for one).
    assert_eq!(refused(ws_connect_with(&server, &auth, Carrier::Header).await).0, 401, "a repeated Connect");

    let auth = r.auth_for(server, Op::Listen, b"");
    let (_listen, _) = ws_open(server, ws_request(server, "/v1/r/pk/listen", &auth, Carrier::Header)).await.expect("listen");
    assert_eq!(refused(ws_open(server, ws_request(server, "/v1/r/pk/listen", &auth, Carrier::Header)).await).0, 401, "a repeated Listen");
}

#[tokio::test]
async fn a_repeated_connect_or_listen_is_refused() {
    let server = bell(|_| {}).await;
    case_a_repeated_connect_or_listen_is_refused(&server).await;
}

/// Finding #30 (docs/security/README.md): what anyone can send
/// without credentials does not spend the daily allowance. Before, `Info`,
/// `DoorbellInfo` and every refused Connect or Send counted, so one source
/// with no credentials made the relay `unavailable` until midnight UTC.
#[tokio::test]
async fn requests_without_credentials_do_not_spend_the_allowance() {
    let server = bell(|c| c.daily_allowance = Some(2)).await;
    let client = http(&server);
    for _ in 0..10 {
        let i = client.get(format!("{}/v1/info", ws_base(&server))).send().await.unwrap();
        assert_eq!(i.status(), 200);
        let d = client.get(format!("{}/v1/doorbell", ws_base(&server))).send().await.unwrap();
        assert_eq!(d.status(), 200);
    }
    // A stranger's Sends: a credential the relay cannot verify.
    let (stranger, _) = room();
    for _ in 0..10 {
        let mut auth = stranger.auth(Op::Send, b"x");
        auth.proof = vec![0; 64];
        assert_eq!(post_send_auth(&client, &server, &auth, b"x").await.status(), 401);
    }
    let (i, r) = room();
    let (_ws, _) = listen(&server, &r, Carrier::Header).await;
    let t = now();
    assert_eq!(post_ring(&server, &i, &ring_at(&i, t), t).await.status(), 202, "the allowance is still there");
    assert_eq!(post_ring(&server, &i, &ring_at(&i, t), t).await.status(), 503, "spent by the two served requests");
    let d = client.get(format!("{}/v1/doorbell", ws_base(&server))).send().await.unwrap();
    assert_eq!(d.status(), 503, "and then refused to everyone");
}

/// Finding #26 (docs/security/README.md): pings on a Listen beyond
/// the rate doorbell-relay.md §9 allows close it with `bad_request`. The
/// frames are spelled with a space, as a client may spell JSON: on the
/// Workers host the platform's automatic answer matches only the exact
/// `{"type":"ping"}`, so these reach the doorbell object, waking it and
/// billed as incoming messages; before, nothing bounded them.
pub async fn case_a_ping_flood_on_listen_is_closed(server: &impl Target) {
    let (_, r) = room();
    let (mut ws, _) = listen(&server, &r, Carrier::Header).await;
    for _ in 0..20 {
        if ws.send(Message::Text(r#"{"type": "ping"}"#.into())).await.is_err() {
            break;
        }
    }
    let code = loop {
        match tokio::time::timeout(T, ws.next()).await.expect("closed in time") {
            Some(Ok(Message::Text(_))) => {}
            Some(Ok(Message::Close(c))) => break c.map(|c| u16::from(c.code)),
            other => panic!("expected pongs, then a close; got {other:?}"),
        }
    };
    assert_eq!(code, Some(4400));
}

#[tokio::test]
async fn a_ping_flood_on_listen_is_closed() {
    case_a_ping_flood_on_listen_is_closed(&bell(|_| {}).await).await;
}

/// The Listen ceiling (host-standalone.md §7, security finding #29): Listens
/// per source and in all, refused with `rate_limited` before they are
/// authenticated; a closed Listen gives its place back; and Connects still
/// get through while the Listens are full.
#[tokio::test]
async fn listens_have_a_ceiling_per_source_and_in_all() {
    let per_source =
        bell(|c| c.doorbell = Some(DoorbellOptions { listens_per_source: 2, max_listens: Some(8), ..DoorbellOptions::default() })).await;
    let mut held = Vec::new();
    for _ in 0..2 {
        let (_, r) = room();
        held.push(listen(&per_source, &r, Carrier::Header).await.0);
    }
    let (_, r) = room();
    let req = || ws_request(&per_source, "/v1/r/pk/listen", &r.auth(Op::Listen, b""), Carrier::Header);
    assert_eq!(refused(ws_open(&per_source, req()).await).0, 429, "a third Listen from one source");
    // Refused before authentication: a request with no credential at all
    // gets the same answer, not unauthorized.
    let bare = ws_request(&per_source, "/v1/r/pk/listen", &r.auth(Op::Listen, b""), Carrier::Neither);
    assert_eq!(refused(ws_open(&per_source, bare).await).0, 429);
    // Signaling is not crowded out.
    let (i, _) = room();
    let (mut c, _) = ws_connect_with(&per_source, &i.auth(Op::Connect, b""), Carrier::Header).await.expect("a Connect");
    ws_subscribed(&mut c).await;
    // A closed Listen gives its place back.
    let mut first = held.remove(0);
    first.close(None).await.ok();
    drop(first);
    let mut opened = false;
    for _ in 0..50 {
        if ws_open(&per_source, req()).await.is_ok() {
            opened = true;
            break;
        }
        tokio::time::sleep(std::time::Duration::from_millis(50)).await;
    }
    assert!(opened, "the place came back");

    let in_all =
        bell(|c| c.doorbell = Some(DoorbellOptions { listens_per_source: 4, max_listens: Some(1), ..DoorbellOptions::default() })).await;
    let (_, r) = room();
    let _one = listen(&in_all, &r, Carrier::Header).await;
    let (_, r) = room();
    let req = ws_request(&in_all, "/v1/r/pk/listen", &r.auth(Op::Listen, b""), Carrier::Header);
    assert_eq!(refused(ws_open(&in_all, req).await).0, 429, "over the ceiling in all");
}

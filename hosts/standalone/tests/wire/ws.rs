//! HTTPS + WebSocket binding (binding-https-ws.md).
//!
//! The `pub async fn` cases take any [`Target`]: they hold for every host of
//! this binding with its default policy, or with `pow` asked where the target
//! says so ([`Target::pow_bits`]), and `remote.rs` runs them against another
//! host. The tests below run them in process, with what only the
//! standalone relay can show (its counters, its own `Info`).

use std::time::Duration;

use siggy_binding::wspost::{self, ControlFrame, cors};
use siggy_proto::hash::message_id;
use siggy_proto::{ErrorCode, Info, Op};
use tokio_tungstenite::tungstenite;

use crate::common::*;

/// `GET /v1/info` with the default policy: both room schemes, 60 s, no
/// grants, and no admission on Connect and Send unless the target asks
/// `pow` there. A query string, which carries no authentication on Info, is
/// ignored (binding-https-ws.md §1).
pub async fn case_info(server: &impl Target) -> Info {
    let r = http(server).get(format!("{}/v1/info", ws_base(server))).send().await.unwrap();
    assert_eq!(r.status(), 200);
    assert_eq!(r.headers()["content-type"], wspost::CONTENT_TYPE_CBOR);
    assert_eq!(r.headers()["cache-control"], "no-store");
    assert_eq!(r.headers()[cors::ALLOW_ORIGIN_HEADER], "*");
    let body = r.bytes().await.unwrap();
    let info = Info::decode(&body).unwrap();
    assert_eq!(info.room_schemes, vec!["pk".to_string()]);
    assert_eq!(info.max_connection_age, 60);
    assert!(info.admission.grants.is_empty());
    for (offers, op) in [(&info.admission.connect, Op::Connect), (&info.admission.send, Op::Send)] {
        assert_eq!(offers.is_empty(), server.pow_bits(op) == 0, "{op:?}: {offers:?}");
    }
    let q = http(server).get(format!("{}/v1/info?cachebust=1", ws_base(server))).send().await.unwrap();
    assert_eq!(q.status(), 200, "a query string on Info is ignored");
    assert_eq!(q.bytes().await.unwrap(), body);
    info
}

#[tokio::test]
async fn info() {
    let server = start(|_| {}).await;
    assert_eq!(case_info(&server).await, server.info());
    server.shutdown().await;
}

#[tokio::test]
async fn info_disabled() {
    let server = start(|c| c.info = false).await;
    let r = http(&server).get(format!("{}/v1/info", ws_base(&server))).send().await.unwrap();
    assert_eq!(r.status(), 404);
    assert_eq!(r.text().await.unwrap(), "not_found");
}

/// One envelope each way, the responder on `Siggy-Auth`, the initiator on
/// the browser's subprotocol.
pub async fn case_round_trip_header_and_subprotocol(server: &impl Target) {
    let client = http(&server);
    let (i, r) = room();

    // The responder uses the header, the initiator the browser subprotocol.
    let (mut ws_r, _) = ws_subscribe(&server, &r).await;
    let (mut ws_i, resp) = ws_connect_with(&server, &i.auth_for(&server, Op::Connect, b""), Carrier::Subprotocol).await.unwrap();
    assert_eq!(resp.headers()[wspost::PROTOCOL_HEADER], wspost::SUBPROTOCOL);
    let expires_at = ws_subscribed(&mut ws_i).await;
    assert!(expires_at > now() && expires_at <= now() + 60);

    let env = i.envelope(200);
    let resp = post_send(&client, &server, &i, &env).await;
    assert_eq!(resp.status(), 202);
    let id = resp.headers()[wspost::MESSAGE_ID_HEADER].to_str().unwrap().to_owned();
    assert_eq!(id, message_id(&i.room, &env));
    assert_eq!(ws_next_binary(&mut ws_r, T).await.unwrap(), env, "delivered byte for byte");

    let back = r.envelope(300);
    assert_eq!(post_send(&client, &server, &r, &back).await.status(), 202);
    assert_eq!(ws_next_binary(&mut ws_i, T).await.unwrap(), back);
    // Nobody receives their own messages.
    assert!(ws_next_binary(&mut ws_r, Duration::from_millis(200)).await.is_none());
}

#[tokio::test]
async fn round_trip_header_and_subprotocol() {
    let server = start(|_| {}).await;
    case_round_trip_header_and_subprotocol(&server).await;
    server.shutdown().await;
}

pub async fn case_subprotocol_answer_never_echoes_auth(server: &impl Target) {
    let (i, _) = room();
    let (_ws, resp) = ws_connect_with(&server, &i.auth_for(&server, Op::Connect, b""), Carrier::Subprotocol).await.unwrap();
    let answers: Vec<_> = resp.headers().get_all(wspost::PROTOCOL_HEADER).iter().collect();
    assert_eq!(answers.len(), 1);
    assert_eq!(answers[0], "siggy.v1");
    for (_, v) in resp.headers() {
        assert!(!v.to_str().unwrap_or("").contains(wspost::AUTH_SUBPROTOCOL_PREFIX));
    }

    // Header auth without offered subprotocols gets no subprotocol answer.
    let (_ws2, resp2) = ws_connect_with(&server, &i.auth_for(&server, Op::Connect, b""), Carrier::Header).await.unwrap();
    assert!(resp2.headers().get(wspost::PROTOCOL_HEADER).is_none());
}

#[tokio::test]
async fn subprotocol_answer_never_echoes_auth() {
    case_subprotocol_answer_never_echoes_auth(&start(|_| {}).await).await;
}

pub async fn case_missing_and_duplicate_auth(server: &impl Target) {
    let (i, _) = room();
    let auth = i.auth_for(&server, Op::Connect, b"");

    let (status, body) = handshake_refusal(&server, ws_request(&server, "/v1/r/pk/connect", &auth, Carrier::Neither)).await;
    assert_eq!((status, body.as_slice()), (400, &b"bad_request"[..]));
    assert_eq!(refused(ws_connect_with(&server, &auth, Carrier::Both).await).0, 400);

    // Two Siggy-Auth headers.
    let mut req = ws_request(&server, "/v1/r/pk/connect", &auth, Carrier::Header);
    req.headers_mut().append(wspost::AUTH_HEADER, wspost::encode_auth(&auth).parse().unwrap());
    assert_eq!(refused(ws_open(&server, req).await).0, 400);

    // The auth subprotocol without siggy.v1.
    let mut req = ws_request(&server, "/v1/r/pk/connect", &auth, Carrier::Neither);
    req.headers_mut().insert(wspost::PROTOCOL_HEADER, wspost::auth_subprotocol(&auth).parse().unwrap());
    assert_eq!(refused(ws_open(&server, req).await).0, 400);

    // Send without Siggy-Auth.
    let env = i.envelope(200);
    let r = http(&server).post(format!("{}/v1/r/pk/send", ws_base(&server))).body(env).send().await.unwrap();
    assert_eq!(r.status(), 400);
}

#[tokio::test]
async fn missing_and_duplicate_auth() {
    case_missing_and_duplicate_auth(&start(|_| {}).await).await;
}

pub async fn case_auth_in_query_string_rejected(server: &impl Target) {
    let (i, _) = room();
    let auth = i.auth_for(&server, Op::Connect, b"");
    let token = wspost::encode_auth(&auth);
    let req = ws_request(&server, &format!("/v1/r/pk/connect?auth={token}"), &auth, Carrier::Neither);
    assert_eq!(refused(ws_open(&server, req).await).0, 400);

    let env = i.envelope(200);
    let send_auth = wspost::encode_auth(&i.auth_for(&server, Op::Send, &env));
    let r = http(&server).post(format!("{}/v1/r/pk/send?siggy-auth={send_auth}", ws_base(&server))).body(env).send().await.unwrap();
    assert_eq!(r.status(), 400);
}

#[tokio::test]
async fn auth_in_query_string_rejected() {
    case_auth_in_query_string_rejected(&start(|_| {}).await).await;
}

pub async fn case_unknown_paths_schemes_and_admit(server: &impl Target) {
    let client = http(&server);
    let base = ws_base(&server);
    for path in ["/", "/v1", "/v1/r/pk", "/v1/r/pk/receive", "/v2/info", "/v1/r/pk/connect/"] {
        let r = client.get(format!("{base}{path}")).send().await.unwrap();
        assert_eq!(r.status(), 404, "{path}");
    }
    let (i, _) = room();
    let env = i.envelope(200);
    // Admit is not offered.
    let r = client
        .post(format!("{base}/v1/r/pk/admit"))
        .header(wspost::AUTH_HEADER, wspost::encode_auth(&i.auth(Op::Admit, b"")))
        .send()
        .await
        .unwrap();
    assert_eq!(r.status(), 404);
    // Unknown room security scheme.
    let r = client
        .post(format!("{base}/v1/r/nope/send"))
        .header(wspost::AUTH_HEADER, wspost::encode_auth(&i.auth(Op::Send, &env)))
        .body(env.clone())
        .send()
        .await
        .unwrap();
    assert_eq!(r.status(), 404);
    // Wrong method.
    let r = client.get(format!("{base}/v1/r/pk/send")).send().await.unwrap();
    assert_eq!(r.status(), 404);
}

#[tokio::test]
async fn unknown_paths_schemes_and_admit() {
    case_unknown_paths_schemes_and_admit(&start(|_| {}).await).await;
}

pub async fn case_cors_preflight(server: &impl Target) {
    let r = http(&server)
        .request(reqwest::Method::OPTIONS, format!("{}/v1/r/pk/send", ws_base(&server)))
        .header("origin", "https://app.example")
        .header("access-control-request-method", "POST")
        .header("access-control-request-headers", "siggy-auth, content-type")
        .send()
        .await
        .unwrap();
    assert_eq!(r.status(), 204);
    let h = r.headers();
    assert_eq!(h[cors::ALLOW_ORIGIN_HEADER], "*");
    assert_eq!(h[cors::ALLOW_METHODS_HEADER], "GET, POST");
    let allowed = h[cors::ALLOW_HEADERS_HEADER].to_str().unwrap().to_ascii_lowercase();
    assert!(allowed.contains("siggy-auth") && allowed.contains("content-type"));
    assert!(h[cors::MAX_AGE_HEADER].to_str().unwrap().parse::<u64>().unwrap() >= 3600);
    assert!(h.get("access-control-allow-credentials").is_none());

    // Actual responses expose Siggy-Message-Id and Date.
    let (i, _) = room();
    let env = i.envelope(200);
    let r = post_send(&http(&server), &server, &i, &env).await;
    assert_eq!(r.headers()[cors::EXPOSE_HEADERS_HEADER].to_str().unwrap().to_ascii_lowercase(), "siggy-message-id, date");

    let r = http(&server).request(reqwest::Method::OPTIONS, format!("{}/other", ws_base(&server))).send().await.unwrap();
    assert_eq!(r.status(), 404);
}

#[tokio::test]
async fn cors_preflight() {
    case_cors_preflight(&start(|_| {}).await).await;
}

pub async fn case_plaintext_rejected_and_not_delivered(server: &impl Target) {
    let client = http(&server);
    let (i, r) = room();
    let (mut ws_r, _) = ws_subscribe(&server, &r).await;

    let text = b"v=0\r\no=- 4611731400430051336 2 IN IP4 127.0.0.1\r\ns=-\r\nt=0 0\r\na=group:BUNDLE 0\r\na=msid-semantic: WMS\r\nm=application 9 UDP/DTLS/SCTP webrtc-datachannel\r\nc=IN IP4 0.0.0.0\r\n".to_vec();
    assert!(text.len() >= 144);
    let plain = i.envelope_with(text);
    let resp = post_send(&client, &server, &i, &plain).await;
    assert_eq!(resp.status(), 422);
    assert_eq!(resp.text().await.unwrap(), "plaintext_suspected");
    assert!(ws_next_binary(&mut ws_r, Duration::from_millis(300)).await.is_none(), "not delivered");

    let good = i.envelope(200);
    assert_eq!(post_send(&client, &server, &i, &good).await.status(), 202);
    assert_eq!(ws_next_binary(&mut ws_r, T).await.unwrap(), good);
}

#[tokio::test]
async fn plaintext_rejected_and_not_delivered() {
    case_plaintext_rejected_and_not_delivered(&start(|_| {}).await).await;
}

pub async fn case_request_errors(server: &impl Target) {
    let client = http(&server);
    let (i, r) = room();

    // Clock skew.
    let env = i.envelope(200);
    let old = i.auth_at(Op::Send, &env, now() - 120, None);
    let resp = post_send_auth(&client, &server, &old, &env).await;
    assert_eq!(resp.status(), 401);
    assert_eq!(resp.text().await.unwrap(), "clock_skew");
    let skewed = i.auth_at(Op::Connect, b"", now() - 120, None);
    let (status, body) = handshake_refusal(&server, ws_request(&server, "/v1/r/pk/connect", &skewed, Carrier::Header)).await;
    assert_eq!((status, body.as_slice()), (401, &b"clock_skew"[..]));

    // Proof over a different body (any `pow` solved over the body sent, so
    // that the proof is what fails).
    let other = i.envelope(200);
    let mut forged = i.auth_for(&server, Op::Send, &env);
    forged.proof = i.proof_over(Op::Send, &forged, &other);
    let resp = post_send_auth(&client, &server, &forged, &env).await;
    assert_eq!(resp.status(), 401);

    // Envelope role differs from the authorized role.
    let resp = post_send(&client, &server, &i, &r.envelope(200)).await;
    assert_eq!(resp.status(), 403);

    // Malformed envelope and oversized body.
    assert_eq!(post_send(&client, &server, &i, b"not an envelope").await.status(), 400);
    let huge = vec![0u8; 60_000];
    assert_eq!(post_send(&client, &server, &i, &huge).await.status(), 413);

    // Undecodable Siggy-Auth.
    let resp = client.post(format!("{}/v1/r/pk/send", ws_base(&server))).header(wspost::AUTH_HEADER, "!!!").body(env).send().await.unwrap();
    assert_eq!(resp.status(), 400);
}

#[tokio::test]
async fn request_errors() {
    case_request_errors(&start(|_| {}).await).await;
}

pub async fn case_duplicate_envelope_delivered_once(server: &impl Target) {
    let client = http(&server);
    let (i, r) = room();
    let (mut ws_r, _) = ws_subscribe(&server, &r).await;
    let env = i.envelope(200);
    let a = post_send(&client, &server, &i, &env).await;
    let b = post_send(&client, &server, &i, &env).await;
    assert_eq!(a.status(), 202);
    assert_eq!(b.status(), 202);
    assert_eq!(a.headers()[wspost::MESSAGE_ID_HEADER], b.headers()[wspost::MESSAGE_ID_HEADER]);
    assert_eq!(ws_next_binary(&mut ws_r, T).await.unwrap(), env);
    assert!(ws_next_binary(&mut ws_r, Duration::from_millis(300)).await.is_none(), "retransmission suppressed");
}

#[tokio::test]
async fn duplicate_envelope_delivered_once() {
    case_duplicate_envelope_delivered_once(&start(|_| {}).await).await;
}

pub async fn case_client_frames(server: &impl Target) {
    let (i, _) = room();
    let (mut ws, _) = ws_subscribe(&server, &i).await;
    ws_send_text(&mut ws, r#"{"type":"ping"}"#).await;
    assert!(ws_next_binary(&mut ws, Duration::from_millis(200)).await.is_none(), "ping ignored, still open");
    ws_send_text(&mut ws, r#"{"type":"hello"}"#).await;
    assert_eq!(ws_close_code(&mut ws, T).await, Some(ErrorCode::BadRequest.close_code()));

    let (mut ws, _) = ws_subscribe(&server, &i).await;
    futures::SinkExt::send(&mut ws, tungstenite::Message::Binary(vec![1, 2, 3].into())).await.unwrap();
    assert_eq!(ws_close_code(&mut ws, T).await, Some(4400));
}

#[tokio::test]
async fn client_frames() {
    case_client_frames(&start(|_| {}).await).await;
}

/// `expires_at = min(now + age, RoomAuth.expiry)`: a capability expiring
/// in two seconds bounds the connection without shortening the 30 s
/// minimum age, and the relay closes it then with `session_expired`.
pub async fn case_lifetime_expiry_closes_with_session_expired(server: &impl Target) {
    let expiry = now() + 2;
    let (i, _) = room_until(expiry);
    let (mut ws, expires_at) = ws_subscribe(&server, &i).await;
    assert_eq!(expires_at, expiry);
    let started = std::time::Instant::now();
    assert_eq!(ws_close_code(&mut ws, Duration::from_secs(5)).await, Some(ErrorCode::SessionExpired.close_code()));
    assert!(started.elapsed() <= Duration::from_secs(3));
    assert!(now() >= expiry);
}

#[tokio::test]
async fn lifetime_expiry_closes_with_session_expired() {
    let server = start(|_| {}).await;
    case_lifetime_expiry_closes_with_session_expired(&server).await;
    tokio::time::sleep(Duration::from_millis(100)).await;
    assert_eq!(server.stats().subscriptions, 0);
    assert_eq!(server.stats().room_connections, 0);
}

#[tokio::test]
async fn shutdown_closes_with_unavailable() {
    let server = start(|_| {}).await;
    let (i, r) = room();
    let (mut ws, _) = ws_subscribe(&server, &i).await;
    let mut wt = wt_subscribe(&server, &r).await;
    let stop = tokio::spawn(server.shutdown());
    assert_eq!(ws_close_code(&mut ws, T).await, Some(ErrorCode::Unavailable.close_code()));
    assert_eq!(wt.closing_code(T).await, Some(ErrorCode::Unavailable.close_code()));
    assert_eq!(wt_close_code(&wt.conn).await, Some(u64::from(ErrorCode::Unavailable.close_code())));
    stop.await.unwrap();
}

#[tokio::test]
async fn plain_http_behind_proxy() {
    let server = start(|c| {
        c.ws_plain = true;
        c.trust_proxy = Some(siggy_host_standalone::TrustProxy::Loopback);
    })
    .await;
    assert!(!server.ws_tls);
    assert!(server.ws_url().unwrap().starts_with("http://"));
    let client = reqwest::Client::new();
    let r = client.get(format!("{}/v1/info", ws_base(&server))).send().await.unwrap();
    assert_eq!(r.status(), 200);
    let (i, r) = room();
    let (mut ws_r, _) = ws_subscribe(&server, &r).await;
    let env = i.envelope(150);
    assert_eq!(post_send(&client, &server, &i, &env).await.status(), 202);
    assert_eq!(ws_next_binary(&mut ws_r, T).await.unwrap(), env);
}

/// A body over the limit gets its `413`, and a client still writing it reads
/// that answer rather than a reset: the relay reads a refused body on and
/// discards it before answering (RFC 9112 §9.6). Both when the length is
/// declared and when it only shows in the chunks.
#[tokio::test]
async fn oversize_body_is_answered_not_reset() {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    let server = start(|c| {
        c.ws_plain = true;
        c.trust_proxy = Some(siggy_host_standalone::TrustProxy::Loopback);
    })
    .await;
    let (i, _) = room();
    let auth = wspost::encode_auth(&i.auth(Op::Send, b""));
    let body = vec![0xa5u8; 200_000];
    for chunked in [false, true] {
        let mut tcp = tokio::net::TcpStream::connect(server.ws_addr.unwrap()).await.unwrap();
        let framing = if chunked { "Transfer-Encoding: chunked".to_owned() } else { format!("Content-Length: {}", body.len()) };
        let head = format!("POST /v1/r/pk/send HTTP/1.1\r\nHost: relay\r\n{}: {auth}\r\n{framing}\r\n\r\n", wspost::AUTH_HEADER);
        tcp.write_all(head.as_bytes()).await.unwrap();
        // The relay has the headers, and answers, before the body follows.
        tokio::time::sleep(Duration::from_millis(200)).await;
        if chunked {
            for chunk in body.chunks(16 * 1024) {
                tcp.write_all(format!("{:x}\r\n", chunk.len()).as_bytes()).await.unwrap();
                tcp.write_all(chunk).await.unwrap();
                tcp.write_all(b"\r\n").await.unwrap();
            }
            tcp.write_all(b"0\r\n\r\n").await.unwrap();
        } else {
            tcp.write_all(&body).await.unwrap();
        }
        let mut answer = [0u8; 12];
        tokio::time::timeout(T, tcp.read_exact(&mut answer)).await.unwrap().unwrap();
        assert_eq!(&answer, b"HTTP/1.1 413", "chunked: {chunked}");
    }
}

/// Finding #26 (docs/security/README.md): a client that pings a
/// Connect faster than binding-https-ws.md §5 allows is closed with
/// `bad_request`. On the Workers host every such frame wakes the channel
/// object and is billed as an incoming message; before, nothing bounded
/// them.
pub async fn case_a_ping_flood_on_connect_is_closed(server: &impl Target) {
    let (i, _) = room();
    let (mut ws, _) = ws_subscribe(&server, &i).await;
    for _ in 0..20 {
        if futures::SinkExt::send(&mut ws, tungstenite::Message::Text(ControlFrame::Ping.to_json().into())).await.is_err() {
            break;
        }
    }
    assert_eq!(ws_close_code(&mut ws, T).await, Some(ErrorCode::BadRequest.close_code()));
}

#[tokio::test]
async fn a_ping_flood_on_connect_is_closed() {
    case_a_ping_flood_on_connect_is_closed(&start(|_| {}).await).await;
}

//! WebTransport binding (binding-webtransport.md).

use std::time::Duration;

use siggy_binding::wt::{self, FrameReader, SendRequest};
use siggy_proto::hash::message_id;
use siggy_proto::{ErrorCode, Info, Op};

use crate::common::*;

fn code(c: ErrorCode) -> u64 {
    u64::from(c.close_code())
}

#[tokio::test]
async fn info() {
    let server = start(|_| {}).await;
    let (_e, conn) = wt_session(&server, "/v1/info").await;
    let mut uni = conn.accept_uni().await.unwrap();
    let mut reader = FrameReader::default();
    let (kind, value) = wt_next_frame(&mut uni, &mut reader, T).await.unwrap();
    assert_eq!(kind, wt::FRAME_INFO);
    assert_eq!(Info::decode(&value).unwrap(), server.info());
    assert!(wt_next_frame(&mut uni, &mut reader, T).await.is_none(), "stream finished");
    conn.close(wtransport::VarInt::from_u32(0), b"");
    server.shutdown().await;
}

#[tokio::test]
async fn info_disabled_and_admit_not_found() {
    let server = start(|c| c.info = false).await;
    assert_eq!(wt_session_close_code(&server, "/v1/info").await, Some(code(ErrorCode::NotFound)));
    assert_eq!(wt_session_close_code(&server, "/v1/r/pk/admit").await, Some(code(ErrorCode::NotFound)));
}

#[tokio::test]
async fn unknown_path_and_query_string() {
    let server = start(|_| {}).await;
    let endpoint = wt_endpoint(&server).await;
    let port = wt_addr(&server).port();
    for path in ["/", "/v1/r/pk/send", "/v1/r/pk/nope"] {
        let r = endpoint.connect(format!("https://127.0.0.1:{port}{path}")).await;
        assert!(r.is_err(), "{path} must be refused");
    }
    assert_eq!(wt_session_close_code(&server, "/v1/r/pk/connect?auth=x").await, Some(code(ErrorCode::BadRequest)));
}

#[tokio::test]
async fn round_trip() {
    let server = start(|_| {}).await;
    let (i, r) = room();
    let mut sub_r = wt_subscribe(&server, &r).await;
    let mut sub_i = wt_subscribe(&server, &i).await;
    assert!(sub_i.expires_at > now() && sub_i.expires_at <= now() + 60);

    let env = i.envelope(200);
    let resp = sub_i.send(&i, &env).await;
    assert_eq!(resp.code, 0);
    assert_eq!(resp.message_id.as_deref(), Some(message_id(&i.room, &env).as_str()));
    assert_eq!(sub_r.next_deliver(T).await.unwrap(), env);

    let back = r.envelope(1000);
    assert_eq!(sub_r.send(&r, &back).await.code, 0);
    assert_eq!(sub_i.next_deliver(T).await.unwrap(), back);
    assert!(sub_r.next_deliver(Duration::from_millis(200)).await.is_none());

    // Several concurrent sends on one session.
    let envs: Vec<Vec<u8>> = (0..5).map(|_| i.envelope(160)).collect();
    let results = futures::future::join_all(envs.iter().map(|e| sub_i.send(&i, e))).await;
    assert!(results.iter().all(|r| r.code == 0));
    let mut got = Vec::new();
    for _ in 0..5 {
        got.push(sub_r.next_deliver(T).await.unwrap());
    }
    got.sort();
    let mut want = envs.clone();
    want.sort();
    assert_eq!(got, want);
    server.shutdown().await;
}

#[tokio::test]
async fn send_errors() {
    let server = start(|_| {}).await;
    let (i, r) = room();
    let mut sub_r = wt_subscribe(&server, &r).await;
    let sub_i = wt_subscribe(&server, &i).await;

    // Plaintext: 4422, not delivered.
    let plain = i.envelope_with(b"a=candidate:1 1 udp 2122260223 192.168.1.10 54321 typ host generation 0 ufrag abcd network-id 1 network-cost 10 a=candidate:2 1 tcp 1518280447 192.168.1.10 9 typ host tcptype active".to_vec());
    assert_eq!(sub_i.send(&i, &plain).await.code, ErrorCode::PlaintextSuspected.close_code());
    assert!(sub_r.next_deliver(Duration::from_millis(300)).await.is_none());

    // Proof by a different key (the responder signs for the initiator's session).
    let env = i.envelope(200);
    let wrong = r.auth(Op::Send, &env);
    let resp = sub_i.send_request(&SendRequest::from_auth(&wrong, env.clone()).encode()).await;
    assert_eq!(resp.code, ErrorCode::Unauthorized.close_code());

    // Clock skew.
    let old = i.auth_at(Op::Send, &env, now() - 120, None);
    let resp = sub_i.send_request(&SendRequest::from_auth(&old, env.clone()).encode()).await;
    assert_eq!(resp.code, ErrorCode::ClockSkew.close_code());

    // Garbage request.
    assert_eq!(sub_i.send_request(b"\x01\x02").await.code, ErrorCode::BadRequest.close_code());

    // The session survives refused sends.
    assert_eq!(sub_i.send(&i, &env).await.code, 0);
    assert_eq!(sub_r.next_deliver(T).await.unwrap(), env);
}

#[tokio::test]
async fn connect_errors() {
    let server = start(|_| {}).await;
    let (i, _) = room();

    // Undecodable auth: ConnectReply 4400, then the session closes.
    let (_e, conn, reply) = wt_connect_raw(&server, b"\xff\x00").await;
    assert_eq!(reply.code, ErrorCode::BadRequest.close_code());
    drop(conn);

    // Clock skew.
    let old = i.auth_at(Op::Connect, b"", now() - 120, None);
    let (_e, conn, reply) = wt_connect_raw(&server, &old.encode()).await;
    assert_eq!(reply.code, ErrorCode::ClockSkew.close_code());
    drop(conn);

    // Too large.
    let (_e, _conn, reply) = wt_connect_raw(&server, &vec![0u8; wt::MAX_AUTH_STREAM + 1]).await;
    assert_eq!(reply.code, ErrorCode::TooLarge.close_code());
}

#[tokio::test]
async fn failed_connect_closes_with_the_error_code() {
    let server = start(|_| {}).await;
    let (i, _) = room();
    let old = i.auth_at(Op::Connect, b"", now() - 120, None);
    let (_e, conn) = wt_session(&server, "/v1/r/pk/connect").await;
    let (mut send, mut recv) = conn.open_bi().await.unwrap().await.unwrap();
    send.write_all(&old.encode()).await.unwrap();
    send.finish().await.unwrap();
    let reply = wt::ConnectReply::decode(&read_all(&mut recv).await).unwrap();
    assert_eq!(reply.code, ErrorCode::ClockSkew.close_code());
    // The client does not close; the relay closes with the error's code.
    assert_eq!(wt_close_code(&conn).await, Some(code(ErrorCode::ClockSkew)));
}

#[tokio::test]
async fn auth_timeout() {
    let server = start(|c| c.wt_auth_timeout = Duration::from_millis(300)).await;
    let (_e, conn) = wt_session(&server, "/v1/r/pk/connect").await;
    assert_eq!(server.stats().open_connections, 1, "unauthenticated sessions are counted");
    assert_eq!(wt_close_code(&conn).await, Some(code(ErrorCode::BadRequest)));
}

#[tokio::test]
async fn client_uni_stream_is_bad_request() {
    let server = start(|_| {}).await;
    let (i, _) = room();
    let mut sub = wt_subscribe(&server, &i).await;
    let mut uni = sub.conn.open_uni().await.unwrap().await.unwrap();
    uni.write_all(b"hi").await.unwrap();
    let _ = uni.finish().await;
    assert_eq!(sub.closing_code(T).await, Some(ErrorCode::BadRequest.close_code()));
    assert_eq!(wt_close_code(&sub.conn).await, Some(code(ErrorCode::BadRequest)));

    // Also as the first stream, before authentication.
    let (_e, conn) = wt_session(&server, "/v1/r/pk/connect").await;
    let mut uni = conn.open_uni().await.unwrap().await.unwrap();
    uni.write_all(b"hi").await.unwrap();
    let _ = uni.finish().await;
    assert_eq!(wt_close_code(&conn).await, Some(code(ErrorCode::BadRequest)));
}

#[tokio::test]
async fn lifetime_expiry_closes_with_session_expired() {
    let server = start(|_| {}).await;
    let expiry = now() + 2;
    let (i, _) = room_until(expiry);
    let mut sub = wt_subscribe(&server, &i).await;
    assert_eq!(sub.expires_at, expiry);
    // The Closing frame carries the code in-band, then the session closes
    // with the same code.
    assert_eq!(sub.closing_code(Duration::from_secs(5)).await, Some(ErrorCode::SessionExpired.close_code()));
    assert!(now() >= expiry);
    assert_eq!(wt_close_code(&sub.conn).await, Some(code(ErrorCode::SessionExpired)));
    assert!(now() >= expiry);
}

#[tokio::test]
async fn deliveries_then_closing() {
    let server = start(|_| {}).await;
    let expiry = now() + 2;
    let (i, r) = room_until(expiry);
    let mut sub_r = wt_subscribe(&server, &r).await;
    let sub_i = wt_subscribe(&server, &i).await;
    let env = i.envelope(300);
    assert_eq!(sub_i.send(&i, &env).await.code, 0);
    assert_eq!(sub_r.next_deliver(T).await.unwrap(), env);
    assert_eq!(sub_r.closing_code(Duration::from_secs(5)).await, Some(ErrorCode::SessionExpired.close_code()));
}

#[tokio::test]
async fn slow_consumer_is_closed() {
    let server = start(|c| c.queue_depth = 2).await;
    let client = http(&server);
    let (i, r) = room();
    // The responder never reads its delivery stream.
    let sub_r = wt_subscribe(&server, &r).await;
    assert_eq!(server.stats().subscriptions, 1);
    let mut removed = false;
    for _ in 0..1500 {
        assert_eq!(post_send(&client, &server, &i, &i.envelope(48 * 1024)).await.status(), 202);
        if server.stats().subscriptions == 0 {
            removed = true;
            break;
        }
    }
    assert!(removed, "slow consumer was not removed");
    // Its delivery stream is blocked mid-frame, so no Closing frame can
    // follow; the session still closes with slow_consumer.
    assert_eq!(wt_close_code(&sub_r.conn).await, Some(code(ErrorCode::SlowConsumer)));
}

/// Finding #31 (docs/security/README.md): over its daily allowance the
/// relay answers `unavailable` to every request (specs/doorbell-relay.md
/// §4.5), WebTransport `Info` included. Before, WebTransport `Info` ignored
/// the allowance.
#[tokio::test]
async fn info_over_the_allowance_is_unavailable() {
    let server = start(|c| c.daily_allowance = Some(1)).await;
    let (i, _r) = room();
    assert_eq!(post_send(&http(&server), &server, &i, &i.envelope(200)).await.status(), 202, "the one served request");
    assert_eq!(wt_session_close_code(&server, "/v1/info").await, Some(code(ErrorCode::Unavailable)));
}

//! Binding-level hardening over the raw wire (specs/binding-https-ws.md,
//! specs/binding-webtransport.md): URLs carry nothing but the path, one
//! auth carrier, strict CBOR, size limits, WebTransport timeouts.

use std::time::Duration;

use siggy_binding::wspost;
use siggy_binding::wt::{ConnectReply, MAX_AUTH_STREAM};
use siggy_proto::cbor::{self, Value};
use siggy_proto::{ErrorCode, Op, Permissions, RequestAuth, Role};

use crate::common::*;

fn status(code: ErrorCode) -> u16 {
    wspost::status(code)
}

/// `RequestAuth` bytes with the timestamp in a needlessly long form: the
/// same values, not canonical (spec §5).
fn non_canonical_auth(auth: &RequestAuth) -> Vec<u8> {
    let mut out = vec![0x85];
    out.extend(cbor::encode(&Value::bytes(&auth.credential)));
    out.push(0x1b);
    out.extend(auth.timestamp.to_be_bytes());
    out.extend(cbor::encode(&Value::bytes(&auth.request_nonce)));
    out.extend(cbor::encode(&Value::bytes(&auth.proof)));
    out.push(0xf6);
    out
}

async fn post(server: &siggy_host_standalone::RunningServer, path: &str, headers: &[(&str, String)], body: Vec<u8>) -> (u16, Vec<u8>) {
    let mut r = http(server).post(format!("{}{path}", server.ws_url().unwrap())).body(body);
    for (k, v) in headers {
        r = r.header(*k, v);
    }
    let resp = r.send().await.unwrap();
    let s = resp.status().as_u16();
    (s, resp.bytes().await.unwrap().to_vec())
}

#[tokio::test]
async fn auth_in_the_url_is_never_read() {
    let server = start(|_| {}).await;
    let room = pk_room();
    let peer = room.peer(Role::Responder, Permissions::ALL, now() + 3600);
    let auth = wspost::encode_auth(&req(&peer, Op::Connect, vec![]).auth);
    // Query only, and query plus a valid header: both malformed (spec §3.2).
    assert_eq!(ws_raw(&server, &format!("/v1/r/pk/connect?auth={auth}"), &[]).await.unwrap_err().0, status(ErrorCode::BadRequest));
    let fresh = wspost::encode_auth(&req(&peer, Op::Connect, vec![]).auth);
    let r = ws_raw(&server, "/v1/r/pk/connect?x=1", &[(wspost::AUTH_HEADER, fresh)]).await;
    assert_eq!(r.unwrap_err().0, status(ErrorCode::BadRequest));
    let env = envelope(Role::Responder);
    let send_auth = wspost::encode_auth(&req(&peer, Op::Send, env.clone()).auth);
    let (s, _) = post(&server, &format!("/v1/r/pk/send?{}={send_auth}", wspost::AUTH_HEADER), &[], env).await;
    assert_eq!(s, status(ErrorCode::BadRequest));
    // WebTransport: the session is closed with bad_request.
    let endpoint = wt_endpoint(&server).await;
    let code = match wt_raw(&endpoint, &server, &format!("/v1/r/pk/connect?auth={auth}")).await {
        Ok(conn) => wt_close_code(&conn).await,
        Err(code) => code,
    };
    assert_eq!(code, Some(close_code(ErrorCode::BadRequest)));
    // Info ignores a query string (it carries no authentication).
    let resp = http(&server).get(format!("{}/v1/info?cachebust=1", server.ws_url().unwrap())).send().await.unwrap();
    assert_eq!(resp.status().as_u16(), 200);
}

#[tokio::test]
async fn auth_carried_exactly_once() {
    let server = start(|_| {}).await;
    let room = pk_room();
    let peer = room.peer(Role::Responder, Permissions::ALL, now() + 3600);
    let a = req(&peer, Op::Connect, vec![]).auth;
    let [v1, token] = wspost::client_subprotocols(&a);
    let both = [(wspost::AUTH_HEADER, wspost::encode_auth(&a)), (wspost::PROTOCOL_HEADER, format!("{v1}, {token}"))];
    assert_eq!(ws_raw(&server, "/v1/r/pk/connect", &both).await.unwrap_err().0, status(ErrorCode::BadRequest));
    assert_eq!(ws_raw(&server, "/v1/r/pk/connect", &[]).await.unwrap_err().0, status(ErrorCode::BadRequest));
    // The auth token without siggy.v1.
    let no_v1 = [(wspost::PROTOCOL_HEADER, token.clone())];
    assert_eq!(ws_raw(&server, "/v1/r/pk/connect", &no_v1).await.unwrap_err().0, status(ErrorCode::BadRequest));
    // Two auth tokens.
    let two = [(wspost::PROTOCOL_HEADER, format!("{v1}, {token}, {token}"))];
    assert_eq!(ws_raw(&server, "/v1/r/pk/connect", &two).await.unwrap_err().0, status(ErrorCode::BadRequest));
    // Send without Siggy-Auth.
    let (s, _) = post(&server, "/v1/r/pk/send", &[], envelope(Role::Responder)).await;
    assert_eq!(s, status(ErrorCode::BadRequest));
    // The subprotocol form alone works, and the relay answers only siggy.v1.
    let ok = [(wspost::PROTOCOL_HEADER, format!("{v1}, {token}"))];
    assert!(ws_raw(&server, "/v1/r/pk/connect", &ok).await.is_ok());
}

#[tokio::test]
async fn non_canonical_request_auth_is_a_bad_request() {
    let server = start(|_| {}).await;
    let room = pk_room();
    let peer = room.peer(Role::Responder, Permissions::ALL, now() + 3600);
    let connect = req(&peer, Op::Connect, vec![]);
    let bytes = non_canonical_auth(&connect.auth);
    assert!(RequestAuth::decode(&bytes).is_err());
    let header = siggy_proto::b64::encode(&bytes);
    assert_eq!(ws_raw(&server, "/v1/r/pk/connect", &[(wspost::AUTH_HEADER, header)]).await.unwrap_err().0, status(ErrorCode::BadRequest));
    let env = envelope(Role::Responder);
    let send = req(&peer, Op::Send, env.clone());
    let (s, body) =
        post(&server, "/v1/r/pk/send", &[(wspost::AUTH_HEADER, siggy_proto::b64::encode(&non_canonical_auth(&send.auth)))], env).await;
    assert_eq!((s, body.as_slice()), (status(ErrorCode::BadRequest), b"bad_request".as_slice()));
    // Not base64url at all.
    let (s, _) = post(&server, "/v1/r/pk/send", &[(wspost::AUTH_HEADER, "not base64!".into())], envelope(Role::Responder)).await;
    assert_eq!(s, status(ErrorCode::BadRequest));
    // WebTransport auth stream.
    let endpoint = wt_endpoint(&server).await;
    let conn = wt_raw(&endpoint, &server, "/v1/r/pk/connect").await.unwrap();
    let reply = wt_exchange(&conn, &non_canonical_auth(&req(&peer, Op::Connect, vec![]).auth)).await.unwrap();
    assert_eq!(ConnectReply::decode(&reply).unwrap(), ConnectReply::error(ErrorCode::BadRequest));
    assert_eq!(wt_close_code(&conn).await, Some(close_code(ErrorCode::BadRequest)));
}

#[tokio::test]
async fn oversized_auth_is_too_large() {
    let server = start(|_| {}).await;
    let big = "A".repeat(wspost::MAX_AUTH_HEADER + 1);
    assert_eq!(
        ws_raw(&server, "/v1/r/pk/connect", &[(wspost::AUTH_HEADER, big.clone())]).await.unwrap_err().0,
        status(ErrorCode::TooLarge)
    );
    let (s, _) = post(&server, "/v1/r/pk/send", &[(wspost::AUTH_HEADER, big)], envelope(Role::Responder)).await;
    assert_eq!(s, status(ErrorCode::TooLarge));
    let endpoint = wt_endpoint(&server).await;
    let conn = wt_raw(&endpoint, &server, "/v1/r/pk/connect").await.unwrap();
    let reply = wt_exchange(&conn, &vec![0x40; MAX_AUTH_STREAM + 1]).await;
    if let Ok(reply) = reply {
        assert_eq!(ConnectReply::decode(&reply).unwrap(), ConnectReply::error(ErrorCode::TooLarge));
    }
    assert_eq!(wt_close_code(&conn).await, Some(close_code(ErrorCode::TooLarge)));
}

#[tokio::test]
async fn webtransport_session_without_auth_times_out() {
    let server = start(|c| c.wt_auth_timeout = Duration::from_secs(1)).await;
    let endpoint = wt_endpoint(&server).await;
    let conn = wt_raw(&endpoint, &server, "/v1/r/pk/connect").await.unwrap();
    let started = std::time::Instant::now();
    assert_eq!(wt_close_code(&conn).await, Some(close_code(ErrorCode::BadRequest)));
    assert!(started.elapsed() < Duration::from_secs(5));
    assert_idle(&server).await;
}

#[tokio::test]
async fn webtransport_client_unidirectional_stream_is_a_bad_request() {
    let server = start(|_| {}).await;
    let room = pk_room();
    let peer = room.peer(Role::Responder, Permissions::ALL, now() + 3600);
    let endpoint = wt_endpoint(&server).await;
    let conn = wt_raw(&endpoint, &server, "/v1/r/pk/connect").await.unwrap();
    let reply = wt_exchange(&conn, &req(&peer, Op::Connect, vec![]).auth.encode()).await.unwrap();
    assert_eq!(ConnectReply::decode(&reply).unwrap(), ConnectReply::ok());
    let mut uni = conn.open_uni().await.unwrap().await.unwrap();
    let _ = uni.write_all(b"datagram-ish").await;
    let _ = uni.finish().await;
    assert_eq!(wt_close_code(&conn).await, Some(close_code(ErrorCode::BadRequest)));
}

#[tokio::test]
async fn unknown_paths_and_admit_are_not_found() {
    let server = start(|_| {}).await;
    let room = pk_room();
    let peer = room.peer(Role::Responder, Permissions::ALL, now() + 3600);
    // Admit is not offered: the policy has no grants (spec §7.4).
    let body = b"admit".to_vec();
    let a = wspost::encode_auth(&req(&peer, Op::Admit, body.clone()).auth);
    assert_eq!(post(&server, "/v1/r/pk/admit", &[(wspost::AUTH_HEADER, a)], body).await.0, status(ErrorCode::NotFound));
    for path in ["/v1/nope", "/v1/r/PK/connect", "/v1/r/pk/connect/", "/v2/info", "/v1/r/pk/other"] {
        let resp = http(&server).get(format!("{}{path}", server.ws_url().unwrap())).send().await.unwrap();
        assert_eq!(resp.status().as_u16(), status(ErrorCode::NotFound), "{path}");
    }
    let endpoint = wt_endpoint(&server).await;
    let code = match wt_raw(&endpoint, &server, "/v1/r/pk/admit").await {
        Ok(conn) => wt_close_code(&conn).await,
        Err(code) => code,
    };
    assert_eq!(code, Some(close_code(ErrorCode::NotFound)));
    // Unknown session paths are refused during the handshake.
    assert!(wt_raw(&endpoint, &server, "/v1/nope").await.is_err());
}

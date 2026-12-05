//! Availability of the relay before and around authentication: the
//! reviewers' experiments (docs/security/threat-model-standalone.md
//! Appendix B; docs/security/owasp-review-standalone.md §1.3) at test scale.

use std::sync::Arc;
use std::time::Duration;

use futures::SinkExt;
use siggy_binding::wspost;
use siggy_binding::wt::ConnectReply;
use siggy_proto::{ErrorCode, Op};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio_rustls::TlsConnector;
use tokio_rustls::rustls::pki_types::ServerName;
use tokio_tungstenite::tungstenite::Message;
use wtransport::quinn;
use wtransport::tls::Sha256Digest;
use wtransport::{ClientConfig, Endpoint};

use crate::common::*;

// ---------------------------------------------------------------------------
// B.1: WebTransport stream flood (TM-F-01, OW-F-01).

/// Opens up to `n` bidirectional streams, each within `wait`; returns the send
/// halves that opened.
async fn open_streams(conn: &wtransport::Connection, n: usize, wait: Duration) -> Vec<wtransport::SendStream> {
    let mut out = Vec::new();
    for _ in 0..n {
        match tokio::time::timeout(wait, async { conn.open_bi().await.ok()?.await.ok() }).await {
            Ok(Some((send, _recv))) => out.push(send),
            _ => break,
        }
    }
    out
}

/// Writes up to `n` bytes to `stream` without finishing it; returns how many
/// the peer's flow-control credit let through before the writes stalled.
async fn write_until_blocked(stream: &mut wtransport::SendStream, n: usize) -> usize {
    let chunk = vec![0x5a; 16 * 1024];
    let mut written = 0;
    while written < n {
        match tokio::time::timeout(Duration::from_millis(300), stream.write(&chunk)).await {
            Ok(Ok(k)) => written += k,
            _ => break,
        }
    }
    written
}

#[tokio::test]
async fn unauthenticated_session_gets_bounded_stream_credit() {
    let server = start(|_| {}).await;
    let (_e, conn) = wt_session(&server, "/v1/r/pk/connect").await;
    // The first stream is the auth stream: the relay waits for its
    // RequestAuth, which never comes. The others are never read.
    let mut streams = open_streams(&conn, 12, Duration::from_millis(300)).await;
    assert!(streams.len() <= 3, "{} streams granted before authentication", streams.len());
    let mut total = 0;
    for s in streams.iter_mut().skip(1) {
        let n = write_until_blocked(s, 200_000).await;
        assert!(n <= 64 * 1024, "one stream took {n} bytes");
        total += n;
    }
    assert!(total <= 64 * 1024, "an unauthenticated session buffered {total} bytes");
}

#[tokio::test]
async fn authenticated_session_gets_the_send_budget() {
    let server = start(|_| {}).await;
    let (i, r) = room();
    let mut sub_r = wt_subscribe(&server, &r).await;
    let sub_i = wt_subscribe(&server, &i).await;
    // After authentication the relay raises the stream limit: 16 concurrent
    // sends plus headroom (the CONNECT stream holds one of the 20, and the
    // finished auth stream until its last acknowledgement).
    let streams = open_streams(&sub_i.conn, 25, Duration::from_millis(500)).await;
    assert!((16..=19).contains(&streams.len()), "{} streams", streams.len());
    drop(streams);
    // A maximum-size send still fits one stream's window.
    let env = i.envelope(siggy_proto::MAX_CIPHERTEXT);
    assert_eq!(sub_i.send(&i, &env).await.code, 0);
    assert_eq!(sub_r.next_deliver(T).await.unwrap(), env);
}

// ---------------------------------------------------------------------------
// B.2: slow-body Send (TM-F-02, OW-F-03).

/// A raw TLS connection to the WebSocket listener.
async fn tls_stream(server: &siggy_host_standalone::RunningServer) -> tokio_rustls::client::TlsStream<tokio::net::TcpStream> {
    let tcp = tokio::net::TcpStream::connect(server.ws_addr.unwrap()).await.unwrap();
    let mut config = (*tls_config(server)).clone();
    config.alpn_protocols = vec![b"http/1.1".to_vec()];
    TlsConnector::from(Arc::new(config)).connect(ServerName::try_from("127.0.0.1").unwrap(), tcp).await.unwrap()
}

/// Sends the headers of a `POST /v1/r/pk/send` announcing `len` body bytes,
/// then the first body byte.
async fn start_slow_send(
    server: &siggy_host_standalone::RunningServer,
    peer: &Peer,
    len: usize,
) -> tokio_rustls::client::TlsStream<tokio::net::TcpStream> {
    let mut s = tls_stream(server).await;
    let body = peer.envelope(len - 20);
    let auth = wspost::encode_auth(&peer.auth(Op::Send, &body));
    let head = format!(
        "POST /v1/r/pk/send HTTP/1.1\r\nhost: 127.0.0.1\r\nsiggy-auth: {auth}\r\ncontent-type: application/octet-stream\r\ncontent-length: {}\r\n\r\n",
        body.len()
    );
    s.write_all(head.as_bytes()).await.unwrap();
    s.write_all(&body[..1]).await.unwrap();
    s.flush().await.unwrap();
    s
}

/// The status line of the response on `s`, if one arrives within `wait`.
async fn status_within(s: &mut tokio_rustls::client::TlsStream<tokio::net::TcpStream>, wait: Duration) -> Option<u16> {
    let mut buf = vec![0u8; 1024];
    let mut got = Vec::new();
    let deadline = tokio::time::Instant::now() + wait;
    while !got.windows(2).any(|w| w == b"\r\n") {
        match tokio::time::timeout_at(deadline, s.read(&mut buf)).await {
            Ok(Ok(0)) | Ok(Err(_)) | Err(_) => break,
            Ok(Ok(n)) => got.extend_from_slice(&buf[..n]),
        }
    }
    let line = String::from_utf8_lossy(&got);
    line.split(' ').nth(1).and_then(|c| c.parse().ok())
}

#[tokio::test]
async fn slow_send_body_is_cut_off() {
    let server = start(|c| c.send_body_timeout = Duration::from_millis(500)).await;
    let (i, _) = room();
    let mut s = start_slow_send(&server, &i, 40_000).await;
    // The relay answers at the body deadline instead of waiting forever.
    assert_eq!(status_within(&mut s, Duration::from_secs(3)).await, Some(400));
}

#[tokio::test]
async fn slow_sends_are_limited_per_source() {
    let server = start(|c| c.limits.sends_in_flight_per_source = 3).await;
    let (i, _) = room();
    let mut held = Vec::new();
    for _ in 0..3 {
        held.push(start_slow_send(&server, &i, 40_000).await);
    }
    // The fourth concurrent Send from the same source is refused before its
    // body is read.
    let mut fourth = start_slow_send(&server, &i, 40_000).await;
    assert_eq!(status_within(&mut fourth, Duration::from_secs(3)).await, Some(429));
    // A slot frees when a held Send finishes.
    drop(held.pop());
    let mut ok = false;
    for _ in 0..40 {
        tokio::time::sleep(Duration::from_millis(50)).await;
        let env = i.envelope(200);
        if post_send(&http(&server), &server, &i, &env).await.status() == 202 {
            ok = true;
            break;
        }
    }
    assert!(ok, "slot never freed");
}

// ---------------------------------------------------------------------------
// The WebSocket analog of OW-F-02: HTTP/1.1 connections that never upgrade
// (host-standalone.md §5.2).

/// A raw TLS connection whose receive buffer is small, so that responses it
/// never reads soon fill the relay's socket.
async fn tls_stream_small_buffer(server: &siggy_host_standalone::RunningServer) -> tokio_rustls::client::TlsStream<tokio::net::TcpStream> {
    let socket = tokio::net::TcpSocket::new_v4().unwrap();
    socket.set_recv_buffer_size(4096).unwrap();
    let tcp = socket.connect(server.ws_addr.unwrap()).await.unwrap();
    let mut config = (*tls_config(server)).clone();
    config.alpn_protocols = vec![b"http/1.1".to_vec()];
    TlsConnector::from(Arc::new(config)).connect(ServerName::try_from("127.0.0.1").unwrap(), tcp).await.unwrap()
}

/// Waits until the relay holds no connection, at most `wait`; returns how long it took.
async fn connections_drain(server: &siggy_host_standalone::RunningServer, wait: Duration) -> Duration {
    let started = std::time::Instant::now();
    while server.stats().connections > 0 {
        assert!(started.elapsed() < wait, "still {} connections after {:?}", server.stats().connections, started.elapsed());
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    started.elapsed()
}

const INFO_REQUEST: &[u8] = b"GET /v1/info HTTP/1.1\r\nhost: 127.0.0.1\r\n\r\n";

#[tokio::test]
async fn a_client_that_never_reads_its_responses_is_closed() {
    let server = start(|c| c.http_write_timeout = Duration::from_millis(500)).await;
    let mut s = tls_stream_small_buffer(&server).await;
    assert_eq!(server.stats().connections, 1);
    // Pipelined requests, never a read: the responses pile up until writing
    // one stalls. Without a write timeout the relay would wait forever,
    // holding the connection's TCP and global slots.
    let writer = tokio::spawn(async move {
        let burst = INFO_REQUEST.repeat(64);
        while s.write_all(&burst).await.is_ok() && s.flush().await.is_ok() {}
    });
    let took = connections_drain(&server, Duration::from_secs(20)).await;
    assert!(took < Duration::from_secs(15), "{took:?}");
    // The relay dropped the connection with requests unread: the client's
    // writes fail instead of blocking forever.
    tokio::time::timeout(Duration::from_secs(10), writer).await.expect("writes fail once the relay closes").unwrap();
}

#[tokio::test]
async fn http_connections_end_at_their_maximum_age() {
    let server = start(|c| c.http_connection_age = Duration::from_secs(1)).await;
    let (i, r) = room();
    let (mut ws, _) = ws_subscribe(&server, &r).await;
    let base = server.stats().connections;
    // A request every 200 ms, never reading: the small responses fit the
    // buffers, so no write stalls, and the header timeout never fires.
    let mut s = tls_stream(&server).await;
    assert_eq!(server.stats().connections, base + 1);
    let started = std::time::Instant::now();
    while server.stats().connections > base {
        assert!(started.elapsed() < Duration::from_secs(5), "open after {:?}", started.elapsed());
        let _ = s.write_all(INFO_REQUEST).await;
        tokio::time::sleep(Duration::from_millis(200)).await;
    }
    let took = started.elapsed();
    assert!(took >= Duration::from_millis(900) && took < Duration::from_secs(3), "{took:?}");
    // The relay answered, then closed: the responses end with EOF.
    let mut got = Vec::new();
    let _ = tokio::time::timeout(T, s.read_to_end(&mut got)).await.expect("closed");
    let text = String::from_utf8_lossy(&got);
    assert!(text.starts_with("HTTP/1.1 200"), "{}", &text[..text.len().min(200)]);
    // A WebSocket session is not an HTTP connection: it outlives the bound.
    let env = i.envelope(200);
    assert_eq!(post_send(&http(&server), &server, &i, &env).await.status(), 202);
    assert_eq!(ws_next_binary(&mut ws, T).await.unwrap(), env);
}

// ---------------------------------------------------------------------------
// OW-F-02: the lifetime timer covers opening the delivery stream.

#[tokio::test]
async fn withheld_delivery_stream_credit_still_expires() {
    let server = start(|_| {}).await;
    let expiry = now() + 2;
    let (i, _) = room_until(expiry);

    // A client that lets the relay open no stream beyond its HTTP/3 control
    // stream, so the delivery stream can never open.
    let mut config =
        ClientConfig::builder().with_bind_default().with_server_certificate_hashes([Sha256Digest::new(server.cert_hash.unwrap())]).build();
    let mut transport = quinn::TransportConfig::default();
    transport.max_concurrent_uni_streams(1u32.into());
    config.quic_config_mut().transport_config(Arc::new(transport));
    let endpoint = Endpoint::client(config).unwrap();
    let url = format!("https://127.0.0.1:{}/v1/r/pk/connect", wt_addr(&server).port());
    let conn = endpoint.connect(url).await.unwrap();
    let (mut send, mut recv) = conn.open_bi().await.unwrap().await.unwrap();
    send.write_all(&i.auth(Op::Connect, b"").encode()).await.unwrap();
    send.finish().await.unwrap();
    let reply = ConnectReply::decode(&tokio::time::timeout(T, read_all(&mut recv)).await.unwrap()).unwrap();
    assert_eq!(reply.code, 0);

    let started = std::time::Instant::now();
    let closed = tokio::time::timeout(Duration::from_secs(6), conn.closed()).await.expect("closed at expires_at");
    assert!(started.elapsed() <= Duration::from_secs(4));
    assert!(now() >= expiry);
    match closed {
        wtransport::error::ConnectionError::ApplicationClosed(c) => {
            assert_eq!(c.code().into_inner(), u64::from(ErrorCode::SessionExpired.close_code()))
        }
        other => panic!("unexpected {other:?}"),
    }
}

// ---------------------------------------------------------------------------
// TM-F-04: per-source slots only after the handshake.

/// A raw QUIC client offering `h3`, which can finish the QUIC handshake
/// without ever sending the HTTP/3 session request.
fn raw_quic(server: &siggy_host_standalone::RunningServer) -> quinn::Endpoint {
    let mut tls = (*tls_config(server)).clone();
    tls.alpn_protocols = vec![b"h3".to_vec()];
    let crypto = quinn::crypto::rustls::QuicClientConfig::try_from(tls).unwrap();
    let mut endpoint = quinn::Endpoint::client("127.0.0.1:0".parse().unwrap()).unwrap();
    endpoint.set_default_client_config(quinn::ClientConfig::new(Arc::new(crypto)));
    endpoint
}

#[tokio::test]
async fn unfinished_handshakes_do_not_take_source_slots() {
    let server = start(|c| c.limits.connections_per_source = 2).await;
    let quic = raw_quic(&server);
    let mut held = Vec::new();
    for _ in 0..3 {
        if let Ok(Ok(c)) = tokio::time::timeout(T, quic.connect(wt_addr(&server), "localhost").unwrap()).await {
            held.push(c);
        }
    }
    // The WebSocket listener still admits this address: the pending
    // WebTransport handshakes hold no per-source slot.
    let (i, r) = room();
    let _a = ws_subscribe(&server, &i).await;
    let _b = ws_subscribe(&server, &r).await;
    assert_eq!(server.stats().open_connections, 2);
    drop(held);
}

#[tokio::test]
async fn pending_handshakes_are_capped() {
    let server = start(|c| {
        c.limits.max_pending_handshakes = 2;
        // At most the cap (host-standalone.md §5.3); at the cap, Retry never comes first.
        c.limits.retry_threshold = 2;
    })
    .await;
    let quic = raw_quic(&server);
    let mut held = Vec::new();
    for _ in 0..2 {
        held.push(tokio::time::timeout(T, quic.connect(wt_addr(&server), "localhost").unwrap()).await.unwrap().unwrap());
    }
    assert_eq!(server.stats().pending_handshakes, 2);
    // The third is refused outright.
    let third = tokio::time::timeout(T, quic.connect(wt_addr(&server), "localhost").unwrap()).await.unwrap();
    assert!(third.is_err(), "third handshake admitted");
    // A handshake that ends frees its place.
    held.pop().unwrap().close(0u32.into(), b"");
    let mut ok = false;
    for _ in 0..40 {
        tokio::time::sleep(Duration::from_millis(50)).await;
        if server.stats().pending_handshakes < 2 {
            ok = tokio::time::timeout(T, quic.connect(wt_addr(&server), "localhost").unwrap()).await.unwrap().is_ok();
            break;
        }
    }
    assert!(ok);
}

#[tokio::test]
async fn retry_under_load_still_admits_real_clients() {
    // Threshold 0: every unvalidated client must first answer a Retry.
    let server = start(|c| c.limits.retry_threshold = 0).await;
    let (i, r) = room();
    let mut sub_r = wt_subscribe(&server, &r).await;
    let sub_i = wt_subscribe(&server, &i).await;
    assert!(server.stats().handshake_retries >= 2, "{:?}", server.stats());
    let env = i.envelope(200);
    assert_eq!(sub_i.send(&i, &env).await.code, 0);
    assert_eq!(sub_r.next_deliver(T).await.unwrap(), env);
}

// ---------------------------------------------------------------------------
// OW-F-04, TM-F-05: a global ceiling, and TCP sockets per source.

/// Opens a TCP connection and reports whether the relay keeps it open (it
/// closes refused connections at once).
async fn tcp_is_kept(addr: std::net::SocketAddr) -> (bool, tokio::net::TcpStream) {
    let mut tcp = tokio::net::TcpStream::connect(addr).await.unwrap();
    let mut buf = [0u8; 1];
    let kept = tokio::time::timeout(Duration::from_millis(300), tcp.read(&mut buf)).await.is_err();
    (kept, tcp)
}

#[tokio::test]
async fn global_connection_ceiling_spans_both_bindings() {
    let server = start(|c| c.limits.max_connections = 3).await;
    let addr = server.ws_addr.unwrap();
    let mut held = Vec::new();
    for _ in 0..3 {
        let (kept, tcp) = tcp_is_kept(addr).await;
        assert!(kept);
        held.push(tcp);
    }
    assert_eq!(server.stats().connections, 3);
    let (kept, _t) = tcp_is_kept(addr).await;
    assert!(!kept, "a fourth TCP connection is closed");
    // WebTransport shares the ceiling.
    let endpoint = wt_endpoint(&server).await;
    let url = format!("https://127.0.0.1:{}/v1/info", wt_addr(&server).port());
    assert!(tokio::time::timeout(T, endpoint.connect(url.clone())).await.unwrap().is_err(), "QUIC refused at the ceiling");
    // Closing one frees a place.
    drop(held.pop());
    let mut ok = false;
    for _ in 0..40 {
        tokio::time::sleep(Duration::from_millis(50)).await;
        if server.stats().connections < 3 {
            ok = tokio::time::timeout(T, endpoint.connect(url.clone())).await.unwrap().is_ok();
            break;
        }
    }
    assert!(ok);
}

#[tokio::test]
async fn sockets_per_source_but_not_for_the_trusted_proxy() {
    let server = start(|c| c.limits.sockets_per_source = 2).await;
    let addr = server.ws_addr.unwrap();
    let (a, _ta) = tcp_is_kept(addr).await;
    let (b, _tb) = tcp_is_kept(addr).await;
    let (c, _tc) = tcp_is_kept(addr).await;
    assert_eq!((a, b, c), (true, true, false));

    // Behind a trusted proxy the TCP peer is the proxy: its sockets are not
    // counted per source (its clients are, per request).
    let server = start(|c| {
        c.limits.sockets_per_source = 2;
        c.trust_proxy = Some(siggy_host_standalone::TrustProxy::Loopback);
    })
    .await;
    let mut held = Vec::new();
    for _ in 0..4 {
        let (kept, tcp) = tcp_is_kept(server.ws_addr.unwrap()).await;
        assert!(kept);
        held.push(tcp);
    }
}

/// Waits until the relay holds fewer than `n` connections.
async fn connections_below(server: &siggy_host_standalone::RunningServer, n: u64) {
    let started = std::time::Instant::now();
    while server.stats().connections >= n {
        assert!(started.elapsed() < T, "still {} connections", server.stats().connections);
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
}

#[tokio::test]
async fn websocket_sessions_keep_their_connection_slots() {
    // The upgrade ends the HTTP connection, not the TCP connection: an
    // established WebSocket session still holds its place under the global
    // ceiling (host-standalone.md §5.3), as a WebTransport session does.
    let server = start(|c| c.limits.max_connections = 2).await;
    let addr = server.ws_addr.unwrap();
    let (i, r) = room();
    let (mut ws_i, _) = ws_subscribe(&server, &i).await;
    let (ws_r, _) = ws_subscribe(&server, &r).await;
    assert_eq!(server.stats().connections, 2);
    let (kept, _t) = tcp_is_kept(addr).await;
    assert!(!kept, "a third TCP connection is closed at the ceiling");
    let endpoint = wt_endpoint(&server).await;
    let url = format!("https://127.0.0.1:{}/v1/info", wt_addr(&server).port());
    assert!(tokio::time::timeout(T, endpoint.connect(url)).await.unwrap().is_err(), "QUIC refused at the ceiling");
    // Closing a session frees its place, and the other session still works.
    drop(ws_r);
    connections_below(&server, 2).await;
    let env = r.envelope(200);
    assert_eq!(post_send(&http(&server), &server, &r, &env).await.status(), 202);
    assert_eq!(ws_next_binary(&mut ws_i, T).await.unwrap(), env);

    // The same for the sockets of one source.
    let server = start(|c| c.limits.sockets_per_source = 2).await;
    let addr = server.ws_addr.unwrap();
    let (i, r) = room();
    let (ws_i, _) = ws_subscribe(&server, &i).await;
    let (_ws_r, _) = ws_subscribe(&server, &r).await;
    let (kept, _t) = tcp_is_kept(addr).await;
    assert!(!kept, "a third socket from the same source is closed");
    drop(ws_i);
    connections_below(&server, 2).await;
    let (kept, _t) = tcp_is_kept(addr).await;
    assert!(kept, "a socket freed when the session closed");
}

// ---------------------------------------------------------------------------
// TM-F-23: WebSocket ping floods, closed with bad_request (binding-https-ws.md §5).

#[tokio::test]
async fn ping_floods_are_closed() {
    let server = start(|_| {}).await;
    let (i, _) = room();
    let (mut ws, _) = ws_subscribe(&server, &i).await;
    for _ in 0..20 {
        ws_send_text(&mut ws, r#"{"type":"ping"}"#).await;
    }
    assert_eq!(ws_close_code(&mut ws, Duration::from_secs(3)).await, Some(ErrorCode::BadRequest.close_code()));

    let (mut ws, _) = ws_subscribe(&server, &i).await;
    for _ in 0..20 {
        ws.send(Message::Ping(vec![1, 2, 3].into())).await.unwrap();
    }
    assert_eq!(ws_close_code(&mut ws, Duration::from_secs(3)).await, Some(ErrorCode::BadRequest.close_code()));
}

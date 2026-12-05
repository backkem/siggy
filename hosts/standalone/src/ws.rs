//! The HTTPS + WebSocket binding (binding-https-ws.md, binding id 0).
//!
//! - `GET /v1/info`: canonical `Info` (§3).
//! - `GET /v1/r/{scheme}/connect`: WebSocket upgrade carrying `RequestAuth`
//!   in `Siggy-Auth` or the `siggy.auth.` subprotocol (§2, §5).
//! - `POST /v1/r/{scheme}/send`: one envelope (§6).
//! - `POST /v1/r/{scheme}/admit`: `not_found`, since no grants are offered.
//! - With the doorbell (specs/doorbell-relay.md §7): `GET /v1/doorbell`
//!   (`DoorbellInfo`), `GET /v1/r/{scheme}/listen` (a WebSocket upgrade) and
//!   `POST /v1/r/{scheme}/ring`.
//!
//! Anything else is `not_found`; a query string on a `/v1/r/` path is
//! `bad_request` (core §3.2). `Siggy-Auth` and `Sec-WebSocket-Protocol`
//! values are never logged or echoed. A Connect whose `siggy.auth.`
//! subprotocol carries a `bearer` admission credential is `bad_request`
//! (§2).
//!
//! Browser access (§8): every response carries `Date` and exposes it and
//! `Siggy-Message-Id` through CORS. `Cookie` is dropped from every request
//! before anything reads it, and never logged. The relay never opts in to
//! Private Network Access.
//!
//! Resources before authentication (host-standalone.md §5): every TCP
//! connection counts against the global connection ceiling and, unless it
//! comes from the trusted proxy, against its source's sockets, until it
//! closes: a WebSocket session keeps both places after the upgrade
//! ([`HeldConnection`]). A Send takes its source's publish token and
//! in-flight slot before its body is read, and its body must arrive within
//! the Send body timeout (TM-F-02). A WebSocket client that pings faster
//! than the binding allows is closed with `bad_request` (§5, TM-F-23).
//!
//! An HTTP/1.1 connection that has not upgraded is closed once it reaches the
//! HTTP connection age, and as soon as writing a response stalls for the HTTP
//! write timeout, so a client that pipelines requests and never reads the
//! responses cannot hold its slots (host-standalone.md §5.2, the WebSocket
//! analog of OW-F-02).

use std::convert::Infallible;
use std::io;
use std::net::SocketAddr;
use std::pin::Pin;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::task::{Context, Poll};
use std::time::Duration;

use axum::Router;
use axum::body::Body;
use axum::extract::ws::{CloseFrame, Message, WebSocket, WebSocketUpgrade};
use axum::extract::{FromRequestParts, Request, State};
use axum::http::header::{CACHE_CONTROL, CONTENT_LENGTH, CONTENT_TYPE, COOKIE};
use axum::http::request::Parts;
use axum::http::{HeaderMap, HeaderName, HeaderValue, Method, StatusCode};
use axum::response::Response;
use bytes::Bytes;
use futures::{SinkExt, StreamExt};
use hyper::body::Incoming;
use hyper_util::rt::{TokioIo, TokioTimer};
use siggy_binding::wspost::{self, ControlFrame, ListenFrame, Route, cors};
use siggy_proto::{ErrorCode, LogicalRequest, Op};
use siggy_relay_core::{Limiter, Listening, Source, Subscription};
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use tokio::net::TcpListener;
use tokio_rustls::TlsAcceptor;
use tower::ServiceExt;

use crate::clock;
use crate::limiter::{ConnectionPermit, Permit, SessionPermit};
use crate::server::App;
use crate::source::{ProxyHeaderIssue, canonical_ip, source_of};

/// Time allowed for a TLS handshake or for request headers to arrive.
const HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(10);
/// Time allowed to send a close frame to a client.
const CLOSE_TIMEOUT: Duration = Duration::from_secs(2);
/// Largest client frame read: clients only send `{"type":"ping"}`
/// (binding-https-ws.md §5); anything bigger is not worth buffering.
const MAX_CLIENT_FRAME: usize = 4096;
/// Pings (text or WebSocket control frames) a client may send in a burst.
const PING_BURST: f64 = 4.0;
/// One more ping is allowed per this interval: the rate binding-https-ws.md
/// §5 and specs/doorbell-relay.md §9 allow. The burst absorbs an honest
/// client's jitter.
const PING_INTERVAL: Duration = Duration::from_secs(wspost::PING_INTERVAL_SECS);
/// Response headers exposed to scripts (binding-https-ws.md §8), `Date`
/// included, so that clients can tell the user how far off their clock is
/// (core §9).
const EXPOSE_HEADERS: &str = cors::EXPOSE_HEADERS;
/// The `bearer` admission scheme, whose static tokens must never ride in the
/// `siggy.auth.` subprotocol (binding-https-ws.md §2, admission-bearer.md).
const BEARER: &str = "bearer";

/// The TCP peer address, inserted into each request's extensions.
#[derive(Clone, Copy, Debug)]
struct PeerAddr(SocketAddr);

/// The TCP connection's [`ConnectionPermit`], shared with each of its
/// requests. The upgrade ends the HTTP connection but not the TCP
/// connection, so a Connect hands its share to the WebSocket session, which
/// holds the connection's places until the socket closes
/// (host-standalone.md §5.3).
#[derive(Clone, Debug)]
struct HeldConnection {
    _permit: Arc<ConnectionPermit>,
}

/// Accepts TCP connections until shutdown, optionally terminating TLS.
pub(crate) async fn serve(app: Arc<App>, listener: TcpListener, tls: Option<TlsAcceptor>) {
    let router = Router::new().fallback(handle).with_state(app.clone());
    loop {
        let (tcp, peer) = tokio::select! {
            _ = app.shutdown.cancelled() => break,
            accepted = listener.accept() => match accepted {
                Ok(a) => a,
                Err(e) => {
                    // Typically EMFILE; back off instead of spinning.
                    tracing::warn!(error = %e, "accept failed");
                    tokio::time::sleep(Duration::from_millis(50)).await;
                    continue;
                }
            },
        };
        // The global ceiling, and the peer's sockets unless it is the
        // trusted proxy, whose clients are told apart per request.
        let peer_ip = canonical_ip(peer.ip());
        let proxied = app.client_addr.trust.is_some_and(|t| t.trusts(peer_ip));
        let peer_src = source_of(peer_ip);
        if !proxied && app.limits.blocked(&peer_src) {
            continue;
        }
        let Ok(permit) = app.limits.connection((!proxied).then_some(&peer_src)) else {
            continue;
        };
        let _ = tcp.set_nodelay(true);
        let app = app.clone();
        let router = router.clone();
        let tls = tls.clone();
        app.tracker.clone().spawn(async move {
            match tls {
                Some(acceptor) => match tokio::time::timeout(HANDSHAKE_TIMEOUT, acceptor.accept(tcp)).await {
                    Ok(Ok(stream)) => serve_connection(app, router, stream, peer, permit).await,
                    _ => tracing::debug!("TLS handshake failed"),
                },
                None => serve_connection(app, router, tcp, peer, permit).await,
            }
        });
    }
}

/// Serves HTTP/1.1 on one connection, with WebSocket upgrades. `permit`
/// holds the connection's slots until it closes: each request carries a
/// share of it, which a WebSocket session keeps after the upgrade.
///
/// Until it upgrades, the connection lives at most `http_connection_age`: it
/// is then shut down gracefully (the request in progress finishes, with
/// `Connection: close`) and dropped at most `http_write_timeout` later. A
/// response write that stalls for `http_write_timeout` closes it at once
/// ([`WriteTimeout`]). An upgrade ends this future, so neither bound applies
/// to a WebSocket session, which ends at its `expires_at` (spec §15).
async fn serve_connection<I>(app: Arc<App>, router: Router, io: I, peer: SocketAddr, permit: ConnectionPermit)
where
    I: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
    let held = HeldConnection { _permit: Arc::new(permit) };
    let service = hyper::service::service_fn(move |mut req: hyper::Request<Incoming>| {
        req.extensions_mut().insert(PeerAddr(peer));
        req.extensions_mut().insert(held.clone());
        let router = router.clone();
        async move { Ok::<_, Infallible>(router.oneshot(req).await.unwrap_or_else(|e| match e {})) }
    });
    let upgraded = Arc::new(AtomicBool::new(false));
    let io = WriteTimeout::new(io, app.http_write_timeout, upgraded.clone());
    // Every response carries `Date` (binding-https-ws.md §8): hyper's
    // default, kept on explicitly.
    let conn = hyper::server::conn::http1::Builder::new()
        .timer(TokioTimer::new())
        .auto_date_header(true)
        .header_read_timeout(HANDSHAKE_TIMEOUT)
        .serve_connection(TokioIo::new(io), service)
        .with_upgrades();
    tokio::pin!(conn);
    let grace = tokio::select! {
        _ = conn.as_mut() => None,
        _ = app.shutdown.cancelled() => Some(app.grace),
        _ = tokio::time::sleep(app.http_connection_age) => {
            tracing::debug!("HTTP connection reached its maximum age");
            Some(app.http_write_timeout)
        }
    };
    if let Some(grace) = grace {
        conn.as_mut().graceful_shutdown();
        let _ = tokio::time::timeout(grace, conn).await;
    }
    // The IO is either dropped with the connection, or a WebSocket session's
    // now: its writes are the session's to bound.
    upgraded.store(true, Ordering::Relaxed);
}

/// The IO of one HTTP/1.1 connection: a write, flush or shutdown that makes
/// no progress for `timeout` fails with `TimedOut`, which closes the
/// connection (host-standalone.md §5.2). Reads are untouched: hyper's header
/// read timeout and the Send body timeout bound them. Once `upgraded` is set,
/// writes may wait as long as they need.
struct WriteTimeout<I> {
    io: I,
    timeout: Duration,
    upgraded: Arc<AtomicBool>,
    stalled: Option<Pin<Box<tokio::time::Sleep>>>,
}

impl<I> WriteTimeout<I> {
    fn new(io: I, timeout: Duration, upgraded: Arc<AtomicBool>) -> Self {
        WriteTimeout { io, timeout, upgraded, stalled: None }
    }

    /// Passes a ready result through; arms or checks the stall timer on
    /// `Pending`.
    fn bound<T>(&mut self, cx: &mut Context<'_>, polled: Poll<io::Result<T>>) -> Poll<io::Result<T>> {
        if polled.is_ready() || self.upgraded.load(Ordering::Relaxed) {
            self.stalled = None;
            return polled;
        }
        let timeout = self.timeout;
        let stalled = self.stalled.get_or_insert_with(|| Box::pin(tokio::time::sleep(timeout)));
        match stalled.as_mut().poll(cx) {
            Poll::Ready(()) => {
                tracing::debug!("HTTP response write stalled");
                Poll::Ready(Err(io::Error::new(io::ErrorKind::TimedOut, "response write stalled")))
            }
            Poll::Pending => Poll::Pending,
        }
    }
}

impl<I: AsyncRead + Unpin> AsyncRead for WriteTimeout<I> {
    fn poll_read(mut self: Pin<&mut Self>, cx: &mut Context<'_>, buf: &mut ReadBuf<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.io).poll_read(cx, buf)
    }
}

impl<I: AsyncWrite + Unpin> AsyncWrite for WriteTimeout<I> {
    fn poll_write(mut self: Pin<&mut Self>, cx: &mut Context<'_>, buf: &[u8]) -> Poll<io::Result<usize>> {
        let polled = Pin::new(&mut self.io).poll_write(cx, buf);
        self.bound(cx, polled)
    }

    fn poll_write_vectored(mut self: Pin<&mut Self>, cx: &mut Context<'_>, bufs: &[io::IoSlice<'_>]) -> Poll<io::Result<usize>> {
        let polled = Pin::new(&mut self.io).poll_write_vectored(cx, bufs);
        self.bound(cx, polled)
    }

    fn is_write_vectored(&self) -> bool {
        self.io.is_write_vectored()
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let polled = Pin::new(&mut self.io).poll_flush(cx);
        self.bound(cx, polled)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let polled = Pin::new(&mut self.io).poll_shutdown(cx);
        self.bound(cx, polled)
    }
}

/// Routes every request (binding-https-ws.md §1).
async fn handle(State(app): State<Arc<App>>, req: Request) -> Response {
    let (mut parts, body) = req.into_parts();
    // The relay uses no ambient credentials: browsers still send the host's
    // cookies on the WebSocket handshake, and nothing here may read or log
    // them (binding-https-ws.md §8).
    parts.headers.remove(COOKIE);
    let path = parts.uri.path();
    if parts.method == Method::OPTIONS {
        return if path.starts_with("/v1/") { preflight() } else { error(ErrorCode::NotFound) };
    }
    let path_and_query = parts.uri.path_and_query().map_or(path, |p| p.as_str());
    let Some(route) = wspost::parse_path(path_and_query) else {
        // A valid operation path with a query string is malformed, not
        // unknown: URLs carry nothing but the path (core §3.2).
        let code = match (parts.uri.query(), wspost::parse_path(path)) {
            (Some(_), Some(Route::Op { .. })) => ErrorCode::BadRequest,
            _ => ErrorCode::NotFound,
        };
        return error(code);
    };
    let peer = parts.extensions.get::<PeerAddr>().map_or(SocketAddr::from(([0, 0, 0, 0], 0)), |p| p.0);
    let header_values = parts.headers.get_all(app.client_addr.header.as_str()).iter().map(HeaderValue::as_bytes);
    let (client, issue) = app.client_addr.resolve_checked(peer, header_values);
    if let Some(issue @ (ProxyHeaderIssue::List | ProxyHeaderIssue::Repeated | ProxyHeaderIssue::Invalid)) = issue {
        // OW-F-06: the proxy header must carry exactly one address. Such
        // requests count as the proxy's own; say so once.
        if !app.proxy_header_warned.swap(true, Ordering::Relaxed) {
            tracing::warn!(
                header = app.client_addr.header.as_str(),
                ?issue,
                "the trusted proxy's client-address header does not hold exactly one address; its requests share the proxy's limits"
            );
        }
    }
    let src = source_of(client);

    match (route, &parts.method) {
        (Route::Info, &Method::GET) => info(&app, &src),
        (Route::DoorbellInfo, &Method::GET) => doorbell_info(&app, &src),
        (Route::Op { op: Op::Listen, scheme }, &Method::GET) => listen(app, parts, src, scheme).await,
        (Route::Op { op: Op::Ring, scheme }, &Method::POST) => ring(&app, &parts.headers, body, &src, scheme).await,
        (Route::Op { op: Op::Connect, scheme }, &Method::GET) => connect(app, parts, src, scheme).await,
        (Route::Op { op: Op::Send, scheme }, &Method::POST) => send(&app, &parts.headers, body, &src, scheme).await,
        // Admit is not offered: the policy has no grants (docs/implementation.md).
        _ => error(ErrorCode::NotFound),
    }
}

/// `GET /v1/info` (binding-https-ws.md §3).
fn info(app: &App, src: &Source) -> Response {
    if app.limits.request(src).is_err() {
        return error(ErrorCode::RateLimited);
    }
    if app.limits.allowance(clock::unix_now()).is_err() {
        return error(ErrorCode::Unavailable);
    }
    let Some(info) = app.info.clone() else {
        return error(ErrorCode::NotFound);
    };
    let mut r = respond(StatusCode::OK, Some(wspost::CONTENT_TYPE_CBOR), info);
    r.headers_mut().insert(CACHE_CONTROL, HeaderValue::from_static(wspost::CACHE_CONTROL_NO_STORE));
    r
}

/// `GET /v1/doorbell` (specs/doorbell-relay.md §6, §7.4).
fn doorbell_info(app: &App, src: &Source) -> Response {
    if app.limits.request(src).is_err() {
        return error(ErrorCode::RateLimited);
    }
    // Over the allowance even this says so (specs/doorbell-relay.md §4.5).
    if app.limits.allowance(clock::unix_now()).is_err() {
        return error(ErrorCode::Unavailable);
    }
    let Some(info) = app.doorbell_info.clone() else {
        return error(ErrorCode::NotFound);
    };
    let mut r = respond(StatusCode::OK, Some(wspost::CONTENT_TYPE_CBOR), info);
    r.headers_mut().insert(CACHE_CONTROL, HeaderValue::from_static(wspost::CACHE_CONTROL_NO_STORE));
    r
}

/// `POST /v1/r/{scheme}/ring` (specs/doorbell-relay.md §7.4): at most 32
/// bytes of body; `202` with an empty body.
///
/// As Send: the source's publish token and in-flight slot are taken before
/// anything else, and the body must arrive within the Send body timeout
/// (TM-F-02).
async fn ring(app: &App, headers: &HeaderMap, body: Body, src: &Source, scheme: String) -> Response {
    let admission = match app.relay.admit_ring(src) {
        Ok(a) => a,
        Err(code) => return relay_error(app, Op::Ring, code),
    };
    let auth = match post_auth(headers) {
        Ok(auth) => auth,
        Err(code) => return refuse(body, code).await,
    };
    let body = match read_body(app, headers, body, wspost::MAX_RING_BODY).await {
        Ok(b) => b,
        Err(code) => return error(code),
    };
    let req = LogicalRequest { op: Op::Ring, scheme, auth, body: body.to_vec() };
    match app.relay.ring_admitted(admission, &req) {
        Ok(_) => respond(StatusCode::ACCEPTED, None, Bytes::new()),
        Err(code) => relay_error(app, Op::Ring, code),
    }
}

/// `POST /v1/r/{scheme}/send` (binding-https-ws.md §6).
///
/// The source's publish token and in-flight slot are taken before anything
/// else, and the body must arrive within the Send body timeout (TM-F-02). A
/// Send refused there is answered at once with its body unread, so the
/// connection closes; one refused later has its body discarded first
/// ([`refuse`], [`read_body`]).
async fn send(app: &App, headers: &HeaderMap, body: Body, src: &Source, scheme: String) -> Response {
    let admission = match app.relay.admit_send(src) {
        Ok(a) => a,
        Err(code) => return relay_error(app, Op::Send, code),
    };
    let auth = match post_auth(headers) {
        Ok(auth) => auth,
        Err(code) => return refuse(body, code).await,
    };
    let body = match read_body(app, headers, body, app.relay.config().max_body()).await {
        Ok(b) => b,
        Err(code) => return error(code),
    };
    let req = LogicalRequest { op: Op::Send, scheme, auth, body: body.to_vec() };
    match app.relay.send_admitted(admission, &req, None) {
        Ok(receipt) => {
            if let Some(g) = receipt.guard {
                tracing::info!(model = ?g.model, score = g.score, len = g.len, "guard flagged a ciphertext (observe mode)");
            }
            let mut r = respond(StatusCode::ACCEPTED, None, Bytes::new());
            if let Ok(v) = HeaderValue::from_str(&receipt.message_id) {
                r.headers_mut().insert(HeaderName::from_static(wspost::MESSAGE_ID_HEADER), v);
            }
            r
        }
        Err(code) => relay_error(app, Op::Send, code),
    }
}

/// The `RequestAuth` of a POST, from its single `Siggy-Auth` header.
fn post_auth(headers: &HeaderMap) -> Result<siggy_proto::RequestAuth, ErrorCode> {
    match single_header(headers, wspost::AUTH_HEADER)? {
        Some(value) => wspost::decode_auth(value).map_err(|e| e.code()),
        None => Err(ErrorCode::BadRequest),
    }
}

/// Reads a POST body of at most `limit` bytes within the Send body timeout;
/// a longer one is `too_large`, whether its `Content-Length` says so or its
/// bytes do, and one that does not arrive in time is `bad_request`
/// (TM-F-02).
///
/// A body refused as too large is read on and discarded before the refusal
/// is sent ([`drain`]): a server that answers and closes with request bytes
/// still unread makes its TCP stack send a reset, and a client still writing
/// the body then sees the reset instead of the answer (RFC 9112 §9.6). A body
/// that is too slow is not: its sender is the reason for the timeout.
async fn read_body(app: &App, headers: &HeaderMap, body: Body, limit: usize) -> Result<Bytes, ErrorCode> {
    let declared = headers.get(CONTENT_LENGTH).and_then(|v| v.to_str().ok()).and_then(|v| v.parse::<u64>().ok());
    if declared.is_some_and(|n| n > limit as u64) {
        drain(body.into_data_stream(), 0, declared).await;
        return Err(ErrorCode::TooLarge);
    }
    let mut stream = body.into_data_stream();
    let read = async {
        let mut buf = Vec::new();
        while let Some(chunk) = stream.next().await {
            let Ok(chunk) = chunk else { return Err(None) };
            let read = buf.len().saturating_add(chunk.len());
            if read > limit {
                return Err(Some(read));
            }
            buf.extend_from_slice(&chunk);
        }
        Ok(Bytes::from(buf))
    };
    let result = tokio::time::timeout(app.send_body_timeout, read).await;
    match result {
        Ok(Ok(body)) => Ok(body),
        Ok(Err(Some(read))) => {
            drain(stream, read, None).await;
            Err(ErrorCode::TooLarge)
        }
        Ok(Err(None)) => Err(ErrorCode::BadRequest),
        Err(_elapsed) => {
            tracing::debug!("POST body not complete in time");
            Err(ErrorCode::BadRequest)
        }
    }
}

/// Answers `code` to a POST whose body is not wanted, after discarding it.
async fn refuse(body: Body, code: ErrorCode) -> Response {
    drain(body.into_data_stream(), 0, None).await;
    error(code)
}

/// Most bytes of a refused body read and discarded, and the longest time
/// spent on it. A body declared longer than this is not read at all: its
/// sender may see a reset rather than the refusal.
const DRAIN_LIMIT: usize = 256 * 1024;
const DRAIN_TIMEOUT: Duration = Duration::from_secs(2);

/// Reads and discards the rest of a refused body (`read` bytes of it read
/// already), within [`DRAIN_LIMIT`] and [`DRAIN_TIMEOUT`].
async fn drain(mut stream: axum::body::BodyDataStream, mut read: usize, declared: Option<u64>) {
    if declared.is_some_and(|n| n > DRAIN_LIMIT as u64) {
        return;
    }
    let rest = async {
        while read <= DRAIN_LIMIT {
            match stream.next().await {
                Some(Ok(chunk)) => read = read.saturating_add(chunk.len()),
                _ => break,
            }
        }
    };
    let _ = tokio::time::timeout(DRAIN_TIMEOUT, rest).await;
}

/// `GET /v1/r/{scheme}/connect` (binding-https-ws.md §5). Authentication and
/// admission failures are answered with their HTTP status before the upgrade.
/// The session keeps the TCP connection's places ([`HeldConnection`]).
async fn connect(app: Arc<App>, mut parts: Parts, src: Source, scheme: String) -> Response {
    let Ok(mut upgrade) = WebSocketUpgrade::from_request_parts(&mut parts, &()).await else {
        return error(ErrorCode::BadRequest);
    };
    let connection = parts.extensions.remove::<HeldConnection>();
    let Ok(session) = app.limits.session(&src) else {
        return error(ErrorCode::RateLimited);
    };
    let auth_header = match single_header(&parts.headers, wspost::AUTH_HEADER) {
        Ok(v) => v,
        Err(code) => return error(code),
    };
    let protocols = match joined_header(&parts.headers, wspost::PROTOCOL_HEADER) {
        Ok(v) => v,
        Err(code) => return error(code),
    };
    let carried = match wspost::connect_auth(auth_header, protocols.as_deref()) {
        Ok(c) => c,
        Err(e) => return error(e.code()),
    };
    // A static bearer token in the subprotocol would outlive its request
    // wherever the header is logged; browsers present a ticket instead (§2).
    if auth_header.is_none() && carried.auth.admission.as_ref().is_some_and(|a| a.scheme == BEARER) {
        return error(ErrorCode::BadRequest);
    }
    let req = LogicalRequest { op: Op::Connect, scheme, auth: carried.auth, body: Vec::new() };
    let sub = match app.relay.connect(&req, &src) {
        Ok(s) => s,
        Err(code) => return relay_error(&app, Op::Connect, code),
    };
    // Answer `siggy.v1` exactly, never the `siggy.auth.` token (§2).
    if carried.answer_subprotocol {
        upgrade.set_selected_protocol(HeaderValue::from_static(wspost::SUBPROTOCOL));
    }
    let token = app.tracker.token();
    upgrade
        .max_message_size(MAX_CLIENT_FRAME)
        .max_frame_size(MAX_CLIENT_FRAME)
        .on_failed_upgrade(|_| tracing::debug!("WebSocket upgrade failed"))
        .on_upgrade(move |socket| async move {
            let _token = token;
            // Released after `run_session` has dropped the socket.
            let _connection = connection;
            run_session(app, socket, sub, session).await;
        })
}

/// `GET /v1/r/{scheme}/listen` (specs/doorbell-relay.md §7.2): as Connect,
/// authentication and admission failures are answered before the upgrade.
/// The session keeps the TCP connection's places ([`HeldConnection`]), and a
/// `bearer` credential in the `siggy.auth.` subprotocol is `bad_request`, as
/// for Connect.
async fn listen(app: Arc<App>, mut parts: Parts, src: Source, scheme: String) -> Response {
    let Ok(mut upgrade) = WebSocketUpgrade::from_request_parts(&mut parts, &()).await else {
        return error(ErrorCode::BadRequest);
    };
    let connection = parts.extensions.remove::<HeldConnection>();
    let Ok(session) = app.limits.session(&src) else {
        return error(ErrorCode::RateLimited);
    };
    // The Listen ceiling (host-standalone.md §7), before authentication.
    let Ok(place) = app.limits.listen(&src) else {
        return error(ErrorCode::RateLimited);
    };
    let auth_header = match single_header(&parts.headers, wspost::AUTH_HEADER) {
        Ok(v) => v,
        Err(code) => return error(code),
    };
    let protocols = match joined_header(&parts.headers, wspost::PROTOCOL_HEADER) {
        Ok(v) => v,
        Err(code) => return error(code),
    };
    let carried = match wspost::connect_auth(auth_header, protocols.as_deref()) {
        Ok(c) => c,
        Err(e) => return error(e.code()),
    };
    if auth_header.is_none() && carried.auth.admission.as_ref().is_some_and(|a| a.scheme == BEARER) {
        return error(ErrorCode::BadRequest);
    }
    let req = LogicalRequest { op: Op::Listen, scheme, auth: carried.auth, body: Vec::new() };
    let listening = match app.relay.listen(&req, &src) {
        Ok(l) => l,
        Err(code) => return relay_error(&app, Op::Listen, code),
    };
    if carried.answer_subprotocol {
        upgrade.set_selected_protocol(HeaderValue::from_static(wspost::SUBPROTOCOL));
    }
    let token = app.tracker.token();
    upgrade
        .max_message_size(MAX_CLIENT_FRAME)
        .max_frame_size(MAX_CLIENT_FRAME)
        .on_failed_upgrade(|_| tracing::debug!("WebSocket upgrade failed"))
        .on_upgrade(move |socket| async move {
            let _token = token;
            // Released after `run_listen` has dropped the socket.
            let _connection = connection;
            let _place = place;
            run_listen(app, socket, listening, session).await;
        })
}

/// One Listen: register under the doorbell channel, announce `Subscribed`,
/// deliver rings as binary frames, answer each `{"type":"ping"}` with
/// `{"type":"pong"}` (protocol pings are answered by the WebSocket layer),
/// until `expires_at` (specs/doorbell-relay.md §4.2, §7.2, §7.3). The relay
/// sends nothing of its own between rings.
///
/// As on Connect, every write is bounded by `expires_at`, so a client that
/// does not read cannot hold the Listen past it, and pings beyond the ping
/// budget close the Listen with `bad_request` (binding-https-ws.md §5,
/// TM-F-23): each `{"type":"ping"}` is answered, so a ping flood would
/// otherwise be a flood of answers.
async fn run_listen(app: Arc<App>, socket: WebSocket, listening: Listening<Permit>, session: SessionPermit) {
    let Listening { channel, expires_at, permit, .. } = listening;
    let (mut deliveries, mut kill, membership) = app.broker.register(channel).into_parts();
    let (mut sink, mut stream) = socket.split();
    let deadline = clock::deadline(expires_at);
    let mut pings = PingBudget::new(tokio::time::Instant::now());

    let subscribed = ListenFrame::Subscribed { expires_at }.to_json();
    match tokio::time::timeout_at(deadline, sink.send(Message::Text(subscribed.into()))).await {
        Ok(Ok(())) => {}
        _ => return,
    }

    let end = loop {
        let out = tokio::select! {
            biased;
            _ = app.shutdown.cancelled() => break End::Close(ErrorCode::Unavailable),
            code = &mut kill => break End::Close(code.unwrap_or(ErrorCode::Unavailable)),
            _ = tokio::time::sleep_until(deadline) => break End::Close(ErrorCode::SessionExpired),
            ring = deliveries.recv() => match ring {
                Some(ring) => Message::Binary(ring),
                // Removed by the broker; the kill signal decides the code.
                None => break End::Close(kill.await.unwrap_or(ErrorCode::Unavailable)),
            },
            frame = stream.next() => match frame {
                None | Some(Err(_)) => break End::Broken,
                Some(Ok(Message::Text(text))) => {
                    let ping = text.len() <= wspost::MAX_LISTEN_CLIENT_FRAME
                        && matches!(ControlFrame::from_json(text.as_str()), Ok(ControlFrame::Ping));
                    if !ping || !pings.take(tokio::time::Instant::now()) {
                        break End::Close(ErrorCode::BadRequest);
                    }
                    Message::Text(wspost::PONG_FRAME.into())
                }
                Some(Ok(Message::Binary(_))) => break End::Close(ErrorCode::BadRequest),
                Some(Ok(Message::Ping(_) | Message::Pong(_))) => {
                    if !pings.take(tokio::time::Instant::now()) {
                        break End::Close(ErrorCode::BadRequest);
                    }
                    continue;
                }
                Some(Ok(Message::Close(_))) => break End::ClientClosed,
            },
        };
        match tokio::time::timeout_at(deadline, sink.send(out)).await {
            Ok(Ok(())) => {}
            Ok(Err(_)) => break End::Broken,
            Err(_) => break End::Close(ErrorCode::SessionExpired),
        }
    };

    drop(membership);

    drop(permit);
    drop(session);
    match end {
        End::Close(code) => {
            let frame = CloseFrame { code: code.close_code(), reason: code.name().into() };
            let _ = tokio::time::timeout(CLOSE_TIMEOUT, sink.send(Message::Close(Some(frame)))).await;
        }
        End::ClientClosed => {
            let _ = tokio::time::timeout(CLOSE_TIMEOUT, sink.close()).await;
        }
        End::Broken => {}
    }
}

/// How a WebSocket session ended.
enum End {
    /// The relay closes with this code (spec §12.2).
    Close(ErrorCode),
    /// The client sent a close frame.
    ClientClosed,
    /// The connection broke.
    Broken,
}

/// One Connect session: register, announce `Subscribed`, deliver until the
/// session ends (binding-https-ws.md §5, host-standalone.md §3).
async fn run_session(app: Arc<App>, socket: WebSocket, sub: Subscription<Permit>, session: SessionPermit) {
    let Subscription { channel, expires_at, permit, .. } = sub;
    let (mut deliveries, mut kill, membership) = app.broker.register(channel).into_parts();
    let (mut sink, mut stream) = socket.split();
    let deadline = clock::deadline(expires_at);

    // Registered first, so `Subscribed` is never early (spec §12.1). A
    // client that does not read cannot hold the session past expires_at.
    let subscribed = ControlFrame::Subscribed { expires_at }.to_json();
    tokio::select! {
        biased;
        _ = tokio::time::sleep_until(deadline) => return,
        sent = sink.send(Message::Text(subscribed.into())) => if sent.is_err() {
            return;
        },
    }

    let end = tokio::select! {
        biased;
        _ = app.shutdown.cancelled() => End::Close(ErrorCode::Unavailable),
        code = &mut kill => End::Close(code.unwrap_or(ErrorCode::Unavailable)),
        _ = tokio::time::sleep_until(deadline) => End::Close(ErrorCode::SessionExpired),
        end = async {
            loop {
                let Some(envelope) = deliveries.recv().await else {
                    // Removed by the broker; the kill signal decides the code.
                    return std::future::pending::<End>().await;
                };
                if sink.send(Message::Binary(envelope)).await.is_err() {
                    return End::Broken;
                }
            }
        } => end,
        end = read_client(&mut stream) => end,
    };

    drop(membership);
    drop(permit);
    drop(session);
    match end {
        End::Close(code) => {
            let frame = CloseFrame { code: code.close_code(), reason: code.name().into() };
            let _ = tokio::time::timeout(CLOSE_TIMEOUT, sink.send(Message::Close(Some(frame)))).await;
        }
        End::ClientClosed => {
            let _ = tokio::time::timeout(CLOSE_TIMEOUT, sink.close()).await;
        }
        End::Broken => {}
    }
}

/// Reads client frames: `{"type":"ping"}` is ignored, a close ends the
/// session, anything else is `bad_request` (binding-https-ws.md §5). Pings,
/// text or WebSocket control frames, beyond [`PING_BURST`] plus one per
/// [`PING_INTERVAL`] close the session with `bad_request`, as the binding
/// allows for a client that pings too often (§5, TM-F-23).
async fn read_client<S>(stream: &mut S) -> End
where
    S: futures::Stream<Item = Result<Message, axum::Error>> + Unpin,
{
    let mut pings = PingBudget::new(tokio::time::Instant::now());
    loop {
        let ping = match stream.next().await {
            None | Some(Err(_)) => return End::Broken,
            Some(Ok(Message::Text(text))) => match ControlFrame::from_json(text.as_str()) {
                Ok(ControlFrame::Ping) => true,
                _ => return End::Close(ErrorCode::BadRequest),
            },
            Some(Ok(Message::Binary(_))) => return End::Close(ErrorCode::BadRequest),
            Some(Ok(Message::Ping(_) | Message::Pong(_))) => true,
            Some(Ok(Message::Close(_))) => return End::ClientClosed,
        };
        if ping && !pings.take(tokio::time::Instant::now()) {
            return End::Close(ErrorCode::BadRequest);
        }
    }
}

/// A token bucket for one session's pings.
struct PingBudget {
    tokens: f64,
    at: tokio::time::Instant,
}

impl PingBudget {
    fn new(now: tokio::time::Instant) -> Self {
        PingBudget { tokens: PING_BURST, at: now }
    }

    fn take(&mut self, now: tokio::time::Instant) -> bool {
        let dt = now.saturating_duration_since(self.at).as_secs_f64();
        self.tokens = (self.tokens + dt / PING_INTERVAL.as_secs_f64()).min(PING_BURST);
        self.at = now;
        if self.tokens >= 1.0 {
            self.tokens -= 1.0;
            true
        } else {
            false
        }
    }
}

/// The value of a header that may appear at most once; a repeated header is
/// `bad_request` (binding-https-ws.md §2: `RequestAuth` exactly once).
fn single_header<'a>(headers: &'a HeaderMap, name: &str) -> Result<Option<&'a str>, ErrorCode> {
    let mut values = headers.get_all(name).iter();
    let Some(first) = values.next() else {
        return Ok(None);
    };
    if values.next().is_some() {
        return Err(ErrorCode::BadRequest);
    }
    first.to_str().map(Some).map_err(|_| ErrorCode::BadRequest)
}

/// All values of a list-valued header, joined with commas.
fn joined_header(headers: &HeaderMap, name: &str) -> Result<Option<String>, ErrorCode> {
    let mut out: Option<String> = None;
    for v in headers.get_all(name) {
        let v = v.to_str().map_err(|_| ErrorCode::BadRequest)?;
        match &mut out {
            Some(s) => {
                s.push(',');
                s.push_str(v);
            }
            None => out = Some(v.to_owned()),
        }
    }
    Ok(out)
}

/// A relay-core error, with the failed operation's offers for admission
/// errors (spec §12.2).
fn relay_error(app: &App, op: Op, code: ErrorCode) -> Response {
    tracing::debug!(op = op.segment(), code = code.name(), "request refused");
    match code {
        ErrorCode::AdmissionRequired | ErrorCode::AdmissionRejected => error_with(code, &app.relay.offers(op)),
        _ => error(code),
    }
}

fn error(code: ErrorCode) -> Response {
    error_with(code, &[])
}

/// An error response (binding-https-ws.md §7).
fn error_with(code: ErrorCode, offers: &[siggy_proto::Offer]) -> Response {
    let e = wspost::error_response(code, offers);
    let status = StatusCode::from_u16(e.status).unwrap_or(StatusCode::BAD_REQUEST);
    respond(status, Some(e.content_type), Bytes::from(e.body))
}

/// A response with the CORS headers every `/v1/` response carries
/// (binding-https-ws.md §8). hyper adds `Date`.
fn respond(status: StatusCode, content_type: Option<&'static str>, body: Bytes) -> Response {
    let mut r = Response::new(Body::from(body));
    *r.status_mut() = status;
    let h = r.headers_mut();
    if let Some(ct) = content_type {
        h.insert(CONTENT_TYPE, HeaderValue::from_static(ct));
    }
    h.insert(HeaderName::from_static(cors::ALLOW_ORIGIN_HEADER), HeaderValue::from_static(cors::ALLOW_ORIGIN));
    h.insert(HeaderName::from_static(cors::EXPOSE_HEADERS_HEADER), HeaderValue::from_static(EXPOSE_HEADERS));
    r
}

/// A CORS preflight answer (binding-https-ws.md §8). It never carries
/// `Access-Control-Allow-Private-Network`: the relay does not opt in to
/// Private Network Access, whatever the request asks.
fn preflight() -> Response {
    let mut r = respond(StatusCode::NO_CONTENT, None, Bytes::new());
    let h = r.headers_mut();
    h.insert(HeaderName::from_static(cors::ALLOW_METHODS_HEADER), HeaderValue::from_static(cors::ALLOW_METHODS));
    h.insert(HeaderName::from_static(cors::ALLOW_HEADERS_HEADER), HeaderValue::from_static(cors::ALLOW_HEADERS));
    h.insert(HeaderName::from_static(cors::MAX_AGE_HEADER), HeaderValue::from_static(cors::MAX_AGE));
    r
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;

    #[test]
    fn single_header_rules() {
        let mut h = HeaderMap::new();
        assert_eq!(single_header(&h, "siggy-auth"), Ok(None));
        h.append("siggy-auth", HeaderValue::from_static("abc"));
        assert_eq!(single_header(&h, "siggy-auth"), Ok(Some("abc")));
        h.append("siggy-auth", HeaderValue::from_static("def"));
        assert_eq!(single_header(&h, "siggy-auth"), Err(ErrorCode::BadRequest));
        let mut bad = HeaderMap::new();
        bad.insert("siggy-auth", HeaderValue::from_bytes(b"\xff").unwrap());
        assert_eq!(single_header(&bad, "siggy-auth"), Err(ErrorCode::BadRequest));
    }

    #[test]
    fn joined_header_rules() {
        let mut h = HeaderMap::new();
        assert_eq!(joined_header(&h, "sec-websocket-protocol"), Ok(None));
        h.append("sec-websocket-protocol", HeaderValue::from_static("siggy.v1"));
        h.append("sec-websocket-protocol", HeaderValue::from_static("siggy.auth.x"));
        assert_eq!(joined_header(&h, "sec-websocket-protocol"), Ok(Some("siggy.v1,siggy.auth.x".into())));
    }

    #[test]
    fn ping_budget() {
        let t0 = tokio::time::Instant::now();
        let mut b = PingBudget::new(t0);
        for _ in 0..4 {
            assert!(b.take(t0));
        }
        assert!(!b.take(t0), "burst spent");
        // Finding #33 (docs/security/README.md): one per 15 s after the
        // burst, the rate the binding allows; it was one per 5 s.
        assert!(!b.take(t0 + Duration::from_secs(6)), "not one per 5 s");
        assert!(!b.take(t0 + Duration::from_secs(14)));
        assert!(b.take(t0 + Duration::from_secs(16)), "one more after 15 s");
        // A client pinging every 15 s never runs out.
        let mut b = PingBudget::new(t0);
        for i in 0..100u64 {
            assert!(b.take(t0 + Duration::from_secs(15 * i)));
        }
    }

    #[test]
    fn cors_exposes_the_binding_headers_and_date() {
        let exposed: Vec<&str> = EXPOSE_HEADERS.split(", ").collect();
        for h in cors::EXPOSE_HEADERS.split(", ") {
            assert!(exposed.contains(&h), "{h}");
        }
        assert!(exposed.contains(&"date"));
        let r = error(ErrorCode::NotFound);
        assert_eq!(r.headers()[cors::EXPOSE_HEADERS_HEADER], EXPOSE_HEADERS);
        for r in [preflight(), error(ErrorCode::BadRequest)] {
            assert!(r.headers().keys().all(|k| !k.as_str().contains("private-network")));
        }
    }

    #[test]
    fn error_bodies() {
        let r = error(ErrorCode::PlaintextSuspected);
        assert_eq!(r.status(), 422);
        assert_eq!(r.headers()[CONTENT_TYPE], "text/plain");
        assert_eq!(r.headers()[cors::ALLOW_ORIGIN_HEADER], "*");
        let p = preflight();
        assert_eq!(p.status(), 204);
        assert_eq!(p.headers()[cors::MAX_AGE_HEADER], "3600");
    }
}

//! The WebTransport binding (binding-webtransport.md, binding id 1).
//!
//! - `/v1/info`: one uni stream with the `Info` frame, then close with 0 (§3).
//! - `/v1/r/{scheme}/connect`: accepted before authentication; the first
//!   bidi stream carries `RequestAuth`, answered with `ConnectReply`; on
//!   success one uni delivery stream carries `Subscribed` and `Deliver`
//!   frames, and each later bidi stream is one `SendRequest` (§5, §6).
//! - `/v1/r/{scheme}/admit`: closed with `not_found` (no grants offered).
//!
//! Resources before authentication (§2; host-standalone.md §5):
//!
//! - every arriving QUIC connection counts against the global connection
//!   ceiling, and its handshake against the pending-handshake cap, with QUIC
//!   Retry above a threshold;
//! - the per-source connection slot is taken only once the QUIC handshake
//!   and the session request are complete, so packets from a spoofed address
//!   cannot use up that address's slots (TM-F-04);
//! - the transport grants an unauthenticated session a few streams and a
//!   small receive window ([`transport`]), raised only after a successful
//!   Connect (TM-F-01);
//! - every await is bounded: the handshake and replies by timeouts, the rest
//!   of a Connect session by its `expires_at`, including opening the
//!   delivery stream (OW-F-02).
//!
//! Before the relay closes an established Connect session (expiry, slow
//! consumer, shutdown, or any other relay-initiated close after
//! `Subscribed`), it writes a `Closing` frame with the close code and
//! finishes the delivery stream (§5). wtransport 0.7 then closes the QUIC
//! connection with the same application error code; it cannot send a
//! `CLOSE_WEBTRANSPORT_SESSION` capsule, so browsers learn the code only from
//! the `Closing` frame. When a delivery write was cut off mid-frame (a slow
//! consumer whose stream is blocked), a `Closing` frame cannot follow; the
//! delivery stream is reset with the close code instead. A session that
//! reaches `expires_at` before its delivery stream opens is closed with
//! `session_expired` without one.

use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

use siggy_binding::wspost::{self, Route};
use siggy_binding::wt::{self, ConnectReply, SendRequest, SendResponse, transport};
use siggy_proto::{ErrorCode, LogicalRequest, Op, RequestAuth};
use siggy_relay_core::{Limiter, Source, Subscription, VerifiedCredential};
use tokio::task::JoinSet;
use wtransport::endpoint::endpoint_side::Server as ServerSide;
use wtransport::endpoint::{IncomingSession, SessionRequest};
use wtransport::quinn;
use wtransport::{Connection, Endpoint, Identity, RecvStream, SendStream, VarInt};

use crate::clock;
use crate::limiter::{ConnectionPermit, Handshake, HandshakePermit, SessionPermit};
use crate::server::App;
use crate::source::{canonical_ip, source_of};

/// Time allowed for the QUIC handshake and the session request.
const HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(10);
/// Time allowed to write and acknowledge a reply.
const REPLY_TIMEOUT: Duration = Duration::from_secs(5);
/// How long the relay waits, after a final reply, for the client to close
/// the session itself before closing it.
const LINGER: Duration = Duration::from_secs(1);
/// Time allowed to write, and have acknowledged, the `Closing` frame.
const CLOSING_TIMEOUT: Duration = Duration::from_secs(2);
/// Keep-alive interval, below the idle timeout.
const KEEP_ALIVE: Duration = Duration::from_secs(10);
/// Idle timeout of a QUIC connection.
const IDLE_TIMEOUT: Duration = Duration::from_secs(30);

/// The QUIC transport configuration: the pre-authentication budget of
/// binding-webtransport.md §2 ([`transport`]). [`authenticated`] raises it
/// for a session that passed Connect.
fn transport_config() -> std::io::Result<quinn::TransportConfig> {
    let mut t = quinn::TransportConfig::default();
    t.max_concurrent_bidi_streams(quinn::VarInt::from_u32(transport::PRE_AUTH_BIDI_STREAMS))
        .max_concurrent_uni_streams(quinn::VarInt::from_u32(transport::UNI_STREAMS))
        .stream_receive_window(quinn::VarInt::from_u32(transport::STREAM_WINDOW))
        .receive_window(quinn::VarInt::from_u32(transport::PRE_AUTH_WINDOW))
        .send_window(u64::from(transport::SEND_WINDOW))
        .datagram_receive_buffer_size(Some(transport::DATAGRAM_BUFFER))
        .keep_alive_interval(Some(KEEP_ALIVE))
        .max_idle_timeout(Some(quinn::IdleTimeout::try_from(IDLE_TIMEOUT).map_err(|_| std::io::Error::other("invalid idle timeout"))?));
    Ok(t)
}

/// Raises an authenticated Connect session's transport budget to the
/// authenticated values of binding-webtransport.md §2.
fn authenticated(conn: &Connection) {
    let quic = conn.quic_connection();
    quic.set_max_concurrent_bi_streams(quinn::VarInt::from_u32(transport::BIDI_STREAMS));
    quic.set_receive_window(quinn::VarInt::from_u32(transport::CONNECTION_WINDOW));
}

/// Binds the WebTransport endpoint.
pub(crate) fn bind(addr: SocketAddr, identity: Identity) -> std::io::Result<Endpoint<ServerSide>> {
    let config = wtransport::ServerConfig::builder().with_bind_address(addr).with_custom_transport(identity, transport_config()?).build();
    Endpoint::server(config)
}

/// Accepts sessions until shutdown.
pub(crate) async fn serve(app: Arc<App>, endpoint: Endpoint<ServerSide>) {
    loop {
        let incoming = tokio::select! {
            _ = app.shutdown.cancelled() => break,
            incoming = endpoint.accept() => incoming,
        };
        let src = source_of(canonical_ip(incoming.remote_address().ip()));
        if app.limits.blocked(&src) {
            incoming.ignore();
            continue;
        }
        let Ok(connection) = app.limits.connection(None) else {
            incoming.refuse();
            continue;
        };
        let validated = incoming.remote_address_validated();
        let handshake = match app.limits.handshake(&src, validated) {
            Handshake::Admit(permit) => permit,
            // Only asked for unvalidated addresses; wtransport panics otherwise.
            Handshake::Retry if !validated => {
                incoming.retry();
                continue;
            }
            Handshake::Retry | Handshake::Refuse => {
                incoming.refuse();
                continue;
            }
        };
        let task_app = app.clone();
        app.tracker.spawn(session(task_app, incoming, src, connection, handshake));
    }
    // Sessions close themselves with `unavailable`; give them the grace
    // period, then close whatever is left.
    let _ = tokio::time::timeout(app.grace, app.tracker.wait()).await;
    endpoint.close(VarInt::from_u32(u32::from(ErrorCode::Unavailable.close_code())), b"unavailable");
    let _ = tokio::time::timeout(Duration::from_secs(1), endpoint.wait_idle()).await;
}

/// One incoming session, from handshake to close. `_connection` holds the
/// global connection slot for the whole session.
async fn session(app: Arc<App>, incoming: IncomingSession, src: Source, _connection: ConnectionPermit, handshake: HandshakePermit) {
    let request = tokio::select! {
        _ = app.shutdown.cancelled() => return,
        r = tokio::time::timeout(HANDSHAKE_TIMEOUT, incoming) => match r {
            Ok(Ok(request)) => request,
            _ => return,
        },
    };
    drop(handshake);
    // The per-source slot, now that the peer has completed a handshake from
    // its address (TM-F-04).
    let Ok(permit) = app.limits.session(&src) else {
        let _ = tokio::time::timeout(REPLY_TIMEOUT, request.too_many_requests()).await;
        return;
    };
    let path = request.path().to_owned();
    match wspost::parse_path(&path) {
        Some(Route::Info) => info_session(&app, request, &src).await,
        Some(Route::Op { op: Op::Connect, scheme }) => connect_session(app, request, src, scheme, permit).await,
        Some(Route::Op { op: Op::Admit, .. }) => {
            // Admit is not offered (no grants).
            if let Some(conn) = accept(request).await {
                close(&conn, ErrorCode::NotFound);
            }
        }
        Some(Route::Op { op: Op::Send, .. }) => not_found(request).await,
        // The doorbell has no WebTransport mapping (specs/doorbell-relay.md §7.5).
        Some(Route::Op { op: Op::Listen | Op::Ring, .. } | Route::DoorbellInfo) => not_found(request).await,
        None => {
            let base = path.split_once('?').map_or(path.as_str(), |(p, _)| p);
            if base != path && matches!(wspost::parse_path(base), Some(Route::Op { .. })) {
                // A query string on an operation path: malformed (core §3.2).
                if let Some(conn) = accept(request).await {
                    close(&conn, ErrorCode::BadRequest);
                }
            } else {
                not_found(request).await;
            }
        }
    }
}

/// Accepts a session request, within [`REPLY_TIMEOUT`].
async fn accept(request: SessionRequest) -> Option<Connection> {
    tokio::time::timeout(REPLY_TIMEOUT, request.accept()).await.ok()?.ok()
}

/// Refuses a session request with 404, within [`REPLY_TIMEOUT`].
async fn not_found(request: SessionRequest) {
    let _ = tokio::time::timeout(REPLY_TIMEOUT, request.not_found()).await;
}

/// An Info session (binding-webtransport.md §3).
async fn info_session(app: &App, request: SessionRequest, src: &Source) {
    if app.limits.request(src).is_err() {
        let _ = tokio::time::timeout(REPLY_TIMEOUT, request.too_many_requests()).await;
        return;
    }
    let Some(conn) = accept(request).await else {
        return;
    };
    // Over the allowance, every answer is `unavailable`, Info's included
    // (specs/doorbell-relay.md §4.5, host-standalone.md §7).
    if app.limits.allowance(clock::unix_now()).is_err() {
        close(&conn, ErrorCode::Unavailable);
        return;
    }
    let Some(info) = &app.info else {
        close(&conn, ErrorCode::NotFound);
        return;
    };
    let frame = wt::encode_frame(wt::FRAME_INFO, info);
    let written = tokio::time::timeout(REPLY_TIMEOUT, async {
        let mut stream = conn.open_uni().await.ok()?.await.ok()?;
        stream.write_all(&frame).await.ok()?;
        stream.finish().await.ok()
    })
    .await;
    if matches!(written, Ok(Some(()))) {
        let _ = tokio::time::timeout(LINGER, conn.closed()).await;
    }
    conn.close(VarInt::from_u32(0), b"");
}

/// Why reading the auth stream failed.
enum AuthFail {
    /// Reply with this code on the auth stream (if any), then close with it.
    Code(ErrorCode, Option<SendStream>),
    /// The session went away.
    Gone,
}

/// A Connect session (binding-webtransport.md §5). `_permit` holds the
/// source's connection slot for the whole session.
async fn connect_session(app: Arc<App>, request: SessionRequest, src: Source, scheme: String, _permit: SessionPermit) {
    let Some(conn) = accept(request).await else {
        return;
    };
    let first = tokio::select! {
        _ = app.shutdown.cancelled() => {
            close(&conn, ErrorCode::Unavailable);
            return;
        }
        r = tokio::time::timeout(app.wt_auth_timeout, read_auth(&conn)) => r,
    };
    let (reply, auth) = match first {
        Err(_elapsed) => return close(&conn, ErrorCode::BadRequest),
        Ok(Err(AuthFail::Gone)) => return,
        Ok(Err(AuthFail::Code(code, reply))) => return fail(&conn, reply, code).await,
        Ok(Ok(v)) => v,
    };

    let req = LogicalRequest { op: Op::Connect, scheme: scheme.clone(), auth, body: Vec::new() };
    let sub = match app.relay.connect(&req, &src) {
        Ok(sub) => sub,
        Err(code) => {
            tracing::debug!(code = code.name(), "WebTransport connect refused");
            return fail(&conn, Some(reply), code).await;
        }
    };
    drop(req);
    let Subscription { channel, expires_at, permit, credential, .. } = sub;
    let credential = Arc::new(credential);
    // From here on the session ends at expires_at, whatever the client does
    // (spec §15), including while the delivery stream is being opened.
    let deadline = clock::deadline(expires_at);
    authenticated(&conn);

    // Registered first, so `Subscribed` is never early (spec §12.1).
    let (mut deliveries, mut kill, membership) = app.broker.register(channel).into_parts();
    let setup = async {
        let mut reply = reply;
        reply.write_all(&ConnectReply::ok().encode()).await.ok()?;
        app.tracker.spawn(async move {
            let _ = tokio::time::timeout(REPLY_TIMEOUT, reply.finish()).await;
        });
        let mut uni = conn.open_uni().await.ok()?.await.ok()?;
        uni.write_all(&wt::subscribed_frame(expires_at)).await.ok()?;
        Some(uni)
    };
    let mut uni = tokio::select! {
        biased;
        _ = app.shutdown.cancelled() => return close(&conn, ErrorCode::Unavailable),
        _ = tokio::time::sleep_until(deadline) => return close(&conn, ErrorCode::SessionExpired),
        uni = setup => match uni {
            Some(uni) => uni,
            None => return,
        },
    };

    let mut sends = JoinSet::new();
    // Set while a Deliver frame is partly written: cancelling the write then
    // leaves the stream mid-frame.
    let mut in_flight = false;
    let end = tokio::select! {
        biased;
        _ = app.shutdown.cancelled() => Some(ErrorCode::Unavailable),
        code = &mut kill => Some(code.unwrap_or(ErrorCode::Unavailable)),
        _ = tokio::time::sleep_until(deadline) => Some(ErrorCode::SessionExpired),
        end = async {
            loop {
                let Some(envelope) = deliveries.recv().await else {
                    // Removed by the broker; the kill signal decides the code.
                    return std::future::pending::<Option<ErrorCode>>().await;
                };
                in_flight = true;
                if uni.write_all(&wt::deliver_frame(&envelope)).await.is_err() {
                    return None;
                }
                in_flight = false;
            }
        } => end,
        end = accept_streams(&app, &conn, &src, &scheme, &credential, &mut sends) => end,
    };
    drop(membership);
    drop(permit);
    sends.abort_all();
    if let Some(code) = end {
        closing(&conn, &mut uni, in_flight, code).await;
        close(&conn, code);
    }
}

/// Announces a relay-initiated close on the delivery stream (§5): a
/// `Closing` frame and FIN, acknowledged, then a short wait for the client to
/// close first. A stream left mid-frame is reset with the code instead.
async fn closing(conn: &Connection, uni: &mut SendStream, in_flight: bool, code: ErrorCode) {
    let close_code = code.close_code();
    if in_flight {
        let _ = uni.reset(VarInt::from_u32(u32::from(close_code)));
        return;
    }
    let frame = wt::closing_frame(close_code);
    let written = tokio::time::timeout(CLOSING_TIMEOUT, async {
        uni.write_all(&frame).await.ok()?;
        uni.finish().await.ok()
    })
    .await;
    if matches!(written, Ok(Some(()))) {
        let _ = tokio::time::timeout(LINGER, conn.closed()).await;
    }
}

/// Reads the auth stream: the session's first stream, one canonical
/// `RequestAuth` of at most [`wt::MAX_AUTH_STREAM`] bytes, then FIN.
async fn read_auth(conn: &Connection) -> Result<(SendStream, RequestAuth), AuthFail> {
    tokio::select! {
        bi = conn.accept_bi() => {
            let (send, mut recv) = bi.map_err(|_| AuthFail::Gone)?;
            match read_to_end(&mut recv, wt::MAX_AUTH_STREAM).await {
                Ok(bytes) => match wt::decode_auth(&bytes) {
                    Ok(auth) => Ok((send, auth)),
                    Err(e) => Err(AuthFail::Code(e.code(), Some(send))),
                },
                Err(ReadFail::TooLarge) => Err(AuthFail::Code(ErrorCode::TooLarge, Some(send))),
                Err(ReadFail::Broken) => Err(AuthFail::Gone),
            }
        }
        uni = conn.accept_uni() => match uni {
            Ok(_) => Err(AuthFail::Code(ErrorCode::BadRequest, None)),
            Err(_) => Err(AuthFail::Gone),
        },
    }
}

/// Accepts client streams of an established Connect session: each bidi
/// stream is one send; a uni stream is `bad_request` (§6). Returns the close
/// code, or `None` when the session is gone.
async fn accept_streams(
    app: &Arc<App>,
    conn: &Connection,
    src: &Source,
    scheme: &str,
    credential: &Arc<VerifiedCredential>,
    sends: &mut JoinSet<()>,
) -> Option<ErrorCode> {
    loop {
        while sends.try_join_next().is_some() {}
        while sends.len() >= transport::MAX_CONCURRENT_SENDS {
            sends.join_next().await;
        }
        tokio::select! {
            bi = conn.accept_bi() => {
                let (send, recv) = bi.ok()?;
                sends.spawn(handle_send(app.clone(), src.clone(), scheme.to_owned(), credential.clone(), send, recv));
            }
            uni = conn.accept_uni() => {
                uni.ok()?;
                return Some(ErrorCode::BadRequest);
            }
        }
    }
}

/// One send stream: `SendRequest` in, `SendResponse` out (§6). The source
/// gate runs before the stream is read; the session's verified credential
/// spares the relay re-verifying it (TM-F-05).
async fn handle_send(
    app: Arc<App>,
    src: Source,
    scheme: String,
    credential: Arc<VerifiedCredential>,
    mut send: SendStream,
    mut recv: RecvStream,
) {
    let response = match app.relay.admit_send(&src) {
        Err(code) => {
            recv.stop(VarInt::from_u32(u32::from(code.close_code())));
            SendResponse::error(code)
        }
        Ok(admission) => {
            let limit = wt::max_send_request(app.relay.config().max_body());
            match tokio::time::timeout(app.send_body_timeout, read_to_end(&mut recv, limit)).await {
                Err(_) => SendResponse::error(ErrorCode::BadRequest),
                Ok(Err(ReadFail::Broken)) => return,
                Ok(Err(ReadFail::TooLarge)) => {
                    recv.stop(VarInt::from_u32(u32::from(ErrorCode::TooLarge.close_code())));
                    SendResponse::error(ErrorCode::TooLarge)
                }
                Ok(Ok(bytes)) => match SendRequest::decode_with_limit(&bytes, limit) {
                    Err(e) => SendResponse::error(e.code()),
                    Ok(request) => {
                        let req = request.into_logical(&scheme, credential.credential());
                        match app.relay.send_admitted(admission, &req, Some(&credential)) {
                            Ok(receipt) => {
                                if let Some(g) = receipt.guard {
                                    tracing::info!(model = ?g.model, score = g.score, len = g.len, "guard flagged a ciphertext (observe mode)");
                                }
                                SendResponse::accepted(receipt.message_id)
                            }
                            Err(code) => {
                                tracing::debug!(code = code.name(), "WebTransport send refused");
                                SendResponse::error(code)
                            }
                        }
                    }
                },
            }
        }
    };
    let _ = tokio::time::timeout(REPLY_TIMEOUT, async {
        send.write_all(&response.encode()).await.ok()?;
        send.finish().await.ok()
    })
    .await;
}

enum ReadFail {
    TooLarge,
    Broken,
}

/// Reads a stream to FIN, refusing more than `limit` bytes.
async fn read_to_end(recv: &mut RecvStream, limit: usize) -> Result<Vec<u8>, ReadFail> {
    let mut out = Vec::new();
    let mut buf = vec![0u8; 16 * 1024];
    loop {
        match recv.read(&mut buf).await {
            Ok(Some(n)) => {
                if out.len() + n > limit {
                    return Err(ReadFail::TooLarge);
                }
                out.extend_from_slice(&buf[..n]);
            }
            Ok(None) => return Ok(out),
            Err(_) => return Err(ReadFail::Broken),
        }
    }
}

/// Writes a failure `ConnectReply` (if there is an auth stream), lets the
/// client read it, then closes with the error's close code (§5).
async fn fail(conn: &Connection, reply: Option<SendStream>, code: ErrorCode) {
    if let Some(mut stream) = reply {
        let bytes = ConnectReply::error(code).encode();
        let written = tokio::time::timeout(REPLY_TIMEOUT, async {
            stream.write_all(&bytes).await.ok()?;
            stream.finish().await.ok()
        })
        .await;
        if matches!(written, Ok(Some(()))) {
            let _ = tokio::time::timeout(LINGER, conn.closed()).await;
        }
    }
    close(conn, code);
}

/// Closes the session with a spec §12.2 close code.
fn close(conn: &Connection, code: ErrorCode) {
    conn.close(VarInt::from_u32(u32::from(code.close_code())), code.name().as_bytes());
}

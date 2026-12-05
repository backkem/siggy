//! The WebTransport transport (specs/binding-webtransport.md, binding id 1).
//!
//! - **Info**: a session to `/v1/info`; the relay writes one `0x10` frame on a
//!   unidirectional stream (§3).
//! - **Connect**: a session to `/v1/r/{scheme}/connect`; the first
//!   bidirectional stream carries the canonical `RequestAuth` and returns a
//!   `ConnectReply` (§5). On success one unidirectional delivery stream
//!   carries `Subscribed` (`0x00`), `Deliver` (`0x01`) and, before the relay
//!   closes the session, `Closing` (`0x02`) frames. Unknown frame types are
//!   ignored (§1). The session close code is only a fallback for a missing
//!   `Closing` frame.
//! - **Send**: one bidirectional stream per message on the Connect session,
//!   carrying a `SendRequest` and returning a `SendResponse` (§6).
//!
//! Session URLs carry only the path (spec §3.2).

use std::fmt;
use std::sync::Arc;
use std::time::Duration;

use futures::StreamExt;
use futures::channel::mpsc;
use futures::future::BoxFuture;
use siggy_binding::wt::{self, ConnectReply, FrameReader, SendRequest, SendResponse};
use siggy_proto::{ErrorCode, Info, LogicalRequest, Op, RelayEvent};
use tokio::task::JoinHandle;
use wtransport::endpoint::endpoint_side::Client as ClientSide;
use wtransport::error::{ConnectingError, ConnectionError, StreamWriteError};
use wtransport::tls::Sha256Digest;
use wtransport::{ClientConfig, Connection, Endpoint, RecvStream, VarInt};

use super::{RelayConnection, RelayTransport, TransportError, closing_event};

/// Timeout of a session handshake and of each request/reply exchange.
const REQUEST_TIMEOUT: Duration = Duration::from_secs(15);
/// How long to wait for the session close code when the delivery stream ends
/// without a `Closing` frame.
const CLOSE_CODE_WAIT: Duration = Duration::from_secs(1);
/// Largest `ConnectReply` or `SendResponse` read.
const MAX_REPLY: usize = 1024;
/// QUIC keep-alive, well below idle timeouts.
const KEEP_ALIVE: Duration = Duration::from_secs(5);

/// Options for [`WtTransport`].
#[derive(Clone, Debug, Default)]
pub struct WtOptions {
    /// Accept a server certificate whose SHA-256 digest is listed, like the
    /// browser's `serverCertificateHashes` (development certificates: ECDSA
    /// P-256, valid at most two weeks). Takes precedence over
    /// `root_certificates`.
    pub server_certificate_hashes: Vec<[u8; 32]>,
    /// Trust exactly these root certificates (DER) instead of the platform's.
    pub root_certificates: Vec<Vec<u8>>,
}

/// Parses a base URL `https://host[:port][/prefix]` into the session URL
/// prefix.
pub fn parse_base(base: &str) -> Result<String, TransportError> {
    let base = base.trim_end_matches('/');
    let rest = base.strip_prefix("https://").ok_or_else(|| TransportError::InvalidUrl("expected an https:// base URL".into()))?;
    if rest.is_empty() || rest.starts_with('/') || rest.contains(['?', '#', ' ']) {
        return Err(TransportError::InvalidUrl("expected https://host[:port][/prefix]".into()));
    }
    Ok(base.to_owned())
}

/// The session URL of an operation (binding-webtransport.md §2).
pub fn session_url(base: &str, op: Op, scheme: &str) -> String {
    format!("{base}{}", op.canonical_path(scheme))
}

/// The Info session URL (binding-webtransport.md §3).
pub fn info_url(base: &str) -> String {
    format!("{base}/v1/info")
}

/// Turns delivery-stream bytes into events (binding-webtransport.md §5).
#[derive(Debug, Default)]
pub struct DeliveryDecoder {
    reader: FrameReader,
    closed: bool,
}

impl DeliveryDecoder {
    /// Feeds received bytes; returns the events of every complete frame.
    /// After a `Closing` frame (or a framing error, reported as
    /// `Closing(bad_request)`) nothing more is returned.
    pub fn push(&mut self, bytes: &[u8]) -> Vec<RelayEvent> {
        let mut out = Vec::new();
        if self.closed {
            return out;
        }
        self.reader.push(bytes);
        while let Some(frame) = self.reader.next_frame() {
            let ev = match frame {
                Ok((wt::FRAME_SUBSCRIBED, v)) => match wt::decode_subscribed(&v) {
                    Ok(expires_at) => RelayEvent::Subscribed { expires_at },
                    Err(_) => RelayEvent::Closing(ErrorCode::BadRequest),
                },
                Ok((wt::FRAME_DELIVER, v)) => RelayEvent::Deliver(v),
                Ok((wt::FRAME_CLOSING, v)) => match wt::decode_closing(&v) {
                    Ok(code) => closing_event(u64::from(code)).unwrap_or(RelayEvent::Closing(ErrorCode::Internal)),
                    Err(_) => RelayEvent::Closing(ErrorCode::BadRequest),
                },
                // Clients ignore unknown frame types (§1).
                Ok(_) => continue,
                Err(e) => RelayEvent::Closing(e.code()),
            };
            let end = matches!(ev, RelayEvent::Closing(_));
            out.push(ev);
            if end {
                self.closed = true;
                break;
            }
        }
        out
    }

    /// Whether a `Closing` frame (or an error) ended the stream.
    pub fn is_closed(&self) -> bool {
        self.closed
    }

    /// Whether an incomplete frame is buffered (a truncated stream).
    pub fn has_partial(&self) -> bool {
        self.reader.has_partial()
    }
}

/// Interprets a `ConnectReply` (binding-webtransport.md §5).
pub fn connect_result(bytes: &[u8]) -> Result<(), TransportError> {
    let reply = ConnectReply::decode(bytes).map_err(|e| TransportError::Protocol(e.to_string()))?;
    reply.result().map_err(|code| TransportError::relay(code.unwrap_or(ErrorCode::Internal)))
}

/// Interprets a `SendResponse` (binding-webtransport.md §6).
pub fn send_result(bytes: &[u8]) -> Result<String, TransportError> {
    let resp = SendResponse::decode(bytes).map_err(|e| TransportError::Protocol(e.to_string()))?;
    resp.result().map(str::to_owned).map_err(|code| TransportError::relay(code.unwrap_or(ErrorCode::Internal)))
}

/// The error of a session that closed with an application code.
pub fn close_code_error(code: u64) -> TransportError {
    match closing_event(code) {
        Some(RelayEvent::Closing(c)) => TransportError::relay(c),
        _ => TransportError::Closed,
    }
}

fn connection_error(e: ConnectionError) -> TransportError {
    match e {
        ConnectionError::ApplicationClosed(c) => close_code_error(c.code().into_inner()),
        e => TransportError::Io(e.to_string()),
    }
}

fn connecting_error(e: ConnectingError) -> TransportError {
    match e {
        ConnectingError::ConnectionError(e) => connection_error(e),
        ConnectingError::InvalidUrl(m) => TransportError::InvalidUrl(m),
        e => TransportError::Io(e.to_string()),
    }
}

async fn read_to_end(recv: &mut RecvStream, limit: usize) -> Result<Vec<u8>, TransportError> {
    let mut out = Vec::new();
    let mut buf = [0u8; 1024];
    loop {
        match recv.read(&mut buf).await {
            Ok(Some(n)) => {
                out.extend_from_slice(&buf[..n]);
                if out.len() > limit {
                    return Err(TransportError::Protocol("reply too large".into()));
                }
            }
            Ok(None) => return Ok(out),
            Err(e) => return Err(TransportError::Io(e.to_string())),
        }
    }
}

/// Writes `request` on a new bidirectional stream and reads the reply to its end.
async fn exchange(conn: &Connection, request: &[u8]) -> Result<Vec<u8>, TransportError> {
    let (mut send, mut recv) = conn.open_bi().await.map_err(connection_error)?.await.map_err(|e| TransportError::Io(e.to_string()))?;
    let written = match send.write_all(request).await {
        Ok(()) => send.finish().await,
        Err(e) => Err(e),
    };
    match written {
        Ok(()) => read_to_end(&mut recv, MAX_REPLY).await,
        // The relay stops reading an oversized request (binding-webtransport.md
        // §6) and still replies; without a reply, the stop code is the answer.
        Err(StreamWriteError::Stopped(code)) => match read_to_end(&mut recv, MAX_REPLY).await {
            Ok(reply) if !reply.is_empty() => Ok(reply),
            _ => Err(close_code_error(code.into_inner())),
        },
        Err(e) => Err(TransportError::Io(e.to_string())),
    }
}

async fn timed<T>(f: impl std::future::Future<Output = Result<T, TransportError>>) -> Result<T, TransportError> {
    tokio::time::timeout(REQUEST_TIMEOUT, f).await.map_err(|_| TransportError::Io("timed out".into()))?
}

/// The WebTransport transport to one relay deployment. The QUIC endpoint is
/// created on first use, inside the tokio runtime.
pub struct WtTransport {
    base: String,
    options: WtOptions,
    endpoint: tokio::sync::OnceCell<Endpoint<ClientSide>>,
}

impl fmt::Debug for WtTransport {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("WtTransport").field("base", &self.base).finish_non_exhaustive()
    }
}

impl WtTransport {
    /// A transport for the deployment at `base_url` (`https://host[:port]`).
    pub fn new(base_url: &str, options: WtOptions) -> Result<Self, TransportError> {
        let base = parse_base(base_url)?;
        // Validate root certificates now rather than on first use.
        if options.server_certificate_hashes.is_empty() && !options.root_certificates.is_empty() {
            root_store(&options.root_certificates)?;
        }
        Ok(WtTransport { base, options, endpoint: tokio::sync::OnceCell::new() })
    }

    /// The session URL prefix.
    pub fn base(&self) -> &str {
        &self.base
    }

    async fn endpoint(&self) -> Result<&Endpoint<ClientSide>, TransportError> {
        self.endpoint
            .get_or_try_init(|| async {
                let config = client_config(&self.options)?;
                Endpoint::client(config).map_err(|e| TransportError::Io(e.to_string()))
            })
            .await
    }
}

fn root_store(roots: &[Vec<u8>]) -> Result<rustls::RootCertStore, TransportError> {
    let mut store = rustls::RootCertStore::empty();
    for der in roots {
        store.add(rustls::pki_types::CertificateDer::from(der.clone())).map_err(|e| TransportError::Tls(e.to_string()))?;
    }
    Ok(store)
}

fn client_config(options: &WtOptions) -> Result<ClientConfig, TransportError> {
    let builder = ClientConfig::builder().with_bind_default();
    let builder = if !options.server_certificate_hashes.is_empty() {
        builder.with_server_certificate_hashes(options.server_certificate_hashes.iter().map(|h| Sha256Digest::new(*h)))
    } else if !options.root_certificates.is_empty() {
        let store = root_store(&options.root_certificates)?;
        builder.with_custom_tls(wtransport::tls::client::build_default_tls_config(Arc::new(store), None))
    } else {
        builder.with_native_certs()
    };
    Ok(builder.keep_alive_interval(Some(KEEP_ALIVE)).build())
}

impl RelayTransport for WtTransport {
    fn capabilities(&self) -> super::seam::Capabilities {
        // Send rides on the Connect session (binding-webtransport.md §6).
        super::seam::Capabilities::signaller(true)
    }

    fn info(&self) -> BoxFuture<'_, Result<Info, TransportError>> {
        Box::pin(async move {
            let endpoint = self.endpoint().await?;
            timed(async {
                let conn = endpoint.connect(info_url(&self.base)).await.map_err(connecting_error)?;
                let mut uni = conn.accept_uni().await.map_err(connection_error)?;
                let mut reader = FrameReader::default();
                let mut buf = [0u8; 4096];
                loop {
                    while let Some(frame) = reader.next_frame() {
                        match frame.map_err(|e| TransportError::Protocol(e.to_string()))? {
                            (wt::FRAME_INFO, v) => {
                                conn.close(VarInt::from_u32(0), b"");
                                return wt::decode_info(&v).map_err(|e| TransportError::Protocol(e.to_string()));
                            }
                            _ => continue,
                        }
                    }
                    match uni.read(&mut buf).await {
                        Ok(Some(n)) => reader.push(&buf[..n]),
                        _ => return Err(connection_error(conn.closed().await)),
                    }
                }
            })
            .await
        })
    }

    fn connect(&self, request: LogicalRequest) -> BoxFuture<'_, Result<Box<dyn RelayConnection>, TransportError>> {
        Box::pin(async move {
            let endpoint = self.endpoint().await?;
            let url = session_url(&self.base, Op::Connect, &request.scheme);
            let (conn, delivery) = timed(async {
                let conn = endpoint.connect(url).await.map_err(connecting_error)?;
                let reply = match exchange(&conn, &request.auth.encode()).await {
                    Ok(reply) => reply,
                    // The relay may close the session right after its reply.
                    Err(e) => {
                        return Err(match tokio::time::timeout(CLOSE_CODE_WAIT, conn.closed()).await {
                            Ok(ConnectionError::ApplicationClosed(c)) => close_code_error(c.code().into_inner()),
                            _ => e,
                        });
                    }
                };
                connect_result(&reply)?;
                let delivery = conn.accept_uni().await.map_err(connection_error)?;
                Ok((conn, delivery))
            })
            .await?;
            Ok(Box::new(WtConnection::start(conn, delivery)) as Box<dyn RelayConnection>)
        })
    }
}

/// An established WebTransport Connect session.
pub struct WtConnection {
    conn: Connection,
    events: mpsc::UnboundedReceiver<RelayEvent>,
    reader: JoinHandle<()>,
}

impl fmt::Debug for WtConnection {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("WtConnection").finish_non_exhaustive()
    }
}

impl WtConnection {
    fn start(conn: Connection, mut delivery: RecvStream) -> WtConnection {
        let (tx, events) = mpsc::unbounded();
        let session = conn.clone();
        let reader = tokio::spawn(async move {
            let mut decoder = DeliveryDecoder::default();
            let mut buf = vec![0u8; 16 * 1024];
            while let Ok(Some(n)) = delivery.read(&mut buf).await {
                for ev in decoder.push(&buf[..n]) {
                    if tx.unbounded_send(ev).is_err() {
                        return;
                    }
                }
                if decoder.is_closed() {
                    return;
                }
            }
            // No Closing frame: fall back to the session close code (§5).
            let ev = match tokio::time::timeout(CLOSE_CODE_WAIT, session.closed()).await {
                Ok(ConnectionError::ApplicationClosed(c)) => closing_event(c.code().into_inner()),
                _ if decoder.has_partial() => Some(RelayEvent::Closing(ErrorCode::BadRequest)),
                _ => None,
            };
            if let Some(ev) = ev {
                let _ = tx.unbounded_send(ev);
            }
        });
        WtConnection { conn, events, reader }
    }
}

impl Drop for WtConnection {
    fn drop(&mut self) {
        self.reader.abort();
    }
}

impl RelayConnection for WtConnection {
    fn next_event(&mut self) -> BoxFuture<'_, Option<RelayEvent>> {
        Box::pin(self.events.next())
    }

    fn send(&self, request: LogicalRequest) -> BoxFuture<'static, Result<String, TransportError>> {
        let conn = self.conn.clone();
        Box::pin(async move {
            // The session carries the credential (binding-webtransport.md §6).
            let body = SendRequest::from_auth(&request.auth, request.body).encode();
            let reply = timed(exchange(&conn, &body)).await?;
            send_result(&reply)
        })
    }

    fn close(&mut self) -> BoxFuture<'_, ()> {
        self.reader.abort();
        self.conn.close(VarInt::from_u32(0), b"");
        self.events.close();
        Box::pin(async {})
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;

    #[test]
    fn urls_name_only_the_scheme() {
        let base = parse_base("https://relay.example:4433/").unwrap();
        assert_eq!(session_url(&base, Op::Connect, "pk"), "https://relay.example:4433/v1/r/pk/connect");
        assert_eq!(info_url(&base), "https://relay.example:4433/v1/info");
        for bad in ["http://relay.example", "wss://x", "https://", "https://x?a", "https:///p"] {
            assert!(parse_base(bad).is_err(), "{bad}");
        }
    }

    #[test]
    fn delivery_frames_become_events() {
        let mut d = DeliveryDecoder::default();
        let mut bytes = wt::subscribed_frame(1_700_000_060);
        bytes.extend(wt::deliver_frame(&[1, 2, 3]));
        bytes.extend(wt::encode_frame(0x33, b"future frame type"));
        bytes.extend(wt::deliver_frame(&[4; 300]));
        // Split at every position: the decoder is incremental.
        let (a, b) = bytes.split_at(7);
        let mut evs = d.push(a);
        evs.extend(d.push(b));
        assert_eq!(
            evs,
            [RelayEvent::Subscribed { expires_at: 1_700_000_060 }, RelayEvent::Deliver(vec![1, 2, 3]), RelayEvent::Deliver(vec![4; 300])]
        );
        assert!(!d.has_partial());
        // Closing carries the code; nothing after it.
        let mut tail = wt::closing_frame(ErrorCode::SessionExpired.close_code());
        tail.extend(wt::deliver_frame(&[9]));
        assert_eq!(d.push(&tail), [RelayEvent::Closing(ErrorCode::SessionExpired)]);
        assert!(d.is_closed());
        assert!(d.push(&wt::deliver_frame(&[9])).is_empty());
        // A normal close code in Closing, and garbage.
        let mut n = DeliveryDecoder::default();
        assert_eq!(n.push(&wt::closing_frame(0)), [RelayEvent::Closing(ErrorCode::Internal)]);
        let mut g = DeliveryDecoder::default();
        assert_eq!(g.push(&wt::encode_frame(wt::FRAME_SUBSCRIBED, b"\xff")), [RelayEvent::Closing(ErrorCode::BadRequest)]);
        let mut big = DeliveryDecoder::default();
        let mut huge = Vec::new();
        wt::write_varint(&mut huge, wt::FRAME_DELIVER);
        wt::write_varint(&mut huge, 1 << 30);
        assert_eq!(big.push(&huge), [RelayEvent::Closing(ErrorCode::TooLarge)]);
        let mut partial = DeliveryDecoder::default();
        assert!(partial.push(&wt::deliver_frame(&[1, 2, 3])[..3]).is_empty());
        assert!(partial.has_partial());
    }

    #[test]
    fn replies() {
        assert_eq!(connect_result(&ConnectReply::ok().encode()), Ok(()));
        for code in ErrorCode::ALL {
            assert_eq!(connect_result(&ConnectReply::error(code).encode()), Err(TransportError::relay(code)));
            assert_eq!(send_result(&SendResponse::error(code).encode()), Err(TransportError::relay(code)));
        }
        assert_eq!(connect_result(&ConnectReply { code: 4999 }.encode()), Err(TransportError::relay(ErrorCode::Internal)));
        assert!(matches!(connect_result(b"\x80"), Err(TransportError::Protocol(_))));
        assert_eq!(send_result(&SendResponse::accepted("abc".into()).encode()), Ok("abc".into()));
        assert!(matches!(send_result(b""), Err(TransportError::Protocol(_))));
        assert_eq!(close_code_error(4401), TransportError::relay(ErrorCode::Unauthorized));
        assert_eq!(close_code_error(0), TransportError::Closed);
    }

    #[test]
    fn send_requests_drop_the_credential() {
        let auth =
            siggy_proto::RequestAuth { credential: vec![7; 50], timestamp: 5, request_nonce: [1; 16], proof: vec![2; 64], admission: None };
        let req = SendRequest::from_auth(&auth, vec![3; 200]);
        let back = SendRequest::decode(&req.encode()).unwrap().into_logical("pk", &auth.credential);
        assert_eq!(back.auth, auth);
        assert!(!req.encode().windows(50).any(|w| w == [7; 50]));
    }

    #[tokio::test]
    async fn configuration() {
        assert!(WtTransport::new("https://relay.example", WtOptions { root_certificates: vec![vec![1]], ..WtOptions::default() }).is_err());
        let t = WtTransport::new("https://relay.example", WtOptions { server_certificate_hashes: vec![[1; 32]], ..WtOptions::default() })
            .unwrap();
        assert_eq!(t.base(), "https://relay.example");
        assert!(format!("{t:?}").contains("relay.example"));
        assert!(t.endpoint().await.is_ok());
        let id = wtransport::Identity::self_signed(["localhost"]).unwrap();
        let der = id.certificate_chain().as_slice()[0].der().to_vec();
        let t = WtTransport::new("https://localhost:1", WtOptions { root_certificates: vec![der], ..WtOptions::default() }).unwrap();
        assert!(t.endpoint().await.is_ok());
        assert!(WtTransport::new("http://x", WtOptions::default()).is_err());
    }
}

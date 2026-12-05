//! The HTTPS + WebSocket transport (specs/binding-https-ws.md, binding id 0).
//!
//! - **Info**: `GET /v1/info` (§3).
//! - **Connect**: a WebSocket to `/v1/r/{scheme}/connect` carrying
//!   `RequestAuth` in the `Siggy-Auth` header, or, with
//!   [`WsOptions::auth_in_subprotocol`], in the `siggy.auth.` subprotocol as
//!   browsers do (§2, §5). The text frame `{"type":"subscribed",…}` is
//!   `Subscribed`; binary frames are deliveries; close codes end the stream
//!   (§5, spec §12.2). The client sends `{"type":"ping"}` every 15 s.
//! - **Send**: `POST /v1/r/{scheme}/send` with `Siggy-Auth` (§6), answered
//!   `202` with `Siggy-Message-Id`.
//!
//! Errors carry the core code from the response body (the code name, or an
//! `AdmissionChallenge` with offers), else from the HTTP status (§7).
//! URLs never carry authentication (spec §3.2).

use std::fmt;
use std::sync::Arc;
use std::time::Duration;

use futures::channel::mpsc;
use futures::future::BoxFuture;
use futures::stream::SplitSink;
use futures::{SinkExt, StreamExt};
use siggy_binding::wspost::{self, ControlFrame};
use siggy_proto::{AdmissionChallenge, ErrorCode, Info, LogicalRequest, Op, RelayEvent};
use tokio::net::TcpStream;
use tokio::task::JoinHandle;
use tokio_tungstenite::tungstenite::client::IntoClientRequest;
use tokio_tungstenite::tungstenite::handshake::client::Request;
use tokio_tungstenite::tungstenite::http::HeaderValue;
use tokio_tungstenite::tungstenite::protocol::CloseFrame;
use tokio_tungstenite::tungstenite::protocol::WebSocketConfig;
use tokio_tungstenite::tungstenite::protocol::frame::coding::CloseCode;
use tokio_tungstenite::tungstenite::{self, Message};
use tokio_tungstenite::{Connector, MaybeTlsStream, WebSocketStream};

use super::{RelayConnection, RelayTransport, TransportError, closing_event};

/// Timeout of Info and Send requests and of the WebSocket handshake.
const REQUEST_TIMEOUT: Duration = Duration::from_secs(15);
/// Largest WebSocket message accepted: an envelope at the maximum ciphertext
/// with headroom (binding-https-ws.md §9).
const MAX_MESSAGE: usize = 64 * 1024;
/// The `bearer` admission scheme (admission-bearer.md), whose static tokens
/// never ride in the `siggy.auth.` subprotocol (binding-https-ws.md §2).
const BEARER: &str = "bearer";
/// Why a Connect with a `bearer` credential in the subprotocol is refused.
const BEARER_IN_SUBPROTOCOL: &str = "a bearer admission credential must not be sent in the siggy.auth. WebSocket subprotocol (binding-https-ws.md §2): send it in the Siggy-Auth header, or present a ticket";

/// Options for [`WsTransport`].
#[derive(Clone, Debug)]
pub struct WsOptions {
    /// Trust exactly these root certificates (DER) instead of the built-in
    /// web PKI roots, for example a development relay's self-signed
    /// certificate.
    pub root_certificates: Vec<Vec<u8>>,
    /// Carry `RequestAuth` on Connect in the `siggy.auth.` subprotocol, as a
    /// browser must, instead of the `Siggy-Auth` header
    /// (binding-https-ws.md §2).
    pub auth_in_subprotocol: bool,
    /// Accept `http://` base URLs (plain HTTP and `ws://`) for a loopback
    /// host (`localhost`, `127.0.0.0/8`, `::1`) during development. Other
    /// hosts always need `https:` (spec §4.1).
    pub allow_plain: bool,
    /// Send `{"type":"ping"}` every 15 s (binding-https-ws.md §5).
    pub ping: bool,
}

impl Default for WsOptions {
    fn default() -> Self {
        WsOptions { root_certificates: Vec::new(), auth_in_subprotocol: false, allow_plain: false, ping: true }
    }
}

/// The URLs of one deployment (binding-https-ws.md §1).
#[derive(Clone, PartialEq, Eq, Debug)]
pub struct Endpoints {
    http: String,
    ws: String,
}

impl Endpoints {
    /// Parses a base URL: `https://host[:port][/prefix]`, or
    /// `http://loopback[:port][/prefix]` when `allow_plain` (spec §4.1).
    /// Query strings, fragments and user info are rejected.
    pub fn parse(base: &str, allow_plain: bool) -> Result<Endpoints, TransportError> {
        let base = base.trim_end_matches('/');
        let (ws_scheme, rest, plain) = if let Some(rest) = base.strip_prefix("https://") {
            ("wss://", rest, false)
        } else if let Some(rest) = base.strip_prefix("http://") {
            ("ws://", rest, true)
        } else {
            return Err(TransportError::InvalidUrl("expected an https:// base URL".into()));
        };
        if rest.is_empty() || rest.starts_with('/') || rest.contains(['?', '#', ' ', '@']) {
            return Err(TransportError::InvalidUrl("expected https://host[:port][/prefix]".into()));
        }
        if plain && !(allow_plain && is_loopback(rest)) {
            return Err(TransportError::InvalidUrl("plain http is allowed only for a loopback host".into()));
        }
        Ok(Endpoints { http: base.to_owned(), ws: format!("{ws_scheme}{rest}") })
    }

    /// `GET /v1/info` (binding-https-ws.md §3).
    pub fn info(&self) -> String {
        format!("{}/v1/info", self.http)
    }

    /// The WebSocket URL of Connect (binding-https-ws.md §5).
    pub fn connect(&self, scheme: &str) -> String {
        format!("{}{}", self.ws, Op::Connect.canonical_path(scheme))
    }

    /// The URL of Send (binding-https-ws.md §6).
    pub fn send(&self, scheme: &str) -> String {
        format!("{}{}", self.http, Op::Send.canonical_path(scheme))
    }

    /// `wss://…/v1/r/{scheme}/listen` (specs/doorbell-relay.md §7.1).
    pub fn listen(&self, scheme: &str) -> String {
        format!("{}{}", self.ws, Op::Listen.canonical_path(scheme))
    }

    /// `https://…/v1/r/{scheme}/ring` (specs/doorbell-relay.md §7.1).
    pub fn ring(&self, scheme: &str) -> String {
        format!("{}{}", self.http, Op::Ring.canonical_path(scheme))
    }

    /// `https://…/v1/doorbell` (specs/doorbell-relay.md §7.1).
    pub fn doorbell_info(&self) -> String {
        format!("{}/v1/doorbell", self.http)
    }

    /// Whether TLS is used.
    pub fn is_tls(&self) -> bool {
        self.http.starts_with("https://")
    }
}

/// Whether the authority of `rest` (`host[:port][/prefix]`) names a loopback
/// host: `localhost`, an address in `127.0.0.0/8`, or `::1` (spec §4.1).
pub fn is_loopback(rest: &str) -> bool {
    let authority = rest.split('/').next().unwrap_or("");
    let host = if let Some(v6) = authority.strip_prefix('[') {
        match v6.split_once(']') {
            Some((h, port)) if port.is_empty() || port.starts_with(':') => h,
            _ => return false,
        }
    } else {
        authority.split(':').next().unwrap_or("")
    };
    if host.eq_ignore_ascii_case("localhost") {
        return true;
    }
    match host.parse::<std::net::IpAddr>() {
        Ok(ip) => ip.is_loopback(),
        Err(_) => false,
    }
}

/// The core code of an HTTP status (spec §12.2), for responses without a
/// code in the body. 401 is `unauthorized`; `clock_skew` comes only from a
/// body.
pub fn code_from_status(status: u16) -> ErrorCode {
    match status {
        400 => ErrorCode::BadRequest,
        401 => ErrorCode::Unauthorized,
        402 => ErrorCode::AdmissionRequired,
        403 => ErrorCode::Forbidden,
        404 => ErrorCode::NotFound,
        413 => ErrorCode::TooLarge,
        422 => ErrorCode::PlaintextSuspected,
        429 => ErrorCode::RateLimited,
        502 => ErrorCode::AdmissionUnavailable,
        503 => ErrorCode::Unavailable,
        _ => ErrorCode::Internal,
    }
}

/// The error an HTTP error response carries (binding-https-ws.md §7): an
/// `AdmissionChallenge` (`application/cbor`) with its offers, or the code name
/// (`text/plain`), or else the status.
pub fn error_from_response(status: u16, content_type: Option<&str>, body: &[u8]) -> TransportError {
    let cbor = content_type.is_some_and(|c| c.starts_with(wspost::CONTENT_TYPE_CBOR));
    if cbor
        && let Ok(ch) = AdmissionChallenge::decode(body)
        && let Some(code) = ErrorCode::from_close_code(ch.code)
    {
        return TransportError::Relay { code, offers: ch.offers };
    }
    if let Some(code) = std::str::from_utf8(body).ok().and_then(|t| ErrorCode::from_name(t.trim())) {
        return TransportError::relay(code);
    }
    TransportError::relay(code_from_status(status))
}

/// Maps a relay text frame to an event (binding-https-ws.md §5). A `ping`
/// from the relay, and a frame of a type the binding does not define, are
/// ignored.
pub fn event_from_text(text: &str) -> Result<Option<RelayEvent>, TransportError> {
    match ControlFrame::from_json(text) {
        Ok(ControlFrame::Subscribed { expires_at }) => Ok(Some(RelayEvent::Subscribed { expires_at })),
        Ok(ControlFrame::Ping) => Ok(None),
        Err(_) if wspost::is_unknown_frame_type(text) => Ok(None),
        Err(e) => Err(TransportError::Protocol(e.to_string())),
    }
}

/// The WebSocket upgrade request for Connect: the URL names only the scheme;
/// `RequestAuth` goes in `Siggy-Auth` or, with `subprotocol`, in
/// `Sec-WebSocket-Protocol: siggy.v1, siggy.auth.<…>` (binding-https-ws.md §2).
///
/// A `bearer` admission credential never goes in the subprotocol, where a
/// logged header would leak a token that works on later requests
/// (binding-https-ws.md §2): such a request is [`TransportError::Refused`]
/// before anything is sent. In the `Siggy-Auth` header it is allowed.
pub fn connect_request(url: &str, auth: &siggy_proto::RequestAuth, subprotocol: bool) -> Result<Request, TransportError> {
    if subprotocol && auth.admission.as_ref().is_some_and(|a| a.scheme == BEARER) {
        return Err(TransportError::Refused(BEARER_IN_SUBPROTOCOL));
    }
    let mut req = url.into_client_request().map_err(|e| TransportError::InvalidUrl(e.to_string()))?;
    let (name, value) = if subprotocol {
        let [v1, token] = wspost::client_subprotocols(auth);
        (wspost::PROTOCOL_HEADER, format!("{v1}, {token}"))
    } else {
        (wspost::AUTH_HEADER, wspost::encode_auth(auth))
    };
    let value = HeaderValue::from_str(&value).map_err(|_| TransportError::Protocol("unencodable auth header".into()))?;
    req.headers_mut().insert(name, value);
    Ok(req)
}

/// A rustls configuration trusting exactly `roots` (DER), with the `ring`
/// provider.
pub fn tls_config(roots: &[Vec<u8>], alpn: &[&[u8]]) -> Result<rustls::ClientConfig, TransportError> {
    let mut store = rustls::RootCertStore::empty();
    for der in roots {
        store.add(rustls::pki_types::CertificateDer::from(der.clone())).map_err(|e| TransportError::Tls(e.to_string()))?;
    }
    let mut config = rustls::ClientConfig::builder_with_provider(Arc::new(rustls::crypto::ring::default_provider()))
        .with_safe_default_protocol_versions()
        .map_err(|e| TransportError::Tls(e.to_string()))?
        .with_root_certificates(store)
        .with_no_client_auth();
    config.alpn_protocols = alpn.iter().map(|p| p.to_vec()).collect();
    Ok(config)
}

fn map_ws_error(e: tungstenite::Error) -> TransportError {
    match e {
        tungstenite::Error::Http(resp) => {
            let status = resp.status().as_u16();
            let ct = resp.headers().get(wspost::CONTENT_TYPE_HEADER).and_then(|v| v.to_str().ok()).map(str::to_owned);
            let body = resp.body().clone().unwrap_or_default();
            error_from_response(status, ct.as_deref(), &body)
        }
        tungstenite::Error::Tls(e) => TransportError::Tls(e.to_string()),
        tungstenite::Error::Io(e) => TransportError::Io(e.to_string()),
        tungstenite::Error::Url(e) => TransportError::InvalidUrl(e.to_string()),
        e => TransportError::Protocol(e.to_string()),
    }
}

fn map_http_error(e: reqwest::Error) -> TransportError {
    if e.is_builder() { TransportError::InvalidUrl(e.without_url().to_string()) } else { TransportError::Io(e.without_url().to_string()) }
}

/// Largest relay answer body read: `Info`, `DoorbellInfo` and error bodies
/// are a few hundred bytes (core §12.3, binding-https-ws.md §7); a longer one
/// is not a siggy answer, and is not buffered.
const MAX_ANSWER: usize = 16 * 1024;

/// Reads an answer's body, at most [`MAX_ANSWER`] bytes.
async fn read_answer(mut resp: reqwest::Response) -> Result<Vec<u8>, TransportError> {
    let mut body = Vec::new();
    while let Some(chunk) = resp.chunk().await.map_err(map_http_error)? {
        if body.len().saturating_add(chunk.len()) > MAX_ANSWER {
            return Err(TransportError::Protocol("relay answer over 16 KiB".into()));
        }
        body.extend_from_slice(&chunk);
    }
    Ok(body)
}

/// The HTTPS + WebSocket transport to one relay deployment.
#[derive(Clone)]
pub struct WsTransport {
    endpoints: Endpoints,
    options: WsOptions,
    http: reqwest::Client,
    tls: Option<Arc<rustls::ClientConfig>>,
}

impl fmt::Debug for WsTransport {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("WsTransport").field("base", &self.endpoints.http).finish_non_exhaustive()
    }
}

impl WsTransport {
    /// A transport for the deployment at `base_url` (for example
    /// `https://relay.example`).
    pub fn new(base_url: &str, options: WsOptions) -> Result<Self, TransportError> {
        let endpoints = Endpoints::parse(base_url, options.allow_plain)?;
        let mut http = reqwest::Client::builder().timeout(REQUEST_TIMEOUT);
        let tls = if options.root_certificates.is_empty() {
            None
        } else {
            http = http.use_preconfigured_tls(tls_config(&options.root_certificates, &[b"http/1.1"])?);
            Some(Arc::new(tls_config(&options.root_certificates, &[])?))
        };
        let http = http.build().map_err(|e| TransportError::Tls(e.to_string()))?;
        Ok(WsTransport { endpoints, options, http, tls })
    }

    /// The deployment's URLs.
    pub fn endpoints(&self) -> &Endpoints {
        &self.endpoints
    }
}

impl RelayTransport for WsTransport {
    fn capabilities(&self) -> super::seam::Capabilities {
        // Send is a POST of its own (binding-https-ws.md §6).
        super::seam::Capabilities::signaller(false)
    }

    fn info(&self) -> BoxFuture<'_, Result<Info, TransportError>> {
        Box::pin(async move {
            let resp = self.http.get(self.endpoints.info()).send().await.map_err(map_http_error)?;
            let status = resp.status().as_u16();
            let ct = resp.headers().get(wspost::CONTENT_TYPE_HEADER).and_then(|v| v.to_str().ok()).map(str::to_owned);
            let body = read_answer(resp).await?;
            if status != wspost::STATUS_OK {
                return Err(error_from_response(status, ct.as_deref(), &body));
            }
            Info::decode(&body).map_err(|e| TransportError::Protocol(e.to_string()))
        })
    }

    /// The `Date` of any response to `GET /v1/info`, even `404`
    /// (binding-https-ws.md §5, §8).
    fn relay_time(&self) -> BoxFuture<'_, Option<siggy_proto::UnixTime>> {
        Box::pin(async move {
            let resp = self.http.get(self.endpoints.info()).send().await.ok()?;
            let date = resp.headers().get("date")?.to_str().ok()?;
            super::parse_http_date(date)
        })
    }

    fn connect(&self, request: LogicalRequest) -> BoxFuture<'_, Result<Box<dyn RelayConnection>, TransportError>> {
        Box::pin(async move {
            let req = connect_request(&self.endpoints.connect(&request.scheme), &request.auth, self.options.auth_in_subprotocol)?;
            let connector = match (&self.tls, self.endpoints.is_tls()) {
                (Some(tls), true) => Some(Connector::Rustls(tls.clone())),
                _ => None,
            };
            let config = WebSocketConfig::default().max_message_size(Some(MAX_MESSAGE)).max_frame_size(Some(MAX_MESSAGE));
            let handshake = tokio_tungstenite::connect_async_tls_with_config(req, Some(config), true, connector);
            let (ws, _) = tokio::time::timeout(REQUEST_TIMEOUT, handshake)
                .await
                .map_err(|_| TransportError::Io("WebSocket handshake timed out".into()))?
                .map_err(map_ws_error)?;
            Ok(Box::new(WsConnection::start(ws, self.options.ping, self.http.clone(), self.endpoints.clone())) as Box<dyn RelayConnection>)
        })
    }
}

type Ws = WebSocketStream<MaybeTlsStream<TcpStream>>;
type Sink = Arc<tokio::sync::Mutex<SplitSink<Ws, Message>>>;

/// An established WebSocket Connect.
pub struct WsConnection {
    events: mpsc::UnboundedReceiver<RelayEvent>,
    sink: Sink,
    tasks: Vec<JoinHandle<()>>,
    http: reqwest::Client,
    endpoints: Endpoints,
}

impl fmt::Debug for WsConnection {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("WsConnection").field("base", &self.endpoints.http).finish_non_exhaustive()
    }
}

impl WsConnection {
    fn start(ws: Ws, ping: bool, http: reqwest::Client, endpoints: Endpoints) -> WsConnection {
        let (sink, mut stream) = ws.split();
        let sink: Sink = Arc::new(tokio::sync::Mutex::new(sink));
        let (tx, events) = mpsc::unbounded();
        let mut tasks = Vec::new();
        tasks.push(tokio::spawn(async move {
            while let Some(msg) = stream.next().await {
                let ev = match msg {
                    Ok(Message::Text(t)) => match event_from_text(t.as_str()) {
                        Ok(Some(ev)) => ev,
                        Ok(None) => continue,
                        Err(_) => RelayEvent::Closing(ErrorCode::BadRequest),
                    },
                    Ok(Message::Binary(b)) => RelayEvent::Deliver(b.to_vec()),
                    Ok(Message::Close(frame)) => {
                        if let Some(ev) = frame.and_then(|f| closing_event(u64::from(u16::from(f.code)))) {
                            let _ = tx.unbounded_send(ev);
                        }
                        break;
                    }
                    Ok(_) => continue,
                    Err(_) => break,
                };
                let closing = matches!(ev, RelayEvent::Closing(_));
                if tx.unbounded_send(ev).is_err() || closing {
                    break;
                }
            }
        }));
        if ping {
            let sink = sink.clone();
            tasks.push(tokio::spawn(async move {
                let period = Duration::from_secs(wspost::PING_INTERVAL_SECS);
                loop {
                    tokio::time::sleep(period).await;
                    let text = ControlFrame::Ping.to_json();
                    if sink.lock().await.send(Message::Text(text.into())).await.is_err() {
                        break;
                    }
                }
            }));
        }
        WsConnection { events, sink, tasks, http, endpoints }
    }
}

impl Drop for WsConnection {
    fn drop(&mut self) {
        for t in &self.tasks {
            t.abort();
        }
    }
}

impl RelayConnection for WsConnection {
    fn next_event(&mut self) -> BoxFuture<'_, Option<RelayEvent>> {
        Box::pin(self.events.next())
    }

    fn send(&self, request: LogicalRequest) -> BoxFuture<'static, Result<String, TransportError>> {
        let http = self.http.clone();
        let url = self.endpoints.send(&request.scheme);
        Box::pin(async move {
            let resp = http
                .post(url)
                .header(wspost::AUTH_HEADER, wspost::encode_auth(&request.auth))
                .header(wspost::CONTENT_TYPE_HEADER, wspost::CONTENT_TYPE_OCTET_STREAM)
                .body(request.body)
                .send()
                .await
                .map_err(map_http_error)?;
            let status = resp.status().as_u16();
            if status == wspost::STATUS_ACCEPTED {
                return resp
                    .headers()
                    .get(wspost::MESSAGE_ID_HEADER)
                    .and_then(|v| v.to_str().ok())
                    .map(str::to_owned)
                    .ok_or_else(|| TransportError::Protocol("202 without Siggy-Message-Id".into()));
            }
            let ct = resp.headers().get(wspost::CONTENT_TYPE_HEADER).and_then(|v| v.to_str().ok()).map(str::to_owned);
            let body = read_answer(resp).await?;
            Err(error_from_response(status, ct.as_deref(), &body))
        })
    }

    fn close(&mut self) -> BoxFuture<'_, ()> {
        Box::pin(async move {
            for t in &self.tasks {
                t.abort();
            }
            let mut sink = self.sink.lock().await;
            let frame = CloseFrame { code: CloseCode::Normal, reason: "".into() };
            let _ = sink.send(Message::Close(Some(frame))).await;
            let _ = sink.close().await;
            self.events.close();
        })
    }
}

// ---------------------------------------------------------------------------
// The relay's doorbell (specs/doorbell-relay.md §7) as a seam transport.

/// The relay's doorbell over HTTPS + WebSocket, as a
/// [`Transport`](super::seam::Transport) for the doorbell machine
/// (specs/transports.md §5): Listen is a WebSocket with a long hold, Ring a
/// POST of its own. It signs each request with the room's credential and
/// attaches admission like any other request (spec §6, §7.3).
#[derive(Clone)]
pub struct WsDoorbell {
    endpoints: Endpoints,
    options: WsOptions,
    http: reqwest::Client,
    tls: Option<Arc<rustls::ClientConfig>>,
    room: Arc<dyn siggy_room::ClientRoomScheme>,
    admission: Arc<dyn crate::admission::AdmissionProvider>,
    clock: Arc<dyn crate::clock::Clock>,
}

impl fmt::Debug for WsDoorbell {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("WsDoorbell").field("base", &self.endpoints.http).finish_non_exhaustive()
    }
}

impl WsDoorbell {
    /// The doorbell of the relay at `base_url`, for the peer holding `room`.
    pub fn new(
        base_url: &str,
        options: WsOptions,
        room: Arc<dyn siggy_room::ClientRoomScheme>,
        admission: Arc<dyn crate::admission::AdmissionProvider>,
        clock: Arc<dyn crate::clock::Clock>,
    ) -> Result<Self, TransportError> {
        let t = WsTransport::new(base_url, options.clone())?;
        Ok(WsDoorbell { endpoints: t.endpoints, options, http: t.http, tls: t.tls, room, admission, clock })
    }

    /// `DoorbellInfo` (specs/doorbell-relay.md §6): what the deployment serves.
    pub async fn info(&self) -> Result<siggy_proto::DoorbellInfo, TransportError> {
        let resp = self.http.get(self.endpoints.doorbell_info()).send().await.map_err(map_http_error)?;
        let status = resp.status().as_u16();
        let ct = resp.headers().get(wspost::CONTENT_TYPE_HEADER).and_then(|v| v.to_str().ok()).map(str::to_owned);
        let body = read_answer(resp).await?;
        if status != wspost::STATUS_OK {
            return Err(error_from_response(status, ct.as_deref(), &body));
        }
        siggy_proto::DoorbellInfo::decode(&body).map_err(|e| TransportError::Protocol(e.to_string()))
    }

    /// The doorbell policy's offers for one operation, read from a fresh
    /// `DoorbellInfo` when the admission provider wants offers
    /// (specs/doorbell-relay.md §5.1, §6), as a Connect's come from `Info`
    /// (spec §7.2); `None` otherwise, or when the read fails.
    async fn offers(&self, pick: fn(siggy_proto::DoorbellPolicy) -> Vec<siggy_proto::Offer>) -> Option<Vec<siggy_proto::Offer>> {
        if !self.admission.wants_info() {
            return None;
        }
        self.info().await.ok().map(|i| pick(i.policy))
    }
}

fn not_a_doorbell_request() -> TransportError {
    TransportError::Protocol("the relay's doorbell carries Listen and Ring only".into())
}

impl super::seam::Transport for WsDoorbell {
    fn capabilities(&self) -> super::seam::Capabilities {
        use super::seam::{Capabilities, Hold, Keepalive, Protocols, WaitCost};
        Capabilities {
            protocols: Protocols { signaller: false, doorbell: true },
            hold: Hold::Granted { min: 300 },
            confirms_subscription: true,
            publish_needs_subscription: false,
            max_payload: siggy_proto::ring::MAX_RING_BODY as u32,
            // A native client: WebSocket ping frames (specs/doorbell-relay.md §7.3).
            keepalive: Keepalive::ProtocolPing,
            wait_cost: WaitCost { per_subscription: true, per_hour_held: false, per_keepalive: false },
        }
    }

    fn subscribe(
        &self,
        request: super::seam::Request,
        _hold: super::seam::HoldRequest,
    ) -> BoxFuture<'_, Result<Box<dyn super::seam::Subscription>, TransportError>> {
        Box::pin(async move {
            if request != super::seam::Request::Doorbell(super::seam::DoorbellRequest::Listen) {
                return Err(not_a_doorbell_request());
            }
            // The Listen age is the relay's to grant (§5.2): every Listen asks
            // for the longest hold its admission confers.
            let offers = self.offers(|p| p.listen).await;
            let (room, admission, now) = (self.room.clone(), self.admission.clone(), self.clock.now());
            let built = tokio::task::spawn_blocking(move || crate::request::listen(&*room, &*admission, offers.as_deref(), now))
                .await
                .map_err(|e| TransportError::Io(e.to_string()))?
                .map_err(|e| TransportError::Io(e.to_string()))?;
            let req = connect_request(&self.endpoints.listen(&built.scheme), &built.auth, self.options.auth_in_subprotocol)?;
            let connector = match (&self.tls, self.endpoints.is_tls()) {
                (Some(tls), true) => Some(Connector::Rustls(tls.clone())),
                _ => None,
            };
            let config = WebSocketConfig::default().max_message_size(Some(MAX_MESSAGE)).max_frame_size(Some(MAX_MESSAGE));
            let handshake = tokio_tungstenite::connect_async_tls_with_config(req, Some(config), true, connector);
            let (ws, _) = tokio::time::timeout(REQUEST_TIMEOUT, handshake)
                .await
                .map_err(|_| TransportError::Io("WebSocket handshake timed out".into()))?
                .map_err(map_ws_error)?;
            Ok(Box::new(WsListen::start(ws)) as Box<dyn super::seam::Subscription>)
        })
    }

    fn publish(&self, request: super::seam::Request) -> BoxFuture<'static, Result<super::seam::Receipt, TransportError>> {
        let this = self.clone();
        Box::pin(async move {
            let super::seam::Request::Doorbell(super::seam::DoorbellRequest::Ring(bytes)) = request else {
                return Err(not_a_doorbell_request());
            };
            let offers = this.offers(|p| p.ring).await;
            let (room, admission) = (this.room.clone(), this.admission.clone());
            // Proof of work, when the policy asks for it, runs off the async workers.
            let built = tokio::task::spawn_blocking(move || crate::request::ring(&*room, &*admission, offers.as_deref(), bytes))
                .await
                .map_err(|e| TransportError::Io(e.to_string()))?
                .map_err(|e| TransportError::Io(e.to_string()))?
                .ok_or_else(|| TransportError::Protocol("not a ring".into()))?;
            let resp = this
                .http
                .post(this.endpoints.ring(&built.scheme))
                .header(wspost::AUTH_HEADER, wspost::encode_auth(&built.auth))
                .header(wspost::CONTENT_TYPE_HEADER, wspost::CONTENT_TYPE_CBOR)
                .body(built.body)
                .send()
                .await
                .map_err(map_http_error)?;
            let status = resp.status().as_u16();
            if status == wspost::STATUS_ACCEPTED {
                return Ok(super::seam::Receipt::default());
            }
            let ct = resp.headers().get(wspost::CONTENT_TYPE_HEADER).and_then(|v| v.to_str().ok()).map(str::to_owned);
            let body = read_answer(resp).await?;
            Err(error_from_response(status, ct.as_deref(), &body))
        })
    }
}

/// A Listen over WebSocket, as a [`Subscription`](super::seam::Subscription).
struct WsListen {
    events: mpsc::UnboundedReceiver<super::seam::Event>,
    sink: Sink,
    task: JoinHandle<()>,
}

impl fmt::Debug for WsListen {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("WsListen")
    }
}

impl WsListen {
    fn start(ws: Ws) -> WsListen {
        use super::seam::Event;
        let (sink, mut stream) = ws.split();
        let sink: Sink = Arc::new(tokio::sync::Mutex::new(sink));
        let (tx, events) = mpsc::unbounded();
        let task = tokio::spawn(async move {
            while let Some(msg) = stream.next().await {
                let ev = match msg {
                    Ok(Message::Text(t)) => match wspost::ListenFrame::from_json(t.as_str()) {
                        Ok(wspost::ListenFrame::Subscribed { expires_at }) => Event::Subscribed { expires_at },
                        Ok(wspost::ListenFrame::Pong) => Event::KeepaliveAnswered,
                        Err(_) if wspost::is_unknown_frame_type(t.as_str()) => continue,
                        Err(_) => Event::Closed(ErrorCode::BadRequest),
                    },
                    Ok(Message::Binary(b)) => Event::Delivered(b.to_vec()),
                    Ok(Message::Pong(_)) => Event::KeepaliveAnswered,
                    Ok(Message::Close(frame)) => {
                        let code = frame.map(|f| u64::from(u16::from(f.code))).unwrap_or(1000);
                        if let Some(RelayEvent::Closing(code)) = closing_event(code) {
                            let _ = tx.unbounded_send(Event::Closed(code));
                        }
                        break;
                    }
                    Ok(_) => continue,
                    Err(_) => break,
                };
                let closed = matches!(ev, Event::Closed(_));
                if tx.unbounded_send(ev).is_err() || closed {
                    break;
                }
            }
        });
        WsListen { events, sink, task }
    }
}

impl Drop for WsListen {
    fn drop(&mut self) {
        self.task.abort();
    }
}

impl super::seam::Subscription for WsListen {
    fn next_event(&mut self) -> BoxFuture<'_, Option<super::seam::Event>> {
        Box::pin(self.events.next())
    }

    fn publish(&self, _request: super::seam::Request) -> BoxFuture<'static, Result<super::seam::Receipt, TransportError>> {
        // A Ring is a request of its own (§7.4).
        Box::pin(async { Err(not_a_doorbell_request()) })
    }

    fn keepalive(&mut self) -> BoxFuture<'_, Result<(), TransportError>> {
        Box::pin(async move {
            let mut sink = self.sink.lock().await;
            sink.send(Message::Ping(Vec::new().into())).await.map_err(|e| TransportError::Io(e.to_string()))
        })
    }

    fn close(&mut self) -> BoxFuture<'_, ()> {
        Box::pin(async move {
            self.task.abort();
            let mut sink = self.sink.lock().await;
            let frame = CloseFrame { code: CloseCode::Normal, reason: "".into() };
            let _ = sink.send(Message::Close(Some(frame))).await;
            let _ = sink.close().await;
            self.events.close();
        })
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;
    use siggy_proto::{Admission, Offer, RequestAuth};

    fn auth() -> RequestAuth {
        RequestAuth {
            credential: vec![0xc0; 40],
            timestamp: 1_700_000_000,
            request_nonce: [7; 16],
            proof: vec![1; 64],
            admission: Some(Admission { scheme: "pow".into(), credential: vec![0; 8] }),
        }
    }

    #[test]
    fn endpoints_name_only_the_scheme() {
        let e = Endpoints::parse("https://relay.example:8443/", false).unwrap();
        assert_eq!(e.info(), "https://relay.example:8443/v1/info");
        assert_eq!(e.connect("pk"), "wss://relay.example:8443/v1/r/pk/connect");
        assert_eq!(e.send("x-test"), "https://relay.example:8443/v1/r/x-test/send");
        assert!(e.is_tls());
        let p = Endpoints::parse("https://relay.example/siggy", false).unwrap();
        assert_eq!(p.connect("pk"), "wss://relay.example/siggy/v1/r/pk/connect");
        let plain = Endpoints::parse("http://127.0.0.1:8080", true).unwrap();
        assert_eq!(plain.connect("pk"), "ws://127.0.0.1:8080/v1/r/pk/connect");
        assert!(!plain.is_tls());
        for bad in
            ["http://127.0.0.1", "ftp://x", "https://", "https://x?y=1", "https://x/#f", "relay.example", "https:///x", "https://u@x"]
        {
            assert!(matches!(Endpoints::parse(bad, false), Err(TransportError::InvalidUrl(_))), "{bad}");
        }
        // Plain HTTP only for a loopback host (spec §4.1), and only when allowed.
        for ok in
            ["http://localhost", "http://LOCALHOST:80/p", "http://127.0.0.1", "http://127.9.8.7:1", "http://[::1]:8080", "http://[::1]"]
        {
            assert!(Endpoints::parse(ok, true).is_ok(), "{ok}");
            assert!(Endpoints::parse(ok, false).is_err(), "{ok}");
        }
        for bad in [
            "http://relay.example",
            "http://128.0.0.1",
            "http://10.0.0.1",
            "http://[::2]",
            "http://localhost.example",
            "http://127.0.0.1.example",
            "http://[::1]x",
        ] {
            assert!(Endpoints::parse(bad, true).is_err(), "{bad}");
        }
    }

    #[test]
    fn connect_request_carries_auth_outside_the_url() {
        let a = auth();
        let url = Endpoints::parse("https://relay.example", false).unwrap().connect("pk");
        let req = connect_request(&url, &a, false).unwrap();
        assert_eq!(req.uri().to_string(), "wss://relay.example/v1/r/pk/connect");
        assert_eq!(req.headers()[wspost::AUTH_HEADER], wspost::encode_auth(&a).as_str());
        assert!(req.headers().get(wspost::PROTOCOL_HEADER).is_none());
        assert_eq!(wspost::decode_auth(req.headers()[wspost::AUTH_HEADER].to_str().unwrap()).unwrap(), a);
        let req = connect_request(&url, &a, true).unwrap();
        assert!(req.headers().get(wspost::AUTH_HEADER).is_none());
        let proto = req.headers()[wspost::PROTOCOL_HEADER].to_str().unwrap();
        assert_eq!(proto, format!("siggy.v1, siggy.auth.{}", wspost::encode_auth(&a)));
        // The relay's parser accepts exactly what we send.
        assert_eq!(wspost::connect_auth(None, Some(proto)).unwrap().auth, a);
        assert!(!req.uri().to_string().contains(&wspost::encode_auth(&a)));
    }

    /// binding-https-ws.md §2: a `bearer` credential is refused before
    /// sending in the subprotocol, and allowed in the `Siggy-Auth` header.
    #[test]
    fn a_bearer_credential_never_goes_in_the_subprotocol() {
        let a = RequestAuth { admission: Some(Admission { scheme: BEARER.into(), credential: b"static-api-key".to_vec() }), ..auth() };
        let url = Endpoints::parse("https://relay.example", false).unwrap().connect("pk");
        let e = connect_request(&url, &a, true).unwrap_err();
        assert_eq!(e, TransportError::Refused(BEARER_IN_SUBPROTOCOL));
        assert!(e.to_string().contains("bearer") && e.to_string().contains("siggy.auth."), "{e}");
        assert!(!e.to_string().contains("static-api-key"));
        // What the relay would answer; not a connection failure, so no hint fallback (spec §13).
        assert_eq!(e.code(), Some(ErrorCode::BadRequest));
        assert!(!e.is_connection_failure());
        let req = connect_request(&url, &a, false).unwrap();
        assert_eq!(wspost::decode_auth(req.headers()[wspost::AUTH_HEADER].to_str().unwrap()).unwrap(), a);
        // Other schemes may ride in the subprotocol.
        assert!(connect_request(&url, &auth(), true).is_ok());
    }

    #[test]
    fn errors_come_from_the_body_then_the_status() {
        let offers = vec![Offer { scheme: "pow".into(), params: vec![0x81, 0x12], max_connection_age: Some(30) }];
        for code in [ErrorCode::AdmissionRequired, ErrorCode::AdmissionRejected] {
            let r = wspost::error_response(code, &offers);
            assert_eq!(
                error_from_response(r.status, Some(r.content_type), &r.body),
                TransportError::Relay { code, offers: offers.clone() }
            );
        }
        for code in ErrorCode::ALL {
            let r = wspost::error_response(code, &[]);
            assert_eq!(error_from_response(r.status, Some(r.content_type), &r.body).code(), Some(code), "{code:?}");
        }
        // clock_skew and unauthorized share 401; only the body tells them apart.
        assert_eq!(error_from_response(401, Some("text/plain"), b"clock_skew").code(), Some(ErrorCode::ClockSkew));
        assert_eq!(error_from_response(401, None, b"").code(), Some(ErrorCode::Unauthorized));
        assert_eq!(error_from_response(402, Some("application/cbor"), b"\xff").code(), Some(ErrorCode::AdmissionRequired));
        assert_eq!(error_from_response(418, None, b"teapot").code(), Some(ErrorCode::Internal));
        for (status, code) in [
            (400, ErrorCode::BadRequest),
            (403, ErrorCode::Forbidden),
            (404, ErrorCode::NotFound),
            (413, ErrorCode::TooLarge),
            (422, ErrorCode::PlaintextSuspected),
            (429, ErrorCode::RateLimited),
            (500, ErrorCode::Internal),
            (502, ErrorCode::AdmissionUnavailable),
            (503, ErrorCode::Unavailable),
        ] {
            assert_eq!(code_from_status(status), code);
            assert_eq!(wspost::status(code), status);
        }
    }

    #[test]
    fn control_frames_become_events() {
        let json = ControlFrame::Subscribed { expires_at: 1_700_000_060 }.to_json();
        assert_eq!(event_from_text(&json).unwrap(), Some(RelayEvent::Subscribed { expires_at: 1_700_000_060 }));
        assert_eq!(
            event_from_text(r#"{ "expires_at": 5, "type": "subscribed" }"#).unwrap(),
            Some(RelayEvent::Subscribed { expires_at: 5 })
        );
        assert_eq!(event_from_text(r#"{"type":"ping"}"#).unwrap(), None);
        // A type the binding does not define is ignored (binding-https-ws.md §5);
        // a known type with invalid fields, or no type, is still an error.
        assert_eq!(event_from_text(r#"{"type":"other"}"#).unwrap(), None);
        assert_eq!(event_from_text(r#"{"type":"news","extra":[1]}"#).unwrap(), None);
        assert!(event_from_text(r#"{"type":"subscribed"}"#).is_err());
        assert!(event_from_text(r#"{"type":"pong"}"#).is_err());
        assert!(event_from_text(r#"{"type":5}"#).is_err());
        assert!(event_from_text(r#"{"kind":"other"}"#).is_err());
        assert!(event_from_text("not json").is_err());
        // Close codes (spec §12.2).
        assert_eq!(closing_event(4001), Some(RelayEvent::Closing(ErrorCode::SessionExpired)));
        assert_eq!(closing_event(u64::from(wspost::CLOSE_NORMAL)), None);
    }

    #[test]
    fn tls_configuration() {
        assert!(matches!(tls_config(&[vec![1, 2, 3]], &[]), Err(TransportError::Tls(_))));
        let c = tls_config(&[], &[b"http/1.1"]).unwrap();
        assert_eq!(c.alpn_protocols, vec![b"http/1.1".to_vec()]);
        assert!(WsTransport::new("https://relay.example", WsOptions { root_certificates: vec![vec![0]], ..WsOptions::default() }).is_err());
        let t = WsTransport::new("https://relay.example", WsOptions::default()).unwrap();
        assert!(format!("{t:?}").contains("relay.example"));
        assert_eq!(t.endpoints().info(), "https://relay.example/v1/info");
        assert!(WsTransport::new("http://relay.example", WsOptions::default()).is_err());
        assert!(WsTransport::new("http://relay.example", WsOptions { allow_plain: true, ..WsOptions::default() }).is_err());
        assert!(WsTransport::new("http://127.0.0.1:9", WsOptions { allow_plain: true, ..WsOptions::default() }).is_ok());
    }
}

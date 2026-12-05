//! Shared helpers: real `pk` credentials, envelopes, and WebSocket, HTTPS
//! and WebTransport clients for a relay started in-process.

use std::net::SocketAddr;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Duration;

use ed25519_dalek::{Signer as _, SigningKey};
use futures::{SinkExt, StreamExt};
use rand_core::{OsRng, RngCore};
use siggy_binding::wspost::{self, ControlFrame};
use siggy_binding::wt::{self, ConnectReply, FrameReader, SendRequest, SendResponse};
use siggy_host_standalone::{LimitsConfig, RunningServer, Server, ServerConfig};
use siggy_proto::{Admission, DoorbellInfo, Envelope, Info, LogicalRequest, Offer, Op, Permissions, RequestAuth, Role, RoomRef};
use siggy_room_pk::{RoomCapability, SignedCapability};
use tokio::net::TcpStream;
use tokio_rustls::rustls;
use tokio_tungstenite::tungstenite::client::IntoClientRequest;
use tokio_tungstenite::tungstenite::{self, Message};
use tokio_tungstenite::{Connector, MaybeTlsStream, WebSocketStream};
use wtransport::endpoint::endpoint_side::Client;
use wtransport::error::ConnectionError;
use wtransport::tls::Sha256Digest;
use wtransport::{ClientConfig, Connection, Endpoint, RecvStream};

pub const T: Duration = Duration::from_secs(10);

pub fn now() -> u64 {
    siggy_host_standalone::clock::unix_now()
}

// ---------------------------------------------------------------------------
// Server.

/// A dev relay (both bindings, TLS, dev cert) with no limits, tweaked by `f`.
pub async fn start(f: impl FnOnce(&mut ServerConfig)) -> RunningServer {
    let mut config = ServerConfig::dev();
    config.limits = LimitsConfig::unlimited();
    config.shutdown_grace = Duration::from_secs(2);
    f(&mut config);
    Server::start(config).await.expect("server starts")
}

// ---------------------------------------------------------------------------
// Credentials and requests.

/// A `pk` peer: its session key and signed capability.
#[derive(Clone)]
pub struct Peer {
    pub key: SigningKey,
    pub credential: Vec<u8>,
    pub role: Role,
    pub room: RoomRef,
}

static NONCE: AtomicU64 = AtomicU64::new(1);

impl Peer {
    /// A signed `RequestAuth` for `op` over `body`, at the current time.
    pub fn auth(&self, op: Op, body: &[u8]) -> RequestAuth {
        self.auth_at(op, body, now(), None)
    }

    pub fn auth_at(&self, op: Op, body: &[u8], timestamp: u64, admission: Option<Admission>) -> RequestAuth {
        let mut nonce = [0u8; 16];
        OsRng.fill_bytes(&mut nonce[..8]);
        nonce[8..].copy_from_slice(&NONCE.fetch_add(1, Ordering::Relaxed).to_be_bytes());
        let mut req = LogicalRequest {
            op,
            scheme: self.room.scheme.clone(),
            auth: RequestAuth { credential: self.credential.clone(), timestamp, request_nonce: nonce, proof: Vec::new(), admission },
            body: body.to_vec(),
        };
        req.auth.proof = self.key.sign(&req.proof().encode()).to_bytes().to_vec();
        req.auth
    }

    /// A signed `RequestAuth` carrying a `pow` solution of `bits`.
    pub fn auth_pow(&self, op: Op, body: &[u8], bits: u8) -> RequestAuth {
        self.solved(op, body, self.auth(op, body), bits)
    }

    /// A signed `RequestAuth` for `op` over `body` that `server` admits: with
    /// a `pow` solution when the relay asks for one ([`Target::pow_bits`]),
    /// as a client solves what the relay's offers ask.
    pub fn auth_for(&self, server: &impl Target, op: Op, body: &[u8]) -> RequestAuth {
        self.auth_at_for(server, op, body, now())
    }

    /// [`auth_for`](Self::auth_for) at `timestamp`.
    pub fn auth_at_for(&self, server: &impl Target, op: Op, body: &[u8], timestamp: u64) -> RequestAuth {
        let auth = self.auth_at(op, body, timestamp, None);
        match server.pow_bits(op) {
            0 => auth,
            bits => self.solved(op, body, auth, bits),
        }
    }

    /// `auth` with a `pow` solution of `bits` over its request proof.
    fn solved(&self, op: Op, body: &[u8], mut auth: RequestAuth, bits: u8) -> RequestAuth {
        let req = LogicalRequest { op, scheme: self.room.scheme.clone(), auth: auth.clone(), body: body.to_vec() };
        let credential = siggy_admission_pow::solve(&req.proof().encode(), bits);
        auth.admission = Some(Admission { scheme: "pow".into(), credential: credential.to_vec() });
        auth
    }

    /// A proof by this peer for `auth`'s request over `body`: put in place
    /// of `auth.proof`, it signs another body than the one sent.
    pub fn proof_over(&self, op: Op, auth: &RequestAuth, body: &[u8]) -> Vec<u8> {
        let req = LogicalRequest { op, scheme: self.room.scheme.clone(), auth: auth.clone(), body: body.to_vec() };
        self.key.sign(&req.proof().encode()).to_bytes().to_vec()
    }

    /// A random-looking envelope from this peer with `n` bytes of ciphertext.
    pub fn envelope(&self, n: usize) -> Vec<u8> {
        let mut ciphertext = vec![0u8; n];
        OsRng.fill_bytes(&mut ciphertext);
        self.envelope_with(ciphertext)
    }

    pub fn envelope_with(&self, ciphertext: Vec<u8>) -> Vec<u8> {
        let mut sender_ephemeral = [0u8; 32];
        OsRng.fill_bytes(&mut sender_ephemeral);
        Envelope { sender_role: self.role, sender_ephemeral, receiver_ephemeral: None, sequence: 1, ciphertext }.encode()
    }
}

/// A fresh `pk` room: (initiator, responder), capabilities valid until `expiry`.
pub fn room_until(expiry: u64) -> (Peer, Peer) {
    let room_key = SigningKey::generate(&mut OsRng);
    let room_pk = room_key.verifying_key().to_bytes();
    let peer = |role: Role| {
        let key = SigningKey::generate(&mut OsRng);
        let mut capability_nonce = [0u8; 16];
        OsRng.fill_bytes(&mut capability_nonce);
        let capability = RoomCapability {
            room_pk,
            peer_pk: key.verifying_key().to_bytes(),
            role,
            permissions: Permissions::ALL,
            expiry,
            capability_nonce,
        }
        .encode();
        let signature = room_key.sign(&capability).to_bytes();
        let credential = SignedCapability { capability, signature }.encode();
        Peer { key, credential, role, room: RoomRef::new("pk", room_pk.to_vec()) }
    };
    (peer(Role::Initiator), peer(Role::Responder))
}

pub fn room() -> (Peer, Peer) {
    room_until(now() + 3600)
}

// ---------------------------------------------------------------------------
// Targets: the relay a case talks to.

/// A relay the cases talk to over HTTPS + WebSocket: the in-process
/// standalone relay, or another host at a URL ([`Remote`]). Cases written
/// against `&impl Target` are the host-independent ones; `remote.rs` runs
/// them against another host.
pub trait Target {
    /// The binding's base URL, `http://` or `https://`.
    fn base(&self) -> String;
    /// The TLS configuration trusting the relay's certificate, for an
    /// `https://` base with a self-signed certificate; `None` for the web
    /// PKI's roots or plain HTTP.
    fn tls(&self) -> Option<Arc<rustls::ClientConfig>>;
    /// The `pow` difficulty the relay requires on `op`, 0 for none. The
    /// in-process relay starts without admission, and the tests that give it
    /// a policy attach their admission themselves; a [`Remote`] reads it from
    /// the relay's offers.
    fn pow_bits(&self, _op: Op) -> u8 {
        0
    }
}

impl Target for RunningServer {
    fn base(&self) -> String {
        self.ws_url().expect("ws listener")
    }

    fn tls(&self) -> Option<Arc<rustls::ClientConfig>> {
        self.ws_tls.then(|| tls_config(self))
    }
}

impl<T: Target + ?Sized> Target for &T {
    fn base(&self) -> String {
        (**self).base()
    }

    fn tls(&self) -> Option<Arc<rustls::ClientConfig>> {
        (**self).tls()
    }

    fn pow_bits(&self, op: Op) -> u8 {
        (**self).pow_bits(op)
    }
}

/// A relay at a URL: another host under test (`remote.rs`), such as the
/// Workers host under its local runtime (`http://127.0.0.1:8787`) or a
/// deployment (`https://…`, trusted through the web PKI's roots).
///
/// Like a client, it reads the relay's admission offers from `Info` and
/// `DoorbellInfo` first, and the cases solve the `pow` they ask for
/// ([`Peer::auth_for`]).
#[derive(Clone, Debug)]
pub struct Remote {
    base: String,
    /// The `pow` difficulty asked on Connect, Send, Listen and Ring.
    pow: [u8; 4],
}

impl Remote {
    /// Reads the offers of the relay at `base`: two requests.
    pub async fn discover(base: &str) -> Remote {
        let base = base.trim_end_matches('/').to_owned();
        let client = reqwest::Client::new();
        let get = async |path: &str| {
            let resp = tokio::time::timeout(T, client.get(format!("{base}{path}")).send()).await.expect("answer in time").expect("request");
            let status = resp.status().as_u16();
            (status, resp.bytes().await.expect("body").to_vec())
        };
        let (status, body) = get("/v1/info").await;
        assert_eq!(status, 200, "Info: {}", String::from_utf8_lossy(&body));
        let info = Info::decode(&body).expect("canonical Info");
        let (status, body) = get("/v1/doorbell").await;
        let (listen, ring) = match status {
            200 => {
                let bell = DoorbellInfo::decode(&body).expect("canonical DoorbellInfo");
                (pow_offer(&bell.policy.listen), pow_offer(&bell.policy.ring))
            }
            404 => (0, 0),
            other => panic!("DoorbellInfo: {other} {}", String::from_utf8_lossy(&body)),
        };
        Remote { pow: [pow_offer(&info.admission.connect), pow_offer(&info.admission.send), listen, ring], base }
    }
}

/// The difficulty of the `pow` offer in `offers`, 0 when the list is empty
/// (nothing required). Any other admission is beyond the remote cases.
fn pow_offer(offers: &[Offer]) -> u8 {
    if offers.is_empty() {
        return 0;
    }
    let Some(offer) = offers.iter().find(|o| o.scheme == "pow") else {
        let schemes: Vec<_> = offers.iter().map(|o| o.scheme.as_str()).collect();
        panic!("the relay asks for {schemes:?}; the remote cases solve only pow");
    };
    siggy_admission_pow::decode_params(&offer.params).expect("pow params")
}

impl Target for Remote {
    fn base(&self) -> String {
        self.base.clone()
    }

    fn tls(&self) -> Option<Arc<rustls::ClientConfig>> {
        None
    }

    fn pow_bits(&self, op: Op) -> u8 {
        match op {
            Op::Connect => self.pow[0],
            Op::Send => self.pow[1],
            Op::Listen => self.pow[2],
            Op::Ring => self.pow[3],
            Op::Admit => 0,
        }
    }
}

// ---------------------------------------------------------------------------
// TLS clients.

/// A rustls client configuration trusting only the relay's certificate.
pub fn tls_config(server: &RunningServer) -> Arc<rustls::ClientConfig> {
    let mut roots = rustls::RootCertStore::empty();
    roots.add(rustls::pki_types::CertificateDer::from(server.cert_der.clone().expect("cert"))).expect("root");
    let config = rustls::ClientConfig::builder_with_provider(Arc::new(rustls::crypto::ring::default_provider()))
        .with_safe_default_protocol_versions()
        .expect("versions")
        .with_root_certificates(roots)
        .with_no_client_auth();
    Arc::new(config)
}

/// An HTTP client for `server`: trusting its certificate when it has a
/// self-signed one.
pub fn http(server: &impl Target) -> reqwest::Client {
    match server.tls() {
        Some(tls) => {
            let mut config = (*tls).clone();
            config.alpn_protocols = vec![b"http/1.1".to_vec()];
            reqwest::Client::builder().use_preconfigured_tls(config).build().expect("client")
        }
        None => reqwest::Client::new(),
    }
}

pub fn ws_base(server: &impl Target) -> String {
    server.base()
}

/// `POST /v1/r/pk/send` with `Siggy-Auth`, admitted by `server`.
pub async fn post_send(client: &reqwest::Client, server: &impl Target, peer: &Peer, envelope: &[u8]) -> reqwest::Response {
    post_send_auth(client, server, &peer.auth_for(server, Op::Send, envelope), envelope).await
}

pub async fn post_send_auth(client: &reqwest::Client, server: &impl Target, auth: &RequestAuth, envelope: &[u8]) -> reqwest::Response {
    client
        .post(format!("{}/v1/r/pk/send", ws_base(server)))
        .header(wspost::AUTH_HEADER, wspost::encode_auth(auth))
        .header("content-type", wspost::CONTENT_TYPE_OCTET_STREAM)
        .body(envelope.to_vec())
        .send()
        .await
        .expect("request")
}

// ---------------------------------------------------------------------------
// WebSocket.

pub type Ws = WebSocketStream<MaybeTlsStream<TcpStream>>;

/// Where a WebSocket Connect carries its `RequestAuth`.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Carrier {
    Header,
    Subprotocol,
    Both,
    Neither,
}

pub fn ws_request(server: &impl Target, path: &str, auth: &RequestAuth, carrier: Carrier) -> tungstenite::handshake::client::Request {
    let base = ws_base(server).replacen("http", "ws", 1);
    let mut req = format!("{base}{path}").into_client_request().expect("request");
    let h = req.headers_mut();
    if matches!(carrier, Carrier::Header | Carrier::Both) {
        h.insert(wspost::AUTH_HEADER, wspost::encode_auth(auth).parse().expect("header"));
    }
    if matches!(carrier, Carrier::Subprotocol | Carrier::Both) {
        let [v1, token] = wspost::client_subprotocols(auth);
        h.insert(wspost::PROTOCOL_HEADER, format!("{v1}, {token}").parse().expect("header"));
    }
    req
}

pub async fn ws_open(
    server: &impl Target,
    req: tungstenite::handshake::client::Request,
) -> Result<(Ws, tungstenite::handshake::client::Response), tungstenite::Error> {
    let connector = server.tls().map(Connector::Rustls);
    tokio::time::timeout(T, tokio_tungstenite::connect_async_tls_with_config(req, None, true, connector)).await.expect("handshake in time")
}

/// Connects `peer` over WebSocket with its auth in `carrier`.
pub async fn ws_connect_with(
    server: &impl Target,
    auth: &RequestAuth,
    carrier: Carrier,
) -> Result<(Ws, tungstenite::handshake::client::Response), tungstenite::Error> {
    ws_open(server, ws_request(server, "/v1/r/pk/connect", auth, carrier)).await
}

/// The HTTP status of a refused WebSocket handshake, and its body.
pub fn refused(r: Result<(Ws, tungstenite::handshake::client::Response), tungstenite::Error>) -> (u16, Vec<u8>) {
    match r {
        Err(tungstenite::Error::Http(resp)) => (resp.status().as_u16(), resp.body().clone().unwrap_or_default()),
        Err(e) => panic!("unexpected error {e:?}"),
        Ok(_) => panic!("handshake unexpectedly succeeded"),
    }
}

/// A WebSocket handshake that the relay must refuse, sent as a plain HTTP
/// request with the same headers: its status and its whole body. (A
/// WebSocket client keeps only the part of a refusal's body that arrived
/// with its headers; a host that sends the body in a second segment, as
/// the Workers runtime may, would look as if it sent none.)
pub async fn handshake_refusal(server: &impl Target, req: tungstenite::handshake::client::Request) -> (u16, Vec<u8>) {
    let url = req.uri().to_string().replacen("ws", "http", 1);
    let mut get = http(server).get(url);
    for (name, value) in req.headers() {
        if name != "host" {
            get = get.header(name.as_str(), value.as_bytes());
        }
    }
    let resp = tokio::time::timeout(T, get.send()).await.expect("answer in time").expect("request");
    let status = resp.status().as_u16();
    assert_ne!(status, 101, "handshake unexpectedly succeeded");
    (status, resp.bytes().await.expect("body").to_vec())
}

/// Connects and waits for `Subscribed`; returns the socket and `expires_at`.
pub async fn ws_subscribe(server: &impl Target, peer: &Peer) -> (Ws, u64) {
    let (mut ws, _) = ws_connect_with(server, &peer.auth_for(server, Op::Connect, b""), Carrier::Header).await.expect("connect");
    let expires_at = ws_subscribed(&mut ws).await;
    (ws, expires_at)
}

pub async fn ws_subscribed(ws: &mut Ws) -> u64 {
    match tokio::time::timeout(T, ws.next()).await.expect("subscribed in time") {
        Some(Ok(Message::Text(t))) => match ControlFrame::from_json(t.as_str()).expect("control frame") {
            ControlFrame::Subscribed { expires_at } => expires_at,
            other => panic!("unexpected {other:?}"),
        },
        other => panic!("expected subscribed, got {other:?}"),
    }
}

/// The next binary frame within `wait`, or `None`.
pub async fn ws_next_binary(ws: &mut Ws, wait: Duration) -> Option<Vec<u8>> {
    let deadline = tokio::time::Instant::now() + wait;
    loop {
        match tokio::time::timeout_at(deadline, ws.next()).await {
            Err(_) => return None,
            Ok(Some(Ok(Message::Binary(b)))) => return Some(b.to_vec()),
            Ok(Some(Ok(Message::Ping(_) | Message::Pong(_)))) => continue,
            Ok(other) => panic!("expected a binary frame, got {other:?}"),
        }
    }
}

/// Reads until the relay closes; returns the close code (None if the
/// connection ended without a close frame).
pub async fn ws_close_code(ws: &mut Ws, wait: Duration) -> Option<u16> {
    let deadline = tokio::time::Instant::now() + wait;
    loop {
        match tokio::time::timeout_at(deadline, ws.next()).await.expect("close in time") {
            Some(Ok(Message::Close(frame))) => return frame.map(|f| u16::from(f.code)),
            Some(Ok(_)) => continue,
            Some(Err(_)) | None => return None,
        }
    }
}

pub async fn ws_send_text(ws: &mut Ws, text: &str) {
    ws.send(Message::Text(text.into())).await.expect("send");
}

// ---------------------------------------------------------------------------
// WebTransport.

pub async fn wt_endpoint(server: &RunningServer) -> Endpoint<Client> {
    let hash = Sha256Digest::new(server.cert_hash.expect("cert hash"));
    let config = ClientConfig::builder().with_bind_default().with_server_certificate_hashes([hash]).build();
    Endpoint::client(config).expect("client endpoint")
}

pub fn wt_addr(server: &RunningServer) -> SocketAddr {
    server.wt_addr.expect("wt listener")
}

/// Opens a WebTransport session on `path`.
pub async fn wt_session(server: &RunningServer, path: &str) -> (Endpoint<Client>, Connection) {
    let endpoint = wt_endpoint(server).await;
    let url = format!("https://127.0.0.1:{}{path}", wt_addr(server).port());
    let conn = tokio::time::timeout(T, endpoint.connect(url)).await.expect("connect in time").expect("session");
    (endpoint, conn)
}

/// The close code of a session on `path` that the relay closes right away,
/// whether the close arrives during or after the session handshake.
pub async fn wt_session_close_code(server: &RunningServer, path: &str) -> Option<u64> {
    let endpoint = wt_endpoint(server).await;
    let url = format!("https://127.0.0.1:{}{path}", wt_addr(server).port());
    match tokio::time::timeout(T, endpoint.connect(url)).await.expect("connect in time") {
        Ok(conn) => wt_close_code(&conn).await,
        Err(wtransport::error::ConnectingError::ConnectionError(ConnectionError::ApplicationClosed(c))) => Some(c.code().into_inner()),
        Err(e) => panic!("unexpected {e:?}"),
    }
}

/// The application close code a session ended with.
pub async fn wt_close_code(conn: &Connection) -> Option<u64> {
    match tokio::time::timeout(T, conn.closed()).await.expect("closed in time") {
        ConnectionError::ApplicationClosed(c) => Some(c.code().into_inner()),
        _ => None,
    }
}

/// Reads a stream to its end.
pub async fn read_all(recv: &mut RecvStream) -> Vec<u8> {
    let mut out = Vec::new();
    let mut buf = [0u8; 4096];
    while let Some(n) = recv.read(&mut buf).await.expect("read") {
        out.extend_from_slice(&buf[..n]);
    }
    out
}

/// A subscribed WebTransport Connect session.
pub struct WtSub {
    pub _endpoint: Endpoint<Client>,
    pub conn: Connection,
    pub delivery: RecvStream,
    pub reader: FrameReader,
    pub expires_at: u64,
}

/// Writes `auth` on a new session's auth stream and reads the `ConnectReply`.
pub async fn wt_connect_raw(server: &RunningServer, auth_bytes: &[u8]) -> (Endpoint<Client>, Connection, ConnectReply) {
    let (endpoint, conn) = wt_session(server, "/v1/r/pk/connect").await;
    let (mut send, mut recv) = conn.open_bi().await.expect("open").await.expect("bi");
    send.write_all(auth_bytes).await.expect("write");
    send.finish().await.expect("finish");
    let reply = tokio::time::timeout(T, read_all(&mut recv)).await.expect("reply in time");
    (endpoint, conn, ConnectReply::decode(&reply).expect("ConnectReply"))
}

/// Connects over WebTransport and waits for `Subscribed`.
pub async fn wt_subscribe_auth(server: &RunningServer, auth: &RequestAuth) -> Result<WtSub, (u16, Connection)> {
    let (endpoint, conn, reply) = wt_connect_raw(server, &auth.encode()).await;
    if reply.code != 0 {
        return Err((reply.code, conn));
    }
    let mut delivery = tokio::time::timeout(T, conn.accept_uni()).await.expect("delivery stream in time").expect("uni");
    let mut reader = FrameReader::default();
    let (kind, value) = wt_next_frame(&mut delivery, &mut reader, T).await.expect("subscribed frame");
    assert_eq!(kind, wt::FRAME_SUBSCRIBED);
    let expires_at = wt::decode_subscribed(&value).expect("subscribed");
    Ok(WtSub { _endpoint: endpoint, conn, delivery, reader, expires_at })
}

pub async fn wt_subscribe(server: &RunningServer, peer: &Peer) -> WtSub {
    match wt_subscribe_auth(server, &peer.auth(Op::Connect, b"")).await {
        Ok(s) => s,
        Err((code, _)) => panic!("connect refused with {code}"),
    }
}

/// The next frame on a delivery stream within `wait`.
pub async fn wt_next_frame(recv: &mut RecvStream, reader: &mut FrameReader, wait: Duration) -> Option<(u64, Vec<u8>)> {
    let deadline = tokio::time::Instant::now() + wait;
    let mut buf = [0u8; 16 * 1024];
    loop {
        if let Some(frame) = reader.next_frame() {
            return Some(frame.expect("valid framing"));
        }
        match tokio::time::timeout_at(deadline, recv.read(&mut buf)).await {
            Err(_) => return None,
            Ok(Ok(Some(n))) => reader.push(&buf[..n]),
            Ok(Ok(None)) | Ok(Err(_)) => return None,
        }
    }
}

impl WtSub {
    /// The next delivered envelope within `wait`.
    pub async fn next_deliver(&mut self, wait: Duration) -> Option<Vec<u8>> {
        let (kind, value) = wt_next_frame(&mut self.delivery, &mut self.reader, wait).await?;
        assert_eq!(kind, wt::FRAME_DELIVER);
        Some(value)
    }

    /// Reads the delivery stream up to the `Closing` frame, skipping
    /// deliveries; returns its code after checking that the stream ends
    /// right after it (binding-webtransport.md §5).
    pub async fn closing_code(&mut self, wait: Duration) -> Option<u16> {
        loop {
            let (kind, value) = wt_next_frame(&mut self.delivery, &mut self.reader, wait).await?;
            match kind {
                wt::FRAME_DELIVER => continue,
                wt::FRAME_CLOSING => {
                    let code = wt::decode_closing(&value).expect("Closing");
                    assert!(wt_next_frame(&mut self.delivery, &mut self.reader, wait).await.is_none(), "stream ends after Closing");
                    assert!(!self.reader.has_partial());
                    return Some(code);
                }
                other => panic!("unexpected frame type {other}"),
            }
        }
    }

    /// Sends `envelope` on a new send stream; returns the `SendResponse`.
    pub async fn send(&self, peer: &Peer, envelope: &[u8]) -> SendResponse {
        let auth = peer.auth(Op::Send, envelope);
        self.send_request(&SendRequest::from_auth(&auth, envelope.to_vec()).encode()).await
    }

    pub async fn send_request(&self, bytes: &[u8]) -> SendResponse {
        let (mut send, mut recv) = self.conn.open_bi().await.expect("open").await.expect("bi");
        send.write_all(bytes).await.expect("write");
        send.finish().await.expect("finish");
        let reply = tokio::time::timeout(T, read_all(&mut recv)).await.expect("reply in time");
        SendResponse::decode(&reply).expect("SendResponse")
    }
}

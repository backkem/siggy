//! Shared helpers: relays, rooms, SDK clients, raw signed requests, raw
//! listeners, and raw HTTPS, WebSocket and WebTransport clients.

use std::sync::Arc;
use std::time::Duration;

use ed25519_dalek::{Signer as _, SigningKey};
use siggy_client::transport::ws::{WsOptions, WsTransport};
use siggy_client::transport::wt::{WtOptions, WtTransport};
use siggy_client::{
    AdmissionProvider, Client, Connection, FakePeer, FakePeerPair, NoAdmission, Presence, RelayConnection, RelayTransport, SessionConfig,
    TransportError, request,
};
use siggy_e2e::{CredentialBundle, Endpoint, RelayHint, SignalingSecret};
use siggy_host_standalone::{LimitsConfig, RunningServer, Server, ServerConfig};
use siggy_proto::{Admission, Envelope, ErrorCode, LogicalRequest, Op, Permissions, RelayEvent, Role, RoomRef, UnixTime};
use siggy_room::ClientRoomScheme;
use siggy_room_client::SessionKey;
use siggy_room_client::pk::RoomAuthority;
use siggy_room_pk::{RoomCapability, SignedCapability};

/// Upper bound for any single wait.
pub const T: Duration = Duration::from_secs(20);
/// How long to wait for something that must not happen.
pub const QUIET: Duration = Duration::from_millis(400);

pub fn now() -> UnixTime {
    siggy_host_standalone::clock::unix_now()
}

// ---------------------------------------------------------------------------
// Relays

/// A dev relay (both bindings, TLS with a fresh certificate, no limits),
/// adjusted by `f`.
pub async fn start(f: impl FnOnce(&mut ServerConfig)) -> RunningServer {
    let mut config = ServerConfig::dev();
    config.limits = LimitsConfig::unlimited();
    config.shutdown_grace = Duration::from_secs(1);
    f(&mut config);
    Server::start(config).await.expect("relay starts")
}

/// The two bindings.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum B {
    Ws,
    Wt,
}

pub const BINDINGS: [B; 2] = [B::Ws, B::Wt];

pub fn ws_options(server: &RunningServer) -> WsOptions {
    WsOptions { root_certificates: vec![server.cert_der.clone().expect("cert")], ..WsOptions::default() }
}

pub fn wt_options(server: &RunningServer) -> WtOptions {
    WtOptions { server_certificate_hashes: vec![server.cert_hash.expect("cert hash")], ..WtOptions::default() }
}

pub fn ws_transport(server: &RunningServer, options: WsOptions) -> Arc<dyn RelayTransport> {
    Arc::new(WsTransport::new(&server.ws_url().expect("ws"), options).expect("ws transport"))
}

/// The SDK transport for binding `b`.
pub fn transport(server: &RunningServer, b: B) -> Arc<dyn RelayTransport> {
    match b {
        B::Ws => ws_transport(server, ws_options(server)),
        B::Wt => Arc::new(WtTransport::new(&server.wt_url().expect("wt"), wt_options(server)).expect("wt transport")),
    }
}

/// Waits until the relay holds no connections at all.
pub async fn assert_idle(server: &RunningServer) {
    let deadline = tokio::time::Instant::now() + Duration::from_secs(5);
    loop {
        let s = server.stats();
        if s.subscriptions == 0 && s.channels == 0 && s.open_connections == 0 && s.room_connections == 0 {
            return;
        }
        assert!(tokio::time::Instant::now() < deadline, "relay still holds connections: {s:?}");
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
}

// ---------------------------------------------------------------------------
// Rooms

/// A room: the authority (for `pk`), both peers' bundles, the secret.
pub struct Room {
    pub authority: Option<RoomAuthority>,
    bundles: [Vec<u8>; 2],
    pub room: RoomRef,
}

impl Room {
    pub fn bundle(&self, role: Role) -> CredentialBundle {
        CredentialBundle::decode(&self.bundles[role.as_u8() as usize]).expect("bundle")
    }

    /// A peer of this room with its own key and a capability issued by the
    /// room authority (`pk` rooms only).
    pub fn peer(&self, role: Role, permissions: Permissions, expiry: UnixTime) -> RawPeer {
        let key = SessionKey::generate();
        let credential = self.authority.as_ref().expect("pk room").issue(key.public(), role, permissions, expiry);
        RawPeer { key, credential, role, room: self.room.clone(), scheme: "pk" }
    }
}

/// A `pk` room whose capabilities expire at `expiry`, with relay hints.
pub fn pk_room_with(expiry: UnixTime, relays: Vec<RelayHint>) -> Room {
    let authority = RoomAuthority::generate();
    let secret = SignalingSecret::generate();
    let i = authority.bundle(Role::Initiator, Permissions::ALL, expiry, &secret, relays.clone());
    let r = authority.bundle(Role::Responder, Permissions::ALL, expiry, &secret, relays);
    Room { room: authority.room_ref(), bundles: [i.encode(), r.encode()], authority: Some(authority) }
}

pub fn pk_room() -> Room {
    pk_room_with(now() + 3600, Vec::new())
}

/// A room derived from a passkey's root (specs/passkey-keys.md): two
/// devices that hold one passkey derive the pair room of `laptop` and
/// `phone`, each minting its own capability. Nothing passes between them
/// beforehand; the root stands in for the PRF output of one passkey.
pub fn passkey_room() -> Room {
    let mut root = [0u8; 32];
    getrandom::getrandom(&mut root).expect("rng");
    let device = |own: &str, other: &str| {
        let pair = siggy_passkey::pair_room("com.example.notes", own, other).expect("pair room");
        let keys = siggy_passkey::Root::from_bytes(root).room(pair.label(), 0).expect("room");
        let mut nonce = [0u8; 16];
        getrandom::getrandom(&mut nonce).expect("rng");
        (pair.role(), keys.room_ref(), keys.bundle(pair.role(), now() + 3600, nonce, Vec::new()).encode())
    };
    let (laptop_role, room, laptop) = device("laptop", "phone");
    let (phone_role, phone_room, phone) = device("phone", "laptop");
    assert_eq!((laptop_role, phone_role), (Role::Initiator, Role::Responder));
    assert_eq!(room, phone_room);
    Room { authority: None, bundles: [laptop, phone], room }
}

/// A peer holding a credential and the key that signs its requests; for
/// requests the SDK would never build.
pub struct RawPeer {
    pub key: SessionKey,
    pub credential: Vec<u8>,
    pub role: Role,
    pub room: RoomRef,
    pub scheme: &'static str,
}

impl std::fmt::Debug for RawPeer {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("RawPeer").field("role", &self.role).finish_non_exhaustive()
    }
}

impl ClientRoomScheme for RawPeer {
    fn id(&self) -> &str {
        self.scheme
    }
    fn credential(&self) -> &[u8] {
        &self.credential
    }
    fn prove(&self, request_proof: &[u8]) -> Vec<u8> {
        self.key.sign(request_proof).to_vec()
    }
    fn room(&self) -> RoomRef {
        self.room.clone()
    }
    fn role(&self) -> Role {
        self.role
    }
}

/// A capability naming `room_pk` but signed by `signer` (a forgery unless
/// `signer` is the room key).
pub fn forged_capability(
    signer: &SigningKey,
    room_pk: [u8; 32],
    peer_pk: [u8; 32],
    role: Role,
    permissions: Permissions,
    expiry: UnixTime,
) -> Vec<u8> {
    let capability = RoomCapability { room_pk, peer_pk, role, permissions, expiry, capability_nonce: [3; 16] }.encode();
    let signature = signer.sign(&capability).to_bytes();
    SignedCapability { capability, signature }.encode()
}

// ---------------------------------------------------------------------------
// SDK clients

pub fn cont() -> SessionConfig {
    SessionConfig { presence: Presence::Continuous, ..SessionConfig::default() }
}

pub fn client(
    bundle: CredentialBundle,
    t: Arc<dyn RelayTransport>,
    config: SessionConfig,
    admission: impl AdmissionProvider + 'static,
) -> Client {
    Client::builder().bundle(bundle).transport(t).session_config(config).admission(admission).build().expect("client")
}

/// Runs both clients to handover; the responder starts `delay` later.
pub async fn meet(ci: Client, cr: Client, delay: Duration, pa: FakePeer, pb: FakePeer) -> (Connection<FakePeer>, Connection<FakePeer>) {
    let (a, b) = tokio::time::timeout(Duration::from_secs(90), async {
        tokio::join!(ci.run(pa), async {
            tokio::time::sleep(delay).await;
            cr.run(pb).await
        })
    })
    .await
    .expect("rendezvous in time");
    (a.expect("initiator"), b.expect("responder"))
}

/// Both peers on the given bindings, continuous presence, no admission.
pub async fn meet_over(server: &RunningServer, room: &Room, bi: B, br: B) -> (Connection<FakePeer>, Connection<FakePeer>) {
    let ci = client(room.bundle(Role::Initiator), transport(server, bi), cont(), NoAdmission);
    let cr = client(room.bundle(Role::Responder), transport(server, br), cont(), NoAdmission);
    let (pa, pb) = FakePeerPair::new();
    meet(ci, cr, Duration::from_millis(300), pa, pb).await
}

/// Application data both ways over the data channel.
pub async fn talk(a: &mut Connection<FakePeer>, b: &mut Connection<FakePeer>) {
    a.send_app(b"ping".to_vec()).await.expect("send");
    assert_eq!(tokio::time::timeout(T, b.next_app()).await.expect("in time").expect("app"), b"ping");
    b.send_app(b"pong".to_vec()).await.expect("send");
    assert_eq!(tokio::time::timeout(T, a.next_app()).await.expect("in time").expect("app"), b"pong");
}

// ---------------------------------------------------------------------------
// Raw requests and listeners

/// A signed request at `timestamp` (no admission).
pub fn req_at(peer: &dyn ClientRoomScheme, op: Op, body: Vec<u8>, timestamp: UnixTime) -> LogicalRequest {
    request::build(peer, &NoAdmission, None, op, body, timestamp, request::random_nonce().expect("rng"))
}

pub fn req(peer: &dyn ClientRoomScheme, op: Op, body: Vec<u8>) -> LogicalRequest {
    req_at(peer, op, body, now())
}

/// A request with an admission credential attached after signing.
pub fn with_admission(mut r: LogicalRequest, a: Option<Admission>) -> LogicalRequest {
    r.auth.admission = a;
    r
}

/// A well-formed envelope from `role` with a real AES-GCM ciphertext under
/// an unrelated key: the relay cannot tell it from any other.
pub fn envelope(role: Role) -> Vec<u8> {
    let room = RoomRef::new("pk", vec![0; 32]);
    Endpoint::new(&room, &SignalingSecret::generate(), role).seal_hello(now()).expect("seal")
}

pub fn envelope_with(role: Role, ciphertext: Vec<u8>) -> Vec<u8> {
    Envelope { sender_role: role, sender_ephemeral: [7; 32], receiver_ephemeral: Some([8; 32]), sequence: 1, ciphertext }.encode()
}

/// Random bytes.
pub fn random(n: usize) -> Vec<u8> {
    let mut v = vec![0u8; n];
    getrandom::getrandom(&mut v).expect("rng");
    v
}

/// A subscribed raw connection.
pub struct Listener {
    pub conn: Box<dyn RelayConnection>,
    pub expires_at: UnixTime,
}

impl std::fmt::Debug for Listener {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("Listener")
    }
}

/// Connects `peer` with `request` and waits for `Subscribed`.
pub async fn listen_with(t: &Arc<dyn RelayTransport>, request: LogicalRequest) -> Result<Listener, TransportError> {
    let mut conn = tokio::time::timeout(T, t.connect(request)).await.expect("connect in time")?;
    match tokio::time::timeout(T, conn.next_event()).await.expect("subscribed in time") {
        Some(RelayEvent::Subscribed { expires_at }) => Ok(Listener { conn, expires_at }),
        other => panic!("expected Subscribed, got {other:?}"),
    }
}

pub async fn listen(t: &Arc<dyn RelayTransport>, peer: &dyn ClientRoomScheme) -> Listener {
    listen_with(t, req(peer, Op::Connect, Vec::new())).await.expect("connect")
}

impl Listener {
    /// The next delivered envelope within `wait`.
    pub async fn next_deliver(&mut self, wait: Duration) -> Option<Vec<u8>> {
        match tokio::time::timeout(wait, self.conn.next_event()).await {
            Ok(Some(RelayEvent::Deliver(e))) => Some(e),
            Ok(other) => panic!("expected a delivery, got {other:?}"),
            Err(_) => None,
        }
    }

    /// The next event within `wait`.
    pub async fn next_event(&mut self, wait: Duration) -> Option<RelayEvent> {
        tokio::time::timeout(wait, self.conn.next_event()).await.ok().flatten()
    }

    pub async fn send(&self, r: LogicalRequest) -> Result<String, TransportError> {
        tokio::time::timeout(T, self.conn.send(r)).await.expect("send in time")
    }
}

/// A sender and a listener of one room, connected over `b`.
pub struct Pair {
    pub t: Arc<dyn RelayTransport>,
    pub sender: RawPeer,
    pub sending: Listener,
    pub receiving: Listener,
}

/// Initiator `sender` (all permissions) and a listening responder.
pub async fn pair(server: &RunningServer, room: &Room, b: B) -> Pair {
    let t = transport(server, b);
    let sender = room.peer(Role::Initiator, Permissions::ALL, now() + 3600);
    let receiver = room.peer(Role::Responder, Permissions::ALL, now() + 3600);
    let sending = listen(&t, &sender).await;
    let receiving = listen(&t, &receiver).await;
    Pair { t, sender, sending, receiving }
}

impl Pair {
    /// Sends `r` from the sender's connection; it must fail with `code`,
    /// and nothing may reach the listener: the next delivery is a valid
    /// sentinel sent afterwards.
    pub async fn refused(&mut self, r: LogicalRequest, code: ErrorCode) {
        match self.sending.send(r).await {
            Err(TransportError::Relay { code: got, .. }) => assert_eq!(got, code),
            other => panic!("expected {code:?}, got {other:?}"),
        }
        self.sentinel().await;
    }

    /// A valid envelope is the next (and only) thing delivered.
    pub async fn sentinel(&mut self) {
        let sentinel = envelope(Role::Initiator);
        self.sending.send(req(&self.sender, Op::Send, sentinel.clone())).await.expect("sentinel accepted");
        assert_eq!(self.receiving.next_deliver(T).await.expect("sentinel delivered"), sentinel);
        assert_eq!(self.receiving.next_deliver(QUIET).await, None);
    }
}

// ---------------------------------------------------------------------------
// Raw wire clients

pub fn tls_config(server: &RunningServer, alpn: &[&[u8]]) -> rustls::ClientConfig {
    let mut roots = rustls::RootCertStore::empty();
    roots.add(rustls::pki_types::CertificateDer::from(server.cert_der.clone().expect("cert"))).expect("root");
    let mut config = rustls::ClientConfig::builder_with_provider(Arc::new(rustls::crypto::ring::default_provider()))
        .with_safe_default_protocol_versions()
        .expect("versions")
        .with_root_certificates(roots)
        .with_no_client_auth();
    config.alpn_protocols = alpn.iter().map(|p| p.to_vec()).collect();
    config
}

pub fn http(server: &RunningServer) -> reqwest::Client {
    reqwest::Client::builder().use_preconfigured_tls(tls_config(server, &[b"http/1.1"])).build().expect("http client")
}

pub type Ws = tokio_tungstenite::WebSocketStream<tokio_tungstenite::MaybeTlsStream<tokio::net::TcpStream>>;

/// A raw WebSocket handshake to `path` with extra headers. Returns the
/// socket, or the refusal's status and body.
pub async fn ws_raw(server: &RunningServer, path: &str, headers: &[(&str, String)]) -> Result<Ws, (u16, Vec<u8>)> {
    use tokio_tungstenite::tungstenite::client::IntoClientRequest;
    let base = server.ws_url().expect("ws").replacen("https", "wss", 1);
    let mut r = format!("{base}{path}").into_client_request().expect("request");
    for (k, v) in headers {
        r.headers_mut()
            .insert(tokio_tungstenite::tungstenite::http::HeaderName::from_bytes(k.as_bytes()).expect("name"), v.parse().expect("value"));
    }
    let connector = tokio_tungstenite::Connector::Rustls(Arc::new(tls_config(server, &[])));
    match tokio::time::timeout(T, tokio_tungstenite::connect_async_tls_with_config(r, None, true, Some(connector)))
        .await
        .expect("handshake in time")
    {
        Ok((ws, _)) => Ok(ws),
        Err(tokio_tungstenite::tungstenite::Error::Http(resp)) => Err((resp.status().as_u16(), resp.body().clone().unwrap_or_default())),
        Err(e) => panic!("handshake failed: {e:?}"),
    }
}

pub async fn wt_endpoint(server: &RunningServer) -> wtransport::Endpoint<wtransport::endpoint::endpoint_side::Client> {
    let config = wtransport::ClientConfig::builder()
        .with_bind_default()
        .with_server_certificate_hashes([wtransport::tls::Sha256Digest::new(server.cert_hash.expect("hash"))])
        .build();
    wtransport::Endpoint::client(config).expect("endpoint")
}

/// Opens a raw WebTransport session on `path`: the connection, or the
/// application close code it was refused with.
pub async fn wt_raw(
    endpoint: &wtransport::Endpoint<wtransport::endpoint::endpoint_side::Client>,
    server: &RunningServer,
    path: &str,
) -> Result<wtransport::Connection, Option<u64>> {
    let url = format!("{}{path}", server.wt_url().expect("wt"));
    match tokio::time::timeout(T, endpoint.connect(url)).await.expect("session in time") {
        Ok(c) => Ok(c),
        Err(wtransport::error::ConnectingError::ConnectionError(wtransport::error::ConnectionError::ApplicationClosed(c))) => {
            Err(Some(c.code().into_inner()))
        }
        Err(_) => Err(None),
    }
}

/// The application close code a WebTransport session ends with.
pub async fn wt_close_code(conn: &wtransport::Connection) -> Option<u64> {
    match tokio::time::timeout(T, conn.closed()).await.expect("closed in time") {
        wtransport::error::ConnectionError::ApplicationClosed(c) => Some(c.code().into_inner()),
        _ => None,
    }
}

/// Writes `request` on a new bidirectional stream and reads the reply.
pub async fn wt_exchange(conn: &wtransport::Connection, request: &[u8]) -> Result<Vec<u8>, String> {
    let (mut send, mut recv) = conn.open_bi().await.map_err(|e| e.to_string())?.await.map_err(|e| e.to_string())?;
    send.write_all(request).await.map_err(|e| e.to_string())?;
    send.finish().await.map_err(|e| e.to_string())?;
    let mut out = Vec::new();
    let mut buf = [0u8; 4096];
    loop {
        match tokio::time::timeout(T, recv.read(&mut buf)).await.map_err(|_| "timeout".to_string())? {
            Ok(Some(n)) => out.extend_from_slice(&buf[..n]),
            Ok(None) => return Ok(out),
            Err(e) => return Err(e.to_string()),
        }
    }
}

pub fn close_code(c: ErrorCode) -> u64 {
    u64::from(c.close_code())
}

// ---------------------------------------------------------------------------
// Transport decorators

/// Everything a client saw from the relay through an SDK transport, as bytes.
pub type Seen = Arc<std::sync::Mutex<Vec<Vec<u8>>>>;

/// Wraps an SDK transport, counting connections and recording every
/// client-visible value (Info, events, message ids, errors).
#[derive(Debug)]
pub struct Recorder {
    pub inner: Arc<dyn RelayTransport>,
    pub seen: Seen,
    pub connects: Arc<std::sync::atomic::AtomicUsize>,
}

impl Recorder {
    pub fn new(inner: Arc<dyn RelayTransport>) -> Arc<Recorder> {
        Arc::new(Recorder { inner, seen: Seen::default(), connects: Default::default() })
    }

    pub fn connects(&self) -> usize {
        self.connects.load(std::sync::atomic::Ordering::SeqCst)
    }
}

fn record(seen: &Seen, v: Vec<u8>) {
    seen.lock().expect("lock").push(v);
}

impl RelayTransport for Recorder {
    fn info(&self) -> futures::future::BoxFuture<'_, Result<siggy_proto::Info, TransportError>> {
        Box::pin(async move {
            let r = self.inner.info().await;
            match &r {
                Ok(i) => record(&self.seen, i.encode()),
                Err(e) => record(&self.seen, format!("{e:?}").into_bytes()),
            }
            r
        })
    }

    fn connect(&self, request: LogicalRequest) -> futures::future::BoxFuture<'_, Result<Box<dyn RelayConnection>, TransportError>> {
        Box::pin(async move {
            self.connects.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
            match self.inner.connect(request).await {
                Ok(inner) => Ok(Box::new(Recorded { inner, seen: self.seen.clone() }) as Box<dyn RelayConnection>),
                Err(e) => {
                    record(&self.seen, format!("{e:?}").into_bytes());
                    Err(e)
                }
            }
        })
    }
}

#[derive(Debug)]
struct Recorded {
    inner: Box<dyn RelayConnection>,
    seen: Seen,
}

impl RelayConnection for Recorded {
    fn next_event(&mut self) -> futures::future::BoxFuture<'_, Option<RelayEvent>> {
        Box::pin(async move {
            let ev = self.inner.next_event().await;
            match &ev {
                Some(RelayEvent::Deliver(e)) => record(&self.seen, e.clone()),
                Some(other) => record(&self.seen, format!("{other:?}").into_bytes()),
                None => {}
            }
            ev
        })
    }

    fn send(&self, request: LogicalRequest) -> futures::future::BoxFuture<'static, Result<String, TransportError>> {
        let seen = self.seen.clone();
        let fut = self.inner.send(request);
        Box::pin(async move {
            let r = fut.await;
            match &r {
                Ok(id) => record(&seen, id.clone().into_bytes()),
                Err(e) => record(&seen, format!("{e:?}").into_bytes()),
            }
            r
        })
    }

    fn close(&mut self) -> futures::future::BoxFuture<'_, ()> {
        self.inner.close()
    }
}

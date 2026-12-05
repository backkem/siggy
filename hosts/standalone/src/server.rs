//! Starting and stopping the relay: one [`Relay`], one [`Broker`] and one
//! set of [`Limits`] shared by both listeners (host-standalone.md §4).

use std::net::SocketAddr;
use std::path::PathBuf;
use std::sync::Arc;
use std::sync::atomic::AtomicBool;
use std::time::Duration;

use bytes::Bytes;
use siggy_proto::Info;
use siggy_relay_core::{DoorbellConfig, Relay, SetupError, StaticChannelKey};
use siggy_room::RoomScheme;
use siggy_room_pk::PkScheme;
use tokio::net::TcpListener;
use tokio::task::JoinHandle;
use tokio_rustls::TlsAcceptor;
use tokio_util::sync::CancellationToken;
use tokio_util::task::TaskTracker;
use zeroize::Zeroize;

use crate::blocklist::{Blocklist, BlocklistError};
use crate::broker::Broker;
use crate::clock::SystemClock;
use crate::config::{ConfigError, ServerConfig};
use crate::limiter::{DoorbellLimits, Limits};
use crate::replay::NonceCache;
use crate::source::ClientAddr;
use crate::tls::{TlsError, TlsMaterial};
use crate::{ws, wt};

/// The relay-core instance this host runs.
pub type HostRelay = Relay<StaticChannelKey, SystemClock, Broker, Limits, NonceCache>;

/// State shared by every listener and connection.
#[derive(Debug)]
pub(crate) struct App {
    pub relay: HostRelay,
    pub broker: Broker,
    pub limits: Limits,
    /// The nonce cache (spec §9), shared with the relay.
    pub replay: NonceCache,
    /// Canonical `Info`, or `None` when `Info` is not offered.
    pub info: Option<Bytes>,
    /// Canonical `DoorbellInfo`, or `None` when the doorbell is not offered
    /// (specs/doorbell-relay.md §6: offered whenever the doorbell is).
    pub doorbell_info: Option<Bytes>,
    pub client_addr: ClientAddr,
    pub shutdown: CancellationToken,
    pub tracker: TaskTracker,
    pub wt_auth_timeout: Duration,
    pub send_body_timeout: Duration,
    /// Bounds of a non-upgraded HTTP/1.1 connection (host-standalone.md §5.2).
    pub http_connection_age: Duration,
    pub http_write_timeout: Duration,
    pub grace: Duration,
    /// Set once a malformed proxy header has been reported (OW-F-06).
    pub proxy_header_warned: AtomicBool,
}

/// Why the relay could not start.
#[derive(Debug, thiserror::Error)]
#[non_exhaustive]
pub enum StartError {
    /// The configuration is invalid.
    #[error(transparent)]
    Config(#[from] ConfigError),
    /// TLS material could not be loaded.
    #[error(transparent)]
    Tls(#[from] TlsError),
    /// relay-core refused the setup.
    #[error("relay setup: {0}")]
    Relay(SetupError),
    /// No randomness for `K_channel`.
    #[error("drawing a random channel key: {0}")]
    Random(String),
    /// The blocklist file could not be loaded.
    #[error(transparent)]
    Blocklist(#[from] BlocklistError),
    /// A listener could not bind.
    #[error("binding {addr}: {source}")]
    Bind {
        /// The address.
        addr: SocketAddr,
        /// The error.
        source: std::io::Error,
    },
}

/// Live counters, for tests and diagnostics. Carries no identities.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct Stats {
    /// Connect sessions registered in the broker.
    pub subscriptions: usize,
    /// Channels with at least one registered session, doorbell channels
    /// included.
    pub channels: usize,
    /// Open connections counted per source, including unauthenticated
    /// WebTransport sessions.
    pub open_connections: u64,
    /// Authenticated connections counted per room.
    pub room_connections: u64,
    /// TCP and QUIC connections under the global ceiling, pending
    /// handshakes included.
    pub connections: u64,
    /// QUIC handshakes in progress.
    pub pending_handshakes: u64,
    /// QUIC Retries asked for since start.
    pub handshake_retries: u64,
    /// Sends in flight, from before the body is read until the response.
    pub sends_in_flight: u64,
    /// Requests the nonce cache remembers (spec §9).
    pub replay_entries: usize,
    /// Live Listens (specs/doorbell-relay.md), counted per doorbell channel.
    pub listeners: u64,
}

/// Entry point.
#[derive(Debug)]
pub struct Server;

impl Server {
    /// Validates `config`, loads TLS material, binds the listeners and starts
    /// serving. Port 0 in a listen address picks a free port; the bound
    /// addresses are in the returned [`RunningServer`].
    ///
    /// Logs every [`ServerConfig::warnings`] entry, and zeroizes the
    /// configuration's copy of `K_channel` once the relay holds it.
    pub async fn start(mut config: ServerConfig) -> Result<RunningServer, StartError> {
        let key = channel_key(&mut config)?;
        config.validate()?;
        for w in config.warnings() {
            tracing::warn!("{w}");
        }
        let tls = TlsMaterial::load(&config.tls).await?;

        let broker = Broker::new(config.queue_depth);
        let bell = config.doorbell.unwrap_or_default();
        let limits = Limits::with_doorbell(
            config.limits,
            DoorbellLimits {
                listeners_per_channel: bell.listeners_per_channel,
                rings_per_minute: bell.rings_per_minute,
                max_listens: bell.max_listens(config.limits.max_connections),
                listens_per_source: bell.listens_per_source,
                daily_allowance: config.daily_allowance,
            },
        );
        if let Some(path) = &config.blocklist {
            let list = Blocklist::load(path)?;
            tracing::info!(entries = list.len(), "blocklist loaded");
            limits.set_blocklist(list);
        }
        let rooms: Vec<Box<dyn RoomScheme>> = vec![Box::new(PkScheme)];
        let replay = NonceCache::new(config.limits.replay_entries);
        let relay = Relay::try_new(config.relay, rooms, config.policy(), key, SystemClock, broker.clone(), limits.clone())
            .map_err(StartError::Relay)?
            .with_replay_cache(replay.clone());
        let relay = match config.doorbell {
            None => relay,
            Some(d) => relay
                .with_doorbell(DoorbellConfig {
                    policy: config.doorbell_policy(),
                    max_listen_age: d.max_listen_age,
                    ring_rate: u64::from(d.rings_per_minute),
                    signaller: true,
                })
                .map_err(StartError::Relay)?,
        };
        let info = config.info.then(|| Bytes::from(relay.info().encode()));
        let doorbell_info = relay.doorbell_info().map(|i| Bytes::from(i.encode()));

        let app = Arc::new(App {
            relay,
            broker,
            limits,
            replay,
            info,
            doorbell_info,
            client_addr: ClientAddr { trust: config.trust_proxy, header: config.proxy_header.to_ascii_lowercase() },
            shutdown: CancellationToken::new(),
            tracker: TaskTracker::new(),
            wt_auth_timeout: config.wt_auth_timeout,
            send_body_timeout: config.send_body_timeout,
            http_connection_age: config.http_connection_age,
            http_write_timeout: config.http_write_timeout,
            grace: config.shutdown_grace,
            proxy_header_warned: AtomicBool::new(false),
        });

        let mut tasks = Vec::new();
        let mut ws_addr = None;
        let mut ws_tls = false;
        if let Some(addr) = config.ws_listen {
            let listener = TcpListener::bind(addr).await.map_err(|source| StartError::Bind { addr, source })?;
            let local = listener.local_addr().map_err(|source| StartError::Bind { addr, source })?;
            let acceptor = match (&tls, config.ws_plain) {
                (Some(m), false) => Some(TlsAcceptor::from(m.rustls_config()?)),
                _ => None,
            };
            ws_tls = acceptor.is_some();
            tasks.push(tokio::spawn(ws::serve(app.clone(), listener, acceptor)));
            ws_addr = Some(local);
            tracing::info!(addr = %local, tls = ws_tls, "HTTPS + WebSocket listener started");
        }

        let mut wt_addr = None;
        if let (Some(addr), Some(m)) = (config.wt_listen, &tls) {
            let endpoint = wt::bind(addr, m.identity.clone_identity()).map_err(|source| StartError::Bind { addr, source })?;
            let local = endpoint.local_addr().map_err(|source| StartError::Bind { addr, source })?;
            tasks.push(tokio::spawn(wt::serve(app.clone(), endpoint)));
            wt_addr = Some(local);
            tracing::info!(addr = %local, "WebTransport listener started");
        }

        Ok(RunningServer {
            ws_addr,
            ws_tls,
            wt_addr,
            cert_hash: tls.as_ref().map(|m| m.cert_hash),
            cert_der: tls.as_ref().map(|m| m.cert_der.clone()),
            blocklist: config.blocklist,
            app,
            tasks,
        })
    }
}

/// `K_channel` from `config`, or a random one, as the relay's key; the
/// configuration's copy is zeroized (OW-F-08).
fn channel_key(config: &mut ServerConfig) -> Result<StaticChannelKey, StartError> {
    let mut k = [0u8; 32];
    match config.channel_key.as_mut() {
        Some(given) => {
            k = *given;
            given.zeroize();
        }
        None => getrandom::getrandom(&mut k).map_err(|e| StartError::Random(e.to_string()))?,
    }
    config.channel_key = None;
    let key = StaticChannelKey::new(k);
    k.zeroize();
    Ok(key)
}

/// A started relay. Dropping it stops the listeners without waiting; call
/// [`shutdown`](Self::shutdown) to close connections gracefully.
#[derive(Debug)]
pub struct RunningServer {
    /// Bound HTTPS + WebSocket address, if that listener runs.
    pub ws_addr: Option<SocketAddr>,
    /// Whether the WebSocket listener terminates TLS itself.
    pub ws_tls: bool,
    /// Bound WebTransport (UDP) address, if that listener runs.
    pub wt_addr: Option<SocketAddr>,
    /// SHA-256 of the certificate's DER, for WebTransport
    /// `serverCertificateHashes` and certificate pinning in tests.
    pub cert_hash: Option<[u8; 32]>,
    /// DER of the certificate, for clients that add it as a trust root.
    pub cert_der: Option<Vec<u8>>,
    blocklist: Option<PathBuf>,
    app: Arc<App>,
    tasks: Vec<JoinHandle<()>>,
}

impl RunningServer {
    /// Base URL of the HTTPS + WebSocket binding, for `RelayHint.base_url`
    /// with binding 0: `https://127.0.0.1:PORT` (or `http://` when plain).
    pub fn ws_url(&self) -> Option<String> {
        let scheme = if self.ws_tls { "https" } else { "http" };
        self.ws_addr.map(|a| format!("{scheme}://{a}"))
    }

    /// Base URL of the WebTransport binding, for `RelayHint.base_url` with
    /// binding 1: `https://127.0.0.1:PORT`.
    pub fn wt_url(&self) -> Option<String> {
        self.wt_addr.map(|a| format!("https://{a}"))
    }

    /// The relay's `Info` (spec §12.3), whether or not it is served.
    pub fn info(&self) -> Info {
        self.app.relay.info()
    }

    /// Live counters.
    pub fn stats(&self) -> Stats {
        let l = &self.app.limits;
        Stats {
            // Listens register in the same broker; every one holds a listener slot.
            subscriptions: self.app.broker.sessions().saturating_sub(usize::try_from(l.open_listeners()).unwrap_or(usize::MAX)),
            channels: self.app.broker.channels(),
            open_connections: l.open_sessions(),
            room_connections: l.open_room_connections(),
            connections: l.open_connections(),
            pending_handshakes: l.pending_handshakes(),
            handshake_retries: l.handshake_retries(),
            sends_in_flight: l.sends_in_flight(),
            replay_entries: self.app.replay.len(),
            listeners: l.open_listeners(),
        }
    }

    /// Reloads the configured blocklist file (spec §17), as on `SIGHUP`.
    /// Returns its number of entries. On error the previous list stays in
    /// force. Without a configured file this does nothing.
    pub fn reload_blocklist(&self) -> Result<usize, BlocklistError> {
        let Some(path) = &self.blocklist else {
            return Ok(0);
        };
        let list = Blocklist::load(path)?;
        let n = list.len();
        self.app.limits.set_blocklist(list);
        Ok(n)
    }

    /// Replaces the blocklist with `list`, for embedders that manage it
    /// themselves.
    pub fn set_blocklist(&self, list: Blocklist) {
        self.app.limits.set_blocklist(list);
    }

    /// Stops accepting, closes every connection with `unavailable`
    /// (spec §12.2), and waits up to the configured grace period for
    /// connections to finish.
    pub async fn shutdown(mut self) {
        self.app.shutdown.cancel();
        self.app.tracker.close();
        let grace = self.app.grace;
        for task in std::mem::take(&mut self.tasks) {
            let _ = tokio::time::timeout(grace, task).await;
        }
        let _ = tokio::time::timeout(grace, self.app.tracker.wait()).await;
        tracing::info!("relay stopped");
    }
}

impl Drop for RunningServer {
    fn drop(&mut self) {
        self.app.shutdown.cancel();
    }
}

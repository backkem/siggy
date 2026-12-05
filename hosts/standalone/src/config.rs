//! Configuration: the programmatic [`ServerConfig`] and the `siggy-relay`
//! command line ([`Cli`]) that produces one (host-standalone.md §2, §4, §5).

use std::fmt;
use std::net::{IpAddr, SocketAddr};
use std::path::PathBuf;
use std::sync::Arc;
use std::time::Duration;

use clap::{Parser, ValueEnum};
use siggy_admission::{MIN_CONNECTION_AGE, Policy, PolicyEntry};
use siggy_admission_pow::PowScheme;
use siggy_relay_core::{Config as RelayConfig, ConfigError as RelayConfigError, DEFAULT_FUTURE_SKEW, GuardMode};
use zeroize::{Zeroize, Zeroizing};

use crate::broker::DEFAULT_QUEUE_DEPTH;
use crate::limiter::{Ipv6Aggregation, LimitsConfig, LimitsError, Rate};
use crate::replay::DEFAULT_REPLAY_ENTRIES;
use crate::source::{DEFAULT_PROXY_HEADER, TrustProxy, canonical_ip};
use crate::tls::TlsSource;

/// Default HTTPS + WebSocket listen address.
pub const DEFAULT_WS_LISTEN: &str = "127.0.0.1:4443";
/// Default WebTransport listen address (UDP).
pub const DEFAULT_WT_LISTEN: &str = "127.0.0.1:4433";
/// Connection age of the `pow` offer in the public-good recipe (docs/implementation.md §8,
/// spec §15: cheap anonymous admission gets ages near the minimum).
pub const DEFAULT_POW_CONNECTION_AGE: u64 = 30;
/// Seconds a WebTransport session may take to send its first message
/// (binding-webtransport.md §2).
pub const DEFAULT_WT_AUTH_TIMEOUT: Duration = Duration::from_secs(siggy_binding::wt::AUTH_TIMEOUT_SECS);
/// How long a Send may take to deliver its body: the HTTP body, or the
/// `SendRequest` on its WebTransport stream (host-standalone.md §5).
pub const DEFAULT_SEND_BODY_TIMEOUT: Duration = Duration::from_secs(10);
/// The longest an HTTP/1.1 connection to the WebSocket listener stays open
/// without upgrading to a WebSocket (host-standalone.md §5.2): about one
/// connection age (spec §15), so a client that keeps requesting cannot hold
/// its slots for longer.
pub const DEFAULT_HTTP_CONNECTION_AGE: Duration = Duration::from_secs(60);
/// How long writing a response may stall before the HTTP/1.1 connection is
/// closed (host-standalone.md §5.2): a client that pipelines requests and
/// never reads the responses cannot hold its slots.
pub const DEFAULT_HTTP_WRITE_TIMEOUT: Duration = Duration::from_secs(10);
/// `pow` difficulty on Connect under `--public` (admission-pow.md §5).
pub const PUBLIC_CONNECT_POW_BITS: u8 = 18;
/// `pow` difficulty on Send under `--public` (admission-pow.md §5).
pub const PUBLIC_SEND_POW_BITS: u8 = 10;
/// How long a Listen admitted by `pow` lasts under `--public`, seconds: an
/// hour instead of the Listen age, so holding the Listen ceiling costs a
/// solution per Listen per hour (host-standalone.md §7).
pub const PUBLIC_POW_LISTEN_AGE: u64 = 3_600;
/// The default log filter of `siggy-relay` when `RUST_LOG` is unset: siggy's
/// own logs at `info`, dependencies that could trace request headers or
/// stream data at `warn` (TM-F-20).
pub const DEFAULT_LOG_FILTER: &str = "info,hyper=warn,quinn=warn,wtransport=warn,rustls=warn";

/// Everything a running relay needs. Build one directly (tests, embedding)
/// or from the command line with [`Cli::into_config`].
///
/// Its `Debug` output never shows `channel_key`.
#[derive(Clone)]
pub struct ServerConfig {
    /// HTTPS + WebSocket listen address (TCP); `None` disables the binding.
    /// Port 0 picks a free port.
    pub ws_listen: Option<SocketAddr>,
    /// Serve the WebSocket listener as plain HTTP. Allowed only on a loopback
    /// or private address, behind a TLS-terminating proxy
    /// (host-standalone.md §4).
    pub ws_plain: bool,
    /// WebTransport listen address (UDP); `None` disables the binding.
    /// Requires TLS. Port 0 picks a free port.
    pub wt_listen: Option<SocketAddr>,
    /// Certificate source, shared by both listeners.
    pub tls: TlsSource,
    /// `K_channel`; `None` draws a random key at start (host-standalone.md §2).
    /// [`Server::start`](crate::Server::start) zeroizes its copy once the
    /// relay holds the key.
    pub channel_key: Option<[u8; 32]>,
    /// The stateless limits of spec §16, and the timestamp window of §9.
    pub relay: RelayConfig,
    /// `pow` difficulty required on Connect; 0 for none.
    pub pow_bits: u8,
    /// `pow` difficulty required on Send; 0 for none.
    pub send_pow_bits: u8,
    /// `max_connection_age` of the `pow` Connect offer, at least 30.
    pub pow_connection_age: u64,
    /// Serve `Info` (spec §12.3). When false, `Info` answers `not_found`.
    pub info: bool,
    /// Proxy whose client-address header is trusted (host-standalone.md §4).
    pub trust_proxy: Option<TrustProxy>,
    /// Header carrying the client address from the trusted proxy: exactly
    /// one address, never a list (OW-F-06).
    pub proxy_header: String,
    /// Counter-based limits (spec §16).
    pub limits: LimitsConfig,
    /// Per-session delivery queue depth before `slow_consumer`.
    pub queue_depth: usize,
    /// How long a WebTransport Connect session may take to send its
    /// `RequestAuth` (binding-webtransport.md §2: 10 seconds). Only tests
    /// should shorten it.
    pub wt_auth_timeout: Duration,
    /// How long a Send may take to deliver its body, on either binding.
    /// Default 10 seconds; only tests should shorten it.
    pub send_body_timeout: Duration,
    /// How long an HTTP/1.1 connection to the WebSocket listener may stay
    /// open without upgrading (host-standalone.md §5.2). Default 60 seconds;
    /// only tests should shorten it.
    pub http_connection_age: Duration,
    /// How long writing a response on such a connection may stall before it
    /// is closed (host-standalone.md §5.2). Default 10 seconds; only tests
    /// should shorten it.
    pub http_write_timeout: Duration,
    /// How long shutdown waits for connections to close.
    pub shutdown_grace: Duration,
    /// The doorbell (specs/doorbell-relay.md), when offered.
    pub doorbell: Option<DoorbellOptions>,
    /// Authenticated and admitted requests per UTC day before every answer
    /// is `unavailable` (specs/doorbell-relay.md §4.5; host-standalone.md
    /// §7); `None` = no allowance.
    pub daily_allowance: Option<u64>,
    /// The blocklist file (spec §17), loaded at start and on
    /// [`RunningServer::reload_blocklist`](crate::RunningServer::reload_blocklist).
    pub blocklist: Option<PathBuf>,
}

impl fmt::Debug for ServerConfig {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ServerConfig")
            .field("ws_listen", &self.ws_listen)
            .field("ws_plain", &self.ws_plain)
            .field("wt_listen", &self.wt_listen)
            .field("tls", &self.tls)
            .field("channel_key", &self.channel_key.map(|_| "<redacted>"))
            .field("relay", &self.relay)
            .field("pow_bits", &self.pow_bits)
            .field("send_pow_bits", &self.send_pow_bits)
            .field("pow_connection_age", &self.pow_connection_age)
            .field("info", &self.info)
            .field("trust_proxy", &self.trust_proxy)
            .field("proxy_header", &self.proxy_header)
            .field("limits", &self.limits)
            .field("queue_depth", &self.queue_depth)
            .field("wt_auth_timeout", &self.wt_auth_timeout)
            .field("send_body_timeout", &self.send_body_timeout)
            .field("http_connection_age", &self.http_connection_age)
            .field("http_write_timeout", &self.http_write_timeout)
            .field("shutdown_grace", &self.shutdown_grace)
            .field("blocklist", &self.blocklist)
            .field("doorbell", &self.doorbell)
            .field("daily_allowance", &self.daily_allowance)
            .finish()
    }
}

/// The doorbell this host offers (specs/doorbell-relay.md §5, §9).
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct DoorbellOptions {
    /// `DoorbellInfo.max_listen_age`, seconds (at least 300).
    pub max_listen_age: u64,
    /// How long a Listen admitted by `pow` may last, seconds: at least 300,
    /// at most `max_listen_age`; `None` for `max_listen_age`.
    /// `--public` sets [`PUBLIC_POW_LISTEN_AGE`] (host-standalone.md §7).
    pub pow_listen_age: Option<u64>,
    /// Simultaneous Listens in all; `None` for a quarter of
    /// [`LimitsConfig::max_connections`] (host-standalone.md §7).
    pub max_listens: Option<u32>,
    /// Simultaneous Listens per source, with the IPv6 factors of
    /// host-standalone.md §5.1.
    pub listens_per_source: u32,
    /// Simultaneous Listens per doorbell channel.
    pub listeners_per_channel: u32,
    /// Rings per minute per room and sender role (0 = not counted).
    pub rings_per_minute: u32,
}

impl Default for DoorbellOptions {
    /// Four-hour Listens, four listeners per channel, six rings a minute;
    /// Listens up to a quarter of the connections, four per source.
    fn default() -> Self {
        DoorbellOptions {
            max_listen_age: 14_400,
            pow_listen_age: None,
            max_listens: None,
            listens_per_source: 4,
            listeners_per_channel: 4,
            rings_per_minute: 6,
        }
    }
}

impl DoorbellOptions {
    /// The age a `pow`-admitted Listen gets.
    pub fn pow_listen_age(&self) -> u64 {
        self.pow_listen_age.unwrap_or(self.max_listen_age).min(self.max_listen_age)
    }

    /// Simultaneous Listens in all, for a relay of `max_connections`
    /// connections.
    pub fn max_listens(&self, max_connections: u32) -> u32 {
        self.max_listens.unwrap_or(max_connections / 4).max(1)
    }
}

impl Default for ServerConfig {
    fn default() -> Self {
        ServerConfig {
            ws_listen: None,
            ws_plain: false,
            wt_listen: None,
            tls: TlsSource::None,
            channel_key: None,
            relay: RelayConfig::default(),
            pow_bits: 0,
            send_pow_bits: 0,
            pow_connection_age: DEFAULT_POW_CONNECTION_AGE,
            info: true,
            trust_proxy: None,
            proxy_header: DEFAULT_PROXY_HEADER.to_owned(),
            limits: LimitsConfig::default(),
            queue_depth: DEFAULT_QUEUE_DEPTH,
            wt_auth_timeout: DEFAULT_WT_AUTH_TIMEOUT,
            send_body_timeout: DEFAULT_SEND_BODY_TIMEOUT,
            http_connection_age: DEFAULT_HTTP_CONNECTION_AGE,
            http_write_timeout: DEFAULT_HTTP_WRITE_TIMEOUT,
            shutdown_grace: Duration::from_secs(5),
            doorbell: None,
            daily_allowance: None,
            blocklist: None,
        }
    }
}

impl ServerConfig {
    /// A local development and test relay: both bindings on `127.0.0.1`
    /// with free ports, a fresh self-signed certificate (the WebSocket
    /// listener speaks TLS with it), default limits and an empty policy.
    pub fn dev() -> Self {
        let local = SocketAddr::from(([127, 0, 0, 1], 0));
        ServerConfig {
            ws_listen: Some(local),
            wt_listen: Some(local),
            tls: TlsSource::DevCert { extra_sans: Vec::new() },
            ..ServerConfig::default()
        }
    }

    /// The public-relay preset (`--public`, host-standalone.md §5): `pow`
    /// of [`PUBLIC_CONNECT_POW_BITS`] on Connect with a 30 s connection age,
    /// `pow` of [`PUBLIC_SEND_POW_BITS`] on Send, and the conformance test
    /// enforced.
    pub fn public_preset(mut self) -> Self {
        self.pow_bits = PUBLIC_CONNECT_POW_BITS;
        self.send_pow_bits = PUBLIC_SEND_POW_BITS;
        self.pow_connection_age = DEFAULT_POW_CONNECTION_AGE;
        self.relay.guard = GuardMode::Enforce;
        if let Some(d) = self.doorbell.as_mut() {
            d.pow_listen_age = Some(PUBLIC_POW_LISTEN_AGE.min(d.max_listen_age));
        }
        self
    }

    /// The doorbell's admission policy (specs/doorbell-relay.md §5.1), each
    /// list after its core counterpart: Listen as Connect, `pow` of
    /// [`pow_bits`](Self::pow_bits) conferring the Listen age; Ring as Send,
    /// `pow` of [`send_pow_bits`](Self::send_pow_bits). Empty without the
    /// doorbell, and a list is empty when its difficulty is 0.
    pub fn doorbell_policy(&self) -> siggy_relay_core::DoorbellPolicy {
        let mut policy = siggy_relay_core::DoorbellPolicy::default();
        let Some(d) = self.doorbell else {
            return policy;
        };
        if self.pow_bits > 0 {
            policy.listen.push(PolicyEntry::new(Arc::new(PowScheme { bits: self.pow_bits })).with_max_connection_age(d.pow_listen_age()));
        }
        if self.send_pow_bits > 0 {
            policy.ring.push(PolicyEntry::new(Arc::new(PowScheme { bits: self.send_pow_bits })));
        }
        policy
    }

    /// The admission policy (spec §7.2): `pow` on Connect with
    /// [`pow_connection_age`](Self::pow_connection_age) and `pow` on Send,
    /// each when its difficulty is set; empty otherwise. Grants are never
    /// offered, so Admit is `not_found`.
    pub fn policy(&self) -> Policy {
        let mut policy = Policy::default();
        if self.pow_bits > 0 {
            policy
                .connect
                .push(PolicyEntry::new(Arc::new(PowScheme { bits: self.pow_bits })).with_max_connection_age(self.pow_connection_age));
        }
        if self.send_pow_bits > 0 {
            policy.send.push(PolicyEntry::new(Arc::new(PowScheme { bits: self.send_pow_bits })));
        }
        policy
    }

    /// Checks the configuration against the spec and host-standalone.md §4.
    pub fn validate(&self) -> Result<(), ConfigError> {
        if self.ws_listen.is_none() && self.wt_listen.is_none() {
            return Err(ConfigError::NoListener);
        }
        let has_tls = !matches!(self.tls, TlsSource::None);
        if let Some(addr) = self.ws_listen {
            if self.ws_plain && !is_private(addr.ip()) {
                return Err(ConfigError::PlainOnPublicInterface(addr));
            }
            if !self.ws_plain && !has_tls {
                return Err(ConfigError::WsNeedsTls);
            }
        }
        if self.wt_listen.is_some() && !has_tls {
            return Err(ConfigError::WtNeedsTls);
        }
        for bits in [self.pow_bits, self.send_pow_bits] {
            if bits > siggy_admission_pow::MAX_BITS {
                return Err(ConfigError::PowBits(bits));
            }
        }
        if self.pow_connection_age < MIN_CONNECTION_AGE {
            return Err(ConfigError::PowAge(self.pow_connection_age));
        }
        if let Some(d) = self.doorbell
            && d.max_listen_age < siggy_relay_core::MIN_LISTEN_AGE
        {
            return Err(ConfigError::ListenAge(d.max_listen_age));
        }
        if let Some(d) = self.doorbell {
            if let Some(age) = d.pow_listen_age
                && !(siggy_relay_core::MIN_LISTEN_AGE..=d.max_listen_age).contains(&age)
            {
                return Err(ConfigError::PowListenAge(age));
            }
            let total = d.max_listens(self.limits.max_connections);
            if total > self.limits.max_connections || d.listens_per_source == 0 || d.listens_per_source > self.limits.connections_per_source
            {
                return Err(ConfigError::Listens);
            }
        }
        if self.queue_depth == 0 {
            return Err(ConfigError::QueueDepth);
        }
        self.relay.validate().map_err(ConfigError::Relay)?;
        self.limits.validate(self.relay.max_body()).map_err(ConfigError::Limits)
    }

    /// Settings that are valid but risky on a public relay, for the operator
    /// to see at start (TM-F-17, OW-F-05, OW-F-07).
    pub fn warnings(&self) -> Vec<ConfigWarning> {
        let listeners: Vec<SocketAddr> = self.ws_listen.into_iter().chain(self.wt_listen).collect();
        let public: Vec<SocketAddr> = listeners.iter().copied().filter(|a| !is_loopback(a.ip())).collect();
        let mut out = Vec::new();
        if matches!(self.tls, TlsSource::DevCert { .. }) {
            out.extend(public.iter().map(|&a| ConfigWarning::DevCertOnPublicAddress(a)));
        }
        if self.relay.guard != GuardMode::Enforce {
            out.extend(public.iter().map(|&a| ConfigWarning::WeakGuardOnPublicListener(self.relay.guard, Some(a))));
            if public.is_empty() && self.trust_proxy.is_some() {
                out.push(ConfigWarning::WeakGuardOnPublicListener(self.relay.guard, None));
            }
        }
        if let (Some(addr), true, None) = (self.ws_listen, self.ws_plain, self.trust_proxy) {
            out.push(ConfigWarning::PlainWithoutTrustedProxy(addr));
        }
        out
    }
}

/// Whether `ip` is a loopback or private address, where plain HTTP behind a
/// proxy is allowed (host-standalone.md §4).
pub fn is_private(ip: IpAddr) -> bool {
    match canonical_ip(ip) {
        IpAddr::V4(v4) => v4.is_loopback() || v4.is_private() || v4.is_link_local(),
        IpAddr::V6(v6) => v6.is_loopback() || (v6.segments()[0] & 0xfe00) == 0xfc00,
    }
}

/// Whether `ip` is a loopback address, where plain HTTP behind a trusted
/// proxy needs no `--ws-plain` (host-standalone.md §4).
pub fn is_loopback(ip: IpAddr) -> bool {
    canonical_ip(ip).is_loopback()
}

/// Why a [`ServerConfig`] cannot run.
#[derive(Debug, thiserror::Error, PartialEq, Eq)]
#[non_exhaustive]
pub enum ConfigError {
    /// Both bindings are disabled.
    #[error("no listener: enable the WebSocket or the WebTransport listener")]
    NoListener,
    /// Plain HTTP on an interface that is neither loopback nor private.
    #[error("plain HTTP is allowed only on a loopback or private interface behind a TLS proxy, not {0} (host-standalone.md §4)")]
    PlainOnPublicInterface(SocketAddr),
    /// The WebSocket listener needs TLS.
    #[error(
        "the WebSocket listener needs TLS: pass --cert/--key or --dev-cert, or serve plain HTTP behind a TLS proxy (on loopback with --trust-proxy, on a private address with --ws-plain)"
    )]
    WsNeedsTls,
    /// WebTransport needs TLS.
    #[error("WebTransport needs a certificate: pass --cert/--key or --dev-cert")]
    WtNeedsTls,
    /// `pow` difficulty above 32.
    #[error("pow difficulty {0} is outside 1..=32")]
    PowBits(u8),
    /// `pow` connection age below 30 seconds.
    #[error("pow connection age {0} s is below the 30 s minimum (spec §15)")]
    PowAge(u64),
    /// Zero-length delivery queue.
    #[error("queue depth must be at least 1")]
    QueueDepth,
    /// `--public` with a weakened conformance test or without `pow`.
    #[error("--public requires --guard enforce and pow on both Connect and Send")]
    PublicWeakened,
    /// Relay limits outside the spec.
    #[error("{0}")]
    Relay(RelayConfigError),
    /// A Listen age below 300 seconds (specs/doorbell-relay.md §5.2).
    #[error("listen age {0} s is below the 300 s minimum (specs/doorbell-relay.md §5.2)")]
    ListenAge(u64),
    /// A `pow` Listen age below 300 seconds or above the Listen age.
    #[error("pow listen age {0} s is outside 300 s to the listen age (host-standalone.md §7)")]
    PowListenAge(u64),
    /// A Listen ceiling above the connections in total, or a per-source one
    /// of 0 or above the connections per source.
    #[error(
        "the listen ceiling must be at most --max-connections, and the per-source one 1 to --max-conns-per-source (host-standalone.md §7)"
    )]
    Listens,
    /// Counter limits that cannot work.
    #[error("{0}")]
    Limits(LimitsError),
}

/// A valid but risky setting (see [`ServerConfig::warnings`]).
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum ConfigWarning {
    /// A development certificate on an address other than loopback.
    DevCertOnPublicAddress(SocketAddr),
    /// The conformance test is weakened on a listener reachable from other
    /// hosts: this address, or `None` for a loopback listener behind a
    /// trusted proxy.
    WeakGuardOnPublicListener(GuardMode, Option<SocketAddr>),
    /// Plain HTTP without a trusted proxy: every client counts as the
    /// proxy's address.
    PlainWithoutTrustedProxy(SocketAddr),
}

impl fmt::Display for ConfigWarning {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            ConfigWarning::DevCertOnPublicAddress(a) => write!(
                f,
                "--dev-cert on {a}: a self-signed development certificate is only for local testing; browsers accept it only through serverCertificateHashes, for at most 14 days"
            ),
            ConfigWarning::WeakGuardOnPublicListener(mode, Some(a)) => {
                write!(f, "--guard {} on the public listener {a}: plaintext is no longer refused (spec §11.6)", guard_name(*mode))
            }
            ConfigWarning::WeakGuardOnPublicListener(mode, None) => {
                write!(f, "--guard {} behind a proxy: plaintext is no longer refused (spec §11.6)", guard_name(*mode))
            }
            ConfigWarning::PlainWithoutTrustedProxy(a) => write!(
                f,
                "--ws-plain on {a} without --trust-proxy: every client counts as the proxy's address, so all share one set of per-source limits"
            ),
        }
    }
}

fn guard_name(mode: GuardMode) -> &'static str {
    match mode {
        GuardMode::Enforce => "enforce",
        GuardMode::Observe => "observe",
        GuardMode::Off => "off",
        _ => "another mode",
    }
}

/// Ciphertext conformance test mode (spec §11.6).
#[derive(Clone, Copy, PartialEq, Eq, Debug, ValueEnum)]
pub enum GuardArg {
    /// Reject suspected plaintext with `plaintext_suspected`.
    Enforce,
    /// Publish, but log the finding.
    Observe,
    /// Do not run the test.
    Off,
}

impl From<GuardArg> for GuardMode {
    fn from(g: GuardArg) -> Self {
        match g {
            GuardArg::Enforce => GuardMode::Enforce,
            GuardArg::Observe => GuardMode::Observe,
            GuardArg::Off => GuardMode::Off,
        }
    }
}

/// `siggy-relay`: the standalone siggy relay (host-standalone.md).
///
/// Serves WebTransport (UDP) and HTTPS + WebSocket (TCP) over one in-memory
/// broker. Every flag can also be set through the environment variable shown.
#[derive(Clone, Debug, Parser)]
#[command(name = "siggy-relay", version, about, long_about = None)]
pub struct Cli {
    /// HTTPS + WebSocket listen address (TCP) [default: 127.0.0.1:4443].
    #[arg(long, env = "SIGGY_WS_LISTEN", value_name = "ADDR")]
    pub ws_listen: Option<SocketAddr>,
    /// Disable the HTTPS + WebSocket listener.
    #[arg(long, env = "SIGGY_NO_WS")]
    pub no_ws: bool,
    /// Serve the WebSocket listener as plain HTTP, for a TLS-terminating
    /// proxy on a private network. Needed on any address but loopback, where
    /// --trust-proxy alone implies it.
    #[arg(long, env = "SIGGY_WS_PLAIN")]
    pub ws_plain: bool,
    /// WebTransport listen address (UDP) [default: 127.0.0.1:4433; needs a certificate].
    #[arg(long, env = "SIGGY_WT_LISTEN", value_name = "ADDR")]
    pub wt_listen: Option<SocketAddr>,
    /// Disable the WebTransport listener.
    #[arg(long, env = "SIGGY_NO_WT")]
    pub no_wt: bool,
    /// PEM certificate chain, leaf first.
    #[arg(long, env = "SIGGY_CERT", value_name = "PEM", requires = "key", conflicts_with = "dev_cert")]
    pub cert: Option<PathBuf>,
    /// PEM private key.
    #[arg(long, env = "SIGGY_KEY", value_name = "PEM", requires = "cert")]
    pub key: Option<PathBuf>,
    /// Generate a self-signed certificate valid for 14 days and print its
    /// SHA-256 hash for WebTransport `serverCertificateHashes`. For local
    /// development only.
    #[arg(long, env = "SIGGY_DEV_CERT")]
    pub dev_cert: bool,
    /// Extra DNS name or IP address for the development certificate.
    #[arg(long, value_name = "NAME", requires = "dev_cert")]
    pub dev_cert_san: Vec<String>,
    /// File holding `K_channel`: 32 raw bytes or 64 hex digits. Default: a
    /// random key per process.
    #[arg(long, env = "SIGGY_CHANNEL_KEY_FILE", value_name = "PATH")]
    pub channel_key_file: Option<PathBuf>,
    /// Blocklist of address prefixes and room hashes (spec §17), reloaded on
    /// SIGHUP.
    #[arg(long, env = "SIGGY_BLOCKLIST", value_name = "PATH")]
    pub blocklist: Option<PathBuf>,
    /// Default connection age in seconds (`Info.max_connection_age`, ≥ 30).
    #[arg(long, env = "SIGGY_MAX_CONNECTION_AGE", default_value_t = 60, value_name = "SECS")]
    pub max_connection_age: u64,
    /// How old a request timestamp may be, in seconds (≤ 300).
    #[arg(long, env = "SIGGY_TIMESTAMP_WINDOW", default_value_t = 30, value_name = "SECS")]
    pub timestamp_window: u64,
    /// How far ahead of the relay's clock a request timestamp may be, in
    /// seconds (≤ the timestamp window).
    #[arg(long, env = "SIGGY_FUTURE_SKEW", default_value_t = DEFAULT_FUTURE_SKEW, value_name = "SECS")]
    pub future_skew: u64,
    /// Largest accepted ciphertext in bytes (144..=49152).
    #[arg(long, env = "SIGGY_MAX_CIPHERTEXT", default_value_t = siggy_proto::MAX_CIPHERTEXT, value_name = "BYTES")]
    pub max_ciphertext: usize,
    /// Ciphertext conformance test mode.
    #[arg(long, env = "SIGGY_GUARD", value_enum, default_value_t = GuardArg::Enforce)]
    pub guard: GuardArg,
    /// The public-relay preset: `pow` of 18 bits on Connect (30 s connection
    /// age), `pow` of 10 bits on Send, and --guard enforce.
    #[arg(long, env = "SIGGY_PUBLIC")]
    pub public: bool,
    /// Require `pow` of this difficulty on Connect, with the `pow` connection
    /// age. 0 = none [default: 0, or 18 with --public].
    #[arg(long, env = "SIGGY_POW_BITS", value_name = "BITS")]
    pub pow_bits: Option<u8>,
    /// Require `pow` of this difficulty on Send. 0 = none [default: 0, or 10
    /// with --public].
    #[arg(long, env = "SIGGY_SEND_POW_BITS", value_name = "BITS")]
    pub send_pow_bits: Option<u8>,
    /// Connection age of the `pow` offer in seconds (≥ 30).
    #[arg(long, env = "SIGGY_POW_CONNECTION_AGE", default_value_t = DEFAULT_POW_CONNECTION_AGE, value_name = "SECS")]
    pub pow_connection_age: u64,
    /// Do not serve `Info`.
    #[arg(long, env = "SIGGY_NO_INFO")]
    pub no_info: bool,
    /// Trust the client-address header from this proxy: `loopback` or an IP
    /// address. With a loopback --ws-listen, the WebSocket listener then
    /// serves plain HTTP for the proxy to wrap in TLS.
    #[arg(long, env = "SIGGY_TRUST_PROXY", value_name = "loopback|ADDR")]
    pub trust_proxy: Option<TrustProxy>,
    /// Header the trusted proxy puts the client address in. It must carry
    /// exactly one address (like CF-Connecting-IP), not a list like
    /// X-Forwarded-For.
    #[arg(long, env = "SIGGY_PROXY_HEADER", default_value = DEFAULT_PROXY_HEADER, value_name = "NAME")]
    pub proxy_header: String,
    /// Open connections per source (IPv4 address or IPv6 /64).
    #[arg(long, env = "SIGGY_MAX_CONNS_PER_SOURCE", default_value_t = 16)]
    pub max_conns_per_source: u32,
    /// TCP connections per source on the WebSocket listener.
    #[arg(long, env = "SIGGY_MAX_SOCKETS_PER_SOURCE", default_value_t = 32)]
    pub max_sockets_per_source: u32,
    /// Sends in flight per source.
    #[arg(long, env = "SIGGY_MAX_SENDS_IN_FLIGHT", default_value_t = 16)]
    pub max_sends_in_flight: u32,
    /// Simultaneous connections per room and role.
    #[arg(long, env = "SIGGY_MAX_CONNS_PER_ROOM_ROLE", default_value_t = 4)]
    pub max_conns_per_room_role: u32,
    /// Requests the nonce cache remembers at once; when full, new requests
    /// get `rate_limited` until entries expire.
    #[arg(long, env = "SIGGY_MAX_REPLAY_ENTRIES", default_value_t = DEFAULT_REPLAY_ENTRIES)]
    pub max_replay_entries: usize,
    /// Open connections in total, both bindings.
    #[arg(long, env = "SIGGY_MAX_CONNECTIONS", default_value_t = 4096)]
    pub max_connections: u32,
    /// QUIC handshakes in progress in total.
    #[arg(long, env = "SIGGY_MAX_PENDING_HANDSHAKES", default_value_t = 512)]
    pub max_pending_handshakes: u32,
    /// Pending QUIC handshakes above which clients must validate their
    /// address with a Retry first (0 = always).
    #[arg(long, env = "SIGGY_RETRY_THRESHOLD", default_value_t = 64)]
    pub retry_threshold: u32,
    /// How many times a /64's limits an IPv6 /56 gets.
    #[arg(long, env = "SIGGY_IPV6_56_FACTOR", default_value_t = 4)]
    pub ipv6_56_factor: u32,
    /// How many times a /64's limits an IPv6 /48 gets.
    #[arg(long, env = "SIGGY_IPV6_48_FACTOR", default_value_t = 16)]
    pub ipv6_48_factor: u32,
    /// Connects and Info requests per second per source.
    #[arg(long, env = "SIGGY_CONNECT_RATE", default_value_t = 2.0)]
    pub connect_rate: f64,
    /// Connect burst per source.
    #[arg(long, env = "SIGGY_CONNECT_BURST", default_value_t = 30.0)]
    pub connect_burst: f64,
    /// Sends per second per source.
    #[arg(long, env = "SIGGY_PUBLISH_RATE_SOURCE", default_value_t = 20.0)]
    pub publish_rate_source: f64,
    /// Send burst per source.
    #[arg(long, env = "SIGGY_PUBLISH_BURST_SOURCE", default_value_t = 60.0)]
    pub publish_burst_source: f64,
    /// Sends per second per room.
    #[arg(long, env = "SIGGY_PUBLISH_RATE_ROOM", default_value_t = 20.0)]
    pub publish_rate_room: f64,
    /// Send burst per room.
    #[arg(long, env = "SIGGY_PUBLISH_BURST_ROOM", default_value_t = 60.0)]
    pub publish_burst_room: f64,
    /// Envelope bytes per second per source.
    #[arg(long, env = "SIGGY_PUBLISH_BYTES_SOURCE", default_value_t = 131_072.0)]
    pub publish_bytes_source: f64,
    /// Envelope byte burst per source (at least the largest Send body).
    #[arg(long, env = "SIGGY_PUBLISH_BYTES_BURST_SOURCE", default_value_t = 2_097_152.0)]
    pub publish_bytes_burst_source: f64,
    /// Envelope bytes per second per room.
    #[arg(long, env = "SIGGY_PUBLISH_BYTES_ROOM", default_value_t = 65_536.0)]
    pub publish_bytes_room: f64,
    /// Envelope byte burst per room (at least the largest Send body).
    #[arg(long, env = "SIGGY_PUBLISH_BYTES_BURST_ROOM", default_value_t = 1_048_576.0)]
    pub publish_bytes_burst_room: f64,
    /// Deliveries queued per connection before it is closed with `slow_consumer`.
    #[arg(long, env = "SIGGY_QUEUE_DEPTH", default_value_t = DEFAULT_QUEUE_DEPTH)]
    pub queue_depth: usize,

    /// Offer the doorbell: Listen and Ring (specs/doorbell-relay.md).
    #[arg(long, env = "SIGGY_DOORBELL")]
    pub doorbell: bool,

    /// The Listen age, seconds (at least 300).
    #[arg(long, env = "SIGGY_MAX_LISTEN_AGE", default_value_t = 14_400, value_name = "SECS")]
    pub max_listen_age: u64,

    /// How long a Listen admitted by `pow` lasts, seconds (300 to the Listen
    /// age) [default: the Listen age, or 3600 with --public].
    #[arg(long, env = "SIGGY_POW_LISTEN_AGE", value_name = "SECS")]
    pub pow_listen_age: Option<u64>,

    /// Simultaneous Listens in all [default: a quarter of --max-connections].
    #[arg(long, env = "SIGGY_MAX_LISTENS")]
    pub max_listens: Option<u32>,

    /// Simultaneous Listens per source (IPv6: per /64, and 4 and 16 times
    /// that per /56 and /48).
    #[arg(long, env = "SIGGY_MAX_LISTENS_PER_SOURCE", default_value_t = 4)]
    pub max_listens_per_source: u32,

    /// Simultaneous Listens per doorbell channel.
    #[arg(long, env = "SIGGY_MAX_LISTENERS_PER_CHANNEL", default_value_t = 4)]
    pub max_listeners_per_channel: u32,

    /// Rings per minute per room and sender role (0 = not counted).
    #[arg(long, env = "SIGGY_RINGS_PER_MINUTE", default_value_t = 6)]
    pub rings_per_minute: u32,

    /// Authenticated and admitted requests per UTC day before every answer is
    /// `unavailable`. Info, DoorbellInfo and refused requests do not count.
    #[arg(long, env = "SIGGY_DAILY_ALLOWANCE", value_name = "REQUESTS")]
    pub daily_allowance: Option<u64>,
}

/// Why the command line could not be turned into a [`ServerConfig`].
#[derive(Debug, thiserror::Error)]
#[non_exhaustive]
pub enum CliError {
    /// The channel key file could not be read or has the wrong format.
    #[error("channel key file {path}: {reason}")]
    ChannelKey {
        /// The file.
        path: PathBuf,
        /// What is wrong with it.
        reason: String,
    },
    /// The resulting configuration is invalid.
    #[error(transparent)]
    Config(#[from] ConfigError),
}

impl Cli {
    /// Builds and validates the [`ServerConfig`].
    ///
    /// Without any certificate, WebTransport is disabled (unless
    /// `--wt-listen` was given explicitly, which is an error), and the
    /// WebSocket listener serves plain HTTP only behind a TLS proxy: with
    /// `--trust-proxy` on a loopback address (the Cloudflare tunnel recipe of
    /// host-standalone.md §6), or with an explicit `--ws-plain` on a private
    /// one.
    pub fn into_config(self) -> Result<ServerConfig, CliError> {
        let tls = match (self.cert, self.key, self.dev_cert) {
            (Some(cert), Some(key), _) => TlsSource::Pem { cert, key },
            (_, _, true) => TlsSource::DevCert { extra_sans: self.dev_cert_san },
            _ => TlsSource::None,
        };
        let has_tls = !matches!(tls, TlsSource::None);
        let ws_listen = (!self.no_ws).then(|| self.ws_listen.unwrap_or_else(|| default_addr(DEFAULT_WS_LISTEN)));
        // TM-F-17: implicit plain HTTP only on loopback.
        let ws_plain = self.ws_plain || (self.trust_proxy.is_some() && ws_listen.is_some_and(|a| is_loopback(a.ip())));
        let wt_listen = match (self.no_wt, self.wt_listen) {
            (true, _) => None,
            (false, Some(a)) => Some(a),
            (false, None) => has_tls.then(|| default_addr(DEFAULT_WT_LISTEN)),
        };
        let channel_key = self.channel_key_file.map(|p| read_channel_key(&p)).transpose()?;
        let guard: GuardMode = self.guard.into();
        let (pow_bits, send_pow_bits) = if self.public {
            (self.pow_bits.unwrap_or(PUBLIC_CONNECT_POW_BITS), self.send_pow_bits.unwrap_or(PUBLIC_SEND_POW_BITS))
        } else {
            (self.pow_bits.unwrap_or(0), self.send_pow_bits.unwrap_or(0))
        };
        if self.public && (guard != GuardMode::Enforce || pow_bits == 0 || send_pow_bits == 0) {
            return Err(ConfigError::PublicWeakened.into());
        }
        let config = ServerConfig {
            ws_listen,
            ws_plain,
            wt_listen,
            tls,
            channel_key,
            relay: RelayConfig {
                max_connection_age: self.max_connection_age,
                timestamp_window: self.timestamp_window,
                future_skew: self.future_skew,
                max_ciphertext: self.max_ciphertext,
                guard,
            },
            pow_bits,
            send_pow_bits,
            pow_connection_age: self.pow_connection_age,
            info: !self.no_info,
            trust_proxy: self.trust_proxy,
            proxy_header: self.proxy_header.to_ascii_lowercase(),
            limits: LimitsConfig {
                connections_per_source: self.max_conns_per_source,
                sockets_per_source: self.max_sockets_per_source,
                sends_in_flight_per_source: self.max_sends_in_flight,
                connections_per_room_role: self.max_conns_per_room_role,
                connect_rate_per_source: Rate::new(self.connect_rate, self.connect_burst),
                publish_rate_per_source: Rate::new(self.publish_rate_source, self.publish_burst_source),
                publish_rate_per_room: Rate::new(self.publish_rate_room, self.publish_burst_room),
                publish_bytes_per_source: Rate::new(self.publish_bytes_source, self.publish_bytes_burst_source),
                publish_bytes_per_room: Rate::new(self.publish_bytes_room, self.publish_bytes_burst_room),
                ipv6: Ipv6Aggregation { per_56: self.ipv6_56_factor, per_48: self.ipv6_48_factor },
                max_connections: self.max_connections,
                max_pending_handshakes: self.max_pending_handshakes,
                retry_threshold: self.retry_threshold,
                replay_entries: self.max_replay_entries,
            },
            queue_depth: self.queue_depth,
            doorbell: self.doorbell.then_some(DoorbellOptions {
                max_listen_age: self.max_listen_age,
                pow_listen_age: self.pow_listen_age.or(self.public.then_some(PUBLIC_POW_LISTEN_AGE.min(self.max_listen_age))),
                max_listens: self.max_listens,
                listens_per_source: self.max_listens_per_source,
                listeners_per_channel: self.max_listeners_per_channel,
                rings_per_minute: self.rings_per_minute,
            }),
            daily_allowance: self.daily_allowance,
            blocklist: self.blocklist,
            ..ServerConfig::default()
        };
        config.validate()?;
        Ok(config)
    }
}

fn default_addr(s: &str) -> SocketAddr {
    s.parse().unwrap_or(SocketAddr::from(([127, 0, 0, 1], 0)))
}

/// Reads `K_channel`: exactly 32 raw bytes, or 64 hex digits with optional
/// surrounding whitespace. Intermediate copies are zeroized.
pub fn read_channel_key(path: &std::path::Path) -> Result<[u8; 32], CliError> {
    let err = |reason: String| CliError::ChannelKey { path: path.to_owned(), reason };
    let bytes = Zeroizing::new(std::fs::read(path).map_err(|e| err(e.to_string()))?);
    if let Ok(raw) = <[u8; 32]>::try_from(bytes.as_slice()) {
        return Ok(raw);
    }
    let text = std::str::from_utf8(&bytes).map_err(|_| err("expected 32 raw bytes or 64 hex digits".into()))?;
    let mut decoded = hex::decode(text.trim()).map_err(|_| err("expected 32 raw bytes or 64 hex digits".into()))?;
    let key = <[u8; 32]>::try_from(decoded.as_slice()).map_err(|_| err("expected 32 raw bytes or 64 hex digits".into()));
    decoded.zeroize();
    key
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;

    fn cli(args: &[&str]) -> Result<ServerConfig, CliError> {
        let mut argv = vec!["siggy-relay"];
        argv.extend_from_slice(args);
        Cli::try_parse_from(argv).unwrap().into_config()
    }

    #[test]
    fn dev_cert_defaults() {
        let c = cli(&["--dev-cert"]).unwrap();
        assert_eq!(c.ws_listen, Some(DEFAULT_WS_LISTEN.parse().unwrap()));
        assert_eq!(c.wt_listen, Some(DEFAULT_WT_LISTEN.parse().unwrap()));
        assert!(!c.ws_plain);
        assert!(matches!(c.tls, TlsSource::DevCert { .. }));
        assert!(c.info);
        assert_eq!(c.pow_bits, 0);
        assert!(c.policy().connect.is_empty());
    }

    #[test]
    fn tunnel_recipe() {
        // host-standalone.md §6: siggy-relay --ws-listen 127.0.0.1:8080 --trust-proxy loopback
        let c = cli(&["--ws-listen", "127.0.0.1:8080", "--trust-proxy", "loopback"]).unwrap();
        assert!(c.ws_plain);
        assert_eq!(c.wt_listen, None, "no certificate, no WebTransport");
        assert_eq!(c.trust_proxy, Some(TrustProxy::Loopback));
    }

    #[test]
    fn ws_plain_is_explicit_off_loopback() {
        let c = cli(&["--ws-listen", "10.0.0.5:8080", "--ws-plain", "--trust-proxy", "10.0.0.1"]).unwrap();
        assert!(c.ws_plain);
        assert!(c.warnings().is_empty(), "{:?}", c.warnings());
        // Still never on a public address.
        assert!(matches!(
            cli(&["--ws-listen", "203.0.113.5:80", "--ws-plain", "--trust-proxy", "10.0.0.1"]),
            Err(CliError::Config(ConfigError::PlainOnPublicInterface(_)))
        ));
        // Without a trusted proxy it works, with a warning.
        let c = cli(&["--ws-listen", "10.0.0.5:8080", "--ws-plain"]).unwrap();
        assert_eq!(c.warnings(), [ConfigWarning::PlainWithoutTrustedProxy("10.0.0.5:8080".parse().unwrap())]);
    }

    #[test]
    fn plain_refused_on_public_or_without_proxy() {
        assert!(matches!(cli(&[]), Err(CliError::Config(ConfigError::WsNeedsTls))));
        assert!(matches!(
            cli(&["--ws-listen", "0.0.0.0:8080", "--trust-proxy", "loopback"]),
            Err(CliError::Config(ConfigError::WsNeedsTls))
        ));
        let c = ServerConfig { ws_listen: Some("203.0.113.1:80".parse().unwrap()), ws_plain: true, ..ServerConfig::default() };
        assert!(matches!(c.validate(), Err(ConfigError::PlainOnPublicInterface(_))));
    }

    #[test]
    fn plain_off_loopback_needs_ws_plain() {
        // TM-F-17: a private, non-loopback address behind a proxy no longer
        // turns plain HTTP on by itself.
        assert!(matches!(
            cli(&["--ws-listen", "10.0.0.5:8080", "--trust-proxy", "10.0.0.1"]),
            Err(CliError::Config(ConfigError::WsNeedsTls))
        ));
        let c = cli(&["--dev-cert", "--ws-listen", "10.0.0.5:8443", "--trust-proxy", "10.0.0.1"]).unwrap();
        assert!(!c.ws_plain, "with a certificate, off loopback, the listener keeps TLS");
    }

    #[test]
    fn debug_redacts_the_channel_key() {
        let c = ServerConfig { channel_key: Some([0xab; 32]), ..ServerConfig::dev() };
        let d = format!("{c:?}");
        assert!(!d.contains("171"), "{d}");
        assert!(!d.to_lowercase().contains("abab"), "{d}");
    }

    #[test]
    fn explicit_wt_without_cert_refused() {
        assert!(matches!(
            cli(&["--ws-listen", "127.0.0.1:8080", "--trust-proxy", "loopback", "--wt-listen", "127.0.0.1:4433"]),
            Err(CliError::Config(ConfigError::WtNeedsTls))
        ));
    }

    #[test]
    fn behind_proxy_with_cert_is_plain_on_loopback() {
        let c = cli(&["--dev-cert", "--trust-proxy", "10.0.0.1"]).unwrap();
        assert!(c.ws_plain);
        assert!(c.wt_listen.is_some());
    }

    #[test]
    fn pow_recipe() {
        let c = cli(&["--dev-cert", "--pow-bits", "16"]).unwrap();
        let p = c.policy();
        assert_eq!(p.connect.len(), 1);
        assert_eq!(p.connect[0].max_connection_age, Some(30));
        assert!(p.send.is_empty() && p.admit.is_empty());
        p.validate().unwrap();
        assert!(matches!(cli(&["--dev-cert", "--pow-bits", "33"]), Err(CliError::Config(ConfigError::PowBits(33)))));
        assert!(matches!(cli(&["--dev-cert", "--send-pow-bits", "40"]), Err(CliError::Config(ConfigError::PowBits(40)))));
        assert!(matches!(
            cli(&["--dev-cert", "--pow-bits", "8", "--pow-connection-age", "10"]),
            Err(CliError::Config(ConfigError::PowAge(10)))
        ));
        let c = cli(&["--dev-cert", "--send-pow-bits", "6"]).unwrap();
        assert!(c.policy().connect.is_empty());
        assert_eq!(c.policy().send.len(), 1);
        assert_eq!(c.policy().send[0].max_connection_age, None);
    }

    #[test]
    fn public_preset() {
        let c = cli(&["--dev-cert", "--public"]).unwrap();
        assert_eq!((c.pow_bits, c.send_pow_bits, c.pow_connection_age), (18, 10, 30));
        assert_eq!(c.relay.guard, GuardMode::Enforce);
        let p = c.policy();
        assert_eq!(p.connect.len(), 1);
        assert_eq!(p.send.len(), 1);
        assert_eq!(p.to_wire().connect[0].params, siggy_admission_pow::encode_params(18));
        assert_eq!(p.to_wire().send[0].params, siggy_admission_pow::encode_params(10));
        assert_eq!(c.policy().to_wire(), ServerConfig::dev().public_preset().policy().to_wire());
        // Explicit difficulties override the preset's.
        let c = cli(&["--dev-cert", "--public", "--pow-bits", "20", "--send-pow-bits", "12"]).unwrap();
        assert_eq!((c.pow_bits, c.send_pow_bits), (20, 12));
        // The preset cannot be weakened.
        for weak in [&["--guard", "observe"][..], &["--guard", "off"], &["--pow-bits", "0"], &["--send-pow-bits", "0"]] {
            let mut args = vec!["--dev-cert", "--public"];
            args.extend_from_slice(weak);
            assert!(matches!(cli(&args), Err(CliError::Config(ConfigError::PublicWeakened))), "{weak:?}");
        }
    }

    /// The Listen ceiling and the age of a `pow` Listen (host-standalone.md
    /// §7, security finding #29).
    #[test]
    fn listen_ceiling_flags_and_the_public_listen_age() {
        let c = cli(&["--dev-cert", "--doorbell"]).unwrap();
        let d = c.doorbell.unwrap();
        assert_eq!((d.max_listens(c.limits.max_connections), d.listens_per_source), (1024, 4), "a quarter of 4096, and 4");
        assert_eq!(d.pow_listen_age(), 14_400);
        let c = cli(&["--dev-cert", "--doorbell", "--max-connections", "64"]).unwrap();
        assert_eq!(c.doorbell.unwrap().max_listens(64), 16, "a quarter of the connections");
        let c = cli(&[
            "--dev-cert",
            "--doorbell",
            "--max-listens",
            "10",
            "--max-listens-per-source",
            "2",
            "--pow-listen-age",
            "900",
            "--pow-bits",
            "8",
        ])
        .unwrap();
        let d = c.doorbell.unwrap();
        assert_eq!((d.max_listens(c.limits.max_connections), d.listens_per_source, d.pow_listen_age()), (10, 2, 900));
        assert_eq!(c.doorbell_policy().listen[0].max_connection_age, Some(900));

        // --public: a `pow` Listen lasts an hour, not four.
        let c = cli(&["--dev-cert", "--doorbell", "--public"]).unwrap();
        assert_eq!(c.doorbell.unwrap().pow_listen_age(), 3_600);
        assert_eq!(c.doorbell_policy().listen[0].max_connection_age, Some(3_600));
        assert_eq!(
            c.doorbell_policy().to_wire(),
            ServerConfig { doorbell: c.doorbell, ..ServerConfig::dev() }.public_preset().doorbell_policy().to_wire()
        );
        // Never longer than the Listen age itself.
        let c = cli(&["--dev-cert", "--doorbell", "--public", "--max-listen-age", "600"]).unwrap();
        assert_eq!(c.doorbell_policy().listen[0].max_connection_age, Some(600));

        for bad in [
            &["--pow-listen-age", "299"][..],
            &["--pow-listen-age", "14401"],
            &["--max-listens", "4097"],
            &["--max-listens-per-source", "0"],
            &["--max-listens-per-source", "17"],
        ] {
            let mut args = vec!["--dev-cert", "--doorbell"];
            args.extend_from_slice(bad);
            assert!(cli(&args).is_err(), "{bad:?}");
        }
    }

    #[test]
    fn startup_warnings() {
        // Development certificate off loopback.
        let c = cli(&["--dev-cert", "--ws-listen", "0.0.0.0:4443", "--no-wt"]).unwrap();
        assert_eq!(c.warnings(), [ConfigWarning::DevCertOnPublicAddress("0.0.0.0:4443".parse().unwrap())]);
        assert!(cli(&["--dev-cert"]).unwrap().warnings().is_empty(), "loopback is fine");
        // A weakened guard on a public listener, or behind a proxy.
        let c = cli(&["--dev-cert", "--wt-listen", "[::]:4433", "--no-ws", "--guard", "off"]).unwrap();
        assert!(c.warnings().contains(&ConfigWarning::WeakGuardOnPublicListener(GuardMode::Off, Some("[::]:4433".parse().unwrap()))));
        let c = cli(&["--ws-listen", "127.0.0.1:8080", "--trust-proxy", "loopback", "--guard", "observe"]).unwrap();
        assert_eq!(c.warnings(), [ConfigWarning::WeakGuardOnPublicListener(GuardMode::Observe, None)]);
        assert!(cli(&["--dev-cert", "--guard", "off"]).unwrap().warnings().is_empty(), "local only");
        for w in c.warnings() {
            assert!(w.to_string().contains("--guard observe"));
        }
    }

    #[test]
    fn limits_flags_and_validation() {
        let c = cli(&[
            "--dev-cert",
            "--max-sockets-per-source",
            "5",
            "--max-sends-in-flight",
            "6",
            "--max-connections",
            "100",
            "--max-pending-handshakes",
            "50",
            "--retry-threshold",
            "0",
            "--ipv6-56-factor",
            "2",
            "--ipv6-48-factor",
            "8",
            "--publish-bytes-room",
            "1000",
        ])
        .unwrap();
        assert_eq!(c.limits.sockets_per_source, 5);
        assert_eq!(c.limits.sends_in_flight_per_source, 6);
        assert_eq!(c.limits.max_connections, 100);
        assert_eq!(c.limits.max_pending_handshakes, 50);
        assert_eq!(c.limits.retry_threshold, 0);
        assert_eq!(c.limits.ipv6, Ipv6Aggregation { per_56: 2, per_48: 8 });
        assert_eq!(c.limits.publish_bytes_per_room.per_sec, 1000.0);
        let c = cli(&["--dev-cert", "--max-conns-per-room-role", "2", "--max-replay-entries", "1000"]).unwrap();
        assert_eq!((c.limits.connections_per_room_role, c.limits.replay_entries), (2, 1000));
        assert_eq!(LimitsConfig::default().connections_per_room_role, 4, "4 + 4 per room");
        assert!(matches!(
            cli(&["--dev-cert", "--publish-bytes-burst-room", "1000"]),
            Err(CliError::Config(ConfigError::Limits(LimitsError::ByteBurstTooSmall(..))))
        ));
        // A Retry threshold above the pending-handshake cap would disable Retry.
        let e = cli(&["--dev-cert", "--max-pending-handshakes", "50", "--retry-threshold", "51"]).unwrap_err();
        assert!(matches!(e, CliError::Config(ConfigError::Limits(LimitsError::RetryThreshold { threshold: 51, max: 50 }))), "{e}");
        assert!(e.to_string().contains("--retry-threshold"), "{e}");
        assert!(cli(&["--dev-cert", "--max-pending-handshakes", "50", "--retry-threshold", "50"]).is_ok());
        assert!(matches!(
            cli(&["--dev-cert", "--retry-threshold", "513"]),
            Err(CliError::Config(ConfigError::Limits(LimitsError::RetryThreshold { threshold: 513, max: 512 })))
        ));
        assert_eq!(cli(&["--dev-cert"]).unwrap().limits, LimitsConfig::default(), "flag defaults match the library's");
    }

    #[test]
    fn default_log_filter_parses() {
        let f = tracing_subscriber::EnvFilter::try_new(DEFAULT_LOG_FILTER).unwrap();
        let s = f.to_string();
        for quiet in ["hyper=warn", "quinn=warn", "wtransport=warn", "rustls=warn"] {
            assert!(s.contains(quiet), "{s}");
        }
    }

    #[test]
    fn relay_limits_validated() {
        assert!(matches!(cli(&["--dev-cert", "--max-connection-age", "10"]), Err(CliError::Config(ConfigError::Relay(_)))));
        assert!(matches!(cli(&["--dev-cert", "--timestamp-window", "301"]), Err(CliError::Config(ConfigError::Relay(_)))));
        // The future skew: 10 s by default, never more than the window.
        let c = cli(&["--dev-cert"]).unwrap();
        assert_eq!((c.relay.timestamp_window, c.relay.future_skew), (30, 10));
        let c = cli(&["--dev-cert", "--future-skew", "30"]).unwrap();
        assert_eq!(c.relay.future_skew, 30);
        assert!(matches!(
            cli(&["--dev-cert", "--future-skew", "31"]),
            Err(CliError::Config(ConfigError::Relay(RelayConfigError::FutureSkewTooLong(31, 30))))
        ));
        assert!(matches!(
            cli(&["--dev-cert", "--timestamp-window", "5"]),
            Err(CliError::Config(ConfigError::Relay(RelayConfigError::FutureSkewTooLong(10, 5))))
        ));
        assert_eq!(cli(&["--dev-cert", "--timestamp-window", "5", "--future-skew", "5"]).unwrap().relay.future_skew, 5);
    }

    #[test]
    fn no_listener() {
        assert!(matches!(cli(&["--dev-cert", "--no-ws", "--no-wt"]), Err(CliError::Config(ConfigError::NoListener))));
    }

    #[test]
    fn flags_parse() {
        let c = cli(&[
            "--dev-cert",
            "--no-info",
            "--guard",
            "observe",
            "--max-conns-per-source",
            "3",
            "--publish-rate-room",
            "5",
            "--proxy-header",
            "X-Real-IP",
            "--queue-depth",
            "4",
        ])
        .unwrap();
        assert!(!c.info);
        assert_eq!(c.relay.guard, GuardMode::Observe);
        assert_eq!(c.limits.connections_per_source, 3);
        assert_eq!(c.limits.publish_rate_per_room.per_sec, 5.0);
        assert_eq!(c.proxy_header, "x-real-ip");
        assert_eq!(c.queue_depth, 4);
        assert!(Cli::try_parse_from(["siggy-relay", "--cert", "c.pem"]).is_err(), "--cert requires --key");
        assert!(Cli::try_parse_from(["siggy-relay", "--cert", "c", "--key", "k", "--dev-cert"]).is_err());
    }

    #[test]
    fn channel_key_file() {
        let dir = std::env::temp_dir().join(format!("siggy-key-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let raw = dir.join("raw");
        std::fs::write(&raw, [9u8; 32]).unwrap();
        assert_eq!(read_channel_key(&raw).unwrap(), [9; 32]);
        let hexf = dir.join("hex");
        std::fs::write(&hexf, format!("{}\n", hex::encode([7u8; 32]))).unwrap();
        assert_eq!(read_channel_key(&hexf).unwrap(), [7; 32]);
        let bad = dir.join("bad");
        std::fs::write(&bad, "abcd").unwrap();
        assert!(read_channel_key(&bad).is_err());
        assert!(read_channel_key(&dir.join("missing")).is_err());
        let c = cli(&["--dev-cert", "--channel-key-file", hexf.to_str().unwrap()]).unwrap();
        assert_eq!(c.channel_key, Some([7; 32]));
        let list = dir.join("blocklist");
        let c = cli(&["--dev-cert", "--blocklist", list.to_str().unwrap()]).unwrap();
        assert_eq!(c.blocklist.as_deref(), Some(list.as_path()));
        let _ = std::fs::remove_dir_all(dir);
    }

    #[test]
    fn private_addresses() {
        for a in ["127.0.0.1", "10.1.2.3", "192.168.1.1", "172.16.0.1", "::1", "fd00::1", "::ffff:127.0.0.1"] {
            assert!(is_private(a.parse().unwrap()), "{a}");
        }
        for a in ["0.0.0.0", "8.8.8.8", "2001:db8::1", "::"] {
            assert!(!is_private(a.parse().unwrap()), "{a}");
        }
    }
}

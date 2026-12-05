//! The standalone siggy relay (specs/host-standalone.md).
//!
//! One process serves both bindings over one in-memory broker, one relay-core
//! [`Relay`](siggy_relay_core::Relay) and one `K_channel`, so a WebTransport
//! peer and an HTTPS + WebSocket peer meet in the same room
//! (host-standalone.md §4):
//!
//! - WebTransport (binding-webtransport.md), UDP;
//! - HTTPS + WebSocket (binding-https-ws.md), TCP, with TLS or, on a
//!   loopback or private interface behind a proxy, plain HTTP.
//!
//! Modules:
//!
//! - [`config`]: [`ServerConfig`] and the `siggy-relay` command line;
//! - [`server`]: [`Server::start`] and [`RunningServer`];
//! - [`broker`]: the subscription table (relay-core `Publisher`);
//! - [`limiter`]: the counters of spec §16 (relay-core `Limiter`);
//! - [`replay`]: the nonce cache of spec §9 (relay-core `ReplayCache`);
//! - [`blocklist`]: the operator's blocklist of spec §17;
//! - [`source`]: client addresses and sources;
//! - [`clock`]: the system clock (relay-core `Clock`) and expiry deadlines;
//! - [`tls`]: PEM loading and development certificates.
//!
//! No state outlives a connection: no database, no key-value store. Logs never
//! contain `RequestAuth`, ciphertext or channel names.
//!
//! # Embedding and tests
//!
//! ```no_run
//! # async fn demo() -> Result<(), siggy_host_standalone::StartError> {
//! use siggy_host_standalone::{Server, ServerConfig};
//!
//! let server = Server::start(ServerConfig::dev()).await?;
//! let ws = server.ws_url();          // Some("https://127.0.0.1:PORT")
//! let wt = server.wt_url();          // Some("https://127.0.0.1:PORT")
//! let hash = server.cert_hash;       // for serverCertificateHashes
//! server.shutdown().await;
//! # Ok(()) }
//! ```
#![forbid(unsafe_code)]
#![warn(missing_docs)]

pub mod blocklist;
pub mod broker;
pub mod clock;
pub mod config;
pub mod limiter;
pub mod replay;
pub mod server;
pub mod source;
pub mod tls;
mod ws;
mod wt;

#[cfg(test)]
mod testutil;

pub use blocklist::{Blocklist, BlocklistError};
pub use config::{Cli, CliError, ConfigError, ConfigWarning, DEFAULT_LOG_FILTER, DoorbellOptions, ServerConfig};
pub use limiter::{DoorbellLimits, Ipv6Aggregation, LimitsConfig, Rate};
pub use replay::NonceCache;
pub use server::{HostRelay, RunningServer, Server, StartError, Stats};
pub use source::TrustProxy;
pub use tls::TlsSource;

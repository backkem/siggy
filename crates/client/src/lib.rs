//! Rust client SDK for siggy, the stateless E2E-encrypted WebRTC signaling
//! relay (spec.md; docs/implementation.md §10, §13).
//!
//! # Layers
//!
//! - [`request`]: signed [`LogicalRequest`]s for Connect and Send (spec §6).
//! - [`admission`]: the [`AdmissionProvider`] port, with [`NoAdmission`] and
//!   the [`PowProvider`] solver (spec §7.3, admission-pow.md).
//! - [`session`]: the sans-IO rendezvous state machine (spec §10.6, §13,
//!   §14). It holds the E2E [`Endpoint`](siggy_e2e::Endpoint) and emits
//!   [`Output`]s for the caller to execute, including the short
//!   authentication string ([`SasCode`]) and role contention.
//! - [`schedule`]: the presence schedule convention
//!   (specs/presence-schedule.md).
//! - [`peer`]: the [`PeerConnection`] port for WebRTC, plus an in-memory
//!   [`FakePeerPair`] for tests.
//! - [`transport`]: the [`RelayTransport`] port; `transport::ws` (feature
//!   `ws`, HTTPS + WebSocket) and `transport::wt` (feature `webtransport`).
//! - [`transport::seam`]: the seam of specs/transports.md: [`Transport`](transport::seam::Transport)
//!   and its [`Capabilities`](transport::seam::Capabilities); the bindings
//!   are transports through [`SignallerTransport`](transport::seam::SignallerTransport).
//! - The doorbell (specs/doorbell.md): `siggy_doorbell::Doorbell`, run by the
//!   driver beside the session on doorbell transports (`ClientBuilder::doorbell`).
//! - `driver` (feature `driver`, implied by either transport): the async
//!   runner and the `Client` builder.
//!
//! # Features
//!
//! | Feature | Enables |
//! |---|---|
//! | `driver` | `driver::Driver`, `Client`, tokio timers |
//! | `ws` | `transport::ws` (tokio-tungstenite, reqwest) and `driver` |
//! | `webtransport` | `transport::wt` (wtransport) and `driver` |
//! | `full` | `ws` and `webtransport` |
//!
//! All are off by default: the sans-IO core builds anywhere, including
//! `wasm32-unknown-unknown`.
//!
//! # Invariants
//!
//! The relay never sees `signaling_secret`, an ephemeral secret or any key
//! derived from them (spec §10); only sealed envelopes leave the session.
//! Relay base URLs must be `https:`, except loopback during development
//! (spec §4.1). Credentials and request authentication are never logged.
#![forbid(unsafe_code)]

pub mod admission;
pub mod clock;
pub mod peer;
pub mod request;
pub mod schedule;
pub mod session;
pub mod transport;

#[cfg(feature = "driver")]
pub mod driver;

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::type_complexity)]
pub(crate) mod testkit;

pub use admission::{AdmissionProvider, NoAdmission, PowProvider};
pub use clock::{Clock, Millis, SystemClock};
pub use peer::{FakePeer, FakePeerPair, PeerConnection, PeerError, PeerEvent};
pub use schedule::{PresenceSchedule, Window};
pub use session::{FailReason, Input, Output, Presence, ROLE_CONTENTION_REPLACEMENTS, RelayState, Session, SessionConfig, State};
pub use transport::{RelayConnection, RelayTransport, TransportError};

#[cfg(feature = "driver")]
pub use driver::{Binding, Client, ClientBuilder, ClientError, Connection, Driver, Event};

pub use siggy_e2e::{Candidate, CredentialBundle, Padding, RelayHint, SasCode, SasFailure};
pub use siggy_proto::{ErrorCode, Info, LogicalRequest, Offer, RelayEvent, RequestAuth, Role, RoomRef};

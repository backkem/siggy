//! The host-agnostic siggy relay (spec §6, §7.3, §8, §11.6, §12, §15, §16).
//!
//! Relay-core runs the request pipelines of docs/implementation.md §6 against logical
//! requests ([`LogicalRequest`](siggy_proto::LogicalRequest)) that a binding
//! has already decoded. It performs no I/O: hosts implement the ports
//! ([`Clock`], [`ChannelKey`], [`Publisher`], [`Limiter`], and optionally
//! [`ReplayCache`]) and hand in a [`Source`] per request.
//!
//! Invariants this crate upholds:
//!
//! - A channel is derived only from an authenticated and admitted request
//!   (spec §8). The internal `Authorized<Op>` token is the only way to obtain
//!   a [`ChannelId`], and only the authorization pipeline creates one.
//! - The destination is inferred from the authorized role, never chosen by the
//!   client (spec §12.1).
//! - Envelope bytes are forwarded unchanged; ciphertext is never decoded
//!   (spec §11.6).
//! - Room gates of the [`Limiter`] are consulted only after authentication
//!   (docs/implementation.md §5).
//! - A [`VerifiedCredential`] exists only for a credential that passed its
//!   scheme's full verification. It spares later requests only the
//!   credential's own signatures, and only for its exact bytes.
//! - A request is recorded in the [`ReplayCache`] only once it has passed
//!   every other check, just before its effect, so a refused request can be
//!   retried unchanged (spec §9).
//! - No storage port exists: the relay is stateless (spec §1). The limiter's
//!   counters and the replay cache are the host's, and transient.
#![no_std]
#![forbid(unsafe_code)]
#![warn(missing_docs)]

extern crate alloc;
#[cfg(test)]
extern crate std;

mod authz;
mod config;
mod ports;
mod relay;

pub use authz::{ChannelId, VerifiedCredential};
pub use config::{Config, ConfigError, DEFAULT_FUTURE_SKEW, ENVELOPE_OVERHEAD, GuardMode, MAX_REQUEST_AUTH, MAX_TIMESTAMP_WINDOW};
pub use ports::{
    ChannelKey, Clock, DoorbellGate, Gate, Limited, Limiter, NoLimits, NoReplayCache, Publication, Publisher, ReplayCache, ReplayKey,
    ReplayRefused, Source, StaticChannelKey,
};
pub use relay::{DoorbellConfig, GuardFinding, Listening, Receipt, Relay, SendAdmission, SetupError, Subscription};
pub use siggy_admission::{DoorbellPolicy, MIN_CONNECTION_AGE, MIN_LISTEN_AGE};
pub use siggy_guard::Model as GuardModel;

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests;

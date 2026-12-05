//! End-to-end signaling encryption for siggy clients (spec §4.1, §9–§11).
//!
//! - [`SignalingSecret`]: the room's shared E2E secret (spec §4, §10).
//! - [`EphemeralKeyPair`]: the fresh X25519 key pair of one signaling
//!   session (spec §10.1).
//! - [`KeySchedule`]: `master`, hello keys, `S` and session keys
//!   (spec §10.2).
//! - [`Endpoint`]: one peer's state in a room. It seals `hello` under hello
//!   keys and everything else under session keys for the pinned peer key,
//!   and opens envelopes through the receive steps of spec §10.5: receiver
//!   key, retired keys, replay window, key selection, AES-256-GCM, kind,
//!   hello freshness and pinning. It pads to size buckets and fragments
//!   (spec §11.4, §11.5).
//! - [`Sas`]: the short authentication string after handover (spec §10.6).
//! - [`SignalMessage`]: the plaintext codec (spec §11.3).
//! - [`CredentialBundle`]: one peer's credentials as one value (spec §4.1).
//!
//! This crate is client-only. The relay never depends on it: it holds
//! `signaling_secret`, the ephemeral secrets and every derived key
//! (spec §10).
//!
//! No public constructor takes a caller's key pair or start sequence
//! (spec §10.1). The `insecure-test-vectors` feature adds deterministic
//! constructors and inspection helpers for test vectors and tests. It must
//! never be enabled in production: a fixed key pair or start sequence reuses
//! AES-GCM nonces (spec §10.1, §10.3).
#![forbid(unsafe_code)]
#![warn(missing_docs)]

mod bundle;
mod endpoint;
mod ephemeral;
mod fragment;
mod keys;
mod message;
mod replay;
mod sas;
mod secret;

pub use bundle::{BINDING_WEBTRANSPORT, BINDING_WSPOST, CredentialBundle, RelayHint};
pub use endpoint::{
    Endpoint, FAILED_KEYS, HELLO_MAX_SKEW, NEW_KEY_AGREEMENTS_PER_SECOND, OpenError, Opened, Path, PinChange, Pinning, RETIRED_KEYS,
    SealError,
};
pub use ephemeral::{EphemeralKeyPair, is_canonical_key};
#[cfg(any(test, feature = "insecure-test-vectors"))]
pub use ephemeral::{x25519, x25519_base};
pub use fragment::{FRAGMENT_TIMEOUT, MAX_PENDING_SETS, max_fragmented_len};
pub use keys::{
    DirectionKeys, KeySchedule, PRESENCE_PHASE_PERIOD, SESSION_CONTEXT, SessionSecret, label, nonce, session_transcript, transcript_hash,
};
pub use message::{Candidate, DEFAULT_BUCKETS, MAX_FRAGMENTS, MAX_PLAINTEXT, MIN_FRAGMENTS, MIN_PLAINTEXT, Padding, SignalMessage};
pub use replay::{REPLAY_WINDOW, ReplayWindow};
pub use sas::{SAS_ALPHABET, SAS_COMMIT_CONTEXT, Sas, SasCode, SasFailure, SasKeys, SasOutcome, sas_commitment, sas_commitment_encoding};
pub use secret::SignalingSecret;

pub use siggy_proto::DecodeError;

//! Core wire types of the siggy protocol (spec.md), with the canonical CBOR
//! subset of spec §5.
//!
//! This crate holds no secrets, uses no randomness and performs no I/O. It is
//! shared by the relay and the client.
#![no_std]
#![forbid(unsafe_code)]
#![warn(missing_docs)]

extern crate alloc;
#[cfg(test)]
extern crate std;

pub mod admission;
pub mod b64;
pub mod cbor;
pub mod doorbell;
pub mod envelope;
pub mod error;
pub mod event;
pub mod hash;
pub mod info;
pub mod request;
pub mod ring;
pub mod room;
pub mod types;

pub use admission::{Admission, AdmissionChallenge, AdmissionPolicy, Offer};
pub use cbor::{DecodeError, MAX_SAFE_UINT, Value};
pub use doorbell::{DoorbellInfo, DoorbellPolicy};
pub use envelope::{Aad, ENVELOPE_OVERHEAD, EPHEMERAL_KEY, Envelope, EnvelopeView, MAX_CIPHERTEXT, MAX_ENVELOPE, MIN_CIPHERTEXT};
pub use error::ErrorCode;
pub use event::RelayEvent;
pub use info::Info;
pub use request::{LogicalRequest, Method, Op, RequestAuth, RequestProof};
pub use ring::{Ring, RingError};
pub use room::RoomRef;
pub use types::{Permissions, Role, UnixTime};

/// Protocol version carried in every versioned structure.
pub const VERSION: u64 = 1;

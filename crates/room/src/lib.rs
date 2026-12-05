//! Room security schemes (spec §3).
//!
//! A scheme turns the credential a request carries into a [`RoomAuth`] in two
//! steps: a cheap [`RoomScheme::claim`] and a cryptographic
//! [`RoomScheme::verify`]. Relay-core only depends on this trait; concrete
//! schemes live in their own crates.
//!
//! Nothing a scheme checks depends on time: the timestamp window, the expiry
//! and admission are relay-core's (spec §6.3).
//!
//! `verify` itself has two parts, so a host can verify a connection's fixed
//! credential once and each request's proof separately:
//! [`RoomScheme::verify_credential`] (the credential's own signatures, the
//! same for every request that carries it) and [`RoomScheme::verify_proof`]
//! (the request proof).
//!
//! Client-side counterparts implement [`ClientRoomScheme`]. They hold secrets
//! and therefore live outside the relay's dependency graph.
#![no_std]
#![forbid(unsafe_code)]
#![warn(missing_docs)]

extern crate alloc;

pub mod ed25519;

use alloc::vec::Vec;
use core::fmt;

use siggy_proto::{Permissions, Role, RoomRef, UnixTime};

/// The authorization a verified request carries (spec §3.1).
#[derive(Clone, PartialEq, Eq, Debug)]
pub struct RoomAuth {
    /// The room's identity within the scheme.
    pub room_id: Vec<u8>,
    /// The requesting peer's identity within the room.
    pub peer_id: Vec<u8>,
    /// The peer's role.
    pub role: Role,
    /// What the peer may do: connect and/or send.
    pub permissions: Permissions,
    /// The authorization is valid while `now < expiry`.
    pub expiry: UnixTime,
}

impl RoomAuth {
    /// The room as `[scheme, room_id]`, given the scheme that verified it.
    pub fn room_ref(&self, scheme: &str) -> RoomRef {
        RoomRef::new(scheme, self.room_id.clone())
    }
}

/// Why a room credential or proof was rejected.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
#[non_exhaustive]
pub enum RoomError {
    /// The credential is not a canonical encoding of the scheme's structure.
    Malformed(&'static str),
    /// A key is not a canonical point encoding, or has small order.
    WeakKey,
    /// A signature did not verify.
    BadSignature,
    /// Scheme-specific binding failed (for example a claim that does not
    /// match its credential).
    Binding(&'static str),
}

impl fmt::Display for RoomError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            RoomError::Malformed(w) => write!(f, "malformed credential: {w}"),
            RoomError::WeakKey => f.write_str("weak or non-canonical key"),
            RoomError::BadSignature => f.write_str("bad signature"),
            RoomError::Binding(w) => write!(f, "binding check failed: {w}"),
        }
    }
}

/// Relay side of a room security scheme. Verification is local and stateless
/// (spec §3.3).
///
/// Spec §6.3's `scheme.verify` is [`verify_credential`](Self::verify_credential)
/// followed by [`verify_proof`](Self::verify_proof); [`verify`](Self::verify)
/// runs both. A scheme whose credential cannot be checked apart from the
/// request returns `Ok(())` from `verify_credential` and does all of its work
/// in `verify_proof`.
pub trait RoomScheme: Send + Sync + fmt::Debug {
    /// Scheme identifier; also the path segment.
    fn id(&self) -> &'static str;

    /// Parses `credential` and returns the authorization it claims. Cheap; no
    /// cryptography.
    fn claim(&self, credential: &[u8]) -> Result<RoomAuth, RoomError>;

    /// Confirms the credential itself: every check of `verify` that does not
    /// involve the request, such as the room authority's signature over a
    /// capability. `claim` must be what [`claim`](Self::claim) returned for
    /// `credential`.
    ///
    /// The outcome depends only on the exact `credential` bytes and the
    /// scheme's configuration, never on time or on the request. A relay may
    /// therefore remember a success for as long as it keeps those exact bytes,
    /// for example for the requests of one connection, and still runs
    /// `claim`, the permission, expiry and admission checks, and
    /// [`verify_proof`](Self::verify_proof) on every request.
    fn verify_credential(&self, claim: &RoomAuth, credential: &[u8]) -> Result<(), RoomError>;

    /// Confirms that `proof` authenticates `request_proof` (canonical
    /// `RequestProof` bytes) under the peer key `credential` names, and that
    /// `claim` matches `credential`. Only meaningful for a credential that
    /// passed [`verify_credential`](Self::verify_credential).
    fn verify_proof(&self, claim: &RoomAuth, credential: &[u8], proof: &[u8], request_proof: &[u8]) -> Result<(), RoomError>;

    /// Confirms `claim` cryptographically (spec §6.3 `scheme.verify`): the
    /// credential, then the request proof.
    fn verify(&self, claim: &RoomAuth, credential: &[u8], proof: &[u8], request_proof: &[u8]) -> Result<(), RoomError> {
        self.verify_credential(claim, credential)?;
        self.verify_proof(claim, credential, proof, request_proof)
    }
}

/// Client side of a room security scheme: produces credentials and proofs.
pub trait ClientRoomScheme: Send + Sync {
    /// Scheme identifier.
    fn id(&self) -> &str;
    /// The credential carried in `RequestAuth.credential`.
    fn credential(&self) -> &[u8];
    /// The proof over canonical `RequestProof` bytes.
    fn prove(&self, request_proof: &[u8]) -> Vec<u8>;
    /// The room this client authenticates for.
    fn room(&self) -> RoomRef;
    /// The client's role in the room.
    fn role(&self) -> Role;
}

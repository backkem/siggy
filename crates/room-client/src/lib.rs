//! Client-side room secrets for the `pk` room security scheme
//! (specs/room-pk.md).
//!
//! - [`SessionKey`]: an Ed25519 peer key (`peer_sk`).
//! - [`pk`]: the room authority, capability issuing, the `pk` client
//!   credential and offline room creation (room-pk.md §2–§5).
//! - [`Ed25519Client`]: the [`ClientRoomScheme`] for `pk`; it produces request
//!   credentials and proofs (room-pk.md §6).
//!
//! Rooms derived from a passkey (specs/passkey-keys.md) are `pk` rooms; the
//! `siggy-passkey` crate derives their keys and builds on this one.
//!
//! This crate holds client secrets. The relay never depends on it (spec §3.3).
#![forbid(unsafe_code)]
#![warn(missing_docs)]

mod credential;
pub mod pk;

use core::fmt;

use ed25519_dalek::{Signer, SigningKey};
use rand_core::OsRng;
use siggy_e2e::CredentialBundle;
use siggy_proto::{DecodeError, Permissions, Role, RoomRef, UnixTime};
use siggy_room::{ClientRoomScheme, RoomError, RoomScheme};

pub use credential::ClientCredentialError;

/// An Ed25519 peer access key: `peer_sk` (room-pk.md §3).
///
/// Zeroized on drop (ed25519-dalek's `zeroize` feature). `Debug` shows only
/// the public key; there is no `Display` and no `Clone`.
pub struct SessionKey(SigningKey);

impl SessionKey {
    /// Generates a fresh key from the OS RNG.
    ///
    /// Panics only if the OS RNG is unavailable, as `rand_core::OsRng` does.
    pub fn generate() -> Self {
        SessionKey(SigningKey::generate(&mut OsRng))
    }

    /// The key with RFC 8032 seed `seed`.
    pub fn from_seed(seed: [u8; 32]) -> Self {
        SessionKey(SigningKey::from_bytes(&seed))
    }

    /// The RFC 8032 seed, as carried in client credentials (room-pk.md §5).
    /// Treat as secret.
    pub fn seed(&self) -> [u8; 32] {
        self.0.to_bytes()
    }

    /// The public key `peer_pk`.
    pub fn public(&self) -> [u8; 32] {
        self.0.verifying_key().to_bytes()
    }

    /// Ed25519 signature over `msg`.
    pub fn sign(&self, msg: &[u8]) -> [u8; 64] {
        self.0.sign(msg).to_bytes()
    }
}

impl fmt::Debug for SessionKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SessionKey").field("public", &siggy_proto::b64::encode(&self.public())).finish_non_exhaustive()
    }
}

/// The client side of `pk`: it signs requests with the peer key
/// (room-pk.md §6).
///
/// `credential()` is the `SignedCapability` exactly as encoded; `prove()` signs canonical `RequestProof` bytes.
/// `Debug` is redacted.
pub struct Ed25519Client {
    scheme: &'static str,
    room: RoomRef,
    role: Role,
    permissions: Permissions,
    expiry: UnixTime,
    key: SessionKey,
    credential: Vec<u8>,
}

impl fmt::Debug for Ed25519Client {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Ed25519Client")
            .field("scheme", &self.scheme)
            .field("role", &self.role)
            .field("expiry", &self.expiry)
            .finish_non_exhaustive()
    }
}

impl Ed25519Client {
    /// Builds the client for a bundle whose `room_scheme` is `"pk"`,
    /// validating the client credential as the scheme specifies (spec §4.1,
    /// room-pk.md §5).
    pub fn from_bundle(bundle: &CredentialBundle) -> Result<Self, ClientCredentialError> {
        match bundle.room_scheme.as_str() {
            siggy_room_pk::SCHEME => Self::from_pk(pk::PkClientCredential::decode(&bundle.client_credential)?),
            _ => Err(ClientCredentialError::UnknownScheme),
        }
    }

    /// The client for a validated `pk` credential.
    pub fn from_pk(cred: pk::PkClientCredential) -> Result<Self, ClientCredentialError> {
        let auth = cred.validate()?;
        let (peer_sk, capability) = cred.into_parts();
        Ok(Self::build(siggy_room_pk::SCHEME, auth, peer_sk, capability))
    }

    fn build(scheme: &'static str, auth: siggy_room::RoomAuth, key: SessionKey, credential: Vec<u8>) -> Self {
        Ed25519Client {
            scheme,
            room: RoomRef::new(scheme, auth.room_id),
            role: auth.role,
            permissions: auth.permissions,
            expiry: auth.expiry,
            key,
            credential,
        }
    }

    /// The capability's permissions.
    pub fn permissions(&self) -> Permissions {
        self.permissions
    }

    /// The capability's expiry: the authorization is valid while `now < expiry`
    /// (spec §3.1). Clients stop waiting once it passes
    /// (specs/presence-schedule.md §3).
    pub fn expiry(&self) -> UnixTime {
        self.expiry
    }

    /// The session key's public key (`peer_id`).
    pub fn peer_pk(&self) -> [u8; 32] {
        self.key.public()
    }
}

impl ClientRoomScheme for Ed25519Client {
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

/// Runs the relay-side claim step as a client-side validation, and checks
/// that `peer_sk` matches the claimed `peer_pk` (room-pk.md §5, §7).
fn claim_for(scheme: &dyn RoomScheme, peer_sk: &SessionKey, capability: &[u8]) -> Result<siggy_room::RoomAuth, ClientCredentialError> {
    let auth = scheme.claim(capability).map_err(ClientCredentialError::Capability)?;
    if auth.peer_id != peer_sk.public() {
        return Err(ClientCredentialError::KeyMismatch);
    }
    Ok(auth)
}

impl From<DecodeError> for ClientCredentialError {
    fn from(e: DecodeError) -> Self {
        ClientCredentialError::Decode(e)
    }
}

impl From<RoomError> for ClientCredentialError {
    fn from(e: RoomError) -> Self {
        ClientCredentialError::Capability(e)
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests;

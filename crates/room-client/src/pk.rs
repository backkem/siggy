//! The `pk` room security scheme, client side (specs/room-pk.md).

use core::fmt;

use ed25519_dalek::{Signer, SigningKey};
use rand_core::{OsRng, RngCore};
use siggy_e2e::{CredentialBundle, RelayHint, SignalingSecret};
use siggy_proto::{Permissions, Role, RoomRef, UnixTime};
use siggy_room::RoomAuth;
use siggy_room_pk::{PkScheme, RoomCapability, SCHEME, SignedCapability};

use crate::{ClientCredentialError, SessionKey, claim_for, credential};

/// The room authority: the room's Ed25519 keypair `room_sk` / `room_pk`
/// (room-pk.md §2). Its public key is the room's identity.
///
/// Zeroized on drop. `Debug` shows only `room_pk`; no `Display`, no `Clone`.
pub struct RoomAuthority(SigningKey);

impl fmt::Debug for RoomAuthority {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("RoomAuthority").field("room_pk", &siggy_proto::b64::encode(&self.room_pk())).finish_non_exhaustive()
    }
}

impl RoomAuthority {
    /// A fresh room keypair from the OS RNG (room-pk.md §2, §4).
    ///
    /// Panics only if the OS RNG is unavailable, as `rand_core::OsRng` does.
    pub fn generate() -> Self {
        RoomAuthority(SigningKey::generate(&mut OsRng))
    }

    /// The room key with RFC 8032 seed `seed`, for example derived by an
    /// application backend from a master secret (room-pk.md §2).
    pub fn from_seed(seed: [u8; 32]) -> Self {
        RoomAuthority(SigningKey::from_bytes(&seed))
    }

    /// The RFC 8032 seed of `room_sk`. Treat as secret.
    pub fn seed(&self) -> [u8; 32] {
        self.0.to_bytes()
    }

    /// `room_pk`, which is also `room_id` (room-pk.md §1).
    pub fn room_pk(&self) -> [u8; 32] {
        self.0.verifying_key().to_bytes()
    }

    /// `RoomRef = ["pk", room_pk]` (room-pk.md §1).
    pub fn room_ref(&self) -> RoomRef {
        RoomRef::new(SCHEME, self.room_pk().to_vec())
    }

    /// Issues a capability for `peer_pk` with a random `capability_nonce`
    /// and returns the encoded `SignedCapability` (room-pk.md §3).
    ///
    /// Panics only if the OS RNG is unavailable, as `rand_core::OsRng` does.
    pub fn issue(&self, peer_pk: [u8; 32], role: Role, permissions: Permissions, expiry: UnixTime) -> Vec<u8> {
        let mut nonce = [0u8; 16];
        OsRng.fill_bytes(&mut nonce);
        self.issue_with_nonce(peer_pk, role, permissions, expiry, nonce)
    }

    /// Like [`RoomAuthority::issue`] with a caller-chosen `capability_nonce`,
    /// for deterministic test vectors. Nonces keep capabilities distinct;
    /// use random ones in applications.
    pub fn issue_with_nonce(
        &self,
        peer_pk: [u8; 32],
        role: Role,
        permissions: Permissions,
        expiry: UnixTime,
        capability_nonce: [u8; 16],
    ) -> Vec<u8> {
        let capability = RoomCapability { room_pk: self.room_pk(), peer_pk, role, permissions, expiry, capability_nonce }.encode();
        let signature = self.0.sign(&capability).to_bytes();
        SignedCapability { capability, signature }.encode()
    }

    /// Generates a peer key, issues its capability and returns the peer's
    /// credential bundle (room-pk.md §4, spec §4.1).
    pub fn bundle(
        &self,
        role: Role,
        permissions: Permissions,
        expiry: UnixTime,
        secret: &SignalingSecret,
        relays: Vec<RelayHint>,
    ) -> CredentialBundle {
        let peer_sk = SessionKey::generate();
        let capability = self.issue(peer_sk.public(), role, permissions, expiry);
        PkClientCredential { peer_sk, capability }.into_bundle(secret, relays)
    }
}

/// `PkClientCredential = [peer_sk, capability]` (room-pk.md §5): what a
/// credential bundle carries for `pk`.
#[derive(Debug)]
pub struct PkClientCredential {
    /// `peer_sk`: the peer's Ed25519 access key; its public key is the
    /// capability's `peer_pk`.
    pub peer_sk: SessionKey,
    /// The encoded `SignedCapability`.
    pub capability: Vec<u8>,
}

impl PkClientCredential {
    /// `canonical(PkClientCredential)`.
    pub fn encode(&self) -> Vec<u8> {
        credential::encode(&self.peer_sk, &self.capability)
    }

    /// Strictly decodes and validates a credential (spec §4.1, room-pk.md §5).
    pub fn decode(bytes: &[u8]) -> Result<Self, ClientCredentialError> {
        let (peer_sk, capability) = credential::decode(bytes, "PkClientCredential")?;
        let cred = PkClientCredential { peer_sk, capability };
        cred.validate()?;
        Ok(cred)
    }

    /// Checks that the capability is a well-formed `SignedCapability` with
    /// valid keys (the relay's claim step, room-pk.md §7) and that `peer_sk`
    /// corresponds to its `peer_pk` (room-pk.md §5). Returns the claim.
    ///
    /// The capability signature is left to the relay, so applications can
    /// still exercise relay-side rejection.
    pub fn validate(&self) -> Result<RoomAuth, ClientCredentialError> {
        claim_for(&PkScheme, &self.peer_sk, &self.capability)
    }

    /// Wraps the credential in a bundle with `room_scheme` = `"pk"` (spec §4.1).
    pub fn into_bundle(self, secret: &SignalingSecret, relays: Vec<RelayHint>) -> CredentialBundle {
        CredentialBundle {
            room_scheme: SCHEME.into(),
            client_credential: self.encode(),
            signaling_secret: SignalingSecret::from_bytes(*secret.as_bytes()),
            relays,
        }
    }

    pub(crate) fn into_parts(self) -> (SessionKey, Vec<u8>) {
        (self.peer_sk, self.capability)
    }
}

/// Creates a room entirely offline (room-pk.md §4): a room key, two peer
/// keys, one fresh `signaling_secret`, and capabilities with both
/// permissions for the initiator and the responder. Returns
/// `(initiator bundle, responder bundle)`; both list `relays` in the same
/// order (spec §13). The room key is dropped (and zeroized) afterwards.
///
/// Panics only if the OS RNG is unavailable, as `rand_core::OsRng` does.
pub fn create_room(expiry: UnixTime, relays: Vec<RelayHint>) -> (CredentialBundle, CredentialBundle) {
    let authority = RoomAuthority::generate();
    let secret = SignalingSecret::generate();
    let initiator = authority.bundle(Role::Initiator, Permissions::ALL, expiry, &secret, relays.clone());
    let responder = authority.bundle(Role::Responder, Permissions::ALL, expiry, &secret, relays);
    (initiator, responder)
}

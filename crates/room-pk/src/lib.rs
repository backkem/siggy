//! The `pk` room security scheme (specs/room-pk.md), relay side.
//!
//! Public types and verification only; issuing capabilities and signing
//! requests happen in `siggy-room-client`.
#![no_std]
#![forbid(unsafe_code)]
#![warn(missing_docs)]

extern crate alloc;

use alloc::vec;
use alloc::vec::Vec;

use siggy_proto::cbor::{self, DecodeError, Fields, Value};
use siggy_proto::{Permissions, Role, UnixTime};
use siggy_room::{RoomAuth, RoomError, RoomScheme, ed25519};

/// Scheme identifier and path segment.
pub const SCHEME: &str = "pk";

/// `RoomCapability` (room-pk.md §3).
#[derive(Clone, PartialEq, Eq, Debug)]
pub struct RoomCapability {
    /// `room_pk`: the room's Ed25519 public key, which is its identity.
    pub room_pk: [u8; 32],
    /// `peer_pk`: the peer's Ed25519 access key, which signs its requests.
    pub peer_pk: [u8; 32],
    /// `role`: the peer's role.
    pub role: Role,
    /// `permissions`: bit 0 connect, bit 1 send.
    pub permissions: Permissions,
    /// `expiry`: the capability is valid while `now < expiry`.
    pub expiry: UnixTime,
    /// `capability_nonce`: 16 random bytes that keep capabilities distinct.
    pub capability_nonce: [u8; 16],
}

impl RoomCapability {
    /// Canonical encoding: the bytes `cap_signature` signs.
    pub fn encode(&self) -> Vec<u8> {
        cbor::encode(&Value::Array(vec![
            Value::text("siggy-cap"),
            Value::Uint(siggy_proto::VERSION),
            Value::bytes(&self.room_pk),
            Value::bytes(&self.peer_pk),
            self.role.to_value(),
            self.permissions.to_value(),
            Value::Uint(self.expiry),
            Value::bytes(&self.capability_nonce),
        ]))
    }

    /// Strictly decodes canonical bytes (core §5), with context `"siggy-cap"`
    /// and version 1.
    pub fn decode(bytes: &[u8]) -> Result<Self, DecodeError> {
        let mut f = Fields::versioned(cbor::decode(bytes)?, 8, "siggy-cap", "RoomCapability")?;
        Ok(RoomCapability {
            room_pk: f.next()?.into_array_n("RoomCapability.room_pk")?,
            peer_pk: f.next()?.into_array_n("RoomCapability.peer_pk")?,
            role: Role::from_value(f.next()?)?,
            permissions: Permissions::from_value(f.next()?)?,
            expiry: f.next()?.into_uint("RoomCapability.expiry")?,
            capability_nonce: f.next()?.into_array_n("RoomCapability.capability_nonce")?,
        })
    }
}

/// `SignedCapability = [capability bytes, cap_signature]` (room-pk.md §3).
#[derive(Clone, PartialEq, Eq, Debug)]
pub struct SignedCapability {
    /// Canonical `RoomCapability` bytes, exactly as signed.
    pub capability: Vec<u8>,
    /// `cap_signature`: the room key's Ed25519 signature over `capability`.
    pub signature: [u8; 64],
}

impl SignedCapability {
    /// The canonical encoding.
    pub fn encode(&self) -> Vec<u8> {
        cbor::encode(&Value::Array(vec![Value::bytes(&self.capability), Value::bytes(&self.signature)]))
    }

    /// Strictly decodes canonical bytes (core §5). Checks only the shape; the
    /// signature is checked by [`PkScheme`].
    pub fn decode(bytes: &[u8]) -> Result<Self, DecodeError> {
        let mut f = Fields::new(cbor::decode(bytes)?, 2, "SignedCapability")?;
        Ok(SignedCapability {
            capability: f.next()?.into_bytes("SignedCapability.capability")?,
            signature: f.next()?.into_array_n("SignedCapability.signature")?,
        })
    }
}

/// Relay-side verifier for `pk`.
#[derive(Clone, Copy, Debug, Default)]
pub struct PkScheme;

impl PkScheme {
    fn parse(credential: &[u8]) -> Result<(SignedCapability, RoomCapability), RoomError> {
        let signed = SignedCapability::decode(credential).map_err(|_| RoomError::Malformed("SignedCapability"))?;
        let cap = RoomCapability::decode(&signed.capability).map_err(|_| RoomError::Malformed("RoomCapability"))?;
        Ok((signed, cap))
    }
}

impl RoomScheme for PkScheme {
    fn id(&self) -> &'static str {
        SCHEME
    }

    /// `pk` claims depend on nothing but the credential: relay-core checks
    /// the expiry.
    fn claim(&self, credential: &[u8]) -> Result<RoomAuth, RoomError> {
        let (_, cap) = Self::parse(credential)?;
        ed25519::parse_public_key(&cap.room_pk)?;
        ed25519::parse_public_key(&cap.peer_pk)?;
        Ok(RoomAuth {
            room_id: cap.room_pk.to_vec(),
            peer_id: cap.peer_pk.to_vec(),
            role: cap.role,
            permissions: cap.permissions,
            expiry: cap.expiry,
        })
    }

    /// The capability signature (room-pk.md §7): self-certifying, verified
    /// with the room key the capability names.
    fn verify_credential(&self, claim: &RoomAuth, credential: &[u8]) -> Result<(), RoomError> {
        let (signed, cap) = Self::parse_matching(claim, credential)?;
        let room_key = ed25519::parse_public_key(&cap.room_pk)?;
        ed25519::verify(&room_key, &signed.capability, &signed.signature)
    }

    /// The request signature by `peer_pk` (room-pk.md §6, §7).
    fn verify_proof(&self, claim: &RoomAuth, credential: &[u8], proof: &[u8], request_proof: &[u8]) -> Result<(), RoomError> {
        let (_, cap) = Self::parse_matching(claim, credential)?;
        let peer_key = ed25519::parse_public_key(&cap.peer_pk)?;
        ed25519::verify(&peer_key, request_proof, proof)
    }
}

impl PkScheme {
    /// Parses `credential` and checks that `claim` is the one it makes.
    fn parse_matching(claim: &RoomAuth, credential: &[u8]) -> Result<(SignedCapability, RoomCapability), RoomError> {
        let (signed, cap) = Self::parse(credential)?;
        if claim.room_id != cap.room_pk || claim.peer_id != cap.peer_pk {
            return Err(RoomError::Binding("claim does not match credential"));
        }
        Ok((signed, cap))
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;
    use ed25519_dalek::{Signer, SigningKey};
    use rand_core::OsRng;

    struct Fixture {
        room: SigningKey,
        peer: SigningKey,
        cap: RoomCapability,
    }

    fn fixture() -> Fixture {
        let room = SigningKey::generate(&mut OsRng);
        let peer = SigningKey::generate(&mut OsRng);
        let cap = RoomCapability {
            room_pk: room.verifying_key().to_bytes(),
            peer_pk: peer.verifying_key().to_bytes(),
            role: Role::Initiator,
            permissions: Permissions::ALL,
            expiry: 2_000_000_000,
            capability_nonce: [5; 16],
        };
        Fixture { room, peer, cap }
    }

    fn sign_cap(room: &SigningKey, cap: &RoomCapability) -> Vec<u8> {
        let capability = cap.encode();
        let signature = room.sign(&capability).to_bytes();
        SignedCapability { capability, signature }.encode()
    }

    #[test]
    fn valid_request_verifies() {
        let f = fixture();
        let cred = sign_cap(&f.room, &f.cap);
        let claim = PkScheme.claim(&cred).unwrap();
        assert_eq!(claim.room_id, f.cap.room_pk);
        let proof = f.peer.sign(b"request-proof").to_bytes();
        PkScheme.verify(&claim, &cred, &proof, b"request-proof").unwrap();
    }

    #[test]
    fn forged_capability_is_rejected() {
        let f = fixture();
        let attacker = SigningKey::generate(&mut OsRng);
        // Capability naming the victim room but signed by someone else.
        let cred = sign_cap(&attacker, &f.cap);
        let claim = PkScheme.claim(&cred).unwrap();
        let proof = f.peer.sign(b"p").to_bytes();
        assert_eq!(PkScheme.verify(&claim, &cred, &proof, b"p"), Err(RoomError::BadSignature));
    }

    #[test]
    fn wrong_request_signer_is_rejected() {
        let f = fixture();
        let cred = sign_cap(&f.room, &f.cap);
        let claim = PkScheme.claim(&cred).unwrap();
        let proof = f.room.sign(b"p").to_bytes();
        assert_eq!(PkScheme.verify(&claim, &cred, &proof, b"p"), Err(RoomError::BadSignature));
        let proof = f.peer.sign(b"p").to_bytes();
        assert_eq!(PkScheme.verify(&claim, &cred, &proof, b"other"), Err(RoomError::BadSignature));
    }

    #[test]
    fn small_order_room_key_is_rejected() {
        let mut f = fixture();
        f.cap.room_pk = [0; 32];
        f.cap.room_pk[0] = 1; // identity point, small order
        let cred = sign_cap(&f.room, &f.cap);
        assert_eq!(PkScheme.claim(&cred), Err(RoomError::WeakKey));
    }

    #[test]
    fn malformed_and_non_canonical_credentials_are_rejected() {
        let f = fixture();
        let mut cred = sign_cap(&f.room, &f.cap);
        cred.push(0);
        assert!(matches!(PkScheme.claim(&cred), Err(RoomError::Malformed(_))));
        let bad_cap = cbor::encode(&Value::Array(vec![Value::bytes(b"junk"), Value::bytes(&[0; 64])]));
        assert!(matches!(PkScheme.claim(&bad_cap), Err(RoomError::Malformed(_))));
    }

    #[test]
    fn claim_credential_mismatch_is_rejected() {
        let f = fixture();
        let cred = sign_cap(&f.room, &f.cap);
        let mut claim = PkScheme.claim(&cred).unwrap();
        claim.room_id[0] ^= 1;
        let proof = f.peer.sign(b"p").to_bytes();
        assert!(matches!(PkScheme.verify(&claim, &cred, &proof, b"p"), Err(RoomError::Binding(_))));
    }

    #[test]
    fn credential_and_proof_verify_separately() {
        let f = fixture();
        let cred = sign_cap(&f.room, &f.cap);
        let claim = PkScheme.claim(&cred).unwrap();
        PkScheme.verify_credential(&claim, &cred).unwrap();
        let proof = f.peer.sign(b"p").to_bytes();
        PkScheme.verify_proof(&claim, &cred, &proof, b"p").unwrap();
        // The credential check alone catches a forged capability; the proof
        // check alone catches a wrong signer.
        let forged = sign_cap(&SigningKey::generate(&mut OsRng), &f.cap);
        let forged_claim = PkScheme.claim(&forged).unwrap();
        assert_eq!(PkScheme.verify_credential(&forged_claim, &forged), Err(RoomError::BadSignature));
        let wrong = f.room.sign(b"p").to_bytes();
        assert_eq!(PkScheme.verify_proof(&claim, &cred, &wrong, b"p"), Err(RoomError::BadSignature));
        // Both check that the claim is the credential's.
        let mut other = claim.clone();
        other.peer_id[0] ^= 1;
        assert!(matches!(PkScheme.verify_credential(&other, &cred), Err(RoomError::Binding(_))));
        assert!(matches!(PkScheme.verify_proof(&other, &cred, &proof, b"p"), Err(RoomError::Binding(_))));
    }

    #[test]
    fn high_s_signature_is_rejected() {
        let f = fixture();
        let cred = sign_cap(&f.room, &f.cap);
        let claim = PkScheme.claim(&cred).unwrap();
        let mut proof = f.peer.sign(b"p").to_bytes();
        // Add L to S: same point equation, non-canonical scalar.
        const L: [u8; 32] = [
            0xed, 0xd3, 0xf5, 0x5c, 0x1a, 0x63, 0x12, 0x58, 0xd6, 0x9c, 0xf7, 0xa2, 0xde, 0xf9, 0xde, 0x14, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
            0, 0, 0, 0, 0, 0x10,
        ];
        let mut carry = 0u16;
        for i in 0..32 {
            let s = u16::from(proof[32 + i]) + u16::from(L[i]) + carry;
            proof[32 + i] = s as u8;
            carry = s >> 8;
        }
        assert_eq!(PkScheme.verify(&claim, &cred, &proof, b"p"), Err(RoomError::BadSignature));
    }
}

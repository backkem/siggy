//! Strict Ed25519 (room-pk.md §8): canonical encodings, no small-order points,
//! `S < L`, cofactorless verification.

use ed25519_dalek::{Signature, VerifyingKey};

use crate::RoomError;

/// Parses a public key, rejecting non-canonical encodings and small-order points.
///
/// `VerifyingKey::from_bytes` accepts a `y` coordinate of `p` or more and
/// keeps the bytes it was given, so the encoding is checked by compressing
/// the decoded point again.
pub fn parse_public_key(bytes: &[u8; 32]) -> Result<VerifyingKey, RoomError> {
    let key = VerifyingKey::from_bytes(bytes).map_err(|_| RoomError::WeakKey)?;
    if key.is_weak() || key.to_edwards().compress().to_bytes() != *bytes {
        return Err(RoomError::WeakKey);
    }
    Ok(key)
}

/// Verifies `sig` over `msg` with the strict rules.
pub fn verify(key: &VerifyingKey, msg: &[u8], sig: &[u8]) -> Result<(), RoomError> {
    let sig: [u8; 64] = sig.try_into().map_err(|_| RoomError::Malformed("signature length"))?;
    let sig = Signature::from_bytes(&sig);
    key.verify_strict(msg, &sig).map_err(|_| RoomError::BadSignature)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// `y + p` for `y < 19`, little-endian: the second encoding of `y`.
    fn plus_p(y: u8) -> [u8; 32] {
        let mut b = [0xff; 32];
        b[0] = 0xed + y;
        b[31] = 0x7f;
        b
    }

    /// Every `y` below 19 that is on the curve has a second encoding,
    /// `y + p`; only the canonical one parses, small order or not.
    #[test]
    fn only_the_canonical_encoding_parses() {
        let mut checked = 0;
        for y in 0..19u8 {
            let mut canonical = [0; 32];
            canonical[0] = y;
            let Ok(key) = VerifyingKey::from_bytes(&canonical) else { continue };
            assert_eq!(parse_public_key(&plus_p(y)), Err(RoomError::WeakKey), "y = {y} + p");
            assert_eq!(parse_public_key(&canonical).is_ok(), !key.is_weak(), "y = {y}");
            checked += usize::from(!key.is_weak());
        }
        assert!(checked > 0, "no non-small-order point among the small y");
    }

    /// The sign bit set on `x = 0` is a second encoding too.
    #[test]
    fn negative_zero_x_is_rejected() {
        let mut b = [0; 32];
        b[0] = 1;
        b[31] = 0x80;
        assert_eq!(parse_public_key(&b), Err(RoomError::WeakKey));
    }
}

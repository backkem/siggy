//! Ephemeral X25519 key pairs (spec §10.1, RFC 7748).

use core::fmt;

use rand_core::OsRng;
use subtle::ConstantTimeEq;
use x25519_dalek::{PublicKey, StaticSecret};
use zeroize::Zeroizing;

/// The fresh X25519 key pair of one signaling session (spec §10.1).
///
/// The secret is 32 bytes from the operating system's RNG, and the public
/// key is `X25519(secret, 9)`, always canonically encoded (spec §10.1).
/// There is no public constructor that takes a caller's secret: applications
/// cannot supply a key pair (spec §10.1). Only the `insecure-test-vectors`
/// feature, for deterministic test vectors, can fix one.
///
/// Not `Clone`, so a key pair serves one session only. The secret zeroizes
/// on drop; `Debug` shows only the public key.
pub struct EphemeralKeyPair {
    secret: StaticSecret,
    public: [u8; 32],
}

/// An X25519 output `dh` (spec §10.2), zeroized on drop.
pub(crate) type SharedSecret = Zeroizing<[u8; 32]>;

impl EphemeralKeyPair {
    /// Draws a fresh key pair from the operating system RNG (spec §10.1).
    ///
    /// Panics only if the OS RNG is unavailable, as `rand_core::OsRng` does.
    pub fn generate() -> Self {
        Self::from_static(StaticSecret::random_from_rng(OsRng))
    }

    /// A key pair from fixed secret bytes, for deterministic test vectors
    /// only (spec §10.1: "Only test builds may fix it").
    #[cfg(any(test, feature = "insecure-test-vectors"))]
    pub fn from_secret_bytes(secret: [u8; 32]) -> Self {
        Self::from_static(StaticSecret::from(secret))
    }

    fn from_static(secret: StaticSecret) -> Self {
        let public = PublicKey::from(&secret).to_bytes();
        EphemeralKeyPair { secret, public }
    }

    /// The public key, carried as `sender_ephemeral` (spec §10.1, §11.1).
    pub fn public(&self) -> &[u8; 32] {
        &self.public
    }

    /// `dh = X25519(own secret, peer)` (spec §10.2, RFC 7748 §6.1), or `None`
    /// when the output is all zero: `peer` has small order, and must not be
    /// used (spec §10.2).
    pub(crate) fn agree(&self, peer: &[u8; 32]) -> Option<SharedSecret> {
        let shared = self.secret.diffie_hellman(&PublicKey::from(*peer));
        let dh = Zeroizing::new(shared.to_bytes());
        if bool::from(dh.ct_eq(&[0u8; 32])) { None } else { Some(dh) }
    }
}

impl fmt::Debug for EphemeralKeyPair {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("EphemeralKeyPair(<redacted>)")
    }
}

/// Whether `key` is the canonical encoding of an X25519 public key
/// (spec §10.1, RFC 7748 §5): bit 255 clear, and the little-endian value
/// below 2²⁵⁵ − 19. X25519 ignores bit 255 and reduces larger values, so a
/// non-canonical key gives the same `dh` as a canonical one while comparing
/// as a different key. Receivers discard envelopes with such keys
/// (spec §10.5 step 1).
pub fn is_canonical_key(key: &[u8; 32]) -> bool {
    if key[31] & 0x80 != 0 {
        return false;
    }
    // Below p = 2²⁵⁵ − 19 = 0x7fff…ffed unless the top 31 bytes are those of
    // p and the lowest byte is at least 0xed.
    !(key[31] == 0x7f && key[1..31].iter().all(|&b| b == 0xff) && key[0] >= 0xed)
}

/// `X25519(secret, public)` (RFC 7748 §6.1), including an all-zero output,
/// for test vectors only.
#[cfg(any(test, feature = "insecure-test-vectors"))]
pub fn x25519(secret: &[u8; 32], public: &[u8; 32]) -> [u8; 32] {
    StaticSecret::from(*secret).diffie_hellman(&PublicKey::from(*public)).to_bytes()
}

/// `X25519(secret, 9)`: the public key of `secret`, for test vectors only.
#[cfg(any(test, feature = "insecure-test-vectors"))]
pub fn x25519_base(secret: &[u8; 32]) -> [u8; 32] {
    PublicKey::from(&StaticSecret::from(*secret)).to_bytes()
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;

    fn hex32(s: &str) -> [u8; 32] {
        hex::decode(s).unwrap().try_into().unwrap()
    }

    /// RFC 7748 §6.1 test vector.
    #[test]
    fn rfc7748_diffie_hellman() {
        let a = hex32("77076d0a7318a57d3c16c17251b26645df4c2f87ebc0992ab177fba51db92c2a");
        let a_pub = hex32("8520f0098930a754748b7ddcb43ef75a0dbf3a0d26381af4eba4a98eaa9b4e6a");
        let b = hex32("5dab087e624a8a4b79e17f8b83800ee66f3bb1292618b6fd1c2f8b27ff88e0eb");
        let b_pub = hex32("de9edb7d7b7dc1b4d35b61c2ece435373f8343c85b78674dadfc7e146f882b4f");
        let k = hex32("4a5d9d5ba4ce2de1728e3bf480350f25e07e21c947d19e3376f09b3c1e161742");
        let ka = EphemeralKeyPair::from_secret_bytes(a);
        let kb = EphemeralKeyPair::from_secret_bytes(b);
        assert_eq!(ka.public(), &a_pub);
        assert_eq!(kb.public(), &b_pub);
        assert_eq!(*ka.agree(&b_pub).unwrap(), k);
        assert_eq!(*kb.agree(&a_pub).unwrap(), k);
        assert_eq!(x25519(&a, &b_pub), k);
        assert_eq!(x25519_base(&a), a_pub);
    }

    #[test]
    fn small_order_keys_give_no_secret() {
        let kp = EphemeralKeyPair::generate();
        // The identity (u = 0), u = 1, and an order-8 point (RFC 7748 §7 lists
        // such inputs): each gives an all-zero output.
        for peer in [
            [0u8; 32],
            {
                let mut one = [0u8; 32];
                one[0] = 1;
                one
            },
            hex32("e0eb7a7c3b41b8ae1656e3faf19fc46ada098deb9c32b1fd866205165f49b800"),
        ] {
            assert!(kp.agree(&peer).is_none(), "{}", hex::encode(peer));
            assert_eq!(x25519(&[0x42; 32], &peer), [0; 32]);
        }
        assert!(kp.agree(EphemeralKeyPair::generate().public()).is_some());
    }

    #[test]
    fn canonical_keys() {
        let p = hex32("edffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f");
        let mut below = p;
        below[0] = 0xec;
        assert!(is_canonical_key(&below), "p - 1");
        assert!(!is_canonical_key(&p), "p");
        let mut p18 = p;
        p18[0] = 0xff;
        assert!(!is_canonical_key(&p18), "p + 18 = 2^255 - 1");
        let mut high = [0u8; 32];
        high[31] = 0x80;
        assert!(!is_canonical_key(&high), "bit 255 set");
        assert!(is_canonical_key(&[0; 32]), "u = 0 is canonical (and small order)");
        let mut not_p = p;
        not_p[5] = 0xfe;
        assert!(is_canonical_key(&not_p));
        // Generated keys are always canonical, and a key with bit 255 set
        // gives the same dh as without it.
        for _ in 0..64 {
            let a = EphemeralKeyPair::generate();
            let b = EphemeralKeyPair::generate();
            assert!(is_canonical_key(a.public()));
            let mut alias = *b.public();
            alias[31] |= 0x80;
            assert!(!is_canonical_key(&alias));
            assert_eq!(*a.agree(&alias).unwrap(), *a.agree(b.public()).unwrap());
        }
    }

    #[test]
    fn fresh_pairs_differ_and_debug_is_redacted() {
        let a = EphemeralKeyPair::generate();
        let b = EphemeralKeyPair::generate();
        assert_ne!(a.public(), b.public());
        assert_eq!(*a.agree(b.public()).unwrap(), *b.agree(a.public()).unwrap());
        assert_eq!(format!("{a:?}"), "EphemeralKeyPair(<redacted>)");
    }
}

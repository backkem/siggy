//! The room's signaling secret (spec §4, §10).

use core::fmt;

use rand_core::{OsRng, RngCore};
use subtle::ConstantTimeEq;
use zeroize::{Zeroize, ZeroizeOnDrop};

/// `signaling_secret`: 32 random bytes shared by both peers of a room
/// (spec §4, §10). The relay never receives it.
///
/// Zeroized on drop. `Debug` is redacted and there is no `Display`.
#[derive(Zeroize, ZeroizeOnDrop)]
pub struct SignalingSecret([u8; 32]);

/// Constant-time comparison.
impl PartialEq for SignalingSecret {
    fn eq(&self, other: &Self) -> bool {
        self.0.ct_eq(&other.0).into()
    }
}

impl Eq for SignalingSecret {}

impl SignalingSecret {
    /// Draws a fresh secret from the operating system RNG (spec §4:
    /// `signaling_secret = random(32 bytes)`).
    ///
    /// Panics only if the OS RNG is unavailable, as `rand_core::OsRng` does.
    pub fn generate() -> Self {
        let mut b = [0u8; 32];
        OsRng.fill_bytes(&mut b);
        SignalingSecret(b)
    }

    /// Wraps existing secret bytes, for example from a credential bundle
    /// (spec §4.1) or a passkey PRF (specs/passkey-keys.md).
    pub fn from_bytes(bytes: [u8; 32]) -> Self {
        SignalingSecret(bytes)
    }

    /// The secret bytes. Callers must not log or persist them in the clear.
    pub fn as_bytes(&self) -> &[u8; 32] {
        &self.0
    }
}

impl fmt::Debug for SignalingSecret {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("SignalingSecret(<redacted>)")
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;

    #[test]
    fn debug_is_redacted() {
        let s = SignalingSecret::from_bytes([0xab; 32]);
        let d = format!("{s:?}");
        assert!(!d.contains("ab") && !d.contains("171"), "{d}");
    }

    #[test]
    fn generate_is_random() {
        assert_ne!(SignalingSecret::generate().as_bytes(), SignalingSecret::generate().as_bytes());
    }

    #[test]
    fn equality() {
        assert_eq!(SignalingSecret::from_bytes([7; 32]), SignalingSecret::from_bytes([7; 32]));
        let mut b = [7; 32];
        b[31] = 8;
        assert_ne!(SignalingSecret::from_bytes([7; 32]), SignalingSecret::from_bytes(b));
    }

    #[test]
    fn zeroizes() {
        let mut s = SignalingSecret::from_bytes([7; 32]);
        s.zeroize();
        assert_eq!(s.as_bytes(), &[0; 32]);
    }
}

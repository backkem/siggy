//! Strict base64url without padding (spec Conventions).

use alloc::string::String;
use alloc::vec::Vec;
use base64::Engine;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;

/// Encodes as base64url without padding.
pub fn encode(bytes: &[u8]) -> String {
    URL_SAFE_NO_PAD.encode(bytes)
}

/// Decodes strict base64url: no padding, no whitespace, no non-zero trailing bits.
pub fn decode(s: &str) -> Option<Vec<u8>> {
    URL_SAFE_NO_PAD.decode(s).ok()
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;

    #[test]
    fn strict() {
        assert_eq!(decode("AQID").unwrap(), [1, 2, 3]);
        assert!(decode("AQI=").is_none(), "padding");
        assert!(decode("AQ I").is_none(), "whitespace");
        assert!(decode("AR").is_none(), "non-zero trailing bits");
        assert!(decode("AQ+/").is_none(), "standard alphabet");
        assert_eq!(encode(&[0xfb, 0xff]), "-_8");
    }
}

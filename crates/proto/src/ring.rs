//! The doorbell's ring (specs/doorbell.md §5.1): the wire structure the relay
//! checks and forwards (specs/doorbell-relay.md §4.3) and the receiving peer
//! verifies. Verifying the tag needs the room's secret and lives in the
//! client's `siggy-doorbell`; this module only encodes and decodes.

use alloc::vec;
use alloc::vec::Vec;

use crate::cbor::{self, DecodeError, Fields, Value};
use crate::types::{Role, UnixTime};

/// The ring's version (specs/doorbell.md §5.1).
pub const RING_VERSION: u64 = 1;
/// The tag's length in bytes (specs/doorbell.md §4.2).
pub const RING_TAG_LEN: usize = 16;
/// A receiver drops delivered bytes longer than this before parsing
/// (specs/doorbell.md §5.3, check 1).
pub const MAX_RING_DELIVERY: usize = 64;
/// The relay reads at most this many bytes of a Ring body
/// (specs/doorbell-relay.md §4.3).
pub const MAX_RING_BODY: usize = 32;

/// `Ring = [1, sender_role, created_at, tag]` (specs/doorbell.md §5.1).
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct Ring {
    /// The role of the peer that rang.
    pub sender_role: Role,
    /// When it rang, in seconds; strictly increasing per sender.
    pub created_at: UnixTime,
    /// `trunc16(HMAC(K_ring(sender_role), tag_input))` (specs/doorbell.md §4.2).
    pub tag: [u8; RING_TAG_LEN],
}

/// Why bytes are not a valid ring.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
#[non_exhaustive]
pub enum RingError {
    /// Longer than the bound for its reader.
    TooLarge,
    /// Not the canonical encoding of a `Ring`.
    Decode(DecodeError),
    /// A version other than 1.
    Version,
}

impl From<DecodeError> for RingError {
    fn from(e: DecodeError) -> Self {
        RingError::Decode(e)
    }
}

impl Ring {
    /// The canonical encoding (core §5): 25 bytes while `created_at < 2³²`.
    pub fn encode(&self) -> Vec<u8> {
        cbor::encode(&Value::Array(vec![
            Value::Uint(RING_VERSION),
            self.sender_role.to_value(),
            Value::Uint(self.created_at),
            Value::bytes(&self.tag),
        ]))
    }

    /// Strictly decodes a ring delivered to a receiver: at most
    /// [`MAX_RING_DELIVERY`] bytes, canonical, version 1 (specs/doorbell.md
    /// §5.3, checks 1 and 2). Never panics.
    pub fn decode(bytes: &[u8]) -> Result<Ring, RingError> {
        if bytes.len() > MAX_RING_DELIVERY {
            return Err(RingError::TooLarge);
        }
        let mut f = Fields::new(cbor::decode(bytes)?, 4, "Ring")?;
        if f.next()?.into_uint("Ring.version")? != RING_VERSION {
            return Err(RingError::Version);
        }
        let sender_role = Role::from_value(f.next()?)?;
        let created_at = f.next()?.into_uint("Ring.created_at")?;
        let tag = f.next()?.into_array_n("Ring.tag")?;
        Ok(Ring { sender_role, created_at, tag })
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;
    use proptest::prelude::*;

    #[test]
    fn a_ring_is_25_bytes_until_2106() {
        let r = Ring { sender_role: Role::Responder, created_at: u64::from(u32::MAX), tag: [7; 16] };
        assert_eq!(r.encode().len(), 25);
        let r = Ring { created_at: 1 << 32, ..r };
        assert_eq!(r.encode().len(), 29);
    }

    #[test]
    fn rejects_what_is_not_a_ring() {
        let good = Ring { sender_role: Role::Initiator, created_at: 1_700_000_000, tag: [1; 16] }.encode();
        assert!(Ring::decode(&good).is_ok());
        let mut trailing = good.clone();
        trailing.push(0);
        assert!(Ring::decode(&trailing).is_err());
        let mut v2 = good.clone();
        v2[1] = 2;
        assert_eq!(Ring::decode(&v2), Err(RingError::Version));
        assert_eq!(Ring::decode(&[0; 65]), Err(RingError::TooLarge));
        assert!(Ring::decode(&[]).is_err());
    }

    proptest! {
        #[test]
        fn round_trips(role in 0u64..2, created_at in any::<u64>(), tag in any::<[u8; 16]>()) {
            let r = Ring { sender_role: Role::from_u64(role).unwrap(), created_at, tag };
            prop_assert_eq!(Ring::decode(&r.encode()), Ok(r));
        }

        #[test]
        fn any_bytes_decode_without_panic(bytes in proptest::collection::vec(any::<u8>(), 0..80)) {
            if let Ok(r) = Ring::decode(&bytes) {
                prop_assert_eq!(r.encode(), bytes);
            }
        }
    }
}

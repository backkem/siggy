//! The shared `[peer_sk, capability]` client-credential codec
//! (room-pk.md §5).

use core::fmt;

use siggy_proto::DecodeError;
use siggy_proto::cbor::{self, Value};
use siggy_room::RoomError;
use zeroize::Zeroize;

use crate::SessionKey;

/// Why a client credential or bundle was rejected.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
#[non_exhaustive]
pub enum ClientCredentialError {
    /// Not the canonical encoding of the expected structure (spec §5).
    Decode(DecodeError),
    /// The capability fails the scheme's claim step (room-pk.md §7).
    Capability(RoomError),
    /// `peer_sk` does not correspond to the capability's `peer_pk`
    /// (room-pk.md §5).
    KeyMismatch,
    /// The bundle names a room security scheme this crate does not implement.
    UnknownScheme,
}

impl fmt::Display for ClientCredentialError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            ClientCredentialError::Decode(e) => write!(f, "client credential: {e}"),
            ClientCredentialError::Capability(e) => write!(f, "capability: {e}"),
            ClientCredentialError::KeyMismatch => f.write_str("peer_sk does not match the capability's peer_pk"),
            ClientCredentialError::UnknownScheme => f.write_str("unknown room security scheme"),
        }
    }
}

impl std::error::Error for ClientCredentialError {}

/// `canonical([peer_sk: bstr .size 32, capability: bstr])`.
pub(crate) fn encode(peer_sk: &SessionKey, capability: &[u8]) -> Vec<u8> {
    let mut seed = peer_sk.seed();
    let mut v = Value::Array(vec![Value::bytes(&seed), Value::bytes(capability)]);
    seed.zeroize();
    let out = cbor::encode(&v);
    if let Value::Array(items) = &mut v
        && let Some(Value::Bytes(b)) = items.first_mut()
    {
        b.zeroize();
    }
    out
}

/// Strict inverse of [`encode`]; zeroizes intermediate copies of `peer_sk`.
pub(crate) fn decode(bytes: &[u8], what: &'static str) -> Result<(SessionKey, Vec<u8>), DecodeError> {
    let mut v = cbor::decode(bytes)?;
    let result = (|| {
        let Value::Array(items) = &v else { return Err(DecodeError::Shape(what)) };
        let [Value::Bytes(seed), Value::Bytes(capability)] = items.as_slice() else {
            return Err(DecodeError::Shape(what));
        };
        let seed: [u8; 32] = seed.as_slice().try_into().map_err(|_| DecodeError::Shape(what))?;
        Ok((SessionKey::from_seed(seed), capability.clone()))
    })();
    if let Value::Array(items) = &mut v {
        for item in items {
            if let Value::Bytes(b) = item {
                b.zeroize();
            }
        }
    }
    result
}

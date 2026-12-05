//! Envelopes (spec §11.1), their associated data (spec §11.2), and the
//! relay's structural checks (spec §11.6).
//!
//! The header names the sender's ephemeral X25519 public key and, for every
//! type but `hello`, the receiver's (spec §10.1). This crate only carries the
//! keys as bytes: it does no key agreement, so the relay's dependency graph
//! stays free of X25519.

use alloc::vec;
use alloc::vec::Vec;

use crate::cbor::{self, DecodeError, Fields, Value};
use crate::room::RoomRef;
use crate::types::Role;

/// Smallest valid ciphertext: 128-byte padded plaintext plus the 16-byte tag (spec §11.4).
pub const MIN_CIPHERTEXT: usize = 144;
/// Largest ciphertext (spec §11.1, §11.5).
pub const MAX_CIPHERTEXT: usize = 49_152;
/// Length of an ephemeral X25519 public key in the header (spec §10.1).
pub const EPHEMERAL_KEY: usize = 32;
/// Upper bound on the envelope bytes around the ciphertext (spec §11.1): the
/// array head (1), version (1), role (1), two 32-byte keys with their heads
/// (2 × 34), a 64-bit sequence (at most 9) and the ciphertext's byte-string
/// head (at most 3, for ciphertexts up to 65 535 bytes).
pub const ENVELOPE_OVERHEAD: usize = 83;
/// Largest envelope encoding at the default ciphertext limit: 49 235 bytes
/// (spec §11.1).
pub const MAX_ENVELOPE: usize = max_envelope(MAX_CIPHERTEXT);

/// The largest envelope encoding for a ciphertext limit of `max_ciphertext`
/// bytes (at most [`MAX_CIPHERTEXT`]).
pub const fn max_envelope(max_ciphertext: usize) -> usize {
    max_ciphertext + ENVELOPE_OVERHEAD
}

/// `Envelope = [1, sender_role, sender_ephemeral, receiver_ephemeral / null,
/// sequence, ciphertext]` (spec §11.1).
#[derive(Clone, PartialEq, Eq, Debug)]
pub struct Envelope {
    /// The sender's role; the relay checks it against the authorized role.
    pub sender_role: Role,
    /// The sender's ephemeral X25519 public key for its session (spec §10.1).
    pub sender_ephemeral: [u8; 32],
    /// The receiver's ephemeral public key the envelope is sealed to; `None`
    /// only for `hello`, which is sealed under hello keys (spec §10.5).
    pub receiver_ephemeral: Option<[u8; 32]>,
    /// The sender session's sequence number (spec §10.3): at most
    /// [`MAX_SAFE_UINT`](crate::MAX_SAFE_UINT) in a valid envelope.
    pub sequence: u64,
    /// AES-256-GCM output, 144 to 49 152 bytes.
    pub ciphertext: Vec<u8>,
}

impl Envelope {
    /// The canonical encoding (spec §5).
    pub fn encode(&self) -> Vec<u8> {
        cbor::encode(&Value::Array(vec![
            Value::Uint(crate::VERSION),
            self.sender_role.to_value(),
            Value::bytes(&self.sender_ephemeral),
            self.receiver_ephemeral.as_ref().map_or(Value::Null, |k| Value::bytes(k)),
            Value::Uint(self.sequence),
            Value::bytes(&self.ciphertext),
        ]))
    }

    /// Strictly decodes an envelope (spec §5, §11.6): exact field count and
    /// types, version 1, 32-byte key fields (`receiver_ephemeral` may be
    /// null), a sequence number of at most 2⁵³ − 1 (spec §10.3), no trailing
    /// bytes, and a ciphertext in `[MIN_CIPHERTEXT, max_ciphertext]`.
    pub fn decode(bytes: &[u8], max_ciphertext: usize) -> Result<Self, EnvelopeError> {
        let mut f = Fields::new(cbor::decode(bytes)?, 6, "Envelope")?;
        if f.next()?.into_uint("Envelope.version")? != crate::VERSION {
            return Err(EnvelopeError::Version);
        }
        let sender_role = Role::from_value(f.next()?)?;
        let sender_ephemeral = f.next()?.into_array_n("Envelope.sender_ephemeral")?;
        let receiver_ephemeral = f.next()?.into_option(|v| v.into_array_n("Envelope.receiver_ephemeral"))?;
        let sequence = f.next()?.into_safe_uint("Envelope.sequence")?;
        let ciphertext = f.next()?.into_bytes("Envelope.ciphertext")?;
        if ciphertext.len() < MIN_CIPHERTEXT {
            return Err(EnvelopeError::CiphertextTooShort);
        }
        if ciphertext.len() > max_ciphertext {
            return Err(EnvelopeError::CiphertextTooLong);
        }
        Ok(Envelope { sender_role, sender_ephemeral, receiver_ephemeral, sequence, ciphertext })
    }

    /// `canonical(AAD)` for this envelope's header in `room` (spec §11.2).
    pub fn aad(&self, room: &RoomRef) -> Vec<u8> {
        Aad::of(room, self).encode()
    }
}

/// `AAD = ["siggy-aad", 1, room, sender_role, sender_ephemeral,
/// receiver_ephemeral / null, sequence]` (spec §11.2): every header field of
/// the envelope, plus the room.
#[derive(Clone, PartialEq, Eq, Debug)]
pub struct Aad {
    /// The room (spec §3.1).
    pub room: RoomRef,
    /// `Envelope.sender_role`.
    pub sender_role: Role,
    /// `Envelope.sender_ephemeral`.
    pub sender_ephemeral: [u8; 32],
    /// `Envelope.receiver_ephemeral`.
    pub receiver_ephemeral: Option<[u8; 32]>,
    /// `Envelope.sequence`.
    pub sequence: u64,
}

impl Aad {
    /// The context string (spec Appendix A).
    pub const CONTEXT: &'static str = "siggy-aad";

    /// The AAD of `envelope`'s header in `room`.
    pub fn of(room: &RoomRef, envelope: &Envelope) -> Self {
        Aad {
            room: room.clone(),
            sender_role: envelope.sender_role,
            sender_ephemeral: envelope.sender_ephemeral,
            receiver_ephemeral: envelope.receiver_ephemeral,
            sequence: envelope.sequence,
        }
    }

    /// The canonical encoding (spec §5).
    pub fn encode(&self) -> Vec<u8> {
        cbor::encode(&Value::Array(vec![
            Value::text(Self::CONTEXT),
            Value::Uint(crate::VERSION),
            self.room.to_value(),
            self.sender_role.to_value(),
            Value::bytes(&self.sender_ephemeral),
            self.receiver_ephemeral.as_ref().map_or(Value::Null, |k| Value::bytes(k)),
            Value::Uint(self.sequence),
        ]))
    }

    /// Strict inverse of [`Aad::encode`] (spec §5).
    pub fn decode(bytes: &[u8]) -> Result<Self, DecodeError> {
        let mut f = Fields::versioned(cbor::decode(bytes)?, 7, Self::CONTEXT, "AAD")?;
        Ok(Aad {
            room: RoomRef::from_value(f.next()?)?,
            sender_role: Role::from_value(f.next()?)?,
            sender_ephemeral: f.next()?.into_array_n("AAD.sender_ephemeral")?,
            receiver_ephemeral: f.next()?.into_option(|v| v.into_array_n("AAD.receiver_ephemeral"))?,
            sequence: f.next()?.into_safe_uint("AAD.sequence")?,
        })
    }
}

/// A validated envelope together with its exact received bytes.
///
/// The relay reads the header, statistically tests the ciphertext, and
/// forwards `raw` unchanged. There is no API that decodes the ciphertext.
#[derive(Debug)]
pub struct EnvelopeView<'a> {
    /// `sender_role` from the header.
    pub sender_role: Role,
    /// `sequence` from the header.
    pub sequence: u64,
    ciphertext: Vec<u8>,
    raw: &'a [u8],
}

impl<'a> EnvelopeView<'a> {
    /// Checks `raw` structurally (spec §11.6) with the deployment's ciphertext limit.
    pub fn parse(raw: &'a [u8], max_ciphertext: usize) -> Result<Self, EnvelopeError> {
        let e = Envelope::decode(raw, max_ciphertext)?;
        Ok(EnvelopeView { sender_role: e.sender_role, sequence: e.sequence, ciphertext: e.ciphertext, raw })
    }

    /// Ciphertext bytes, for the conformance test only.
    pub fn ciphertext(&self) -> &[u8] {
        &self.ciphertext
    }

    /// The envelope exactly as received.
    pub fn raw(&self) -> &'a [u8] {
        self.raw
    }
}

/// Why an envelope failed the structural checks.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
#[non_exhaustive]
pub enum EnvelopeError {
    /// Not the canonical encoding of an `Envelope`.
    Decode(DecodeError),
    /// A version other than 1.
    Version,
    /// Ciphertext shorter than [`MIN_CIPHERTEXT`].
    CiphertextTooShort,
    /// Ciphertext longer than the limit given to the decoder.
    CiphertextTooLong,
}

impl From<DecodeError> for EnvelopeError {
    fn from(e: DecodeError) -> Self {
        EnvelopeError::Decode(e)
    }
}

impl core::fmt::Display for EnvelopeError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            EnvelopeError::Decode(e) => write!(f, "envelope: {e}"),
            EnvelopeError::Version => f.write_str("envelope: unknown version"),
            EnvelopeError::CiphertextTooShort => f.write_str("envelope: ciphertext shorter than 144 bytes"),
            EnvelopeError::CiphertextTooLong => f.write_str("envelope: ciphertext over the limit"),
        }
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;

    fn env(ct_len: usize) -> Envelope {
        Envelope {
            sender_role: Role::Responder,
            sender_ephemeral: [7; 32],
            receiver_ephemeral: Some([8; 32]),
            sequence: 3,
            ciphertext: vec![0xab; ct_len],
        }
    }

    fn fields(e: &Envelope) -> Vec<Value> {
        cbor::decode(&e.encode()).unwrap().into_array("t").unwrap()
    }

    fn with(f: &dyn Fn(&mut Vec<Value>)) -> Result<Envelope, EnvelopeError> {
        let mut v = fields(&env(200));
        f(&mut v);
        Envelope::decode(&cbor::encode(&Value::Array(v)), MAX_CIPHERTEXT)
    }

    #[test]
    fn roundtrip_and_bounds() {
        let e = env(200);
        assert_eq!(Envelope::decode(&e.encode(), MAX_CIPHERTEXT).unwrap(), e);
        let hello = Envelope { receiver_ephemeral: None, ..env(144) };
        assert_eq!(Envelope::decode(&hello.encode(), MAX_CIPHERTEXT).unwrap(), hello);
        assert_eq!(Envelope::decode(&env(143).encode(), MAX_CIPHERTEXT), Err(EnvelopeError::CiphertextTooShort));
        assert_eq!(Envelope::decode(&env(1000).encode(), 999), Err(EnvelopeError::CiphertextTooLong));
        assert!(Envelope::decode(&env(MAX_CIPHERTEXT).encode(), MAX_CIPHERTEXT).is_ok());
        assert_eq!(Envelope::decode(&env(MAX_CIPHERTEXT + 1).encode(), MAX_CIPHERTEXT), Err(EnvelopeError::CiphertextTooLong));
    }

    #[test]
    fn layout_is_exact() {
        let e = env(144);
        let b = e.encode();
        assert_eq!(&b[..5], &[0x86, 0x01, 0x01, 0x58, 0x20]);
        assert_eq!(&b[5..37], &[7; 32]);
        assert_eq!(&b[37..39], &[0x58, 0x20]);
        assert_eq!(&b[39..71], &[8; 32]);
        assert_eq!(&b[71..74], &[0x03, 0x58, 144]);
        let hello = Envelope { receiver_ephemeral: None, ..env(144) }.encode();
        assert_eq!(hello[37], 0xf6);
        assert_eq!(hello.len(), b.len() - 33);
    }

    #[test]
    fn largest_envelope_is_49_235_bytes() {
        assert_eq!(MAX_ENVELOPE, 49_235);
        let biggest = Envelope { sequence: crate::MAX_SAFE_UINT, ..env(MAX_CIPHERTEXT) }.encode();
        assert_eq!(biggest.len(), MAX_ENVELOPE);
        assert!(Envelope::decode(&biggest, MAX_CIPHERTEXT).is_ok());
        assert_eq!(max_envelope(1000), 1083);
        let small = Envelope { sequence: crate::MAX_SAFE_UINT, ..env(1000) }.encode();
        assert!(small.len() <= max_envelope(1000));
    }

    /// Spec §10.3, §11.1: the sequence number is a `safe-uint`, at most
    /// 2⁵³ − 1. The relay's strict decode (`EnvelopeView::parse`) rejects
    /// larger values too, as the TS SDK does.
    #[test]
    fn sequence_above_2_pow_53_minus_1_is_rejected() {
        let max = Envelope { sequence: crate::MAX_SAFE_UINT, ..env(200) };
        assert_eq!(Envelope::decode(&max.encode(), MAX_CIPHERTEXT).unwrap().sequence, 9_007_199_254_740_991);
        for sequence in [crate::MAX_SAFE_UINT + 1, u64::MAX - 1, u64::MAX] {
            let e = Envelope { sequence, ..env(200) }.encode();
            assert_eq!(
                Envelope::decode(&e, MAX_CIPHERTEXT),
                Err(EnvelopeError::Decode(DecodeError::Shape("Envelope.sequence"))),
                "{sequence}"
            );
            assert!(EnvelopeView::parse(&e, MAX_CIPHERTEXT).is_err());
        }
        let room = RoomRef::new("pk", vec![0x11; 32]);
        let aad = Envelope { sequence: crate::MAX_SAFE_UINT + 1, ..env(200) }.aad(&room);
        assert!(Aad::decode(&aad).is_err());
    }

    #[test]
    fn rejects_extra_or_missing_field_and_trailing_bytes() {
        assert!(matches!(with(&|v| v.push(Value::bytes(b"smuggled plaintext"))), Err(EnvelopeError::Decode(_))));
        assert!(matches!(with(&|v| drop(v.pop())), Err(EnvelopeError::Decode(_))));
        // The old five-field layout (a 16-byte salt) is gone.
        assert!(matches!(
            with(&|v| {
                v.remove(3);
                v[2] = Value::bytes(&[0; 16]);
            }),
            Err(EnvelopeError::Decode(_))
        ));
        let mut trailing = env(200).encode();
        trailing.push(0);
        assert!(matches!(Envelope::decode(&trailing, MAX_CIPHERTEXT), Err(EnvelopeError::Decode(DecodeError::TrailingBytes))));
    }

    #[test]
    fn rejects_bad_version_role_keys_sequence_ciphertext() {
        assert_eq!(with(&|v| v[0] = Value::Uint(2)), Err(EnvelopeError::Version));
        assert_eq!(with(&|v| v[0] = Value::Uint(0)), Err(EnvelopeError::Version));
        for bad in [
            with(&|v| v[1] = Value::Uint(2)),
            with(&|v| v[1] = Value::Null),
            with(&|v| v[2] = Value::bytes(&[0; 31])),
            with(&|v| v[2] = Value::bytes(&[0; 33])),
            with(&|v| v[2] = Value::Null),
            with(&|v| v[3] = Value::bytes(&[0; 31])),
            with(&|v| v[3] = Value::bytes(&[0; 16])),
            with(&|v| v[3] = Value::Uint(0)),
            with(&|v| v[3] = Value::text("x")),
            with(&|v| v[4] = Value::bytes(&[3])),
            with(&|v| v[4] = Value::Null),
            with(&|v| v[5] = Value::text("plaintext")),
            with(&|v| v[5] = Value::Null),
        ] {
            assert!(matches!(bad, Err(EnvelopeError::Decode(_))), "{bad:?}");
        }
    }

    #[test]
    fn rejects_non_canonical_heads() {
        let good = env(200).encode();
        // The sender key's length with a two-byte argument.
        let mut b = good[..3].to_vec();
        b.extend_from_slice(&[0x59, 0x00, 0x20]);
        b.extend_from_slice(&good[5..]);
        assert!(matches!(Envelope::decode(&b, MAX_CIPHERTEXT), Err(EnvelopeError::Decode(DecodeError::NonCanonical))));
        // Sequence 3 as a one-byte-argument integer.
        let mut b = good[..71].to_vec();
        b.extend_from_slice(&[0x18, 0x03]);
        b.extend_from_slice(&good[72..]);
        assert!(matches!(Envelope::decode(&b, MAX_CIPHERTEXT), Err(EnvelopeError::Decode(DecodeError::NonCanonical))));
    }

    #[test]
    fn aad_covers_every_header_field() {
        let room = RoomRef::new("pk", vec![0x11; 32]);
        let e = env(200);
        let a = e.aad(&room);
        assert_eq!(Aad::decode(&a).unwrap(), Aad::of(&room, &e));
        let v = cbor::decode(&a).unwrap().into_array("aad").unwrap();
        assert_eq!(v.len(), 7);
        assert_eq!(v[0], Value::text("siggy-aad"));
        assert_eq!(v[1], Value::Uint(1));
        assert_eq!(v[2], room.to_value());
        assert_eq!(v[3], Value::Uint(1));
        assert_eq!(v[4], Value::bytes(&[7; 32]));
        assert_eq!(v[5], Value::bytes(&[8; 32]));
        assert_eq!(v[6], Value::Uint(3));
        let hello = Envelope { receiver_ephemeral: None, ..e.clone() };
        let h = cbor::decode(&hello.aad(&room)).unwrap().into_array("aad").unwrap();
        assert_eq!(h[5], Value::Null);
        // Each field changes the AAD.
        let variants = [
            Envelope { sender_role: Role::Initiator, ..e.clone() },
            Envelope { sender_ephemeral: [9; 32], ..e.clone() },
            Envelope { receiver_ephemeral: Some([9; 32]), ..e.clone() },
            hello,
            Envelope { sequence: 4, ..e.clone() },
        ];
        for other in variants {
            assert_ne!(other.aad(&room), a);
        }
        assert_ne!(e.aad(&RoomRef::new("x-test", vec![0x11; 32])), a);
        // The ciphertext is not part of the AAD.
        assert_eq!(Envelope { ciphertext: vec![0; 300], ..e.clone() }.aad(&room), a);
    }

    #[test]
    fn aad_decoding_is_strict() {
        let room = RoomRef::new("pk", vec![0x11; 32]);
        let good = cbor::decode(&env(200).aad(&room)).unwrap().into_array("a").unwrap();
        let bad = |f: &dyn Fn(&mut Vec<Value>)| {
            let mut v = good.clone();
            f(&mut v);
            Aad::decode(&cbor::encode(&Value::Array(v)))
        };
        assert!(bad(&|v| v[0] = Value::text("siggy-aae")).is_err());
        assert!(bad(&|v| v[1] = Value::Uint(2)).is_err());
        assert!(bad(&|v| v[4] = Value::bytes(&[0; 16])).is_err());
        assert!(bad(&|v| v[5] = Value::bytes(&[0; 33])).is_err());
        assert!(bad(&|v| v.push(Value::Null)).is_err());
    }

    #[test]
    fn view_keeps_the_raw_bytes() {
        let raw = env(300).encode();
        let v = EnvelopeView::parse(&raw, MAX_CIPHERTEXT).unwrap();
        assert_eq!(v.raw(), &raw[..]);
        assert_eq!(v.ciphertext(), &[0xab; 300][..]);
        assert_eq!(v.sender_role, Role::Responder);
        assert_eq!(v.sequence, 3);
    }

    proptest::proptest! {
        #[test]
        fn roundtrip_any_header(role in 0u64..2, s in proptest::array::uniform32(0u8..), r in proptest::option::of(proptest::array::uniform32(0u8..)), seq in 0..=crate::MAX_SAFE_UINT, n in 144usize..400) {
            let e = Envelope { sender_role: Role::from_u64(role).unwrap(), sender_ephemeral: s, receiver_ephemeral: r, sequence: seq, ciphertext: vec![1; n] };
            let b = e.encode();
            proptest::prop_assert!(b.len() <= max_envelope(n));
            proptest::prop_assert_eq!(Envelope::decode(&b, MAX_CIPHERTEXT).unwrap(), e);
        }
    }
}

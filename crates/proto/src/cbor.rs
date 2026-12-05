//! Canonical CBOR subset (spec §5).
//!
//! Only unsigned integers, byte strings, UTF-8 text strings, arrays and `null`
//! exist. Encoding is canonical by construction: shortest-form heads and
//! definite lengths. Decoding is strict: anything that is not the canonical
//! encoding of a value in this subset is rejected, including trailing bytes.

use alloc::string::String;
use alloc::vec::Vec;
use core::fmt;

/// Maximum array nesting accepted by the decoder.
pub const MAX_DEPTH: usize = 16;

/// The largest `safe-uint`: 2⁵³ − 1, the largest integer JavaScript
/// represents exactly. Every unsigned integer in `Envelope` and
/// `SignalMessage` is at most this (spec §10.3, §11).
pub const MAX_SAFE_UINT: u64 = (1 << 53) - 1;

/// A value of the canonical CBOR subset.
#[derive(Clone, PartialEq, Eq, Debug)]
pub enum Value {
    /// An unsigned integer (major type 0).
    Uint(u64),
    /// A byte string (major type 2).
    Bytes(Vec<u8>),
    /// A UTF-8 text string (major type 3).
    Text(String),
    /// An array of definite length (major type 4).
    Array(Vec<Value>),
    /// `null` (simple value 22).
    Null,
}

/// Why a decode failed.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
#[non_exhaustive]
pub enum DecodeError {
    /// Input ended before the value was complete.
    Truncated,
    /// Bytes remained after a complete value.
    TrailingBytes,
    /// An integer or length was not in its shortest form.
    NonCanonical,
    /// Indefinite length, or a reserved additional-information value.
    Indefinite,
    /// A CBOR type outside the subset (negative integer, map, tag, float, …).
    UnsupportedType,
    /// A text string was not valid UTF-8.
    InvalidUtf8,
    /// Arrays nested deeper than [`MAX_DEPTH`].
    TooDeep,
    /// The value decoded, but does not have the expected shape.
    Shape(&'static str),
}

impl fmt::Display for DecodeError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            DecodeError::Truncated => f.write_str("truncated input"),
            DecodeError::TrailingBytes => f.write_str("trailing bytes"),
            DecodeError::NonCanonical => f.write_str("non-canonical integer or length"),
            DecodeError::Indefinite => f.write_str("indefinite or reserved length"),
            DecodeError::UnsupportedType => f.write_str("type outside the canonical subset"),
            DecodeError::InvalidUtf8 => f.write_str("invalid UTF-8"),
            DecodeError::TooDeep => f.write_str("nesting too deep"),
            DecodeError::Shape(what) => write!(f, "unexpected shape: {what}"),
        }
    }
}

impl core::error::Error for DecodeError {}

const MAJOR_UINT: u8 = 0;
const MAJOR_BYTES: u8 = 2;
const MAJOR_TEXT: u8 = 3;
const MAJOR_ARRAY: u8 = 4;
const NULL: u8 = 0xf6;

/// Encodes `value` canonically.
pub fn encode(value: &Value) -> Vec<u8> {
    let mut out = Vec::new();
    encode_into(value, &mut out);
    out
}

/// Appends the canonical encoding of `value` to `out`.
pub fn encode_into(value: &Value, out: &mut Vec<u8>) {
    match value {
        Value::Uint(n) => write_head(out, MAJOR_UINT, *n),
        Value::Bytes(b) => {
            write_head(out, MAJOR_BYTES, b.len() as u64);
            out.extend_from_slice(b);
        }
        Value::Text(t) => {
            write_head(out, MAJOR_TEXT, t.len() as u64);
            out.extend_from_slice(t.as_bytes());
        }
        Value::Array(items) => {
            write_head(out, MAJOR_ARRAY, items.len() as u64);
            for item in items {
                encode_into(item, out);
            }
        }
        Value::Null => out.push(NULL),
    }
}

fn write_head(out: &mut Vec<u8>, major: u8, arg: u64) {
    let m = major << 5;
    if arg < 24 {
        out.push(m | arg as u8);
    } else if arg <= 0xff {
        out.push(m | 24);
        out.push(arg as u8);
    } else if arg <= 0xffff {
        out.push(m | 25);
        out.extend_from_slice(&(arg as u16).to_be_bytes());
    } else if arg <= 0xffff_ffff {
        out.push(m | 26);
        out.extend_from_slice(&(arg as u32).to_be_bytes());
    } else {
        out.push(m | 27);
        out.extend_from_slice(&arg.to_be_bytes());
    }
}

/// Decodes exactly one canonical value from `bytes`.
pub fn decode(bytes: &[u8]) -> Result<Value, DecodeError> {
    let mut d = Decoder { data: bytes, pos: 0 };
    let v = d.value(0)?;
    if d.pos != bytes.len() {
        return Err(DecodeError::TrailingBytes);
    }
    Ok(v)
}

struct Decoder<'a> {
    data: &'a [u8],
    pos: usize,
}

impl Decoder<'_> {
    fn take(&mut self, n: usize) -> Result<&[u8], DecodeError> {
        let end = self.pos.checked_add(n).ok_or(DecodeError::Truncated)?;
        if end > self.data.len() {
            return Err(DecodeError::Truncated);
        }
        let s = &self.data[self.pos..end];
        self.pos = end;
        Ok(s)
    }

    fn remaining(&self) -> usize {
        self.data.len() - self.pos
    }

    fn head(&mut self) -> Result<(u8, u8, u64), DecodeError> {
        let b = self.take(1)?[0];
        let major = b >> 5;
        let info = b & 0x1f;
        if major == 7 && info != 22 {
            // Simple values other than null, and floats, are outside the subset.
            return Err(DecodeError::UnsupportedType);
        }
        let arg = match info {
            0..=23 => u64::from(info),
            24 => {
                let v = u64::from(self.take(1)?[0]);
                if v < 24 {
                    return Err(DecodeError::NonCanonical);
                }
                v
            }
            25 => {
                let s = self.take(2)?;
                let v = u64::from(u16::from_be_bytes([s[0], s[1]]));
                if v <= 0xff {
                    return Err(DecodeError::NonCanonical);
                }
                v
            }
            26 => {
                let s = self.take(4)?;
                let v = u64::from(u32::from_be_bytes([s[0], s[1], s[2], s[3]]));
                if v <= 0xffff {
                    return Err(DecodeError::NonCanonical);
                }
                v
            }
            27 => {
                let s = self.take(8)?;
                let mut a = [0u8; 8];
                a.copy_from_slice(s);
                let v = u64::from_be_bytes(a);
                if v <= 0xffff_ffff {
                    return Err(DecodeError::NonCanonical);
                }
                v
            }
            _ => return Err(DecodeError::Indefinite),
        };
        Ok((major, info, arg))
    }

    fn value(&mut self, depth: usize) -> Result<Value, DecodeError> {
        if depth > MAX_DEPTH {
            return Err(DecodeError::TooDeep);
        }
        let (major, info, arg) = self.head()?;
        match major {
            0 => Ok(Value::Uint(arg)),
            2 => {
                let len = usize::try_from(arg).map_err(|_| DecodeError::Truncated)?;
                Ok(Value::Bytes(self.take(len)?.to_vec()))
            }
            3 => {
                let len = usize::try_from(arg).map_err(|_| DecodeError::Truncated)?;
                let raw = self.take(len)?;
                let s = core::str::from_utf8(raw).map_err(|_| DecodeError::InvalidUtf8)?;
                Ok(Value::Text(String::from(s)))
            }
            4 => {
                let len = usize::try_from(arg).map_err(|_| DecodeError::Truncated)?;
                // Every element takes at least one byte; reject impossible lengths early.
                if len > self.remaining() {
                    return Err(DecodeError::Truncated);
                }
                let mut items = Vec::with_capacity(len);
                for _ in 0..len {
                    items.push(self.value(depth + 1)?);
                }
                Ok(Value::Array(items))
            }
            7 if info == 22 => Ok(Value::Null),
            _ => Err(DecodeError::UnsupportedType),
        }
    }
}

// ---------------------------------------------------------------------------
// Typed access helpers used by the structure codecs.

impl Value {
    /// A text value holding a copy of `s`.
    pub fn text(s: &str) -> Value {
        Value::Text(String::from(s))
    }

    /// A byte-string value holding a copy of `b`.
    pub fn bytes(b: &[u8]) -> Value {
        Value::Bytes(b.to_vec())
    }

    /// The unsigned integer, or `Shape(what)`.
    pub fn into_uint(self, what: &'static str) -> Result<u64, DecodeError> {
        match self {
            Value::Uint(n) => Ok(n),
            _ => Err(DecodeError::Shape(what)),
        }
    }

    /// A `safe-uint`: an unsigned integer of at most [`MAX_SAFE_UINT`]
    /// (spec §10.3). Larger values are [`DecodeError::Shape`].
    pub fn into_safe_uint(self, what: &'static str) -> Result<u64, DecodeError> {
        match self.into_uint(what)? {
            n if n <= MAX_SAFE_UINT => Ok(n),
            _ => Err(DecodeError::Shape(what)),
        }
    }

    /// The byte string, or `Shape(what)`.
    pub fn into_bytes(self, what: &'static str) -> Result<Vec<u8>, DecodeError> {
        match self {
            Value::Bytes(b) => Ok(b),
            _ => Err(DecodeError::Shape(what)),
        }
    }

    /// A byte string of exactly `N` bytes.
    pub fn into_array_n<const N: usize>(self, what: &'static str) -> Result<[u8; N], DecodeError> {
        let b = self.into_bytes(what)?;
        b.try_into().map_err(|_| DecodeError::Shape(what))
    }

    /// The text string, or `Shape(what)`.
    pub fn into_text(self, what: &'static str) -> Result<String, DecodeError> {
        match self {
            Value::Text(t) => Ok(t),
            _ => Err(DecodeError::Shape(what)),
        }
    }

    /// The array's elements, or `Shape(what)`.
    pub fn into_array(self, what: &'static str) -> Result<Vec<Value>, DecodeError> {
        match self {
            Value::Array(a) => Ok(a),
            _ => Err(DecodeError::Shape(what)),
        }
    }

    /// An array of exactly `n` elements.
    pub fn into_tuple(self, n: usize, what: &'static str) -> Result<Vec<Value>, DecodeError> {
        let a = self.into_array(what)?;
        if a.len() != n {
            return Err(DecodeError::Shape(what));
        }
        Ok(a)
    }

    /// Whether the value is `null`.
    pub fn is_null(&self) -> bool {
        matches!(self, Value::Null)
    }

    /// `null` becomes `None`; anything else goes through `f`.
    pub fn into_option<T>(self, f: impl FnOnce(Value) -> Result<T, DecodeError>) -> Result<Option<T>, DecodeError> {
        if self.is_null() { Ok(None) } else { f(self).map(Some) }
    }
}

/// Destructures a decoded array into its elements, front to back.
#[derive(Debug)]
pub struct Fields(alloc::vec::IntoIter<Value>);

impl Fields {
    /// Expects an array of exactly `n` elements.
    pub fn new(v: Value, n: usize, what: &'static str) -> Result<Self, DecodeError> {
        Ok(Fields(v.into_tuple(n, what)?.into_iter()))
    }

    /// Expects an array of `n` elements starting with context string `context`
    /// and version 1.
    pub fn versioned(v: Value, n: usize, context: &'static str, what: &'static str) -> Result<Self, DecodeError> {
        let mut f = Fields::new(v, n, what)?;
        if f.next()?.into_text(what)? != context {
            return Err(DecodeError::Shape(what));
        }
        if f.next()?.into_uint(what)? != crate::VERSION {
            return Err(DecodeError::Shape(what));
        }
        Ok(f)
    }

    /// The next element; `Shape` once the elements run out.
    #[allow(clippy::should_implement_trait)]
    pub fn next(&mut self) -> Result<Value, DecodeError> {
        self.0.next().ok_or(DecodeError::Shape("missing field"))
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;
    use alloc::vec;

    fn roundtrip(v: Value) {
        let e = encode(&v);
        assert_eq!(decode(&e).unwrap(), v);
    }

    #[test]
    fn roundtrips() {
        for n in [0u64, 23, 24, 255, 256, 65535, 65536, u32::MAX as u64, u32::MAX as u64 + 1, u64::MAX] {
            roundtrip(Value::Uint(n));
        }
        roundtrip(Value::bytes(&[]));
        roundtrip(Value::bytes(&[7; 300]));
        roundtrip(Value::text("héllo"));
        roundtrip(Value::Null);
        roundtrip(Value::Array(vec![Value::Uint(1), Value::Null, Value::Array(vec![])]));
    }

    #[test]
    fn known_encodings() {
        assert_eq!(encode(&Value::Uint(23)), [0x17]);
        assert_eq!(encode(&Value::Uint(24)), [0x18, 24]);
        assert_eq!(encode(&Value::Uint(1000)), [0x19, 0x03, 0xe8]);
        assert_eq!(encode(&Value::Null), [0xf6]);
        assert_eq!(encode(&Value::text("a")), [0x61, b'a']);
    }

    #[test]
    fn rejects_non_canonical_heads() {
        assert_eq!(decode(&[0x18, 5]), Err(DecodeError::NonCanonical));
        assert_eq!(decode(&[0x19, 0x00, 0xff]), Err(DecodeError::NonCanonical));
        assert_eq!(decode(&[0x1a, 0, 0, 0xff, 0xff]), Err(DecodeError::NonCanonical));
        assert_eq!(decode(&[0x1b, 0, 0, 0, 0, 0xff, 0xff, 0xff, 0xff]), Err(DecodeError::NonCanonical));
        assert_eq!(decode(&[0x58, 1, 0]), Err(DecodeError::NonCanonical));
    }

    #[test]
    fn rejects_outside_subset() {
        assert_eq!(decode(&[0x20]), Err(DecodeError::UnsupportedType)); // -1
        assert_eq!(decode(&[0xa0]), Err(DecodeError::UnsupportedType)); // {}
        assert_eq!(decode(&[0xc0, 0x00]), Err(DecodeError::UnsupportedType)); // tag
        assert_eq!(decode(&[0xf5]), Err(DecodeError::UnsupportedType)); // true
        assert_eq!(decode(&[0xf9, 0, 0]), Err(DecodeError::UnsupportedType)); // half float
        assert_eq!(decode(&[0x9f, 0xff]), Err(DecodeError::Indefinite)); // indefinite array
        assert_eq!(decode(&[0x5f, 0xff]), Err(DecodeError::Indefinite));
    }

    #[test]
    fn rejects_trailing_truncated_utf8_depth() {
        assert_eq!(decode(&[0x00, 0x00]), Err(DecodeError::TrailingBytes));
        assert_eq!(decode(&[0x42, 1]), Err(DecodeError::Truncated));
        assert_eq!(decode(&[0x62, 0xff, 0xfe]), Err(DecodeError::InvalidUtf8));
        assert_eq!(decode(&[0x9a, 0xff, 0xff, 0xff, 0xff]), Err(DecodeError::Truncated));
        let mut deep = vec![0x81u8; MAX_DEPTH + 2];
        deep.push(0x00);
        assert_eq!(decode(&deep), Err(DecodeError::TooDeep));
    }

    proptest::proptest! {
        #[test]
        fn decode_then_encode_is_identity(bytes in proptest::collection::vec(proptest::num::u8::ANY, 0..64)) {
            if let Ok(v) = decode(&bytes) {
                proptest::prop_assert_eq!(encode(&v), bytes);
            }
        }
    }
}

//! `cbor.json`: canonical CBOR encodings and rejected encodings (spec §5).
//!
//! Valid case: `{"name", "value", "encoding"}`. Values are tagged:
//! `{"uint": "<decimal string>"}`, `{"bytes": hex}`, `{"text": string}`,
//! `{"array": [values]}`, `{"null": null}`.
//!
//! Invalid case: `{"name", "encoding", "error"}` with `error` one of
//! `truncated`, `trailing_bytes`, `non_canonical`, `indefinite`,
//! `unsupported_type`, `invalid_utf8`, `too_deep`.

use siggy_proto::cbor::{self, DecodeError, MAX_DEPTH, Value};

use crate::VectorFile;
use crate::fixtures::pattern;
use crate::json::{J, h, obj};

/// The tagged JSON form of a CBOR value.
pub fn value_json(v: &Value) -> J {
    match v {
        Value::Uint(n) => obj([("uint", n.to_string().into())]),
        Value::Bytes(b) => obj([("bytes", h(b))]),
        Value::Text(t) => obj([("text", t.as_str().into())]),
        Value::Array(items) => obj([("array", J::Arr(items.iter().map(value_json).collect()))]),
        Value::Null => obj([("null", J::Null)]),
    }
}

/// Snake-case name of a decode error, as used across the vector files.
pub fn error_name(e: DecodeError) -> &'static str {
    match e {
        DecodeError::Truncated => "truncated",
        DecodeError::TrailingBytes => "trailing_bytes",
        DecodeError::NonCanonical => "non_canonical",
        DecodeError::Indefinite => "indefinite",
        DecodeError::UnsupportedType => "unsupported_type",
        DecodeError::InvalidUtf8 => "invalid_utf8",
        DecodeError::TooDeep => "too_deep",
        DecodeError::Shape(_) => "shape",
        other => panic!("no vector name for {other:?}"),
    }
}

fn valid(name: &str, v: Value) -> J {
    let enc = cbor::encode(&v);
    assert_eq!(cbor::decode(&enc).unwrap(), v, "{name}");
    obj([("name", name.into()), ("value", value_json(&v)), ("encoding", h(&enc))])
}

fn invalid(name: &str, enc: &[u8], expected: DecodeError) -> J {
    assert_eq!(cbor::decode(enc), Err(expected), "{name}");
    obj([("name", name.into()), ("encoding", h(enc)), ("error", error_name(expected).into())])
}

pub fn file() -> VectorFile {
    use DecodeError::*;
    let mut cases = Vec::new();
    for n in [0u64, 1, 23, 24, 255, 256, 65535, 65536, 4_294_967_295, 4_294_967_296, u64::MAX] {
        cases.push(valid(&format!("uint {n}"), Value::Uint(n)));
    }
    for n in [0usize, 1, 23, 24, 255, 256] {
        cases.push(valid(&format!("bytes len {n}"), Value::Bytes(pattern(0, n))));
    }
    for (name, s) in
        [("text empty", ""), ("text ascii", "siggy-req"), ("text utf8", "héllo ✓"), ("text len 24", "abcdefghijklmnopqrstuvwx")]
    {
        cases.push(valid(name, Value::text(s)));
    }
    cases.push(valid("null", Value::Null));
    cases.push(valid("array empty", Value::Array(vec![])));
    cases.push(valid("array mixed", Value::Array(vec![Value::Uint(1), Value::Null, Value::bytes(&[0xff]), Value::text("a")])));
    cases.push(valid("array nested", Value::Array(vec![Value::Array(vec![Value::Array(vec![])]), Value::Uint(1000)])));
    cases.push(valid("array len 24", Value::Array((0..24).map(Value::Uint).collect())));
    cases.push(valid("RoomRef pk", siggy_proto::RoomRef::new("pk", pattern(0x10, 32)).to_value()));

    cases.push(invalid("uint 5 in 1-byte argument", &[0x18, 0x05], NonCanonical));
    cases.push(invalid("uint 255 in 2-byte argument", &[0x19, 0x00, 0xff], NonCanonical));
    cases.push(invalid("uint 65535 in 4-byte argument", &[0x1a, 0x00, 0x00, 0xff, 0xff], NonCanonical));
    cases.push(invalid("uint 2^32-1 in 8-byte argument", &[0x1b, 0, 0, 0, 0, 0xff, 0xff, 0xff, 0xff], NonCanonical));
    cases.push(invalid("bytes length 1 in 1-byte argument", &[0x58, 0x01, 0x00], NonCanonical));
    cases.push(invalid("array length 0 in 1-byte argument", &[0x98, 0x00], NonCanonical));
    cases.push(invalid("negative integer", &[0x20], UnsupportedType));
    cases.push(invalid("map", &[0xa0], UnsupportedType));
    cases.push(invalid("tag", &[0xc0, 0x00], UnsupportedType));
    cases.push(invalid("true", &[0xf5], UnsupportedType));
    cases.push(invalid("undefined", &[0xf7], UnsupportedType));
    cases.push(invalid("half float", &[0xf9, 0x00, 0x00], UnsupportedType));
    cases.push(invalid("double float", &[0xfb, 0, 0, 0, 0, 0, 0, 0, 0], UnsupportedType));
    cases.push(invalid("indefinite array", &[0x9f, 0xff], Indefinite));
    cases.push(invalid("indefinite bytes", &[0x5f, 0xff], Indefinite));
    cases.push(invalid("indefinite text", &[0x7f, 0xff], Indefinite));
    cases.push(invalid("reserved additional info 28", &[0x1c], Indefinite));
    cases.push(invalid("trailing byte", &[0x00, 0x00], TrailingBytes));
    cases.push(invalid("two values", &[0x80, 0xf6], TrailingBytes));
    cases.push(invalid("empty input", &[], Truncated));
    cases.push(invalid("bytes shorter than length", &[0x42, 0x01], Truncated));
    cases.push(invalid("array shorter than length", &[0x82, 0x01], Truncated));
    cases.push(invalid("missing argument byte", &[0x18], Truncated));
    cases.push(invalid("invalid utf8", &[0x62, 0xff, 0xfe], InvalidUtf8));
    cases.push(invalid("utf8 overlong encoding", &[0x62, 0xc0, 0xaf], InvalidUtf8));
    cases.push(invalid("utf8 surrogate", &[0x63, 0xed, 0xa0, 0x80], InvalidUtf8));
    let mut deep = vec![0x81u8; MAX_DEPTH + 1];
    deep.push(0x00);
    cases.push(invalid(&format!("arrays nested {} deep", MAX_DEPTH + 1), &deep, TooDeep));
    let mut ok_depth = vec![0x81u8; MAX_DEPTH];
    ok_depth.push(0x00);
    assert!(cbor::decode(&ok_depth).is_ok());
    let v = cbor::decode(&ok_depth).unwrap();
    cases.push(valid(&format!("arrays nested {MAX_DEPTH} deep"), v));
    VectorFile { name: "cbor.json", cases }
}

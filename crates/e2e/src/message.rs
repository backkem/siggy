//! The plaintext codec (spec §11.3) with padding and size buckets
//! (spec §11.4).

use siggy_proto::cbor::{self, DecodeError, Fields, Value};
use siggy_proto::{MAX_SAFE_UINT, UnixTime};

/// Minimum length of an encoded `SignalMessage` (spec §11.4).
pub const MIN_PLAINTEXT: usize = 128;
/// Fewest fragments in a set (spec §11.3, §11.5).
pub const MIN_FRAGMENTS: u64 = 2;
/// Most fragments in a set (spec §11.3, §11.5).
pub const MAX_FRAGMENTS: u64 = 16;
/// Largest encoded `SignalMessage` in one envelope: the maximum ciphertext
/// less the 16-byte tag (spec §11.5).
pub const MAX_PLAINTEXT: usize = siggy_proto::MAX_CIPHERTEXT - 16;
/// The default size buckets of an encoded `SignalMessage` (spec §11.4).
pub const DEFAULT_BUCKETS: [usize; 5] = [256, 1_024, 4_096, 16_384, 49_136];

const T_HELLO: u64 = 0;
const T_OFFER: u64 = 1;
const T_ANSWER: u64 = 2;
const T_CANDIDATES: u64 = 3;
const T_APPLICATION: u64 = 4;
const T_HANDOVER: u64 = 5;
const T_CLOSE: u64 = 6;
const T_FRAGMENT: u64 = 7;
const T_SAS: u64 = 8;

/// A trickle ICE candidate (spec §11.3).
#[derive(Clone, PartialEq, Eq, Debug, Default)]
pub struct Candidate {
    /// The candidate line; `""` marks end-of-candidates.
    pub candidate: String,
    /// `sdp_mid`: the media stream identification tag, if known.
    pub sdp_mid: Option<String>,
    /// `sdp_mline_index`: the index of the media description, if known.
    pub sdp_mline_index: Option<u64>,
    /// `username_fragment`: the ICE username fragment, if known.
    pub username_fragment: Option<String>,
}

impl Candidate {
    /// `Candidate = [candidate, sdp_mid / null, sdp_mline_index / null,
    /// username_fragment / null]` (spec §11.3).
    pub fn to_value(&self) -> Value {
        Value::Array(vec![
            Value::text(&self.candidate),
            self.sdp_mid.as_deref().map_or(Value::Null, Value::text),
            self.sdp_mline_index.map_or(Value::Null, Value::Uint),
            self.username_fragment.as_deref().map_or(Value::Null, Value::text),
        ])
    }

    /// Strict inverse of [`Candidate::to_value`].
    pub fn from_value(v: Value) -> Result<Self, DecodeError> {
        let mut f = Fields::new(v, 4, "Candidate")?;
        Ok(Candidate {
            candidate: f.next()?.into_text("Candidate.candidate")?,
            sdp_mid: f.next()?.into_option(|v| v.into_text("Candidate.sdp_mid"))?,
            sdp_mline_index: f.next()?.into_option(|v| v.into_safe_uint("Candidate.sdp_mline_index"))?,
            username_fragment: f.next()?.into_option(|v| v.into_text("Candidate.username_fragment"))?,
        })
    }
}

/// How a sender pads encoded `SignalMessage`s (spec §11.4).
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Padding {
    /// Only the 128-byte minimum.
    Minimum,
    /// The smallest of these sizes that fits, in ascending order, and at least
    /// the 128-byte minimum. A message larger than every size gets only the
    /// minimum.
    Buckets(&'static [usize]),
}

impl Default for Padding {
    /// The default size buckets (spec §11.4): 256, 1 024, 4 096, 16 384 and
    /// 49 136 bytes.
    fn default() -> Self {
        Padding::Buckets(&DEFAULT_BUCKETS)
    }
}

/// `SignalMessage`: the plaintext of an envelope (spec §11.3).
///
/// Padding is not part of the value: encoding adds zero padding (spec §11.4)
/// and decoding ignores the padding's content.
#[derive(Clone, PartialEq, Eq, Debug)]
pub enum SignalMessage {
    /// `[0, sent_at, padding]`: greeting (spec §13.1). `sent_at` is the
    /// sender's clock when it sealed the `hello` (spec §10.1).
    Hello {
        /// Seconds since the Unix epoch.
        sent_at: UnixTime,
    },
    /// `[1, sdp, padding]`.
    Offer(String),
    /// `[2, sdp, padding]`.
    Answer(String),
    /// `[3, [* Candidate], padding]`.
    Candidates(Vec<Candidate>),
    /// `[4, data, padding]`: application-defined bytes.
    Application(Vec<u8>),
    /// `[5, null, padding]`: signaling handover (spec §14).
    Handover,
    /// `[6, [code, reason], padding]`; code 0 = normal.
    Close {
        /// `code`: 0 for a normal close.
        code: u64,
        /// `reason`: text explaining the close.
        reason: String,
    },
    /// `[7, [fragment_id, index, count, data], padding]` (spec §11.5).
    Fragment {
        /// `fragment_id`: the sequence number of the envelope carrying index 0.
        id: u64,
        /// `index`: this chunk's position, below `count`.
        index: u64,
        /// `count`: how many chunks the set has, 2 to 16.
        count: u64,
        /// `data`: this chunk of the encoded message.
        data: Vec<u8>,
    },
    /// `[8, [step, value], padding]`: one step of the short authentication
    /// string (spec §10.6). `step` is 0, 1 or 2.
    Sas {
        /// `step`: 0 (the commitment), 1 (the responder's value) or 2 (the reveal).
        step: u8,
        /// `value`: the commitment, `r_r` or `r_i`.
        value: [u8; 32],
    },
}

/// Length of a CBOR byte-string head for a payload of `len` bytes.
fn bstr_head_len(len: usize) -> usize {
    match len {
        0..=23 => 1,
        24..=0xff => 2,
        0x100..=0xffff => 3,
        0x1_0000..=0xffff_ffff => 5,
        _ => 9,
    }
}

impl SignalMessage {
    /// The message type number (spec §11.3).
    pub fn type_code(&self) -> u64 {
        match self {
            SignalMessage::Hello { .. } => T_HELLO,
            SignalMessage::Offer(_) => T_OFFER,
            SignalMessage::Answer(_) => T_ANSWER,
            SignalMessage::Candidates(_) => T_CANDIDATES,
            SignalMessage::Application(_) => T_APPLICATION,
            SignalMessage::Handover => T_HANDOVER,
            SignalMessage::Close { .. } => T_CLOSE,
            SignalMessage::Fragment { .. } => T_FRAGMENT,
            SignalMessage::Sas { .. } => T_SAS,
        }
    }

    /// Whether this is a `hello`, the only type sealed under hello keys
    /// (spec §10.5).
    pub fn is_hello(&self) -> bool {
        matches!(self, SignalMessage::Hello { .. })
    }

    /// Whether every unsigned integer of the message is a `safe-uint`, at
    /// most 2⁵³ − 1 (spec §10.3, §11.3): only such messages decode.
    pub fn in_range(&self) -> bool {
        let ok = |n: u64| n <= MAX_SAFE_UINT;
        match self {
            SignalMessage::Hello { sent_at } => ok(*sent_at),
            SignalMessage::Close { code, .. } => ok(*code),
            SignalMessage::Fragment { id, index, count, .. } => ok(*id) && ok(*index) && ok(*count),
            SignalMessage::Candidates(list) => list.iter().all(|c| c.sdp_mline_index.is_none_or(ok)),
            _ => true,
        }
    }

    fn body(&self) -> Value {
        match self {
            SignalMessage::Hello { sent_at } => Value::Uint(*sent_at),
            SignalMessage::Handover => Value::Null,
            SignalMessage::Offer(sdp) | SignalMessage::Answer(sdp) => Value::text(sdp),
            SignalMessage::Candidates(c) => Value::Array(c.iter().map(Candidate::to_value).collect()),
            SignalMessage::Application(d) => Value::bytes(d),
            SignalMessage::Close { code, reason } => Value::Array(vec![Value::Uint(*code), Value::text(reason)]),
            SignalMessage::Fragment { id, index, count, data } => {
                Value::Array(vec![Value::Uint(*id), Value::Uint(*index), Value::Uint(*count), Value::bytes(data)])
            }
            SignalMessage::Sas { step, value } => Value::Array(vec![Value::Uint(u64::from(*step)), Value::bytes(value)]),
        }
    }

    /// Canonical encoding with exactly `padding_len` zero bytes of padding.
    pub fn encode_with_padding(&self, padding_len: usize) -> Vec<u8> {
        let mut out = self.encode_with_padding_prefix();
        write_bstr_head(&mut out, padding_len);
        out.resize(out.len() + padding_len, 0);
        out
    }

    /// Encoding of `[type, body` — everything before the padding byte string.
    fn encode_with_padding_prefix(&self) -> Vec<u8> {
        let mut out = cbor::encode(&Value::Array(vec![Value::Uint(self.type_code()), self.body(), Value::Bytes(Vec::new())]));
        // Drop the empty padding (0x40); the caller appends the real one.
        out.pop();
        out
    }

    /// Canonical encoding padded with zero bytes to the 128-byte minimum
    /// (spec §11.4), using the smallest padding that reaches it.
    pub fn encode(&self) -> Vec<u8> {
        self.encode_padded(MIN_PLAINTEXT)
    }

    /// Canonical encoding padded with zero bytes to at least
    /// `max(min_len, 128)` bytes, using the smallest padding that reaches it.
    /// Senders may pad beyond the minimum to hide lengths (spec §11.4).
    pub fn encode_padded(&self, min_len: usize) -> Vec<u8> {
        self.encode_with_padding(self.padding_for(min_len))
    }

    /// The zero-padding length [`SignalMessage::encode_padded`] uses for
    /// `min_len`: the smallest reaching `max(min_len, 128)` bytes (spec §11.4).
    pub fn padding_for(&self, min_len: usize) -> usize {
        padding_len(self.encode_with_padding_prefix().len(), min_len.max(MIN_PLAINTEXT))
    }

    /// Canonical encoding padded as `padding` says (spec §11.4).
    pub fn encode_with(&self, padding: Padding) -> Vec<u8> {
        self.encode_with_padding(self.padding_length(padding))
    }

    /// Like [`SignalMessage::encode_with`] for an envelope that carries at
    /// most `max_len` bytes of plaintext (spec §11.5): a bucket above
    /// `max_len` pads to `max_len` instead.
    pub fn encode_within(&self, padding: Padding, max_len: usize) -> Vec<u8> {
        self.encode_with_padding(self.padding_length_within(padding, max_len))
    }

    /// The zero-padding length [`SignalMessage::encode_with`] uses.
    ///
    /// With size buckets: the smallest bucket that the unpadded encoding fits
    /// and that is at least 128 bytes, filled exactly, or to one byte less
    /// when the padding's length prefix makes the exact size unreachable
    /// (spec §11.4). Without a fitting bucket, the 128-byte minimum.
    pub fn padding_length(&self, padding: Padding) -> usize {
        self.padding_length_within(padding, MAX_PLAINTEXT)
    }

    /// The zero-padding length [`SignalMessage::encode_within`] uses: that
    /// of [`SignalMessage::padding_length`], with every bucket capped at
    /// `max_len` bytes.
    pub fn padding_length_within(&self, padding: Padding, max_len: usize) -> usize {
        let prefix = self.encode_with_padding_prefix().len();
        let minimum = padding_len(prefix, MIN_PLAINTEXT);
        match padding {
            Padding::Minimum => minimum,
            Padding::Buckets(sizes) => bucket_padding_within(prefix, sizes, max_len).unwrap_or(minimum),
        }
    }

    /// Strictly decodes a `SignalMessage` (spec §5, §11.3). Unknown types,
    /// wrong shapes, integers above 2⁵³ − 1 (spec §10.3) and fragment counts
    /// outside 2..=16 are rejected. The padding's content is ignored
    /// (spec §11.4).
    pub fn decode(bytes: &[u8]) -> Result<Self, DecodeError> {
        let mut f = Fields::new(cbor::decode(bytes)?, 3, "SignalMessage")?;
        let t = f.next()?.into_uint("SignalMessage.type")?;
        let body = f.next()?;
        f.next()?.into_bytes("SignalMessage.padding")?;
        let null = |v: Value| if v.is_null() { Ok(()) } else { Err(DecodeError::Shape("SignalMessage.body")) };
        Ok(match t {
            T_HELLO => SignalMessage::Hello { sent_at: body.into_safe_uint("hello.sent_at")? },
            T_OFFER => SignalMessage::Offer(body.into_text("offer.sdp")?),
            T_ANSWER => SignalMessage::Answer(body.into_text("answer.sdp")?),
            T_CANDIDATES => {
                SignalMessage::Candidates(body.into_array("candidates")?.into_iter().map(Candidate::from_value).collect::<Result<_, _>>()?)
            }
            T_APPLICATION => SignalMessage::Application(body.into_bytes("application.data")?),
            T_HANDOVER => {
                null(body)?;
                SignalMessage::Handover
            }
            T_CLOSE => {
                let mut c = Fields::new(body, 2, "close")?;
                SignalMessage::Close { code: c.next()?.into_safe_uint("close.code")?, reason: c.next()?.into_text("close.reason")? }
            }
            T_FRAGMENT => {
                let mut c = Fields::new(body, 4, "fragment")?;
                let id = c.next()?.into_safe_uint("fragment.fragment_id")?;
                let index = c.next()?.into_safe_uint("fragment.index")?;
                let count = c.next()?.into_uint("fragment.count")?;
                if !(MIN_FRAGMENTS..=MAX_FRAGMENTS).contains(&count) {
                    return Err(DecodeError::Shape("fragment.count"));
                }
                SignalMessage::Fragment { id, index, count, data: c.next()?.into_bytes("fragment.data")? }
            }
            T_SAS => {
                let mut c = Fields::new(body, 2, "sas")?;
                let step = c.next()?.into_uint("sas.step")?;
                if step > 2 {
                    return Err(DecodeError::Shape("sas.step"));
                }
                SignalMessage::Sas { step: step as u8, value: c.next()?.into_array_n("sas.value")? }
            }
            _ => return Err(DecodeError::Shape("SignalMessage.type")),
        })
    }
}

fn write_bstr_head(out: &mut Vec<u8>, len: usize) {
    const M: u8 = 2 << 5;
    let n = len as u64;
    match bstr_head_len(len) {
        1 => out.push(M | n as u8),
        2 => out.extend_from_slice(&[M | 24, n as u8]),
        3 => {
            out.push(M | 25);
            out.extend_from_slice(&(n as u16).to_be_bytes());
        }
        5 => {
            out.push(M | 26);
            out.extend_from_slice(&(n as u32).to_be_bytes());
        }
        _ => {
            out.push(M | 27);
            out.extend_from_slice(&n.to_be_bytes());
        }
    }
}

/// The smallest padding length `p` such that an encoding whose bytes before
/// the padding byte string total `prefix_len` reaches `min_len` bytes:
/// `prefix_len + head(p) + p ≥ min_len` (spec §11.4). The head grows at 24
/// and 256 bytes, so some totals (for example exactly `min_len` when that
/// would need a 24-byte padding with a 1-byte head) are unreachable and the
/// result overshoots by one byte.
pub(crate) fn padding_len(prefix_len: usize, min_len: usize) -> usize {
    let need = min_len.saturating_sub(prefix_len);
    // head(p) ≤ 9, so the answer lies in [need − 9, need].
    let mut p = need.saturating_sub(9);
    while bstr_head_len(p) + p < need {
        p += 1;
    }
    p
}

/// The largest padding length `p` with `prefix_len + head(p) + p ≤ target`,
/// or `None` when even no padding exceeds `target`.
fn padding_at_most(prefix_len: usize, target: usize) -> Option<usize> {
    let room = target.checked_sub(prefix_len)?;
    // head(p) ≥ 1, so p ≤ room − 1; step down past an unreachable total.
    let mut p = room.checked_sub(1)?;
    while bstr_head_len(p) + p > room {
        p -= 1;
    }
    Some(p)
}

/// The bucket padding for an encoding whose bytes before the padding byte
/// string total `prefix_len` (spec §11.4): the smallest size in `buckets`
/// that the unpadded encoding fits and that is at least 128 bytes, reached
/// exactly or, where the length prefix makes that impossible, to one byte
/// less. `None` when no bucket fits.
#[cfg(test)]
pub(crate) fn bucket_padding(prefix_len: usize, buckets: &[usize]) -> Option<usize> {
    bucket_padding_within(prefix_len, buckets, MAX_PLAINTEXT)
}

/// [`bucket_padding`] with every bucket capped at `max_len` bytes.
fn bucket_padding_within(prefix_len: usize, buckets: &[usize], max_len: usize) -> Option<usize> {
    buckets
        .iter()
        .filter(|&&b| b >= MIN_PLAINTEXT)
        .filter_map(|&b| padding_at_most(prefix_len, b.min(max_len)))
        .find(|&p| prefix_len + bstr_head_len(p) + p >= MIN_PLAINTEXT)
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;

    const HELLO: SignalMessage = SignalMessage::Hello { sent_at: 0 };

    fn all_types() -> Vec<SignalMessage> {
        vec![
            SignalMessage::Hello { sent_at: 1_700_000_000 },
            SignalMessage::Offer("v=0\r\n".into()),
            SignalMessage::Answer("v=0\r\na=x\r\n".into()),
            SignalMessage::Candidates(vec![
                Candidate {
                    candidate: "candidate:1 1 udp 1 1.2.3.4 5 typ host".into(),
                    sdp_mid: Some("0".into()),
                    sdp_mline_index: Some(0),
                    username_fragment: Some("abcd".into()),
                },
                Candidate::default(),
            ]),
            SignalMessage::Application(vec![1, 2, 3]),
            SignalMessage::Handover,
            SignalMessage::Close { code: 0, reason: "bye".into() },
            SignalMessage::Fragment { id: 5, index: 1, count: 2, data: vec![9; 40] },
            SignalMessage::Sas { step: 1, value: [7; 32] },
        ]
    }

    #[test]
    fn roundtrip_all_types_padded() {
        for m in all_types() {
            for padding in [Padding::Minimum, Padding::default()] {
                let e = m.encode_with(padding);
                assert!(e.len() >= MIN_PLAINTEXT, "{m:?}");
                if padding == Padding::Minimum {
                    assert!(e.len() <= MIN_PLAINTEXT + 1, "{m:?}: {}", e.len());
                } else {
                    assert!(e.len() == 256 || e.len() == 255, "{m:?}: {}", e.len());
                }
                assert_eq!(SignalMessage::decode(&e).unwrap(), m);
                // Canonical: re-encoding the decoded value with the same padding is identical.
                let v = cbor::decode(&e).unwrap();
                assert_eq!(cbor::encode(&v), e);
            }
        }
        assert_eq!(SignalMessage::Sas { step: 0, value: [0; 32] }.type_code(), 8);
        assert!(SignalMessage::Hello { sent_at: 3 }.is_hello());
        assert!(!SignalMessage::Handover.is_hello());
    }

    #[test]
    fn hello_encoding_is_exact() {
        // [0, sent_at, h'00' * n]: 0x83 0x00, sent_at as a 4-byte integer, a
        // 2-byte head and 119 zeros = 128.
        let e = SignalMessage::Hello { sent_at: 1_700_000_000 }.encode();
        assert_eq!(&e[..9], &[0x83, 0x00, 0x1a, 0x65, 0x53, 0xf1, 0x00, 0x58, 119]);
        assert_eq!(e.len(), 128);
        assert!(e[9..].iter().all(|&b| b == 0));
        // sent_at 0 is one byte.
        assert_eq!(&HELLO.encode()[..5], &[0x83, 0x00, 0x00, 0x58, 123]);
    }

    /// Finds an application message whose minimal padding is `padding` bytes
    /// and whose padded encoding is `total` bytes long.
    fn app_with(padding: usize, total: usize) -> (SignalMessage, Vec<u8>) {
        (0..400)
            .map(|n| SignalMessage::Application(vec![0xaa; n]))
            .find_map(|m| {
                let e = m.encode();
                let prefix = m.encode_with_padding(0).len() - 1;
                (padding_len(prefix, MIN_PLAINTEXT) == padding && e.len() == total).then_some((m, e))
            })
            .unwrap()
    }

    #[test]
    fn padding_boundaries_at_minimum() {
        // 22 and 23 bytes of padding: 1-byte head, total exactly 128.
        for p in [22, 23] {
            let (m, e) = app_with(p, 128);
            assert_eq!(e[e.len() - p - 1], 0x40 | p as u8);
            assert_eq!(SignalMessage::decode(&e).unwrap(), m);
        }
        // 24 bytes: 2-byte head. Reached when 23 bytes plus a 1-byte head fall one
        // short (total 129, the one unreachable total), or exactly (total 128).
        for total in [129, 128] {
            let (m, e) = app_with(24, total);
            assert_eq!(&e[e.len() - 26..e.len() - 24], &[0x58, 24]);
            assert_eq!(SignalMessage::decode(&e).unwrap(), m);
        }
        // 25 bytes: 2-byte head, exactly 128.
        let (_, e) = app_with(25, 128);
        assert_eq!(&e[e.len() - 27..e.len() - 25], &[0x58, 25]);
        // No padding once the message already reaches the minimum.
        let (_, e) = app_with(0, 128);
        assert_eq!(*e.last().unwrap(), 0x40);
        // Every total is 128, except the single overshoot to 129.
        for n in 0..300 {
            let e = SignalMessage::Application(vec![1; n]).encode();
            let natural = SignalMessage::Application(vec![1; n]).encode_with_padding(0).len();
            if natural >= 128 {
                assert_eq!(e.len(), natural);
            } else {
                assert!(e.len() == 128 || e.len() == 129, "n={n} len={}", e.len());
            }
        }
    }

    #[test]
    fn padding_boundaries_255_256() {
        // Extra padding for length hiding: the head grows from 2 to 3 bytes at 256.
        let m = HELLO;
        let prefix = 3; // 0x83 0x00 0x00
        // 255 bytes of padding: total 3 + 2 + 255 = 260.
        let e = m.encode_padded(260);
        assert_eq!(e.len(), 260);
        assert_eq!(&e[3..5], &[0x58, 0xff]);
        // Target 261 cannot use 256 + 2-byte head; it needs 256 with a 3-byte head → 262.
        let e = m.encode_padded(261);
        assert_eq!(e.len(), 262);
        assert_eq!(&e[3..6], &[0x59, 0x01, 0x00]);
        assert_eq!(padding_len(prefix, 261), 256);
        assert_eq!(padding_len(prefix, 262), 256);
        assert_eq!(padding_len(prefix, 263), 257);
        assert_eq!(SignalMessage::decode(&e).unwrap(), m);
        assert_eq!(m.encode_with_padding(256), e);
    }

    #[test]
    fn padding_len_is_minimal() {
        for prefix in 0..200 {
            for min in [128usize, 129, 200, 260, 261, 70000] {
                let p = padding_len(prefix, min);
                let total = |p: usize| prefix + bstr_head_len(p) + p;
                assert!(total(p) >= min || (prefix >= min && p == 0));
                if p > 0 {
                    assert!(total(p - 1) < min, "prefix {prefix} min {min} p {p}");
                }
            }
        }
    }

    #[test]
    fn buckets_fill_the_smallest_fitting_size() {
        let total = |m: &SignalMessage| m.encode_with(Padding::default()).len();
        assert_eq!(total(&HELLO), 256);
        assert_eq!(total(&SignalMessage::Offer("x".repeat(250))), 256);
        assert_eq!(total(&SignalMessage::Offer("x".repeat(251))), 256);
        // 252 bytes of SDP: 0x83 0x01 0x78 0xfc + 252 = 256 bytes before the
        // padding's head, so the next bucket.
        assert_eq!(total(&SignalMessage::Offer("x".repeat(252))), 1_024);
        assert_eq!(total(&SignalMessage::Offer("x".repeat(2_000))), 4_096);
        assert_eq!(total(&SignalMessage::Offer("x".repeat(10_000))), 16_384);
        assert_eq!(total(&SignalMessage::Offer("x".repeat(40_000))), 49_136);
        // The largest message that fits one envelope.
        let fits = SignalMessage::Application(vec![7; MAX_PLAINTEXT - 6]);
        assert_eq!(fits.encode_with(Padding::default()).len(), MAX_PLAINTEXT);
        // Larger than every bucket: only the minimum (no padding here).
        let big = SignalMessage::Application(vec![7; MAX_PLAINTEXT]);
        assert_eq!(big.encode_with(Padding::default()), big.encode());
        for m in all_types() {
            assert_eq!(SignalMessage::decode(&m.encode_with(Padding::default())).unwrap(), m);
        }
    }

    #[test]
    fn buckets_pad_one_byte_less_when_the_exact_size_is_unreachable() {
        // A prefix of 231 bytes reaches 255 with 23 bytes of padding and a
        // 1-byte head, and 257 with 24 bytes and a 2-byte head: 256 is out of
        // reach, so the sender pads to 255 (spec §11.4).
        assert_eq!(bucket_padding(231, &DEFAULT_BUCKETS), Some(23));
        assert_eq!(bucket_padding(230, &DEFAULT_BUCKETS), Some(24));
        assert_eq!(bucket_padding(232, &DEFAULT_BUCKETS), Some(23));
        assert_eq!(bucket_padding(233, &DEFAULT_BUCKETS), Some(22));
        // At 1 024 with a 766-byte prefix: 766 + 3 + 256 = 1 025 overshoots
        // (a 256-byte padding has a 3-byte head), and 766 + 2 + 255 = 1 023
        // is the largest total below, so the sender pads to 1 023.
        let p = bucket_padding(766, &DEFAULT_BUCKETS).unwrap();
        assert_eq!(766 + bstr_head_len(p) + p, 1_023);
        assert_eq!(p, 255);
        assert_eq!(bucket_padding(765, &DEFAULT_BUCKETS), Some(256));
        let (m, e) = (0..400)
            .map(|n| SignalMessage::Application(vec![0xaa; n]))
            .map(|m| {
                let e = m.encode_with(Padding::default());
                (m, e)
            })
            .find(|(m, _)| m.encode_with_padding(0).len() - 1 == 231)
            .unwrap();
        assert_eq!(e.len(), 255);
        assert_eq!(SignalMessage::decode(&e).unwrap(), m);
        // Every total lands on a bucket or one byte below it.
        for n in 0..5_000 {
            let m = SignalMessage::Application(vec![3; n]);
            let len = m.encode_with(Padding::default()).len();
            assert!(DEFAULT_BUCKETS.iter().any(|&b| len == b || len + 1 == b), "n={n} len={len}");
            let natural = m.encode_with_padding(0).len();
            let bucket = DEFAULT_BUCKETS.iter().copied().find(|&b| b >= natural).unwrap();
            assert!(len == bucket || len + 1 == bucket, "n={n}: smallest fitting bucket");
        }
    }

    #[test]
    fn custom_buckets() {
        static SMALL: [usize; 2] = [128, 300];
        assert_eq!(HELLO.encode_with(Padding::Buckets(&SMALL)).len(), 128);
        assert_eq!(SignalMessage::Offer("x".repeat(200)).encode_with(Padding::Buckets(&SMALL)).len(), 300);
        // Above every bucket: the minimum only.
        let m = SignalMessage::Offer("x".repeat(400));
        assert_eq!(m.encode_with(Padding::Buckets(&SMALL)), m.encode());
        // Buckets below the 128-byte minimum are ignored.
        static TINY: [usize; 1] = [64];
        assert_eq!(HELLO.encode_with(Padding::Buckets(&TINY)), HELLO.encode());
        // A 128-byte bucket out of reach (a 103-byte prefix reaches 127 or
        // 129) falls back to the minimum, 129.
        let m = (0..200).map(|n| SignalMessage::Application(vec![0; n])).find(|m| m.encode_with_padding(0).len() - 1 == 103).unwrap();
        static EXACT: [usize; 1] = [128];
        assert_eq!(m.encode_with(Padding::Buckets(&EXACT)).len(), 129);
        assert_ne!(Padding::Minimum, Padding::default());
    }

    #[test]
    fn padding_content_is_ignored() {
        let mut e = SignalMessage::Offer("x".into()).encode();
        let n = e.len();
        e[n - 1] = 0xff;
        assert_eq!(SignalMessage::decode(&e).unwrap(), SignalMessage::Offer("x".into()));
    }

    fn raw(t: Value, body: Value, pad: Value) -> Vec<u8> {
        cbor::encode(&Value::Array(vec![t, body, pad]))
    }

    #[test]
    fn rejects_invalid_messages() {
        let pad = || Value::bytes(&[0; 4]);
        let bad = [
            raw(Value::Uint(9), Value::Null, pad()),                                              // unknown type
            raw(Value::Uint(0), Value::Null, pad()),                                              // hello without sent_at
            raw(Value::Uint(0), Value::text("1"), pad()),                                         // hello sent_at as text
            raw(Value::Uint(5), Value::text(""), pad()),                                          // handover with body
            raw(Value::Uint(1), Value::bytes(b"sdp"), pad()),                                     // offer sdp as bytes
            raw(Value::Uint(2), Value::Null, pad()),                                              // answer without sdp
            raw(Value::Uint(3), Value::Array(vec![Value::Array(vec![Value::text("c")])]), pad()), // short candidate
            raw(Value::Uint(4), Value::text("x"), pad()),                                         // application text
            raw(Value::Uint(6), Value::Array(vec![Value::Uint(0)]), pad()),                       // close without reason
            raw(Value::Uint(0), Value::Uint(0), Value::text("pad")),                              // padding as text
            raw(Value::Uint(0), Value::Uint(0), Value::Null),                                     // padding null
            raw(Value::text("0"), Value::Uint(0), pad()),                                         // type as text
            raw(Value::Uint(8), Value::Array(vec![Value::Uint(3), Value::bytes(&[0; 32])]), pad()), // sas step 3
            raw(Value::Uint(8), Value::Array(vec![Value::Uint(0), Value::bytes(&[0; 31])]), pad()), // sas value 31 bytes
            raw(Value::Uint(8), Value::Array(vec![Value::Uint(0)]), pad()),                       // sas without value
            raw(Value::Uint(8), Value::Null, pad()),                                              // sas without body
            cbor::encode(&Value::Array(vec![Value::Uint(0), Value::Uint(0)])),                    // missing padding
            cbor::encode(&Value::Array(vec![Value::Uint(0), Value::Uint(0), pad(), pad()])),      // extra field
        ];
        for b in bad {
            assert!(SignalMessage::decode(&b).is_err(), "{}", hex::encode(&b));
        }
        let frag = |count: u64| {
            raw(Value::Uint(7), Value::Array(vec![Value::Uint(0), Value::Uint(0), Value::Uint(count), Value::bytes(b"d")]), pad())
        };
        assert!(SignalMessage::decode(&frag(1)).is_err());
        assert!(SignalMessage::decode(&frag(17)).is_err());
        assert!(SignalMessage::decode(&frag(2)).is_ok());
        assert!(SignalMessage::decode(&frag(16)).is_ok());
        for step in 0..3u8 {
            let b = raw(Value::Uint(8), Value::Array(vec![Value::Uint(u64::from(step)), Value::bytes(&[5; 32])]), pad());
            assert_eq!(SignalMessage::decode(&b).unwrap(), SignalMessage::Sas { step, value: [5; 32] });
        }
        // Trailing bytes and non-canonical heads.
        let mut e = HELLO.encode();
        e.push(0);
        assert_eq!(SignalMessage::decode(&e), Err(DecodeError::TrailingBytes));
        let non_canonical = [0x83, 0x18, 0x00, 0x00, 0x40];
        assert_eq!(SignalMessage::decode(&non_canonical), Err(DecodeError::NonCanonical));
        let non_canonical_sent_at = [0x83, 0x00, 0x18, 0x05, 0x40];
        assert_eq!(SignalMessage::decode(&non_canonical_sent_at), Err(DecodeError::NonCanonical));
    }

    /// Spec §10.3, §11.3: every unsigned integer of a `SignalMessage` is at
    /// most 2⁵³ − 1; larger ones are rejected, as the TS SDK rejects them.
    #[test]
    fn integers_above_2_pow_53_minus_1_are_rejected() {
        let max = MAX_SAFE_UINT;
        let pad = || Value::bytes(&[0; 4]);
        fn frag(id: u64, index: u64) -> Value {
            Value::Array(vec![Value::Uint(id), Value::Uint(index), Value::Uint(2), Value::bytes(b"d")])
        }
        fn candidate(i: u64) -> Value {
            Value::Array(vec![Value::Array(vec![Value::text("c"), Value::Null, Value::Uint(i), Value::Null])])
        }
        fn close(code: u64) -> Value {
            Value::Array(vec![Value::Uint(code), Value::text("")])
        }
        fn frag_id(id: u64) -> Value {
            frag(id, 0)
        }
        type Body = fn(u64) -> Value;
        let bodies: [(u64, Body); 4] = [(T_HELLO, Value::Uint), (T_CLOSE, close), (T_FRAGMENT, frag_id), (T_CANDIDATES, candidate)];
        for (t, body) in bodies {
            let at = |n: u64| raw(Value::Uint(t), body(n), pad());
            let ok = SignalMessage::decode(&at(max)).unwrap();
            assert!(ok.in_range());
            for n in [max + 1, u64::MAX] {
                assert!(matches!(SignalMessage::decode(&at(n)), Err(DecodeError::Shape(_))), "type {t}: {n}");
            }
        }
        // A fragment index above the range fails the range check, not the index check.
        let b = raw(Value::Uint(T_FRAGMENT), frag(0, max + 1), pad());
        assert!(matches!(SignalMessage::decode(&b), Err(DecodeError::Shape("fragment.index"))));
        for m in [
            SignalMessage::Hello { sent_at: max + 1 },
            SignalMessage::Close { code: u64::MAX, reason: String::new() },
            SignalMessage::Fragment { id: max + 1, index: 0, count: 2, data: vec![] },
            SignalMessage::Candidates(vec![Candidate { sdp_mline_index: Some(max + 1), ..Candidate::default() }]),
        ] {
            assert!(!m.in_range(), "{m:?}");
        }
        assert!(all_types().iter().all(SignalMessage::in_range));
    }

    #[test]
    fn buckets_are_capped_at_a_lower_limit() {
        let m = SignalMessage::Offer("x".repeat(10_000));
        assert_eq!(m.encode_with(Padding::default()).len(), 16_384);
        // A deployment limit of 12 000 bytes of ciphertext: the 16 384 bucket
        // is capped at 11 984 bytes of plaintext.
        assert_eq!(m.encode_within(Padding::default(), 11_984).len(), 11_984);
        // Smaller buckets are unaffected; a message over the limit gets the minimum only.
        assert_eq!(HELLO.encode_within(Padding::default(), 11_984).len(), 256);
        let big = SignalMessage::Offer("x".repeat(12_000));
        assert_eq!(big.encode_within(Padding::default(), 11_984), big.encode());
        assert_eq!(m.encode_within(Padding::default(), MAX_PLAINTEXT), m.encode_with(Padding::default()));
    }

    proptest::proptest! {
        #[test]
        fn application_roundtrip(data in proptest::collection::vec(proptest::num::u8::ANY, 0..600), extra in 0usize..400) {
            let m = SignalMessage::Application(data);
            let e = m.encode_padded(MIN_PLAINTEXT + extra);
            proptest::prop_assert!(e.len() >= MIN_PLAINTEXT + extra);
            proptest::prop_assert_eq!(SignalMessage::decode(&e).unwrap(), m.clone());
            let b = m.encode_with(Padding::default());
            proptest::prop_assert_eq!(SignalMessage::decode(&b).unwrap(), m);
        }

        #[test]
        fn bucket_padding_never_exceeds_the_bucket(prefix in 0usize..50_000) {
            if let Some(p) = bucket_padding(prefix, &DEFAULT_BUCKETS) {
                let total = prefix + bstr_head_len(p) + p;
                let bucket = DEFAULT_BUCKETS.iter().copied().find(|&b| b > prefix).unwrap();
                proptest::prop_assert!(total == bucket || total + 1 == bucket);
                proptest::prop_assert!(total >= MIN_PLAINTEXT);
            } else {
                proptest::prop_assert!(prefix + 1 > 49_136);
            }
        }
    }
}

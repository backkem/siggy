//! WebTransport binding codecs (`specs/binding-webtransport.md`, binding id 1).
//!
//! Unidirectional streams carry `type ‖ length ‖ value` frames with QUIC
//! variable-length integers (§1). Bidirectional streams carry one canonical
//! CBOR value per direction, each ended by FIN (§1); this module encodes and
//! strictly decodes those values. It performs no I/O.
//!
//! Admit (`AdmitCall` / `AdmitReply`, §4) and tickets are not implemented:
//! the relay answers Admit with `not_found` (docs/implementation.md).

use siggy_proto::cbor::{self, Fields, Value};
use siggy_proto::{Admission, ErrorCode, Info, LogicalRequest, Op, RequestAuth, UnixTime};

use crate::error::BindingError;

/// Binding id carried in `RelayHint.binding` (binding-webtransport.md, header).
pub const BINDING_ID: u64 = 1;

/// Largest value a QUIC variable-length integer can hold: 2^62 − 1 (RFC 9000 §16).
pub const VARINT_MAX: u64 = (1 << 62) - 1;

/// Delivery frame: `Subscribed`, value canonical `[expires_at]` (binding-webtransport.md §5).
pub const FRAME_SUBSCRIBED: u64 = 0x00;
/// Delivery frame: one envelope, byte for byte (binding-webtransport.md §5).
pub const FRAME_DELIVER: u64 = 0x01;
/// Delivery frame: `Closing`, value canonical `[code]`, written before the
/// relay closes an established Connect session (binding-webtransport.md §5).
pub const FRAME_CLOSING: u64 = 0x02;
/// Info-session frame: a canonical `Info` (binding-webtransport.md §3).
pub const FRAME_INFO: u64 = 0x10;

/// Seconds the relay waits for an Admit or Connect session's first message
/// before closing it with `bad_request` (binding-webtransport.md §2).
pub const AUTH_TIMEOUT_SECS: u64 = 10;

/// Bytes a `SendRequest` may take beyond the maximum envelope size
/// (binding-webtransport.md §6).
pub const SEND_REQUEST_OVERHEAD: usize = 8448;
/// The most bytes the relay reads from a send stream at the default
/// ciphertext limit: the maximum envelope size plus
/// [`SEND_REQUEST_OVERHEAD`] (binding-webtransport.md §6).
pub const MAX_SEND_REQUEST: usize = siggy_proto::envelope::MAX_ENVELOPE + SEND_REQUEST_OVERHEAD;

/// Largest `RequestAuth` accepted on a Connect auth stream.
///
/// 9 216 bytes (binding-webtransport.md §5, step 1): the raw-byte
/// equivalent of the HTTPS binding's 12 KiB base64url limit
/// (binding-https-ws.md §9), so the same credentials work on both bindings.
pub const MAX_AUTH_STREAM: usize = crate::wspost::MAX_AUTH_HEADER / 4 * 3;

/// A default [`FrameReader`] limit that fits every frame the relay sends at
/// the default ciphertext limit (a Deliver frame's value is at most
/// 49 235 bytes), with headroom for `Info` (binding-webtransport.md §3, §5).
pub const DEFAULT_MAX_FRAME: usize = 64 * 1024;

/// Transport-level budgets of a relay's WebTransport connections: the
/// RECOMMENDED values of binding-webtransport.md §2.
///
/// An unauthenticated session gets only what authenticating needs. After a
/// successful Connect the relay raises the stream and connection limits to
/// the authenticated values, which fit [`transport::MAX_CONCURRENT_SENDS`]
/// maximum-size `SendRequest`s in flight.
pub mod transport {
    use super::MAX_SEND_REQUEST;

    /// Concurrent client-initiated bidirectional streams before
    /// authentication: the session's CONNECT stream, the auth stream, and two
    /// to spare.
    pub const PRE_AUTH_BIDI_STREAMS: u32 = 4;
    /// Concurrent client-initiated bidirectional streams of an authenticated
    /// Connect session: the CONNECT stream, [`MAX_CONCURRENT_SENDS`] sends,
    /// and three to spare.
    pub const BIDI_STREAMS: u32 = 20;
    /// Concurrent client-initiated unidirectional streams: the HTTP/3
    /// control stream, the two QPACK streams, and one to spare.
    pub const UNI_STREAMS: u32 = 4;
    /// Receive window of one stream: at least the largest `SendRequest`.
    pub const STREAM_WINDOW: u32 = 64 * 1024;
    /// Connection receive window before authentication.
    pub const PRE_AUTH_WINDOW: u32 = 64 * 1024;
    /// Connection receive window of an authenticated Connect session.
    pub const CONNECTION_WINDOW: u32 = 1024 * 1024;
    /// Unacknowledged bytes the relay sends on one connection.
    pub const SEND_WINDOW: u32 = 1024 * 1024;
    /// Buffer for incoming QUIC datagrams, which this binding never uses
    /// (§6). HTTP/3 datagram support must still be advertised with the QUIC
    /// DATAGRAM extension (RFC 9297 §2.1.1), so the buffer is small rather
    /// than absent; a larger datagram closes the connection.
    pub const DATAGRAM_BUFFER: usize = 1200;
    /// Sends a relay handles at once on one Connect session.
    pub const MAX_CONCURRENT_SENDS: usize = 16;

    const _: () = assert!(MAX_SEND_REQUEST <= STREAM_WINDOW as usize, "a SendRequest fits one stream window");
    const _: () = assert!(super::MAX_AUTH_STREAM <= PRE_AUTH_WINDOW as usize, "a RequestAuth fits the pre-auth window");
    const _: () = assert!(MAX_CONCURRENT_SENDS * MAX_SEND_REQUEST <= CONNECTION_WINDOW as usize, "the sends in flight fit the window");
    const _: () = assert!(MAX_CONCURRENT_SENDS + 1 < BIDI_STREAMS as usize, "the CONNECT stream and the sends fit");
}

/// The maximum `SendRequest` size for a given maximum envelope size
/// (binding-webtransport.md §6).
pub fn max_send_request(max_envelope: usize) -> usize {
    max_envelope.saturating_add(SEND_REQUEST_OVERHEAD)
}

/// Checked form of [`write_varint`]: appends the minimal QUIC varint
/// encoding of `v` (RFC 9000 §16, binding-webtransport.md §1), or returns
/// [`BindingError::Framing`] when `v` exceeds [`VARINT_MAX`], writing nothing.
pub fn try_write_varint(out: &mut Vec<u8>, v: u64) -> Result<(), BindingError> {
    if v > VARINT_MAX {
        return Err(BindingError::Framing);
    }
    if v < 1 << 6 {
        out.push(v as u8);
    } else if v < 1 << 14 {
        out.extend_from_slice(&((v as u16) | 0x4000).to_be_bytes());
    } else if v < 1 << 30 {
        out.extend_from_slice(&((v as u32) | 0x8000_0000).to_be_bytes());
    } else {
        out.extend_from_slice(&(v | 0xc000_0000_0000_0000).to_be_bytes());
    }
    Ok(())
}

/// Appends the minimal QUIC varint encoding of `v` (RFC 9000 §16,
/// binding-webtransport.md §1): 1, 2, 4 or 8 bytes.
///
/// `v` must be at most [`VARINT_MAX`]; frame types and lengths always are.
/// A larger value cannot be represented: only its low 62 bits are written.
/// Use [`try_write_varint`] where the value is not known to be in range.
pub fn write_varint(out: &mut Vec<u8>, v: u64) {
    // Masking makes the checked path infallible.
    let _ = try_write_varint(out, v & VARINT_MAX);
}

/// Reads one QUIC varint from the front of `buf` (RFC 9000 §16).
///
/// Returns the value and the number of bytes consumed, or `None` when `buf`
/// is shorter than the encoding. Non-minimal encodings are accepted, as
/// RFC 9000 §16 permits.
pub fn read_varint(buf: &[u8]) -> Option<(u64, usize)> {
    let first = *buf.first()?;
    let len = 1usize << (first >> 6);
    let bytes = buf.get(..len)?;
    let mut v = u64::from(first & 0x3f);
    for &b in &bytes[1..] {
        v = (v << 8) | u64::from(b);
    }
    Some((v, len))
}

/// Encodes one unidirectional-stream frame `type ‖ length ‖ value`
/// (binding-webtransport.md §1).
pub fn encode_frame(kind: u64, value: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(value.len() + 16);
    write_varint(&mut out, kind);
    write_varint(&mut out, value.len() as u64);
    out.extend_from_slice(value);
    out
}

/// Incremental decoder for unidirectional-stream frames
/// (binding-webtransport.md §1).
///
/// Push bytes as they arrive with [`FrameReader::push`], then drain complete
/// frames with [`FrameReader::next_frame`]. A frame whose declared length
/// exceeds the reader's limit is rejected as soon as its length is known,
/// before its value is buffered. After an error the reader is poisoned and
/// keeps returning that error. Unknown frame types are returned like any
/// other; clients ignore them (§1).
#[derive(Debug)]
pub struct FrameReader {
    buf: Vec<u8>,
    max_frame: usize,
    failed: Option<BindingError>,
}

impl FrameReader {
    /// A reader that rejects frames whose value exceeds `max_frame` bytes.
    pub fn new(max_frame: usize) -> Self {
        FrameReader { buf: Vec::new(), max_frame, failed: None }
    }

    /// Appends received stream bytes.
    pub fn push(&mut self, bytes: &[u8]) {
        if self.failed.is_none() {
            self.buf.extend_from_slice(bytes);
        }
    }

    /// Pops the next complete frame as `(type, value)`.
    ///
    /// `None` means more bytes are needed. `Some(Err(BindingError::TooLarge))`
    /// means a frame declared a value over the limit; the stream is unusable.
    pub fn next_frame(&mut self) -> Option<Result<(u64, Vec<u8>), BindingError>> {
        if let Some(e) = self.failed {
            return Some(Err(e));
        }
        let (kind, n1) = read_varint(&self.buf)?;
        let (len, n2) = read_varint(&self.buf[n1..])?;
        let len = match usize::try_from(len) {
            Ok(l) if l <= self.max_frame => l,
            _ => {
                self.failed = Some(BindingError::TooLarge);
                self.buf = Vec::new();
                return Some(Err(BindingError::TooLarge));
            }
        };
        let start = n1 + n2;
        let end = start.checked_add(len)?;
        if self.buf.len() < end {
            return None;
        }
        let value = self.buf[start..end].to_vec();
        self.buf.drain(..end);
        Some(Ok((kind, value)))
    }

    /// Whether bytes of an incomplete frame are buffered. A stream that ends
    /// (FIN) while this is true was truncated, which is `bad_request`.
    pub fn has_partial(&self) -> bool {
        !self.buf.is_empty()
    }
}

impl Default for FrameReader {
    /// A reader with [`DEFAULT_MAX_FRAME`].
    fn default() -> Self {
        FrameReader::new(DEFAULT_MAX_FRAME)
    }
}

fn code_from_value(v: Value, what: &'static str) -> Result<u16, BindingError> {
    u16::try_from(v.into_uint(what)?).map_err(|_| BindingError::Field(what))
}

/// Encodes the `Subscribed` frame value `[expires_at]` (binding-webtransport.md §5).
pub fn encode_subscribed(expires_at: UnixTime) -> Vec<u8> {
    cbor::encode(&Value::Array(vec![Value::Uint(expires_at)]))
}

/// Strictly decodes a `Subscribed` frame value (binding-webtransport.md §5).
pub fn decode_subscribed(v: &[u8]) -> Result<UnixTime, BindingError> {
    let mut f = Fields::new(cbor::decode(v)?, 1, "Subscribed")?;
    Ok(f.next()?.into_uint("Subscribed.expires_at")?)
}

/// The complete `Subscribed` delivery frame (binding-webtransport.md §5).
pub fn subscribed_frame(expires_at: UnixTime) -> Vec<u8> {
    encode_frame(FRAME_SUBSCRIBED, &encode_subscribed(expires_at))
}

/// Encodes the `Closing` frame value `[code]` (binding-webtransport.md §5,
/// §7). `code` is a close code from spec §12.2.
pub fn encode_closing(code: u16) -> Vec<u8> {
    cbor::encode(&Value::Array(vec![Value::Uint(u64::from(code))]))
}

/// Strictly decodes a `Closing` frame value (binding-webtransport.md §5);
/// a code above `u16::MAX` is [`BindingError::Field`].
///
/// Clients take the session's close code from this frame, because some
/// WebTransport implementations cannot deliver the session close code and
/// browsers may not expose it.
pub fn decode_closing(v: &[u8]) -> Result<u16, BindingError> {
    let mut f = Fields::new(cbor::decode(v)?, 1, "Closing")?;
    code_from_value(f.next()?, "Closing.code")
}

/// The complete `Closing` delivery frame (binding-webtransport.md §5).
pub fn closing_frame(code: u16) -> Vec<u8> {
    encode_frame(FRAME_CLOSING, &encode_closing(code))
}

/// The complete `Deliver` frame carrying `envelope` byte for byte
/// (binding-webtransport.md §5).
pub fn deliver_frame(envelope: &[u8]) -> Vec<u8> {
    encode_frame(FRAME_DELIVER, envelope)
}

/// The complete `Info` frame (binding-webtransport.md §3).
pub fn info_frame(info: &Info) -> Vec<u8> {
    encode_frame(FRAME_INFO, &info.encode())
}

/// Strictly decodes an `Info` frame value (binding-webtransport.md §3, spec §12.3).
pub fn decode_info(v: &[u8]) -> Result<Info, BindingError> {
    Ok(Info::decode(v)?)
}

/// Decodes the canonical `RequestAuth` a client writes on the Connect auth
/// stream (binding-webtransport.md §5). Input over [`MAX_AUTH_STREAM`] is
/// [`BindingError::TooLarge`].
pub fn decode_auth(bytes: &[u8]) -> Result<RequestAuth, BindingError> {
    if bytes.len() > MAX_AUTH_STREAM {
        return Err(BindingError::TooLarge);
    }
    Ok(RequestAuth::decode(bytes)?)
}

/// `ConnectReply = [code]` on the auth stream (binding-webtransport.md §5).
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct ConnectReply {
    /// 0 = success, otherwise a close code from spec §12.2.
    pub code: u16,
}

impl ConnectReply {
    /// The success reply, code 0.
    pub fn ok() -> Self {
        ConnectReply { code: 0 }
    }

    /// The failure reply for `code`, carrying its close code (spec §12.2).
    pub fn error(code: ErrorCode) -> Self {
        ConnectReply { code: code.close_code() }
    }

    /// `Ok(())` on success; otherwise the error code, or `None` inside the
    /// error when the close code is not one of spec §12.2.
    pub fn result(&self) -> Result<(), Option<ErrorCode>> {
        match self.code {
            0 => Ok(()),
            c => Err(ErrorCode::from_close_code(u64::from(c))),
        }
    }

    /// Canonical CBOR encoding.
    pub fn encode(&self) -> Vec<u8> {
        cbor::encode(&Value::Array(vec![Value::Uint(u64::from(self.code))]))
    }

    /// Strict canonical decoding; a code above `u16::MAX` is rejected.
    pub fn decode(bytes: &[u8]) -> Result<Self, BindingError> {
        let mut f = Fields::new(cbor::decode(bytes)?, 1, "ConnectReply")?;
        Ok(ConnectReply { code: code_from_value(f.next()?, "ConnectReply.code")? })
    }
}

/// `SendRequest` on a client-initiated bidirectional stream of a Connect
/// session (binding-webtransport.md §6).
///
/// It is a `RequestAuth` without `credential`, which the send inherits from
/// its session, plus the envelope bytes.
#[derive(Clone, PartialEq, Eq, Debug)]
pub struct SendRequest {
    /// `RequestAuth.timestamp` (spec §6.1).
    pub timestamp: UnixTime,
    /// `RequestAuth.request_nonce`, fresh per send (spec §6.1).
    pub request_nonce: [u8; 16],
    /// `RequestAuth.proof` over the Send `RequestProof` (spec §6.2).
    pub proof: Vec<u8>,
    /// `RequestAuth.admission` (spec §7.3).
    pub admission: Option<Admission>,
    /// The envelope's exact bytes (`bstr .cbor Envelope`). Not parsed here;
    /// the relay checks it (spec §11.6) and forwards it unchanged.
    pub envelope: Vec<u8>,
}

impl SendRequest {
    /// Builds a send from a full `RequestAuth` made for the Send operation,
    /// dropping its `credential` (binding-webtransport.md §6).
    pub fn from_auth(auth: &RequestAuth, envelope: Vec<u8>) -> Self {
        SendRequest {
            timestamp: auth.timestamp,
            request_nonce: auth.request_nonce,
            proof: auth.proof.clone(),
            admission: auth.admission.clone(),
            envelope,
        }
    }

    /// Rebuilds the full Send request from the session and this message
    /// (binding-webtransport.md §6): `credential` comes from the session's
    /// `RequestAuth`, `scheme` from the session path, and the body is the
    /// envelope. The relay then verifies it as in spec §6.3.
    pub fn into_logical(self, scheme: &str, session_credential: &[u8]) -> LogicalRequest {
        LogicalRequest {
            op: Op::Send,
            scheme: scheme.to_owned(),
            auth: RequestAuth {
                credential: session_credential.to_vec(),
                timestamp: self.timestamp,
                request_nonce: self.request_nonce,
                proof: self.proof,
                admission: self.admission,
            },
            body: self.envelope,
        }
    }

    /// Canonical CBOR encoding.
    pub fn encode(&self) -> Vec<u8> {
        cbor::encode(&Value::Array(vec![
            Value::Uint(self.timestamp),
            Value::bytes(&self.request_nonce),
            Value::bytes(&self.proof),
            self.admission.as_ref().map_or(Value::Null, Admission::to_value),
            Value::bytes(&self.envelope),
        ]))
    }

    /// Strict canonical decoding. Input over [`MAX_SEND_REQUEST`] is
    /// [`BindingError::TooLarge`]; hosts with a non-default ciphertext limit
    /// bound their reads with [`max_send_request`] and use
    /// [`SendRequest::decode_with_limit`].
    pub fn decode(bytes: &[u8]) -> Result<Self, BindingError> {
        Self::decode_with_limit(bytes, MAX_SEND_REQUEST)
    }

    /// Strict canonical decoding with an explicit size limit.
    pub fn decode_with_limit(bytes: &[u8], limit: usize) -> Result<Self, BindingError> {
        if bytes.len() > limit {
            return Err(BindingError::TooLarge);
        }
        let mut f = Fields::new(cbor::decode(bytes)?, 5, "SendRequest")?;
        Ok(SendRequest {
            timestamp: f.next()?.into_uint("SendRequest.timestamp")?,
            request_nonce: f.next()?.into_array_n("SendRequest.request_nonce")?,
            proof: f.next()?.into_bytes("SendRequest.proof")?,
            admission: f.next()?.into_option(Admission::from_value)?,
            envelope: f.next()?.into_bytes("SendRequest.envelope")?,
        })
    }
}

/// `SendResponse = [code, message_id / null]` (binding-webtransport.md §6).
///
/// `message_id` is present exactly when `code` is 0; [`SendResponse::decode`]
/// enforces this.
#[derive(Clone, PartialEq, Eq, Debug)]
pub struct SendResponse {
    /// 0 = accepted, otherwise a close code from spec §12.2.
    pub code: u16,
    /// The accepted message's id (spec §12.1), present when accepted.
    pub message_id: Option<String>,
}

impl SendResponse {
    /// An accepted send.
    pub fn accepted(message_id: String) -> Self {
        SendResponse { code: 0, message_id: Some(message_id) }
    }

    /// A refused send, carrying the close code of `code` (spec §12.2).
    pub fn error(code: ErrorCode) -> Self {
        SendResponse { code: code.close_code(), message_id: None }
    }

    /// `Ok(message_id)` when accepted; otherwise the error code, or `None`
    /// inside the error when the close code is not one of spec §12.2.
    pub fn result(&self) -> Result<&str, Option<ErrorCode>> {
        match (&self.message_id, self.code) {
            (Some(id), 0) => Ok(id),
            (_, 0) => Err(None),
            (_, c) => Err(ErrorCode::from_close_code(u64::from(c))),
        }
    }

    /// Canonical CBOR encoding.
    pub fn encode(&self) -> Vec<u8> {
        cbor::encode(&Value::Array(vec![Value::Uint(u64::from(self.code)), self.message_id.as_deref().map_or(Value::Null, Value::text)]))
    }

    /// Strict canonical decoding. A code above `u16::MAX`, or a `message_id`
    /// whose presence does not match `code == 0`, is [`BindingError::Field`].
    pub fn decode(bytes: &[u8]) -> Result<Self, BindingError> {
        let mut f = Fields::new(cbor::decode(bytes)?, 2, "SendResponse")?;
        let code = code_from_value(f.next()?, "SendResponse.code")?;
        let message_id = f.next()?.into_option(|v| v.into_text("SendResponse.message_id"))?;
        if (code == 0) != message_id.is_some() {
            return Err(BindingError::Field("SendResponse.message_id"));
        }
        Ok(SendResponse { code, message_id })
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;
    use siggy_proto::{AdmissionPolicy, DecodeError};

    fn enc(v: u64) -> Vec<u8> {
        let mut out = Vec::new();
        write_varint(&mut out, v);
        out
    }

    #[test]
    fn varint_boundaries() {
        let cases: [(u64, usize); 9] =
            [(0, 1), (63, 1), (64, 2), (16383, 2), (16384, 4), ((1 << 30) - 1, 4), (1 << 30, 8), (VARINT_MAX - 1, 8), (VARINT_MAX, 8)];
        for (v, n) in cases {
            let e = enc(v);
            assert_eq!(e.len(), n, "{v}");
            assert_eq!(read_varint(&e), Some((v, n)), "{v}");
            // Trailing bytes are left unconsumed.
            let mut t = e.clone();
            t.extend_from_slice(&[0xff, 0xff]);
            assert_eq!(read_varint(&t), Some((v, n)));
            // Every proper prefix is incomplete.
            for k in 0..n {
                assert_eq!(read_varint(&e[..k]), None, "{v} prefix {k}");
            }
        }
    }

    #[test]
    fn varint_rfc9000_examples() {
        // RFC 9000 Appendix A.1 sample encodings.
        assert_eq!(enc(151_288_809_941_952_652), [0xc2, 0x19, 0x7c, 0x5e, 0xff, 0x14, 0xe8, 0x8c]);
        assert_eq!(enc(494_878_333), [0x9d, 0x7f, 0x3e, 0x7d]);
        assert_eq!(enc(15_293), [0x7b, 0xbd]);
        assert_eq!(enc(37), [0x25]);
        assert_eq!(read_varint(&[0x40, 0x25]), Some((37, 2)));
    }

    #[test]
    fn varint_non_minimal_reads() {
        assert_eq!(read_varint(&[0x40, 0x00]), Some((0, 2)));
        assert_eq!(read_varint(&[0x40, 0x3f]), Some((63, 2)));
        assert_eq!(read_varint(&[0x80, 0x00, 0x00, 0x05]), Some((5, 4)));
        assert_eq!(read_varint(&[0x80, 0x00, 0x3f, 0xff]), Some((16383, 4)));
        assert_eq!(read_varint(&[0xc0, 0, 0, 0, 0, 0, 0, 0x07]), Some((7, 8)));
        assert_eq!(read_varint(&[0xc0, 0, 0, 0, 0x3f, 0xff, 0xff, 0xff]), Some(((1 << 30) - 1, 8)));
        assert_eq!(read_varint(&[0xff; 8]), Some((VARINT_MAX, 8)));
    }

    #[test]
    fn varint_out_of_range_writes() {
        let mut out = Vec::new();
        assert_eq!(try_write_varint(&mut out, VARINT_MAX + 1), Err(BindingError::Framing));
        assert_eq!(try_write_varint(&mut out, u64::MAX), Err(BindingError::Framing));
        assert!(out.is_empty());
        assert_eq!(try_write_varint(&mut out, VARINT_MAX), Ok(()));
        assert_eq!(out.len(), 8);
        // The unchecked writer keeps only the low 62 bits.
        assert_eq!(enc(VARINT_MAX + 1), enc(0));
        assert_eq!(enc(u64::MAX), enc(VARINT_MAX));
    }

    #[test]
    fn frame_encoding() {
        assert_eq!(encode_frame(FRAME_DELIVER, b"abc"), [0x01, 0x03, b'a', b'b', b'c']);
        assert_eq!(encode_frame(FRAME_SUBSCRIBED, &[]), [0x00, 0x00]);
        let big = vec![9u8; 300];
        let f = encode_frame(FRAME_INFO, &big);
        assert_eq!(&f[..3], &[0x10, 0x41, 0x2c]);
        assert_eq!(&f[3..], &big[..]);
    }

    #[test]
    fn reader_byte_by_byte() {
        let frames: Vec<(u64, Vec<u8>)> = vec![
            (FRAME_SUBSCRIBED, encode_subscribed(1_700_000_060)),
            (FRAME_DELIVER, vec![0xab; 200]),
            (0x3fff_ffff, vec![]), // unknown type, 4-byte varint
            (FRAME_DELIVER, vec![1]),
        ];
        let stream: Vec<u8> = frames.iter().flat_map(|(k, v)| encode_frame(*k, v)).collect();
        let mut r = FrameReader::new(1024);
        let mut got = Vec::new();
        for b in &stream {
            r.push(&[*b]);
            while let Some(f) = r.next_frame() {
                got.push(f.unwrap());
            }
        }
        assert_eq!(got, frames);
        assert!(!r.has_partial());
        assert!(r.next_frame().is_none());
    }

    #[test]
    fn reader_many_in_one_push() {
        let mut stream = subscribed_frame(5);
        stream.extend(deliver_frame(b"one"));
        stream.extend(deliver_frame(b"two"));
        let mut partial = deliver_frame(b"three");
        let tail = partial.split_off(3);
        stream.extend(&partial);
        let mut r = FrameReader::default();
        r.push(&stream);
        let (k, v) = r.next_frame().unwrap().unwrap();
        assert_eq!((k, decode_subscribed(&v).unwrap()), (FRAME_SUBSCRIBED, 5));
        assert_eq!(r.next_frame().unwrap().unwrap(), (FRAME_DELIVER, b"one".to_vec()));
        assert_eq!(r.next_frame().unwrap().unwrap(), (FRAME_DELIVER, b"two".to_vec()));
        assert!(r.next_frame().is_none());
        assert!(r.has_partial());
        r.push(&tail);
        assert_eq!(r.next_frame().unwrap().unwrap(), (FRAME_DELIVER, b"three".to_vec()));
        assert!(!r.has_partial());
    }

    #[test]
    fn reader_non_minimal_header() {
        let mut r = FrameReader::new(16);
        r.push(&[0x40, 0x01, 0x80, 0, 0, 0x02, b'h', b'i']);
        assert_eq!(r.next_frame().unwrap().unwrap(), (FRAME_DELIVER, b"hi".to_vec()));
    }

    #[test]
    fn reader_limits() {
        // Exactly at the limit is fine.
        let mut r = FrameReader::new(4);
        r.push(&encode_frame(FRAME_DELIVER, &[0; 4]));
        assert_eq!(r.next_frame().unwrap().unwrap(), (FRAME_DELIVER, vec![0; 4]));

        // Over the limit fails as soon as the length is known, before the value arrives.
        let mut r = FrameReader::new(4);
        r.push(&[0x01, 0x05]);
        assert_eq!(r.next_frame(), Some(Err(BindingError::TooLarge)));
        // Poisoned: further input is ignored and the error persists.
        r.push(&encode_frame(FRAME_DELIVER, &[1]));
        assert_eq!(r.next_frame(), Some(Err(BindingError::TooLarge)));
        assert!(!r.has_partial());

        // A huge declared length (VARINT_MAX) is rejected without allocation.
        let mut r = FrameReader::new(DEFAULT_MAX_FRAME);
        r.push(&[0x01, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff]);
        assert_eq!(r.next_frame(), Some(Err(BindingError::TooLarge)));

        // Incomplete type or length varints wait for more bytes.
        let mut r = FrameReader::new(DEFAULT_MAX_FRAME);
        r.push(&[0x80, 0x00]);
        assert!(r.next_frame().is_none());
        r.push(&[0x00, 0x01, 0x40]);
        assert!(r.next_frame().is_none());
        r.push(&[0x01, 0x07]);
        assert_eq!(r.next_frame().unwrap().unwrap(), (1, vec![7]));
    }

    #[test]
    fn subscribed_value() {
        for t in [0, 23, 1_700_000_000, u64::MAX] {
            assert_eq!(decode_subscribed(&encode_subscribed(t)).unwrap(), t);
        }
        assert_eq!(encode_subscribed(1), [0x81, 0x01]);
        assert!(decode_subscribed(&[0x80]).is_err()); // []
        assert!(decode_subscribed(&[0x82, 0x01, 0x02]).is_err()); // extra field
        assert!(decode_subscribed(&[0x81, 0x41, 0x01]).is_err()); // bstr
        assert!(decode_subscribed(&[0x01]).is_err()); // bare uint
        assert_eq!(decode_subscribed(&[0x81, 0x18, 0x01]), Err(BindingError::Cbor(DecodeError::NonCanonical)));
        assert_eq!(decode_subscribed(&[0x81, 0x01, 0x00]), Err(BindingError::Cbor(DecodeError::TrailingBytes)));
    }

    #[test]
    fn closing_value() {
        for c in [0u16, 4001, 4002, 4503, u16::MAX] {
            assert_eq!(decode_closing(&encode_closing(c)).unwrap(), c);
        }
        assert_eq!(encode_closing(ErrorCode::SessionExpired.close_code()), [0x81, 0x19, 0x0f, 0xa1]);
        assert!(decode_closing(&[0x80]).is_err()); // []
        assert!(decode_closing(&[0x82, 0x01, 0x02]).is_err()); // extra field
        assert!(decode_closing(&[0x81, 0xf6]).is_err()); // null
        assert!(decode_closing(&[0x81, 0x41, 0x01]).is_err()); // bstr
        assert!(decode_closing(&[0x01]).is_err()); // bare uint
        assert!(decode_closing(&[]).is_err());
        assert!(matches!(decode_closing(&[0x81, 0x1a, 0x00, 0x01, 0x00, 0x00]), Err(BindingError::Field(_))));
        assert_eq!(decode_closing(&[0x81, 0x18, 0x01]), Err(BindingError::Cbor(DecodeError::NonCanonical)));
        assert_eq!(decode_closing(&[0x81, 0x01, 0x00]), Err(BindingError::Cbor(DecodeError::TrailingBytes)));
    }

    #[test]
    fn closing_frames() {
        let mut r = FrameReader::default();
        let mut bytes = subscribed_frame(1_700_000_000);
        bytes.extend(deliver_frame(&[1, 2, 3]));
        bytes.extend(closing_frame(4001));
        r.push(&bytes);
        assert_eq!(r.next_frame().unwrap().unwrap().0, FRAME_SUBSCRIBED);
        assert_eq!(r.next_frame().unwrap().unwrap(), (FRAME_DELIVER, vec![1, 2, 3]));
        let (k, v) = r.next_frame().unwrap().unwrap();
        assert_eq!(k, FRAME_CLOSING);
        assert_eq!(decode_closing(&v).unwrap(), 4001);
        assert!(r.next_frame().is_none());
        assert!(!r.has_partial());
        assert_eq!(closing_frame(4002)[..2], [0x02, 0x04]);
    }

    #[test]
    fn info_frames() {
        let info =
            Info { room_schemes: vec!["pk".into()], max_ciphertext: 49_152, max_connection_age: 60, admission: AdmissionPolicy::default() };
        let mut r = FrameReader::default();
        r.push(&info_frame(&info));
        let (k, v) = r.next_frame().unwrap().unwrap();
        assert_eq!(k, FRAME_INFO);
        assert_eq!(decode_info(&v).unwrap(), info);
        assert!(decode_info(&[0x80]).is_err());
    }

    fn auth() -> RequestAuth {
        RequestAuth {
            credential: vec![0xcc; 50],
            timestamp: 1_700_000_000,
            request_nonce: [3; 16],
            proof: vec![4; 64],
            admission: Some(Admission { scheme: "pow".into(), credential: vec![5; 8] }),
        }
    }

    #[test]
    fn auth_stream() {
        assert_eq!(decode_auth(&auth().encode()).unwrap(), auth());
        assert_eq!(MAX_AUTH_STREAM, 9216);
        assert_eq!(decode_auth(&vec![0; MAX_AUTH_STREAM + 1]), Err(BindingError::TooLarge));
        let mut t = auth().encode();
        t.push(0);
        assert_eq!(decode_auth(&t), Err(BindingError::Cbor(DecodeError::TrailingBytes)));
    }

    #[test]
    fn connect_reply() {
        for r in [ConnectReply::ok(), ConnectReply::error(ErrorCode::ClockSkew), ConnectReply { code: u16::MAX }] {
            assert_eq!(ConnectReply::decode(&r.encode()).unwrap(), r);
        }
        assert_eq!(ConnectReply::ok().encode(), [0x81, 0x00]);
        assert_eq!(ConnectReply::ok().result(), Ok(()));
        for c in ErrorCode::ALL {
            assert_eq!(ConnectReply::error(c).code, c.close_code());
            assert_eq!(ConnectReply::error(c).result(), Err(Some(c)));
        }
        assert_eq!(ConnectReply { code: 4999 }.result(), Err(None));
        // Negatives.
        assert!(ConnectReply::decode(&[0x80]).is_err());
        assert!(ConnectReply::decode(&[0x82, 0x00, 0x00]).is_err()); // extra field
        assert!(ConnectReply::decode(&[0x81, 0xf6]).is_err()); // null
        assert_eq!(ConnectReply::decode(&[0x81, 0x1a, 0x00, 0x01, 0x00, 0x00]), Err(BindingError::Field("ConnectReply.code")));
        assert_eq!(ConnectReply::decode(&[0x81, 0x18, 0x00]), Err(BindingError::Cbor(DecodeError::NonCanonical)));
        assert_eq!(ConnectReply::decode(&[0x81, 0x00, 0x00]), Err(BindingError::Cbor(DecodeError::TrailingBytes)));
        assert_eq!(ConnectReply::decode(&[]), Err(BindingError::Cbor(DecodeError::Truncated)));
    }

    fn send() -> SendRequest {
        SendRequest {
            timestamp: 1_700_000_001,
            request_nonce: [8; 16],
            proof: vec![9; 64],
            admission: Some(Admission { scheme: "pow".into(), credential: vec![1; 8] }),
            envelope: vec![0x85, 0x01, 0x00],
        }
    }

    #[test]
    fn send_request_roundtrip() {
        let s = send();
        assert_eq!(SendRequest::decode(&s.encode()).unwrap(), s);
        let s2 = SendRequest { admission: None, ..send() };
        assert_eq!(SendRequest::decode(&s2.encode()).unwrap(), s2);
        let s3 = SendRequest { envelope: vec![], proof: vec![], ..send() };
        assert_eq!(SendRequest::decode(&s3.encode()).unwrap(), s3);
    }

    #[test]
    fn send_request_rejects() {
        let fields = |s: &SendRequest| cbor::decode(&s.encode()).unwrap().into_array("x").unwrap();
        let reenc = |v: Vec<Value>| cbor::encode(&Value::Array(v));
        // Extra field.
        let mut v = fields(&send());
        v.push(Value::Null);
        assert!(matches!(SendRequest::decode(&reenc(v)), Err(BindingError::Cbor(DecodeError::Shape(_)))));
        // Missing field.
        let mut v = fields(&send());
        v.pop();
        assert!(SendRequest::decode(&reenc(v)).is_err());
        // Nonce of the wrong size.
        let mut v = fields(&send());
        v[1] = Value::bytes(&[0; 15]);
        assert!(SendRequest::decode(&reenc(v)).is_err());
        let mut v = fields(&send());
        v[1] = Value::bytes(&[0; 17]);
        assert!(SendRequest::decode(&reenc(v)).is_err());
        // Envelope as an array rather than bstr.
        let mut v = fields(&send());
        v[4] = Value::Array(vec![]);
        assert!(SendRequest::decode(&reenc(v)).is_err());
        // Malformed admission.
        let mut v = fields(&send());
        v[3] = Value::Array(vec![Value::text("pow")]);
        assert!(SendRequest::decode(&reenc(v)).is_err());
        // Timestamp as text.
        let mut v = fields(&send());
        v[0] = Value::text("1");
        assert!(SendRequest::decode(&reenc(v)).is_err());
        // Trailing bytes.
        let mut b = send().encode();
        b.push(0xf6);
        assert_eq!(SendRequest::decode(&b), Err(BindingError::Cbor(DecodeError::TrailingBytes)));
        // Size limits.
        let big = SendRequest { envelope: vec![0; MAX_SEND_REQUEST], ..send() };
        assert_eq!(SendRequest::decode(&big.encode()), Err(BindingError::TooLarge));
        let enc = send().encode();
        assert_eq!(SendRequest::decode_with_limit(&enc, enc.len()).unwrap(), send());
        assert_eq!(SendRequest::decode_with_limit(&enc, enc.len() - 1), Err(BindingError::TooLarge));
        assert_eq!(max_send_request(100), 8548);
        assert_eq!(max_send_request(usize::MAX), usize::MAX);
        assert_eq!(MAX_SEND_REQUEST, 49_235 + 8448);
    }

    #[test]
    fn send_request_logical() {
        let a = RequestAuth { ..auth() };
        let env = vec![1, 2, 3];
        let s = SendRequest::from_auth(&a, env.clone());
        assert_eq!(s.timestamp, a.timestamp);
        let l = s.into_logical("pk", &a.credential);
        assert_eq!(l, LogicalRequest { op: Op::Send, scheme: "pk".into(), auth: a.clone(), body: env });
        // The rebuilt proof is the Send proof over the session credential and envelope.
        assert_eq!(l.proof().canonical_path, "/v1/r/pk/send");
        assert_eq!(l.proof().credential_hash, siggy_proto::hash::sha256(&a.credential));
    }

    #[test]
    fn send_response() {
        let ok = SendResponse::accepted("abc".into());
        let err = SendResponse::error(ErrorCode::Forbidden);
        for r in [&ok, &err] {
            assert_eq!(&SendResponse::decode(&r.encode()).unwrap(), r);
        }
        assert_eq!(ok.result(), Ok("abc"));
        assert_eq!(err.code, 4403);
        assert_eq!(err.result(), Err(Some(ErrorCode::Forbidden)));
        assert_eq!(SendResponse { code: 0, message_id: None }.result(), Err(None));
        assert_eq!(SendResponse { code: 1, message_id: None }.result(), Err(None));
        for c in ErrorCode::ALL {
            let r = SendResponse::error(c);
            assert_eq!(SendResponse::decode(&r.encode()).unwrap().result(), Err(Some(c)));
        }
        // Negatives.
        let bad = |r: SendResponse| SendResponse::decode(&r.encode());
        assert_eq!(bad(SendResponse { code: 0, message_id: None }), Err(BindingError::Field("SendResponse.message_id")));
        assert_eq!(bad(SendResponse { code: 4403, message_id: Some("x".into()) }), Err(BindingError::Field("SendResponse.message_id")));
        let enc3 = cbor::encode(&Value::Array(vec![Value::Uint(0), Value::text("x"), Value::Null]));
        assert!(SendResponse::decode(&enc3).is_err()); // extra field
        let enc = cbor::encode(&Value::Array(vec![Value::Uint(0), Value::bytes(b"x")]));
        assert!(SendResponse::decode(&enc).is_err()); // bstr id
        let enc = cbor::encode(&Value::Array(vec![Value::Uint(70_000), Value::Null]));
        assert_eq!(SendResponse::decode(&enc), Err(BindingError::Field("SendResponse.code")));
        assert!(SendResponse::decode(&[0x81, 0x00]).is_err()); // missing field
    }
}

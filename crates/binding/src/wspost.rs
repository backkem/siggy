//! HTTPS + WebSocket binding codecs (`specs/binding-https-ws.md`, binding id 0).
//!
//! Info, Admit and Send are HTTPS requests; Connect is a WebSocket. This
//! module parses paths, carries `RequestAuth` in the `Siggy-Auth` header or
//! the `siggy.auth.` subprotocol, encodes the WebSocket control frames and
//! maps error codes onto HTTP responses. It performs no I/O.
//!
//! Header names are lowercase, as HTTP/2 and HTTP/3 put them on the wire;
//! HTTP/1.1 header names are case-insensitive, so the same constants work
//! there.

use siggy_proto::request::is_valid_scheme_id;
use siggy_proto::{AdmissionChallenge, ErrorCode, Offer, Op, RequestAuth, UnixTime, b64};

use crate::error::BindingError;

/// Binding id carried in `RelayHint.binding` (binding-https-ws.md, header).
pub const BINDING_ID: u64 = 0;

/// Request header carrying `base64url(canonical(RequestAuth))` (binding-https-ws.md §2).
pub const AUTH_HEADER: &str = "siggy-auth";
/// Response header carrying the Send `message_id` (binding-https-ws.md §6).
pub const MESSAGE_ID_HEADER: &str = "siggy-message-id";
/// WebSocket subprotocol header (binding-https-ws.md §2).
pub const PROTOCOL_HEADER: &str = "sec-websocket-protocol";
/// `Content-Type` header name (binding-https-ws.md §3, §4, §6, §7).
pub const CONTENT_TYPE_HEADER: &str = "content-type";
/// `Cache-Control` header name, used on Info responses (binding-https-ws.md §3).
pub const CACHE_CONTROL_HEADER: &str = "cache-control";
/// `Cache-Control` value for Info responses (binding-https-ws.md §3).
pub const CACHE_CONTROL_NO_STORE: &str = "no-store";

/// Content type of Info, Admit and CBOR error bodies (binding-https-ws.md §3, §4, §7).
pub const CONTENT_TYPE_CBOR: &str = "application/cbor";
/// Content type of Send request bodies (binding-https-ws.md §6).
pub const CONTENT_TYPE_OCTET_STREAM: &str = "application/octet-stream";
/// Content type of plain error bodies (binding-https-ws.md §7).
pub const CONTENT_TYPE_TEXT: &str = "text/plain";

/// The subprotocol the client offers and the relay answers (binding-https-ws.md §2).
pub const SUBPROTOCOL: &str = "siggy.v1";
/// Prefix of the subprotocol carrying `RequestAuth` (binding-https-ws.md §2).
/// The relay MUST NOT echo it.
pub const AUTH_SUBPROTOCOL_PREFIX: &str = "siggy.auth.";

/// Largest accepted `Siggy-Auth` value, or base64url part of the
/// `siggy.auth.` protocol token (binding-https-ws.md §9).
pub const MAX_AUTH_HEADER: usize = 12 * 1024;
/// Largest accepted Admit body (binding-https-ws.md §9).
pub const MAX_ADMIT_BODY: usize = 16 * 1024;
/// Largest accepted Ring body (specs/doorbell-relay.md §7.4).
pub const MAX_RING_BODY: usize = siggy_proto::ring::MAX_RING_BODY;
/// Largest client text frame on a Listen (specs/doorbell-relay.md §7.4).
pub const MAX_LISTEN_CLIENT_FRAME: usize = 64;
/// Largest accepted Send body at the default ciphertext limit: the maximum
/// envelope size (binding-https-ws.md §9, spec §11.1).
pub const MAX_SEND_BODY: usize = siggy_proto::envelope::MAX_ENVELOPE;

/// Success status of Info and Admit (binding-https-ws.md §3, §4).
pub const STATUS_OK: u16 = 200;
/// Success status of Send (binding-https-ws.md §6).
pub const STATUS_ACCEPTED: u16 = 202;
/// WebSocket close code of a normal close (spec §12.2).
pub const CLOSE_NORMAL: u16 = 1000;

/// Minimum spacing a client keeps between `{"type":"ping"}` frames, in
/// seconds (binding-https-ws.md §5).
pub const PING_INTERVAL_SECS: u64 = 15;

/// A parsed request path (binding-https-ws.md §1).
#[derive(Clone, PartialEq, Eq, Debug)]
pub enum Route {
    /// `GET /v1/info` (binding-https-ws.md §3).
    Info,
    /// `GET /v1/doorbell`: `DoorbellInfo` (specs/doorbell-relay.md §7.1).
    DoorbellInfo,
    /// `/v1/r/{scheme}/{admit|connect|send|listen|ring}` (binding-https-ws.md
    /// §4 to §6, specs/doorbell-relay.md §7.1).
    Op {
        /// The logical operation named by the last segment.
        op: Op,
        /// The room security scheme identifier (spec §3.1, §3.2).
        scheme: String,
    },
}

impl Route {
    /// The HTTP method this route is served on: `GET` for Info, Connect and
    /// Listen, `POST` for Admit, Send and Ring (binding-https-ws.md §1,
    /// specs/doorbell-relay.md §7.1).
    pub fn method(&self) -> &'static str {
        match self {
            Route::Info | Route::DoorbellInfo => "GET",
            Route::Op { op, .. } => op.method().as_str(),
        }
    }
}

/// Parses a request path (binding-https-ws.md §1, spec §3.2).
///
/// Accepts exactly `/v1/info`, `/v1/doorbell` and
/// `/v1/r/{scheme}/{admit|connect|send|listen|ring}`,
/// where `{scheme}` satisfies `[a-z0-9-]{1,16}` (spec §3.1).
///
/// A `/v1/r/…` path with any query string, fragment, extra or empty segment
/// (including a trailing slash), or percent-encoding gives `None`. This
/// guarantees that no authentication or admission material is ever taken
/// from a URL (binding-https-ws.md §2). `/v1/info` carries no authentication,
/// so a query string there (for example a browser cache-buster) is ignored.
/// The caller maps `None` to `not_found`.
pub fn parse_path(path: &str) -> Option<Route> {
    if let Some(rest) = path.strip_prefix("/v1/info") {
        return (rest.is_empty() || rest.starts_with('?')).then_some(Route::Info);
    }
    if let Some(rest) = path.strip_prefix("/v1/doorbell") {
        return (rest.is_empty() || rest.starts_with('?')).then_some(Route::DoorbellInfo);
    }
    let rest = path.strip_prefix("/v1/r/")?;
    // Any byte outside the scheme alphabet ('?', '#', '%', '/', …) fails below;
    // this split leaves exactly two segments or nothing.
    let (scheme, op) = rest.split_once('/')?;
    if !is_valid_scheme_id(scheme) {
        return None;
    }
    let op = Op::from_segment(op)?;
    Some(Route::Op { op, scheme: scheme.to_owned() })
}

/// Encodes `RequestAuth` for the `Siggy-Auth` header: base64url of its
/// canonical CBOR (binding-https-ws.md §2, spec §6.1).
pub fn encode_auth(auth: &RequestAuth) -> String {
    b64::encode(&auth.encode())
}

/// Decodes a `Siggy-Auth` value (binding-https-ws.md §2).
///
/// Strict: values over [`MAX_AUTH_HEADER`] are [`BindingError::TooLarge`]
/// (checked before decoding); non-strict base64url is
/// [`BindingError::Base64`]; non-canonical or mis-shaped CBOR is
/// [`BindingError::Cbor`].
pub fn decode_auth(value: &str) -> Result<RequestAuth, BindingError> {
    if value.len() > MAX_AUTH_HEADER {
        return Err(BindingError::TooLarge);
    }
    let bytes = b64::decode(value).ok_or(BindingError::Base64)?;
    Ok(RequestAuth::decode(&bytes)?)
}

/// The `siggy.auth.<base64url(RequestAuth)>` protocol token a browser
/// offers alongside [`SUBPROTOCOL`] (binding-https-ws.md §2).
pub fn auth_subprotocol(auth: &RequestAuth) -> String {
    let mut s = String::from(AUTH_SUBPROTOCOL_PREFIX);
    s.push_str(&encode_auth(auth));
    s
}

/// The full `Sec-WebSocket-Protocol` request value a browser client offers:
/// `siggy.v1, siggy.auth.<…>` (binding-https-ws.md §2).
pub fn client_subprotocols(auth: &RequestAuth) -> [String; 2] {
    [SUBPROTOCOL.to_owned(), auth_subprotocol(auth)]
}

/// What a `Sec-WebSocket-Protocol` header offered.
struct Offered {
    v1: bool,
    auth: Option<RequestAuth>,
}

fn scan_subprotocols(header: &str) -> Result<Offered, BindingError> {
    let mut v1 = false;
    let mut auth_token: Option<&str> = None;
    for token in header.split(',') {
        let token = token.trim_matches(|c| c == ' ' || c == '\t');
        if token == SUBPROTOCOL {
            v1 = true;
        } else if let Some(value) = token.strip_prefix(AUTH_SUBPROTOCOL_PREFIX)
            && auth_token.replace(value).is_some()
        {
            return Err(BindingError::DuplicateAuth);
        }
        // Empty and unrelated tokens are ignored.
    }
    let auth = auth_token.map(decode_auth).transpose()?;
    Ok(Offered { v1, auth })
}

/// Parses a `Sec-WebSocket-Protocol` request header (binding-https-ws.md §2).
///
/// The header is a comma-separated list; spaces and tabs around each token
/// are trimmed, empty tokens and unrelated protocols are ignored. Tokens are
/// case-sensitive (RFC 6455 §4.1).
///
/// - `siggy.v1` must be offered, otherwise [`BindingError::MissingSubprotocol`];
///   the relay answers with exactly [`SUBPROTOCOL`] and never echoes the auth token.
/// - At most one `siggy.auth.*` token, otherwise [`BindingError::DuplicateAuth`].
/// - The auth token is decoded as by [`decode_auth`].
///
/// Returns the offered `RequestAuth`, if any.
pub fn parse_subprotocols(header: &str) -> Result<Option<RequestAuth>, BindingError> {
    let offered = scan_subprotocols(header)?;
    if !offered.v1 {
        return Err(BindingError::MissingSubprotocol);
    }
    Ok(offered.auth)
}

/// The authentication of a Connect upgrade request (binding-https-ws.md §2, §5).
#[derive(Clone, PartialEq, Eq, Debug)]
pub struct ConnectAuth {
    /// The request's single `RequestAuth`.
    pub auth: RequestAuth,
    /// Whether the relay must answer `Sec-WebSocket-Protocol: siggy.v1`
    /// (true when the client offered it).
    pub answer_subprotocol: bool,
}

/// Extracts the `RequestAuth` of a Connect upgrade from its `Siggy-Auth`
/// and `Sec-WebSocket-Protocol` headers (binding-https-ws.md §2, §5).
///
/// `RequestAuth` must be carried exactly once: both carriers is
/// [`BindingError::DuplicateAuth`], neither is [`BindingError::MissingAuth`].
/// A `siggy.auth.` token requires `siggy.v1` alongside it
/// ([`BindingError::MissingSubprotocol`]). A header-authenticated client may
/// omit the protocol header or offer unrelated protocols.
pub fn connect_auth(auth_header: Option<&str>, protocol_header: Option<&str>) -> Result<ConnectAuth, BindingError> {
    let offered = match protocol_header {
        Some(h) => scan_subprotocols(h)?,
        None => Offered { v1: false, auth: None },
    };
    if offered.auth.is_some() && !offered.v1 {
        return Err(BindingError::MissingSubprotocol);
    }
    let auth = match (auth_header, offered.auth) {
        (Some(_), Some(_)) => return Err(BindingError::DuplicateAuth),
        (Some(h), None) => decode_auth(h)?,
        (None, Some(a)) => a,
        (None, None) => return Err(BindingError::MissingAuth),
    };
    Ok(ConnectAuth { auth, answer_subprotocol: offered.v1 })
}

/// A WebSocket text frame (binding-https-ws.md §5).
///
/// Relay to client: `{"type":"subscribed","expires_at":<unix-time>}`.
/// Client to relay: `{"type":"ping"}`. Binary frames carry envelopes and are
/// not control frames.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum ControlFrame {
    /// The `Subscribed(expires_at)` event (spec §12.1). Unsigned relay control.
    Subscribed {
        /// When the relay will close the connection (spec §15).
        expires_at: UnixTime,
    },
    /// A client keep-alive, at most once every [`PING_INTERVAL_SECS`].
    Ping,
}

impl ControlFrame {
    /// The exact JSON text of this frame (binding-https-ws.md §5), with no
    /// whitespace: `{"type":"subscribed","expires_at":N}` or `{"type":"ping"}`.
    pub fn to_json(&self) -> String {
        match self {
            ControlFrame::Subscribed { expires_at } => {
                format!("{{\"type\":\"subscribed\",\"expires_at\":{expires_at}}}")
            }
            ControlFrame::Ping => String::from("{\"type\":\"ping\"}"),
        }
    }

    /// Parses a text frame (binding-https-ws.md §5).
    ///
    /// Accepts any valid JSON spelling of the two forms (whitespace and key
    /// order are free), but nothing else: an unknown `type`, a missing or
    /// extra member, or an `expires_at` that is not an unsigned integer is
    /// [`BindingError::ControlFrame`].
    pub fn from_json(s: &str) -> Result<Self, BindingError> {
        let value: serde_json::Value = serde_json::from_str(s).map_err(|_| BindingError::ControlFrame)?;
        let obj = value.as_object().ok_or(BindingError::ControlFrame)?;
        match obj.get("type").and_then(serde_json::Value::as_str) {
            Some("ping") if obj.len() == 1 => Ok(ControlFrame::Ping),
            Some("subscribed") if obj.len() == 2 => {
                let expires_at = obj.get("expires_at").and_then(serde_json::Value::as_u64).ok_or(BindingError::ControlFrame)?;
                Ok(ControlFrame::Subscribed { expires_at })
            }
            _ => Err(BindingError::ControlFrame),
        }
    }
}

/// Whether `s` is a text frame of a type this binding does not define: a
/// JSON object whose `type` is a string other than `subscribed`, `ping` and
/// `pong`. Clients ignore such frames, so that a relay can add frame types
/// later (binding-https-ws.md §5, doorbell-relay.md §7.2); the relay still
/// refuses them from clients.
pub fn is_unknown_frame_type(s: &str) -> bool {
    let Ok(serde_json::Value::Object(obj)) = serde_json::from_str::<serde_json::Value>(s) else {
        return false;
    };
    matches!(obj.get("type"), Some(serde_json::Value::String(t)) if !matches!(t.as_str(), "subscribed" | "ping" | "pong"))
}

/// A relay-to-client text frame on a Listen (specs/doorbell-relay.md §7.2):
/// `subscribed` as on Connect, and `pong`, the answer to a client's `ping`.
/// On a Connect a `pong` is not a valid frame: [`ControlFrame`] refuses it.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum ListenFrame {
    /// The `Subscribed(expires_at)` event.
    Subscribed {
        /// When the relay will close the Listen.
        expires_at: UnixTime,
    },
    /// `{"type":"pong"}`: a keepalive answered (specs/doorbell-relay.md §7.3).
    Pong,
}

/// The exact text of the relay's `pong` (specs/doorbell-relay.md §7.2).
pub const PONG_FRAME: &str = "{\"type\":\"pong\"}";

impl ListenFrame {
    /// The exact JSON text of this frame, with no whitespace.
    pub fn to_json(&self) -> String {
        match self {
            ListenFrame::Subscribed { expires_at } => ControlFrame::Subscribed { expires_at: *expires_at }.to_json(),
            ListenFrame::Pong => String::from(PONG_FRAME),
        }
    }

    /// Parses a relay text frame on a Listen: any valid JSON spelling of the
    /// two forms, nothing else ([`BindingError::ControlFrame`]).
    pub fn from_json(s: &str) -> Result<Self, BindingError> {
        let value: serde_json::Value = serde_json::from_str(s).map_err(|_| BindingError::ControlFrame)?;
        let obj = value.as_object().ok_or(BindingError::ControlFrame)?;
        if obj.len() == 1 && obj.get("type").and_then(serde_json::Value::as_str) == Some("pong") {
            return Ok(ListenFrame::Pong);
        }
        match ControlFrame::from_json(s)? {
            ControlFrame::Subscribed { expires_at } => Ok(ListenFrame::Subscribed { expires_at }),
            ControlFrame::Ping => Err(BindingError::ControlFrame),
        }
    }
}

/// The HTTP status of an error code (spec §12.2, binding-https-ws.md §7).
///
/// `session_expired` and `slow_consumer` have no HTTP status in spec §12.2:
/// they only end established connections (close codes 4001, 4002). Should a
/// host ever need to report one on an HTTP response, for example before a
/// WebSocket upgrade, it gets `400`.
pub fn status(code: ErrorCode) -> u16 {
    code.http_status().unwrap_or(400)
}

/// An HTTP error response (binding-https-ws.md §7).
#[derive(Clone, PartialEq, Eq, Debug)]
pub struct ErrorResponse {
    /// The HTTP status, from [`status`].
    pub status: u16,
    /// The `Content-Type`: [`CONTENT_TYPE_CBOR`] or [`CONTENT_TYPE_TEXT`].
    pub content_type: &'static str,
    /// The body.
    pub body: Vec<u8>,
}

/// Builds the error response for `code` (binding-https-ws.md §4, §7, spec §12.2).
///
/// - `admission_required` and `admission_rejected`: a canonical
///   `AdmissionChallenge` with the close code (4402 or 4412) and `offers`,
///   which the caller sets to the failed operation's policy list (or the
///   `grants` list for Admit).
/// - Any other code: the code name as `text/plain`; `offers` is ignored.
pub fn error_response(code: ErrorCode, offers: &[Offer]) -> ErrorResponse {
    match code {
        ErrorCode::AdmissionRequired | ErrorCode::AdmissionRejected => ErrorResponse {
            status: status(code),
            content_type: CONTENT_TYPE_CBOR,
            body: AdmissionChallenge { code: u64::from(code.close_code()), offers: offers.to_vec() }.encode(),
        },
        _ => ErrorResponse { status: status(code), content_type: CONTENT_TYPE_TEXT, body: code.name().as_bytes().to_vec() },
    }
}

/// CORS header names and values (binding-https-ws.md §8).
///
/// The relay answers preflights on `/v1/…` with `ALLOW_ORIGIN`,
/// `ALLOW_METHODS`, `ALLOW_HEADERS` (plus the native request headers of
/// every offered scheme) and `MAX_AGE`; every response exposes
/// `EXPOSE_HEADERS` (plus offered schemes' native response headers).
/// Credentials are never used, so `Access-Control-Allow-Credentials` is
/// never sent.
pub mod cors {
    /// `Access-Control-Allow-Origin` (binding-https-ws.md §8).
    pub const ALLOW_ORIGIN_HEADER: &str = "access-control-allow-origin";
    /// `Access-Control-Allow-Methods` (binding-https-ws.md §8).
    pub const ALLOW_METHODS_HEADER: &str = "access-control-allow-methods";
    /// `Access-Control-Allow-Headers` (binding-https-ws.md §8).
    pub const ALLOW_HEADERS_HEADER: &str = "access-control-allow-headers";
    /// `Access-Control-Max-Age` (binding-https-ws.md §8).
    pub const MAX_AGE_HEADER: &str = "access-control-max-age";
    /// `Access-Control-Expose-Headers` (binding-https-ws.md §8).
    pub const EXPOSE_HEADERS_HEADER: &str = "access-control-expose-headers";

    /// Any origin (binding-https-ws.md §8).
    pub const ALLOW_ORIGIN: &str = "*";
    /// Allowed methods (binding-https-ws.md §8).
    pub const ALLOW_METHODS: &str = "GET, POST";
    /// Allowed request headers, before scheme-native additions (binding-https-ws.md §8).
    pub const ALLOW_HEADERS: &str = "content-type, siggy-auth";
    /// Preflight cache lifetime in seconds; the spec requires at least 3600
    /// (binding-https-ws.md §8).
    pub const MAX_AGE: &str = "3600";
    /// Exposed response headers, before scheme-native additions (binding-https-ws.md §8).
    pub const EXPOSE_HEADERS: &str = "siggy-message-id, date";
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;
    use siggy_proto::Admission;

    #[test]
    fn unknown_frame_types() {
        for s in [r#"{"type":"other"}"#, r#"{"type":"news","at":1}"#, r#"{ "type" : "x" }"#] {
            assert!(is_unknown_frame_type(s), "{s}");
            assert!(ControlFrame::from_json(s).is_err() && ListenFrame::from_json(s).is_err(), "{s}");
        }
        for s in [r#"{"type":"ping"}"#, r#"{"type":"pong"}"#, r#"{"type":"subscribed"}"#, r#"{"type":5}"#, r#"{}"#, "[]", "x", ""] {
            assert!(!is_unknown_frame_type(s), "{s}");
        }
    }

    #[test]
    fn doorbell_paths_and_frames() {
        assert_eq!(parse_path("/v1/doorbell"), Some(Route::DoorbellInfo));
        assert_eq!(parse_path("/v1/doorbell?x=1"), Some(Route::DoorbellInfo));
        assert_eq!(parse_path("/v1/doorbellx"), None);
        assert_eq!(parse_path("/v1/r/pk/listen"), Some(Route::Op { op: Op::Listen, scheme: "pk".into() }));
        assert_eq!(parse_path("/v1/r/pk/ring"), Some(Route::Op { op: Op::Ring, scheme: "pk".into() }));
        assert_eq!(parse_path("/v1/r/pk/ring?room=1"), None, "nothing of a room in a URL");
        assert_eq!(Route::DoorbellInfo.method(), "GET");
        assert_eq!(ListenFrame::Pong.to_json(), PONG_FRAME);
        assert_eq!(ListenFrame::from_json(" { \"type\" : \"pong\" } ").unwrap(), ListenFrame::Pong);
        assert_eq!(
            ListenFrame::from_json("{\"type\":\"subscribed\",\"expires_at\":9}").unwrap(),
            ListenFrame::Subscribed { expires_at: 9 }
        );
        assert!(ListenFrame::from_json("{\"type\":\"pong\",\"x\":1}").is_err());
        assert!(ListenFrame::from_json("{\"type\":\"ping\"}").is_err(), "the relay never pings in text");
        assert!(ControlFrame::from_json(PONG_FRAME).is_err(), "no pong on a Connect");
    }

    fn auth() -> RequestAuth {
        RequestAuth {
            credential: vec![0xa5; 40],
            timestamp: 1_700_000_000,
            request_nonce: [7; 16],
            proof: vec![0x11; 64],
            admission: Some(Admission { scheme: "pow".into(), credential: vec![0; 8] }),
        }
    }

    fn op(op: Op, scheme: &str) -> Option<Route> {
        Some(Route::Op { op, scheme: scheme.into() })
    }

    #[test]
    fn paths_valid() {
        assert_eq!(parse_path("/v1/info"), Some(Route::Info));
        assert_eq!(parse_path("/v1/info?t=1"), Some(Route::Info));
        assert_eq!(parse_path("/v1/r/pk/connect"), op(Op::Connect, "pk"));
        assert_eq!(parse_path("/v1/r/pk/send"), op(Op::Send, "pk"));
        assert_eq!(parse_path("/v1/r/x-test/admit"), op(Op::Admit, "x-test"));
        assert_eq!(parse_path("/v1/r/a-1/send"), op(Op::Send, "a-1"));
        assert_eq!(parse_path("/v1/r/abcdefghijklmnop/send"), op(Op::Send, "abcdefghijklmnop"));
    }

    #[test]
    fn paths_invalid() {
        for p in [
            "",
            "/",
            "/v1",
            "/v1/",
            "/v1/info/",
            "/v1/infox",
            "/v1/Info",
            "/v2/info",
            "v1/info",
            "/v1/r",
            "/v1/r/",
            "/v1/r/pk",
            "/v1/r/pk/",
            "/v1/r//connect",
            "/v1/r/PK/connect",
            "/v1/r/Pk/connect",
            "/v1/r/abcdefghijklmnopq/send", // 17 chars
            "/v1/r/pk/connect/",
            "/v1/r/pk/connect?x=1",
            "/v1/r/pk/connect?",
            "/v1/r/pk/send?auth=AAAA",
            "/v1/r/pk?x=/send",
            "/v1/r/pk/connect#frag",
            "/v1/r/pk/connect/extra",
            "/v1/r/pk/extra/connect",
            "/v1/r/pk/info",
            "/v1/r/pk/Connect",
            "/v1/r/pk/receive",
            "/v1/r/%70k/connect",
            "/v1/r/p_k/connect",
            "/v1/r/pk%2Fx/connect",
            "//v1/r/pk/connect",
            "/v1/r/pk//connect",
            " /v1/r/pk/connect",
            "/v1/r/pk/connect ",
        ] {
            assert_eq!(parse_path(p), None, "{p:?}");
        }
    }

    #[test]
    fn route_methods() {
        assert_eq!(Route::Info.method(), "GET");
        assert_eq!(op(Op::Connect, "pk").map(|r| r.method()), Some("GET"));
        assert_eq!(op(Op::Send, "pk").map(|r| r.method()), Some("POST"));
        assert_eq!(op(Op::Admit, "pk").map(|r| r.method()), Some("POST"));
    }

    #[test]
    fn auth_roundtrip() {
        let a = auth();
        let v = encode_auth(&a);
        assert!(v.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_'));
        assert_eq!(decode_auth(&v).unwrap(), a);
        let none = RequestAuth { admission: None, ..auth() };
        assert_eq!(decode_auth(&encode_auth(&none)).unwrap(), none);
    }

    #[test]
    fn auth_size_limit() {
        // A value exactly at the limit is decoded (and here fails as CBOR, not size).
        let mut big = RequestAuth { credential: Vec::new(), ..auth() };
        let base = encode_auth(&big).len();
        // Grow the credential until the encoding is just at / over the limit.
        big.credential = vec![0; (MAX_AUTH_HEADER - base) * 3 / 4];
        while encode_auth(&big).len() <= MAX_AUTH_HEADER {
            big.credential.push(0);
        }
        let over = encode_auth(&big);
        assert!(over.len() > MAX_AUTH_HEADER);
        assert_eq!(decode_auth(&over), Err(BindingError::TooLarge));
        big.credential.pop();
        let at = encode_auth(&big);
        assert!(at.len() <= MAX_AUTH_HEADER);
        assert_eq!(decode_auth(&at).unwrap(), big);
        // The size check precedes decoding.
        assert_eq!(decode_auth(&"!".repeat(MAX_AUTH_HEADER + 1)), Err(BindingError::TooLarge));
    }

    #[test]
    fn auth_bad_base64() {
        let v = encode_auth(&auth());
        assert_eq!(decode_auth(&format!("{v}=")), Err(BindingError::Base64));
        assert_eq!(decode_auth(&format!(" {v}")), Err(BindingError::Base64));
        assert_eq!(decode_auth("AQ+/"), Err(BindingError::Base64));
        assert_eq!(decode_auth("AR"), Err(BindingError::Base64)); // non-zero trailing bits
        assert!(matches!(decode_auth(""), Err(BindingError::Cbor(_))));
    }

    #[test]
    fn auth_non_canonical_cbor() {
        let mut bytes = auth().encode();
        // Array head 0x85 re-encoded non-canonically as 0x98 0x05.
        assert_eq!(bytes[0], 0x85);
        bytes.splice(0..1, [0x98, 0x05]);
        assert_eq!(decode_auth(&b64::encode(&bytes)), Err(BindingError::Cbor(siggy_proto::DecodeError::NonCanonical)));
        // Trailing bytes.
        let mut t = auth().encode();
        t.push(0);
        assert_eq!(decode_auth(&b64::encode(&t)), Err(BindingError::Cbor(siggy_proto::DecodeError::TrailingBytes)));
        // Wrong shape: nonce of 15 bytes.
        let bad = RequestAuth { request_nonce: [0; 16], ..auth() }.encode();
        let mut v = siggy_proto::cbor::decode(&bad).unwrap().into_array("x").unwrap();
        v[2] = siggy_proto::Value::bytes(&[0; 15]);
        let enc = siggy_proto::cbor::encode(&siggy_proto::Value::Array(v));
        assert!(matches!(decode_auth(&b64::encode(&enc)), Err(BindingError::Cbor(siggy_proto::DecodeError::Shape(_)))));
    }

    #[test]
    fn subprotocol_token() {
        let t = auth_subprotocol(&auth());
        assert!(t.starts_with("siggy.auth."));
        assert_eq!(&t[AUTH_SUBPROTOCOL_PREFIX.len()..], encode_auth(&auth()));
        let [a, b] = client_subprotocols(&auth());
        assert_eq!(a, "siggy.v1");
        assert_eq!(b, t);
    }

    #[test]
    fn subprotocols_valid() {
        let t = auth_subprotocol(&auth());
        assert_eq!(parse_subprotocols(&format!("siggy.v1, {t}")).unwrap(), Some(auth()));
        assert_eq!(parse_subprotocols(&format!("{t},siggy.v1")).unwrap(), Some(auth()));
        assert_eq!(parse_subprotocols(&format!("  siggy.v1 ,\t{t}\t ")).unwrap(), Some(auth()));
        assert_eq!(parse_subprotocols(&format!("chat, siggy.v1, {t}, mqtt")).unwrap(), Some(auth()));
        assert_eq!(parse_subprotocols("siggy.v1").unwrap(), None);
        assert_eq!(parse_subprotocols("siggy.v1, ,").unwrap(), None);
        assert_eq!(parse_subprotocols("siggy.v1, siggy.v1").unwrap(), None);
        assert_eq!(parse_subprotocols("siggy.v2, siggy.v1").unwrap(), None);
    }

    #[test]
    fn subprotocols_invalid() {
        let t = auth_subprotocol(&auth());
        assert_eq!(parse_subprotocols(&t), Err(BindingError::MissingSubprotocol));
        assert_eq!(parse_subprotocols(""), Err(BindingError::MissingSubprotocol));
        assert_eq!(parse_subprotocols("chat, mqtt"), Err(BindingError::MissingSubprotocol));
        assert_eq!(parse_subprotocols("SIGGY.V1"), Err(BindingError::MissingSubprotocol));
        assert_eq!(parse_subprotocols("siggy.v1x"), Err(BindingError::MissingSubprotocol));
        assert_eq!(parse_subprotocols(&format!("siggy.v1, {t}, {t}")), Err(BindingError::DuplicateAuth));
        assert_eq!(parse_subprotocols(&format!("siggy.v1, {t}, siggy.auth.")), Err(BindingError::DuplicateAuth));
        assert!(matches!(parse_subprotocols("siggy.v1, siggy.auth."), Err(BindingError::Cbor(_))));
        assert_eq!(parse_subprotocols("siggy.v1, siggy.auth.AQ=="), Err(BindingError::Base64));
        let big = format!("siggy.v1, siggy.auth.{}", "A".repeat(MAX_AUTH_HEADER + 1));
        assert_eq!(parse_subprotocols(&big), Err(BindingError::TooLarge));
    }

    #[test]
    fn connect_auth_carriers() {
        let h = encode_auth(&auth());
        let t = format!("siggy.v1, {}", auth_subprotocol(&auth()));

        let c = connect_auth(Some(&h), None).unwrap();
        assert_eq!(c, ConnectAuth { auth: auth(), answer_subprotocol: false });
        let c = connect_auth(Some(&h), Some("siggy.v1")).unwrap();
        assert!(c.answer_subprotocol);
        let c = connect_auth(Some(&h), Some("chat")).unwrap();
        assert!(!c.answer_subprotocol);
        let c = connect_auth(None, Some(&t)).unwrap();
        assert_eq!(c, ConnectAuth { auth: auth(), answer_subprotocol: true });

        assert_eq!(connect_auth(Some(&h), Some(&t)), Err(BindingError::DuplicateAuth));
        assert_eq!(connect_auth(None, None), Err(BindingError::MissingAuth));
        assert_eq!(connect_auth(None, Some("siggy.v1")), Err(BindingError::MissingAuth));
        assert_eq!(connect_auth(None, Some(&auth_subprotocol(&auth()))), Err(BindingError::MissingSubprotocol));
        assert_eq!(connect_auth(Some("AQ=="), None), Err(BindingError::Base64));
    }

    #[test]
    fn control_frames_exact() {
        let s = ControlFrame::Subscribed { expires_at: 1_700_000_060 };
        assert_eq!(s.to_json(), r#"{"type":"subscribed","expires_at":1700000060}"#);
        assert_eq!(ControlFrame::Ping.to_json(), r#"{"type":"ping"}"#);
        assert_eq!(ControlFrame::from_json(&s.to_json()).unwrap(), s);
        assert_eq!(ControlFrame::from_json(&ControlFrame::Ping.to_json()).unwrap(), ControlFrame::Ping);
        let max = ControlFrame::Subscribed { expires_at: u64::MAX };
        assert_eq!(ControlFrame::from_json(&max.to_json()).unwrap(), max);
        assert_eq!(
            ControlFrame::from_json(r#" { "expires_at" : 5 , "type" : "subscribed" } "#).unwrap(),
            ControlFrame::Subscribed { expires_at: 5 }
        );
    }

    #[test]
    fn control_frames_invalid() {
        for s in [
            "",
            "null",
            "[]",
            "\"ping\"",
            "{}",
            r#"{"type":"pong"}"#,
            r#"{"type":"PING"}"#,
            r#"{"type":1}"#,
            r#"{"type":"ping","x":1}"#,
            r#"{"type":"subscribed"}"#,
            r#"{"type":"subscribed","expires_at":-1}"#,
            r#"{"type":"subscribed","expires_at":1.5}"#,
            r#"{"type":"subscribed","expires_at":"5"}"#,
            r#"{"type":"subscribed","expires_at":null}"#,
            r#"{"type":"subscribed","expires_at":18446744073709551616}"#,
            r#"{"type":"subscribed","expires_at":5,"x":1}"#,
            r#"{"type":"subscribed","when":5}"#,
            r#"{"type":"deliver","expires_at":5}"#,
            r#"{"type":"ping"} x"#,
        ] {
            assert_eq!(ControlFrame::from_json(s), Err(BindingError::ControlFrame), "{s:?}");
        }
    }

    #[test]
    fn every_status() {
        let expect = [
            (ErrorCode::BadRequest, 400),
            (ErrorCode::Unauthorized, 401),
            (ErrorCode::ClockSkew, 401),
            (ErrorCode::AdmissionRequired, 402),
            (ErrorCode::AdmissionRejected, 402),
            (ErrorCode::Forbidden, 403),
            (ErrorCode::NotFound, 404),
            (ErrorCode::TooLarge, 413),
            (ErrorCode::PlaintextSuspected, 422),
            (ErrorCode::RateLimited, 429),
            (ErrorCode::Internal, 500),
            (ErrorCode::AdmissionUnavailable, 502),
            (ErrorCode::Unavailable, 503),
            (ErrorCode::SessionExpired, 400),
            (ErrorCode::SlowConsumer, 400),
        ];
        assert_eq!(expect.len(), ErrorCode::ALL.len());
        for (code, st) in expect {
            assert_eq!(status(code), st, "{code}");
        }
    }

    #[test]
    fn error_bodies() {
        let offers = vec![Offer { scheme: "pow".into(), params: vec![0x81, 0x10], max_connection_age: Some(30) }];
        for code in ErrorCode::ALL {
            let r = error_response(code, &offers);
            assert_eq!(r.status, status(code));
            match code {
                ErrorCode::AdmissionRequired | ErrorCode::AdmissionRejected => {
                    assert_eq!(r.content_type, "application/cbor");
                    let ch = AdmissionChallenge::decode(&r.body).unwrap();
                    assert_eq!(ch.code, u64::from(code.close_code()));
                    assert_eq!(ch.offers, offers);
                }
                _ => {
                    assert_eq!(r.content_type, "text/plain");
                    assert_eq!(r.body, code.name().as_bytes());
                }
            }
        }
        let r = error_response(ErrorCode::AdmissionRequired, &[]);
        assert_eq!(AdmissionChallenge::decode(&r.body).unwrap(), AdmissionChallenge { code: 4402, offers: vec![] });
        let r = error_response(ErrorCode::AdmissionRejected, &[]);
        assert_eq!(AdmissionChallenge::decode(&r.body).unwrap().code, 4412);
    }

    #[test]
    fn constants() {
        for h in [AUTH_HEADER, MESSAGE_ID_HEADER, PROTOCOL_HEADER, CONTENT_TYPE_HEADER, CACHE_CONTROL_HEADER] {
            assert_eq!(h, h.to_ascii_lowercase());
        }
        assert_eq!(cors::ALLOW_ORIGIN, "*");
        assert_eq!(cors::ALLOW_METHODS, "GET, POST");
        assert!(cors::ALLOW_HEADERS.split(", ").any(|h| h == AUTH_HEADER));
        assert!(cors::ALLOW_HEADERS.split(", ").any(|h| h == CONTENT_TYPE_HEADER));
        assert_eq!(cors::EXPOSE_HEADERS, "siggy-message-id, date");
        assert!(cors::MAX_AGE.parse::<u32>().unwrap() >= 3600);
        assert_eq!(MAX_SEND_BODY, 49_235);
        assert_eq!(MAX_AUTH_HEADER, 12_288);
    }
}

//! Request authentication structures (spec §6).

use alloc::format;
use alloc::string::String;
use alloc::vec;
use alloc::vec::Vec;

use crate::admission::Admission;
use crate::cbor::{self, DecodeError, Fields, Value};
use crate::hash::sha256;
use crate::types::UnixTime;

/// Logical relay operations that carry request authentication (spec §6.2).
#[derive(Clone, Copy, PartialEq, Eq, Hash, Debug)]
pub enum Op {
    /// Admit: exchanges a grant credential for a ticket (spec §7.4).
    Admit,
    /// Connect: subscribes to the caller's channel (spec §12.1).
    Connect,
    /// Send: publishes an envelope to the peer's channel (spec §12.1).
    Send,
    /// The doorbell's Listen (specs/doorbell-relay.md §4.2).
    Listen,
    /// The doorbell's Ring (specs/doorbell-relay.md §4.3).
    Ring,
}

/// HTTP-style method bound into the request proof.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Method {
    /// `"GET"`.
    Get,
    /// `"POST"`.
    Post,
}

impl Method {
    /// The method as the request proof carries it: `"GET"` or `"POST"`.
    pub fn as_str(self) -> &'static str {
        match self {
            Method::Get => "GET",
            Method::Post => "POST",
        }
    }
}

impl Op {
    /// The method bound into this operation's request proof.
    pub fn method(self) -> Method {
        match self {
            Op::Connect | Op::Listen => Method::Get,
            Op::Admit | Op::Send | Op::Ring => Method::Post,
        }
    }

    /// Last path segment.
    pub fn segment(self) -> &'static str {
        match self {
            Op::Admit => "admit",
            Op::Connect => "connect",
            Op::Send => "send",
            Op::Listen => "listen",
            Op::Ring => "ring",
        }
    }

    /// The operation whose last path segment is `s`, if any.
    pub fn from_segment(s: &str) -> Option<Op> {
        match s {
            "admit" => Some(Op::Admit),
            "connect" => Some(Op::Connect),
            "send" => Some(Op::Send),
            "listen" => Some(Op::Listen),
            "ring" => Some(Op::Ring),
            _ => None,
        }
    }

    /// `/v1/r/{scheme}/{op}`: the canonical path. It names the room security
    /// scheme, never the room (spec §3.2).
    pub fn canonical_path(self, scheme: &str) -> String {
        format!("/v1/r/{scheme}/{}", self.segment())
    }
}

/// `RequestAuth` (spec §6.1): everything a request carries besides its body.
#[derive(Clone, PartialEq, Eq, Debug)]
pub struct RequestAuth {
    /// `credential`: the scheme-defined room credential (`pk`: a
    /// `SignedCapability`).
    pub credential: Vec<u8>,
    /// `timestamp`: when the request was made, checked against the window
    /// (spec §9).
    pub timestamp: UnixTime,
    /// `request_nonce`: 16 random bytes, fresh per request.
    pub request_nonce: [u8; 16],
    /// `proof`: the scheme-defined proof over `canonical(RequestProof)`
    /// (`pk`: an Ed25519 signature).
    pub proof: Vec<u8>,
    /// `admission`: the inline admission credential, if any (spec §7.3). The
    /// proof does not cover it.
    pub admission: Option<Admission>,
}

impl RequestAuth {
    /// The CBOR value, in the field order of the CDDL.
    pub fn to_value(&self) -> Value {
        Value::Array(vec![
            Value::bytes(&self.credential),
            Value::Uint(self.timestamp),
            Value::bytes(&self.request_nonce),
            Value::bytes(&self.proof),
            match &self.admission {
                Some(a) => a.to_value(),
                None => Value::Null,
            },
        ])
    }

    /// Decodes from a CBOR value, checking its shape.
    pub fn from_value(v: Value) -> Result<Self, DecodeError> {
        let mut f = Fields::new(v, 5, "RequestAuth")?;
        Ok(RequestAuth {
            credential: f.next()?.into_bytes("RequestAuth.credential")?,
            timestamp: f.next()?.into_uint("RequestAuth.timestamp")?,
            request_nonce: f.next()?.into_array_n("RequestAuth.request_nonce")?,
            proof: f.next()?.into_bytes("RequestAuth.proof")?,
            admission: f.next()?.into_option(Admission::from_value)?,
        })
    }

    /// `canonical(RequestAuth)`.
    pub fn encode(&self) -> Vec<u8> {
        cbor::encode(&self.to_value())
    }

    /// Strictly decodes `canonical(RequestAuth)` (spec §5).
    pub fn decode(bytes: &[u8]) -> Result<Self, DecodeError> {
        Self::from_value(cbor::decode(bytes)?)
    }
}

/// `RequestProof` (spec §6.2): what the room security scheme authenticates.
#[derive(Clone, PartialEq, Eq, Debug)]
pub struct RequestProof {
    /// `method`: the operation's method.
    pub method: Method,
    /// `canonical_path`: `/v1/r/{scheme}/{op}`, with no query string and no
    /// trailing slash.
    pub canonical_path: String,
    /// `timestamp`: as in `RequestAuth`.
    pub timestamp: UnixTime,
    /// `request_nonce`: as in `RequestAuth`.
    pub request_nonce: [u8; 16],
    /// `body_hash`: SHA-256 of the request body.
    pub body_hash: [u8; 32],
    /// `credential_hash`: SHA-256 of `RequestAuth.credential`; it binds the room.
    pub credential_hash: [u8; 32],
}

impl RequestProof {
    /// Builds the proof for `op` on `scheme` with the given body and auth fields.
    pub fn new(op: Op, scheme: &str, credential: &[u8], timestamp: UnixTime, request_nonce: [u8; 16], body: &[u8]) -> Self {
        RequestProof {
            method: op.method(),
            canonical_path: op.canonical_path(scheme),
            timestamp,
            request_nonce,
            body_hash: sha256(body),
            credential_hash: sha256(credential),
        }
    }

    /// `canonical(RequestProof)`: the bytes a proof signs.
    pub fn encode(&self) -> Vec<u8> {
        cbor::encode(&Value::Array(vec![
            Value::text("siggy-req"),
            Value::Uint(crate::VERSION),
            Value::text(self.method.as_str()),
            Value::text(&self.canonical_path),
            Value::Uint(self.timestamp),
            Value::bytes(&self.request_nonce),
            Value::bytes(&self.body_hash),
            Value::bytes(&self.credential_hash),
        ]))
    }
}

/// A binding-independent request, as relay-core consumes it (docs/implementation.md §4).
#[derive(Clone, PartialEq, Eq, Debug)]
pub struct LogicalRequest {
    /// The logical operation.
    pub op: Op,
    /// Room security scheme identifier from the path.
    pub scheme: String,
    /// The request's authentication, decoded from the binding.
    pub auth: RequestAuth,
    /// The request body: empty for Connect and Listen.
    pub body: Vec<u8>,
}

impl LogicalRequest {
    /// The request proof this request's `auth.proof` must authenticate.
    pub fn proof(&self) -> RequestProof {
        RequestProof::new(self.op, &self.scheme, &self.auth.credential, self.auth.timestamp, self.auth.request_nonce, &self.body)
    }
}

/// Validates a scheme identifier: `[a-z0-9-]{1,16}` (spec §3.1).
pub fn is_valid_scheme_id(s: &str) -> bool {
    !s.is_empty() && s.len() <= 16 && s.bytes().all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;

    #[test]
    fn paths_name_the_scheme_only() {
        assert_eq!(Op::Connect.canonical_path("pk"), "/v1/r/pk/connect");
        assert_eq!(Op::Send.method(), Method::Post);
        assert_eq!(Op::Listen.canonical_path("pk"), "/v1/r/pk/listen");
        assert_eq!(Op::Ring.canonical_path("pk"), "/v1/r/pk/ring");
        assert_eq!((Op::Listen.method(), Op::Ring.method()), (Method::Get, Method::Post));
        assert_eq!(Op::from_segment("listen"), Some(Op::Listen));
        assert!(is_valid_scheme_id("pk"));
        assert!(is_valid_scheme_id("x-test"));
        assert!(!is_valid_scheme_id("PK"));
        assert!(!is_valid_scheme_id(""));
        assert!(!is_valid_scheme_id("a/b"));
    }

    #[test]
    fn request_auth_roundtrip() {
        let a = RequestAuth {
            credential: vec![1, 2],
            timestamp: 1_700_000_000,
            request_nonce: [9; 16],
            proof: vec![3; 64],
            admission: Some(Admission { scheme: String::from("pow"), credential: vec![0; 8] }),
        };
        assert_eq!(RequestAuth::decode(&a.encode()).unwrap(), a);
    }

    #[test]
    fn proof_binds_everything() {
        let base = RequestProof::new(Op::Send, "pk", b"cred", 10, [1; 16], b"body").encode();
        assert_ne!(base, RequestProof::new(Op::Connect, "pk", b"cred", 10, [1; 16], b"body").encode());
        assert_ne!(base, RequestProof::new(Op::Send, "x-test", b"cred", 10, [1; 16], b"body").encode());
        assert_ne!(base, RequestProof::new(Op::Send, "pk", b"cred2", 10, [1; 16], b"body").encode());
        assert_ne!(base, RequestProof::new(Op::Send, "pk", b"cred", 11, [1; 16], b"body").encode());
        assert_ne!(base, RequestProof::new(Op::Send, "pk", b"cred", 10, [2; 16], b"body").encode());
        assert_ne!(base, RequestProof::new(Op::Send, "pk", b"cred", 10, [1; 16], b"body2").encode());
    }
}

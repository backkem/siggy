//! Credential bundles (spec §4.1).

use core::fmt;

use siggy_proto::b64;
use siggy_proto::cbor::{self, DecodeError, Fields, Value};
use zeroize::Zeroize;

use crate::secret::SignalingSecret;

/// Binding id of HTTPS + WebSocket (spec §2.1, specs/binding-https-ws.md).
pub const BINDING_WSPOST: u64 = 0;
/// Binding id of WebTransport (spec §2.1, specs/binding-webtransport.md).
pub const BINDING_WEBTRANSPORT: u64 = 1;

/// `RelayHint = [binding, base_url, ticket / null]` (spec §4.1).
///
/// Not secret: a ticket is only usable with the peer's room credential
/// (spec §7.5).
#[derive(Clone, PartialEq, Eq, Debug)]
pub struct RelayHint {
    /// Binding id: 0 HTTPS + WebSocket, 1 WebTransport.
    pub binding: u64,
    /// For example `"https://relay.example"`.
    pub base_url: String,
    /// A pre-obtained `SignedTicket` for this relay (spec §7.5), canonical bytes.
    pub ticket: Option<Vec<u8>>,
}

impl RelayHint {
    /// The CBOR value of this hint.
    pub fn to_value(&self) -> Value {
        Value::Array(vec![Value::Uint(self.binding), Value::text(&self.base_url), self.ticket.as_deref().map_or(Value::Null, Value::bytes)])
    }

    /// Strict inverse of [`RelayHint::to_value`]. A ticket must be the
    /// canonical encoding of a well-formed `SignedTicket` (spec §5, §7.5).
    pub fn from_value(v: Value) -> Result<Self, DecodeError> {
        let mut f = Fields::new(v, 3, "RelayHint")?;
        let binding = f.next()?.into_uint("RelayHint.binding")?;
        let base_url = f.next()?.into_text("RelayHint.base_url")?;
        let ticket = f.next()?.into_option(|v| v.into_bytes("RelayHint.ticket"))?;
        if let Some(t) = &ticket {
            check_signed_ticket(t)?;
        }
        Ok(RelayHint { binding, base_url, ticket })
    }
}

/// Checks `SignedTicket = [body: bstr .cbor TicketBody, mac: bstr .size 32]`
/// structurally (spec §7.5). Tickets stay opaque: nothing is interpreted.
fn check_signed_ticket(bytes: &[u8]) -> Result<(), DecodeError> {
    let mut f = Fields::new(cbor::decode(bytes)?, 2, "SignedTicket")?;
    let body = f.next()?.into_bytes("SignedTicket.body")?;
    f.next()?.into_array_n::<32>("SignedTicket.mac")?;
    // TicketBody = ["siggy-ticket", 1, key_id, room, peer_id / null, ops,
    //               expires_at, max_connection_age / null, grant, subject / null]
    let mut b = Fields::versioned(cbor::decode(&body)?, 10, "siggy-ticket", "TicketBody")?;
    b.next()?.into_uint("TicketBody.key_id")?;
    siggy_proto::RoomRef::from_value(b.next()?)?;
    b.next()?.into_option(|v| v.into_bytes("TicketBody.peer_id"))?;
    if b.next()?.into_uint("TicketBody.ops")? > 3 {
        return Err(DecodeError::Shape("TicketBody.ops"));
    }
    b.next()?.into_uint("TicketBody.expires_at")?;
    b.next()?.into_option(|v| v.into_uint("TicketBody.max_connection_age"))?;
    b.next()?.into_text("TicketBody.grant")?;
    b.next()?.into_option(|v| v.into_text("TicketBody.subject"))?;
    Ok(())
}

/// One peer's credentials as a single value (spec §4.1):
/// `["siggy-bundle", 1, room_scheme, client_credential, signaling_secret, relays]`.
///
/// Secret: never log it or put it in a URL path or query (spec §4.1). `Debug`
/// is redacted, and `client_credential` and `signaling_secret` are zeroized
/// on drop. Clients must validate `client_credential` as its scheme specifies
/// before use (for example with `siggy-room-client`).
pub struct CredentialBundle {
    /// Room security scheme identifier, for example `"pk"` (spec §3.4).
    pub room_scheme: String,
    /// Scheme-defined client credential (room-pk.md §5).
    pub client_credential: Vec<u8>,
    /// The room's signaling secret, from which the end-to-end keys derive
    /// (spec §10.2).
    pub signaling_secret: SignalingSecret,
    /// Relay hints, in order of preference (spec §13).
    pub relays: Vec<RelayHint>,
}

impl Drop for CredentialBundle {
    fn drop(&mut self) {
        self.client_credential.zeroize();
    }
}

impl fmt::Debug for CredentialBundle {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("CredentialBundle")
            .field("room_scheme", &self.room_scheme)
            .field("client_credential", &"<redacted>")
            .field("signaling_secret", &"<redacted>")
            .field("relays", &self.relays.len())
            .finish()
    }
}

impl CredentialBundle {
    /// `canonical(CredentialBundle)` (spec §4.1, §5).
    pub fn encode(&self) -> Vec<u8> {
        let mut v = Value::Array(vec![
            Value::text("siggy-bundle"),
            Value::Uint(siggy_proto::VERSION),
            Value::text(&self.room_scheme),
            Value::bytes(&self.client_credential),
            Value::bytes(self.signaling_secret.as_bytes()),
            Value::Array(self.relays.iter().map(RelayHint::to_value).collect()),
        ]);
        let out = cbor::encode(&v);
        zeroize_value(&mut v);
        out
    }

    /// Strictly decodes a bundle (spec §5). The client credential is not
    /// interpreted here.
    pub fn decode(bytes: &[u8]) -> Result<Self, DecodeError> {
        let mut v = cbor::decode(bytes)?;
        let result = Self::parse(&v);
        zeroize_value(&mut v);
        result
    }

    /// Validates every field by reference, then copies out the values, so
    /// secret bytes never outlive the zeroized decode tree on error paths.
    fn parse(v: &Value) -> Result<Self, DecodeError> {
        const WHAT: &str = "CredentialBundle";
        let Value::Array(items) = v else { return Err(DecodeError::Shape(WHAT)) };
        let [context, version, scheme, credential, secret, relays] = items.as_slice() else {
            return Err(DecodeError::Shape(WHAT));
        };
        if *context != Value::text("siggy-bundle") || *version != Value::Uint(siggy_proto::VERSION) {
            return Err(DecodeError::Shape(WHAT));
        }
        let Value::Text(room_scheme) = scheme else { return Err(DecodeError::Shape("CredentialBundle.room_scheme")) };
        let Value::Bytes(client_credential) = credential else {
            return Err(DecodeError::Shape("CredentialBundle.client_credential"));
        };
        let Value::Bytes(secret) = secret else { return Err(DecodeError::Shape("CredentialBundle.signaling_secret")) };
        let secret: &[u8; 32] = secret.as_slice().try_into().map_err(|_| DecodeError::Shape("CredentialBundle.signaling_secret"))?;
        let Value::Array(relays) = relays else { return Err(DecodeError::Shape("CredentialBundle.relays")) };
        let relays = relays.iter().cloned().map(RelayHint::from_value).collect::<Result<Vec<_>, _>>()?;
        Ok(CredentialBundle {
            room_scheme: room_scheme.clone(),
            client_credential: client_credential.clone(),
            signaling_secret: SignalingSecret::from_bytes(*secret),
            relays,
        })
    }

    /// The textual form `base64url(canonical(CredentialBundle))` (spec §4.1),
    /// for example for an invitation URL fragment.
    pub fn to_text(&self) -> String {
        let mut b = self.encode();
        let s = b64::encode(&b);
        b.zeroize();
        s
    }

    /// Parses the textual form. Rejects anything but strict base64url
    /// (spec Conventions) of a canonical bundle.
    pub fn from_text(s: &str) -> Result<Self, DecodeError> {
        let mut b = b64::decode(s).ok_or(DecodeError::Shape("base64url"))?;
        let r = Self::decode(&b);
        b.zeroize();
        r
    }
}

/// Best-effort zeroization of byte and text strings inside a decoded value.
fn zeroize_value(v: &mut Value) {
    match v {
        Value::Bytes(b) => b.zeroize(),
        Value::Text(t) => t.zeroize(),
        Value::Array(items) => items.iter_mut().for_each(zeroize_value),
        Value::Uint(_) | Value::Null => {}
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;

    fn ticket() -> Vec<u8> {
        let body = cbor::encode(&Value::Array(vec![
            Value::text("siggy-ticket"),
            Value::Uint(1),
            Value::Uint(0),
            siggy_proto::RoomRef::new("pk", vec![1; 32]).to_value(),
            Value::Null,
            Value::Uint(3),
            Value::Uint(2_000_000_000),
            Value::Null,
            Value::text("bearer"),
            Value::text("customer-1"),
        ]));
        cbor::encode(&Value::Array(vec![Value::Bytes(body), Value::bytes(&[7; 32])]))
    }

    fn bundle() -> CredentialBundle {
        CredentialBundle {
            room_scheme: "pk".into(),
            client_credential: vec![1, 2, 3],
            signaling_secret: SignalingSecret::from_bytes([9; 32]),
            relays: vec![
                RelayHint { binding: BINDING_WSPOST, base_url: "https://relay.example".into(), ticket: None },
                RelayHint { binding: BINDING_WEBTRANSPORT, base_url: "https://relay.example:4433".into(), ticket: Some(ticket()) },
            ],
        }
    }

    fn same(a: &CredentialBundle, b: &CredentialBundle) {
        assert_eq!(a.room_scheme, b.room_scheme);
        assert_eq!(a.client_credential, b.client_credential);
        assert_eq!(a.signaling_secret, b.signaling_secret);
        assert_eq!(a.relays, b.relays);
    }

    #[test]
    fn roundtrip_binary_and_text() {
        let b = bundle();
        let e = b.encode();
        same(&CredentialBundle::decode(&e).unwrap(), &b);
        let t = b.to_text();
        assert!(!t.contains('=') && !t.contains('+') && !t.contains('/'));
        same(&CredentialBundle::from_text(&t).unwrap(), &b);
        let mut empty = bundle();
        empty.relays.clear();
        same(&CredentialBundle::decode(&empty.encode()).unwrap(), &empty);
    }

    fn mutate(f: impl FnOnce(&mut Vec<Value>)) -> Vec<u8> {
        let mut v = cbor::decode(&bundle().encode()).unwrap().into_array("b").unwrap();
        f(&mut v);
        cbor::encode(&Value::Array(v))
    }

    #[test]
    fn rejects_invalid_bundles() {
        let cases: Vec<(&str, Vec<u8>)> = vec![
            ("context", mutate(|v| v[0] = Value::text("siggy-bundlf"))),
            ("version", mutate(|v| v[1] = Value::Uint(2))),
            ("scheme type", mutate(|v| v[2] = Value::bytes(b"pk"))),
            ("credential type", mutate(|v| v[3] = Value::text("x"))),
            ("secret 31", mutate(|v| v[4] = Value::bytes(&[0; 31]))),
            ("secret 33", mutate(|v| v[4] = Value::bytes(&[0; 33]))),
            ("relays null", mutate(|v| v[5] = Value::Null)),
            ("extra field", mutate(|v| v.push(Value::Null))),
            (
                "missing field",
                mutate(|v| {
                    v.pop();
                }),
            ),
            ("hint short", mutate(|v| v[5] = Value::Array(vec![Value::Array(vec![Value::Uint(0), Value::text("u")])]))),
            (
                "ticket not SignedTicket",
                mutate(|v| v[5] = Value::Array(vec![RelayHint { binding: 0, base_url: "u".into(), ticket: Some(vec![1, 2]) }.to_value()])),
            ),
        ];
        for (name, bytes) in cases {
            assert!(CredentialBundle::decode(&bytes).is_err(), "{name}");
        }
        let mut trailing = bundle().encode();
        trailing.push(0);
        assert_eq!(CredentialBundle::decode(&trailing).unwrap_err(), DecodeError::TrailingBytes);
    }

    #[test]
    fn rejects_bad_text() {
        let t = bundle().to_text();
        assert!(CredentialBundle::from_text(&format!("{t}=")).is_err());
        assert!(CredentialBundle::from_text(&format!(" {t}")).is_err());
        assert!(CredentialBundle::from_text(&t.replace('-', "+")).is_err() || !t.contains('-'));
        assert!(CredentialBundle::from_text("").is_err());
    }

    #[test]
    fn ticket_validation() {
        assert!(check_signed_ticket(&ticket()).is_ok());
        let bad_mac = cbor::encode(&Value::Array(vec![Value::bytes(b"x"), Value::bytes(&[0; 31])]));
        assert!(check_signed_ticket(&bad_mac).is_err());
        let bad_body = cbor::encode(&Value::Array(vec![Value::bytes(&[0x80]), Value::bytes(&[0; 32])]));
        assert!(check_signed_ticket(&bad_body).is_err());
    }

    #[test]
    fn debug_is_redacted() {
        let d = format!("{:?}", bundle());
        assert!(d.contains("<redacted>") && !d.contains("[9, 9"), "{d}");
    }
}

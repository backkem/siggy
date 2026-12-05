//! `bundle.json`: credential bundles (spec §4.1).
//!
//! Valid case (`"kind": "bundle"`): fields → `encoding` (canonical CBOR) and
//! `text` (`base64url(encoding)`). Relay hints are `{binding, base_url,
//! ticket}` with `ticket` hex or null.
//!
//! Invalid case (`"kind": "bundle_invalid"`): `encoding` or `text` that
//! decoders reject.

use hmac::{Hmac, Mac};
use sha2::Sha256;
use siggy_e2e::{BINDING_WEBTRANSPORT, BINDING_WSPOST, CredentialBundle, RelayHint, SignalingSecret};
use siggy_proto::cbor::{self, Value};
use siggy_proto::{Role, b64};
use siggy_room_client::pk::PkClientCredential;

use crate::VectorFile;
use crate::fixtures::{self, arr, pattern, pk_room};
use crate::json::{J, h, obj};

fn hint_json(r: &RelayHint) -> J {
    obj([("binding", r.binding.into()), ("base_url", r.base_url.as_str().into()), ("ticket", r.ticket.as_ref().map_or(J::Null, h))])
}

/// A structurally valid `SignedTicket` with an HMAC under a test `K_ticket`
/// (spec §7.5). Tickets are opaque to clients; this one only has to decode.
pub fn test_ticket() -> Vec<u8> {
    let body = cbor::encode(&Value::Array(vec![
        Value::text("siggy-ticket"),
        Value::Uint(1),
        Value::Uint(0),
        pk_room().to_value(),
        Value::bytes(&fixtures::peer(Role::Responder).public()),
        Value::Uint(3),
        Value::Uint(fixtures::EXPIRY),
        Value::Uint(3600),
        Value::text("bearer"),
        Value::text("customer-42"),
    ]));
    let mut mac = <Hmac<Sha256> as Mac>::new_from_slice(&pattern(0xd0, 32)).unwrap();
    mac.update(&body);
    let tag: [u8; 32] = mac.finalize().into_bytes().into();
    cbor::encode(&Value::Array(vec![Value::Bytes(body), Value::bytes(&tag)]))
}

fn bundle_case(name: &str, b: &CredentialBundle) -> J {
    let enc = b.encode();
    let text = b.to_text();
    let back = CredentialBundle::from_text(&text).unwrap();
    assert_eq!(back.encode(), enc);
    obj([
        ("name", name.into()),
        ("kind", "bundle".into()),
        ("room_scheme", b.room_scheme.as_str().into()),
        ("client_credential", h(&b.client_credential)),
        ("signaling_secret", h(b.signaling_secret.as_bytes())),
        ("relays", J::Arr(b.relays.iter().map(hint_json).collect())),
        ("encoding", h(&enc)),
        ("text", text.into()),
    ])
}

fn invalid_encoding(name: &str, enc: Vec<u8>) -> J {
    assert!(CredentialBundle::decode(&enc).is_err(), "{name}");
    obj([("name", name.into()), ("kind", "bundle_invalid".into()), ("encoding", h(&enc))])
}

fn invalid_text(name: &str, text: String) -> J {
    assert!(CredentialBundle::from_text(&text).is_err(), "{name}");
    obj([("name", name.into()), ("kind", "bundle_invalid".into()), ("text", text.into())])
}

fn pk_bundle(role: Role, relays: Vec<RelayHint>) -> CredentialBundle {
    let cred = PkClientCredential { peer_sk: fixtures::peer(role), capability: fixtures::pk_capability(role) };
    cred.into_bundle(&SignalingSecret::from_bytes(arr(fixtures::SECRET)), relays)
}

pub fn file() -> VectorFile {
    let ws = RelayHint { binding: BINDING_WSPOST, base_url: "https://relay.example".into(), ticket: None };
    let wt = RelayHint { binding: BINDING_WEBTRANSPORT, base_url: "https://relay.example:4433".into(), ticket: None };
    let mut cases = vec![
        bundle_case("pk initiator, one relay", &pk_bundle(Role::Initiator, vec![ws.clone()])),
        bundle_case("pk responder, two relays", &pk_bundle(Role::Responder, vec![ws.clone(), wt.clone()])),
        bundle_case("pk initiator, no relays", &pk_bundle(Role::Initiator, vec![])),
        bundle_case(
            "pk responder, relay with ticket",
            &pk_bundle(Role::Responder, vec![RelayHint { ticket: Some(test_ticket()), ..wt.clone() }, ws.clone()]),
        ),
    ];
    let opaque = CredentialBundle {
        room_scheme: "x-test".into(),
        client_credential: pattern(0x01, 20),
        signaling_secret: SignalingSecret::from_bytes([0; 32]),
        relays: vec![ws.clone()],
    };
    cases.push(bundle_case("opaque client credential", &opaque));

    let good = cbor::decode(&pk_bundle(Role::Initiator, vec![ws.clone()]).encode()).unwrap().into_array("b").unwrap();
    let mutate = |f: &dyn Fn(&mut Vec<Value>)| {
        let mut v = good.clone();
        f(&mut v);
        cbor::encode(&Value::Array(v))
    };
    cases.push(invalid_encoding("wrong context", mutate(&|v| v[0] = Value::text("siggy-bundl"))));
    cases.push(invalid_encoding("version 2", mutate(&|v| v[1] = Value::Uint(2))));
    cases.push(invalid_encoding("room_scheme as bytes", mutate(&|v| v[2] = Value::bytes(b"pk"))));
    cases.push(invalid_encoding("signaling_secret 31 bytes", mutate(&|v| v[4] = Value::bytes(&[0; 31]))));
    cases.push(invalid_encoding("relays null", mutate(&|v| v[5] = Value::Null)));
    cases.push(invalid_encoding("extra field", mutate(&|v| v.push(Value::Null))));
    cases.push(invalid_encoding(
        "relay hint without ticket field",
        mutate(&|v| v[5] = Value::Array(vec![Value::Array(vec![Value::Uint(0), Value::text("https://relay.example")])])),
    ));
    cases.push(invalid_encoding(
        "ticket that is not a SignedTicket",
        mutate(&|v| {
            v[5] = Value::Array(vec![Value::Array(vec![Value::Uint(0), Value::text("https://relay.example"), Value::bytes(b"t")])])
        }),
    ));
    let mut trailing = cbor::encode(&Value::Array(good.clone()));
    trailing.push(0);
    cases.push(invalid_encoding("trailing byte", trailing));
    let text = b64::encode(&cbor::encode(&Value::Array(good)));
    cases.push(invalid_text("text with padding", format!("{text}=")));
    cases.push(invalid_text("text in standard base64", {
        let mut t = text.clone();
        if let Some(i) = t.find(['-', '_']) {
            let c = if &t[i..=i] == "-" { "+" } else { "/" };
            t.replace_range(i..=i, c);
        } else {
            t.push('+');
        }
        t
    }));
    cases.push(invalid_text("text with whitespace", format!("{} {}", &text[..10], &text[10..])));
    VectorFile { name: "bundle.json", cases }
}

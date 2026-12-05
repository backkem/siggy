//! Send: routing, opaque forwarding and the envelope checks
//! (spec §8, §9, §11.6, §12.1).

use super::*;
use siggy_proto::ErrorCode;
use siggy_proto::cbor::{self, Value};
use siggy_proto::hash::message_id;

fn send_lands_on_peer_channel(a: &dyn Peer, b: &dyn Peer) {
    let h = harness();
    let sub_a = h.connect(&req(a, Op::Connect, b"")).unwrap();
    let sub_b = h.connect(&req(b, Op::Connect, b"")).unwrap();

    let body = envelope(a.role(), 300);
    let receipt = h.send(&req(a, Op::Send, &body)).unwrap();
    let body_b = envelope(b.role(), 500);
    let receipt_b = h.send(&req(b, Op::Send, &body_b)).unwrap();

    let published = h.published();
    assert_eq!(published.len(), 2);
    // Initiator → responder channel, and back.
    assert_eq!(published[0].channel, sub_b.channel);
    assert_eq!(published[1].channel, sub_a.channel);
    // Forwarded byte for byte.
    assert_eq!(published[0].envelope, body);
    assert_eq!(published[1].envelope, body_b);
    // Deterministic message IDs (spec §9).
    assert_eq!(receipt.message_id, message_id(&a.room(), &body));
    assert_eq!(published[0].message_id, receipt.message_id);
    assert_eq!(receipt.message_id.len(), 22);
    assert_eq!(receipt_b.message_id, message_id(&b.room(), &body_b));
    assert_eq!(receipt.guard, None);
}

#[test]
fn pk_send_happy_path() {
    let (a, b) = pk_pair("room-send");
    send_lands_on_peer_channel(&a, &b);
    send_lands_on_peer_channel(&b, &a);
}

#[test]
fn second_scheme_send_happy_path() {
    let (a, b) = x_pair("passkey-send/com.example/send", Permissions::ALL, EXPIRY);
    send_lands_on_peer_channel(&a, &b);
    send_lands_on_peer_channel(&b, &a);
}

#[test]
fn retransmission_has_the_same_message_id() {
    let h = harness();
    let (a, _) = pk_pair("room-retx");
    let body = envelope(Role::Initiator, 200);
    let r1 = h.send(&req(&a, Op::Send, &body)).unwrap();
    let r2 = h.send(&req(&a, Op::Send, &body)).unwrap();
    assert_eq!(r1.message_id, r2.message_id);
    // Another room: another ID for the same bytes.
    let (c, _) = pk_pair("room-retx-2");
    assert_ne!(h.send(&req(&c, Op::Send, &body)).unwrap().message_id, r1.message_id);
}

#[test]
fn tampered_body_is_unauthorized() {
    let h = harness();
    let (a, _) = pk_pair("room-tamper");
    let mut r = req(&a, Op::Send, &envelope(Role::Initiator, 200));
    let last = r.body.len() - 1;
    r.body[last] ^= 1;
    assert_eq!(h.send(&r).unwrap_err(), ErrorCode::Unauthorized);
    let mut r = req(&a, Op::Send, &envelope(Role::Initiator, 200));
    r.body = envelope(Role::Initiator, 201);
    assert_eq!(h.send(&r).unwrap_err(), ErrorCode::Unauthorized);
    assert!(h.published().is_empty());
}

#[test]
fn missing_send_permission_is_forbidden() {
    let h = harness();
    let connect_only = pk_peer("room-sendperm", "p", Role::Initiator, Permissions::CONNECT, EXPIRY);
    assert_eq!(h.send(&req(&connect_only, Op::Send, &envelope(Role::Initiator, 200))).unwrap_err(), ErrorCode::Forbidden);
    let (w, _) = x_pair("passkey-sendperm/label", Permissions::CONNECT, EXPIRY);
    assert_eq!(h.send(&req(&w, Op::Send, &envelope(Role::Initiator, 200))).unwrap_err(), ErrorCode::Forbidden);
    let send_only = pk_peer("room-sendperm", "q", Role::Initiator, Permissions::SEND, EXPIRY);
    assert!(h.send(&req(&send_only, Op::Send, &envelope(Role::Initiator, 200))).is_ok());
    assert_eq!(h.published().len(), 1);
}

#[test]
fn spoofed_sender_role_is_forbidden() {
    let h = harness();
    let (a, b) = pk_pair("room-spoof");
    assert_eq!(h.send(&req(&a, Op::Send, &envelope(Role::Responder, 200))).unwrap_err(), ErrorCode::Forbidden);
    assert_eq!(h.send(&req(&b, Op::Send, &envelope(Role::Initiator, 200))).unwrap_err(), ErrorCode::Forbidden);
    assert!(h.published().is_empty());
}

fn fields(body: &[u8]) -> Vec<Value> {
    cbor::decode(body).unwrap().into_array("envelope").unwrap()
}

/// Sends `body`, correctly signed, from the initiator of a fresh room.
fn send_body(h: &Harness, body: &[u8]) -> Result<crate::Receipt, ErrorCode> {
    let (a, _) = pk_pair("room-env");
    h.send(&req(&a, Op::Send, body))
}

#[test]
fn extra_field_is_bad_request() {
    let h = harness();
    let mut v = fields(&envelope(Role::Initiator, 200));
    v.push(Value::bytes(b"smuggled plaintext"));
    assert_eq!(send_body(&h, &cbor::encode(&Value::Array(v))).unwrap_err(), ErrorCode::BadRequest);
    let mut v = fields(&envelope(Role::Initiator, 200));
    v.pop();
    assert_eq!(send_body(&h, &cbor::encode(&Value::Array(v))).unwrap_err(), ErrorCode::BadRequest);
    assert!(h.published().is_empty());
}

#[test]
fn trailing_bytes_are_bad_request() {
    let h = harness();
    for tail in [&[0u8][..], b"plaintext", &envelope(Role::Initiator, 200)] {
        let mut body = envelope(Role::Initiator, 200);
        body.extend_from_slice(tail);
        assert_eq!(send_body(&h, &body).unwrap_err(), ErrorCode::BadRequest);
    }
    assert!(h.published().is_empty());
}

#[test]
fn ciphertext_bounds() {
    let h = harness();
    assert_eq!(send_body(&h, &envelope(Role::Initiator, 143)).unwrap_err(), ErrorCode::BadRequest);
    assert_eq!(send_body(&h, &envelope(Role::Initiator, 0)).unwrap_err(), ErrorCode::BadRequest);
    assert!(send_body(&h, &envelope(Role::Initiator, 144)).is_ok());
    assert!(send_body(&h, &envelope(Role::Initiator, 49_152)).is_ok());
    assert_eq!(send_body(&h, &envelope(Role::Initiator, 49_153)).unwrap_err(), ErrorCode::TooLarge);
    assert_eq!(h.published().len(), 2);
}

#[test]
fn null_receiver_key_is_accepted() {
    // A `hello` carries no receiver key (spec §11.1); the relay checks structure only.
    let h = harness();
    let mut v = fields(&envelope(Role::Initiator, 200));
    v[3] = Value::Null;
    assert!(send_body(&h, &cbor::encode(&Value::Array(v))).is_ok());
    assert_eq!(h.published().len(), 1);
}

#[test]
fn deployment_ciphertext_limit() {
    let h = harness_with(Config { max_ciphertext: 1000, ..Config::default() }, Policy::default(), KEY);
    assert!(send_body(&h, &envelope(Role::Initiator, 1000)).is_ok());
    assert_eq!(send_body(&h, &envelope(Role::Initiator, 1001)).unwrap_err(), ErrorCode::TooLarge);
    assert_eq!(h.relay.info().max_ciphertext, 1000);
}

#[test]
fn oversized_body_is_rejected_before_authentication() {
    let h = harness();
    let (a, _) = pk_pair("room-huge");
    let body = vec![0u8; crate::Config::default().max_body() + 1];
    let r = req(&a, Op::Send, &body);
    assert_eq!(h.send(&r).unwrap_err(), ErrorCode::TooLarge);
    assert_eq!(h.pk.claims(), 0);
    // Even when the signature is bad.
    let mut r = r;
    r.auth.proof = vec![0; 64];
    assert_eq!(h.send(&r).unwrap_err(), ErrorCode::TooLarge);
    assert_eq!(h.pk.verifies(), 0);
}

#[test]
fn non_canonical_cbor_is_bad_request() {
    let h = harness();
    let ct = random_bytes("nc", 200);
    let mut head = vec![0x86, 0x01, 0x00, 0x58, 0x20];
    head.extend_from_slice(&[9; 32]);
    head.extend_from_slice(&[0x58, 0x20]);
    head.extend_from_slice(&[8; 32]);
    let canonical = {
        let mut b = head.clone();
        b.push(0x07);
        b.extend_from_slice(&[0x58, 200]);
        b.extend_from_slice(&ct);
        b
    };
    assert_eq!(canonical, envelope_with(Role::Initiator, ct.clone()));
    assert!(send_body(&h, &canonical).is_ok());

    // Sequence 7 as a one-byte-argument integer.
    let mut b = head.clone();
    b.extend_from_slice(&[0x18, 0x07, 0x58, 200]);
    b.extend_from_slice(&ct);
    assert_eq!(send_body(&h, &b).unwrap_err(), ErrorCode::BadRequest);

    // Ciphertext length with a two-byte argument.
    let mut b = head.clone();
    b.extend_from_slice(&[0x07, 0x59, 0x00, 200]);
    b.extend_from_slice(&ct);
    assert_eq!(send_body(&h, &b).unwrap_err(), ErrorCode::BadRequest);

    // Indefinite-length array.
    let mut b = vec![0x9f];
    b.extend_from_slice(&canonical[1..]);
    b.push(0xff);
    assert_eq!(send_body(&h, &b).unwrap_err(), ErrorCode::BadRequest);

    // Indefinite-length ciphertext byte string.
    let mut b = head.clone();
    b.extend_from_slice(&[0x07, 0x5f, 0x58, 200]);
    b.extend_from_slice(&ct);
    b.push(0xff);
    assert_eq!(send_body(&h, &b).unwrap_err(), ErrorCode::BadRequest);

    // A map instead of an array.
    let mut b = vec![0xa1, 0x00];
    b.extend_from_slice(&canonical);
    assert_eq!(send_body(&h, &b).unwrap_err(), ErrorCode::BadRequest);
    assert_eq!(h.published().len(), 1);
}

#[test]
fn wrong_types_and_versions_are_bad_request() {
    let h = harness();
    let variant = |f: &dyn Fn(&mut Vec<Value>)| {
        let mut v = fields(&envelope(Role::Initiator, 200));
        f(&mut v);
        cbor::encode(&Value::Array(v))
    };
    for body in [
        variant(&|v| v[0] = Value::Uint(2)),
        variant(&|v| v[0] = Value::Uint(0)),
        variant(&|v| v[1] = Value::Uint(2)),
        variant(&|v| v[1] = Value::Null),
        variant(&|v| v[2] = Value::bytes(&[9; 31])),
        variant(&|v| v[2] = Value::bytes(&[9; 33])),
        variant(&|v| v[2] = Value::Null),
        variant(&|v| v[3] = Value::bytes(&[8; 16])),
        variant(&|v| v[3] = Value::Uint(0)),
        variant(&|v| v[4] = Value::bytes(&[7])),
        variant(&|v| v[5] = Value::Text("x".repeat(200))),
        Vec::new(),
        b"not cbor at all, just some text that is long enough".to_vec(),
        random_bytes("junk", 300),
    ] {
        assert_eq!(send_body(&h, &body).unwrap_err(), ErrorCode::BadRequest);
    }
    assert!(h.published().is_empty());
}

#[test]
fn publisher_failure_is_internal() {
    let h = harness();
    h.publisher.fail.store(true, std::sync::atomic::Ordering::SeqCst);
    assert_eq!(send_body(&h, &envelope(Role::Initiator, 200)).unwrap_err(), ErrorCode::Internal);
}

#[test]
fn publication_debug_hides_bytes() {
    let h = harness();
    let (a, _) = pk_pair("room-dbg");
    let sub = h.connect(&req(&a, Op::Connect, b"")).unwrap();
    let envelope = random_bytes("dbg", 200);
    let p = Publication { channel: &sub.channel, message_id: "mid", envelope: &envelope };
    let d = std::format!("{p:?}");
    assert!(d.contains("envelope_len: 200"));
    assert!(!d.contains(&sub.channel.name()));
    assert!(!d.contains('['), "no byte arrays in {d}");
}

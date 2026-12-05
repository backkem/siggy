//! The relay's envelope checks (spec §11.6) over both bindings: each refused
//! send gets its exact code and nothing reaches the peer.

use siggy_proto::cbor::{self, Value};
use siggy_proto::{ErrorCode, MAX_CIPHERTEXT, MIN_CIPHERTEXT, Op, Role, b64};

use crate::common::*;

/// Runs `check` against a fresh sender/listener pair on each binding.
async fn each_binding(bodies: Vec<(&str, Vec<u8>, ErrorCode)>) {
    let server = start(|_| {}).await;
    let room = pk_room();
    for b in BINDINGS {
        let mut p = pair(&server, &room, b).await;
        for (what, body, code) in &bodies {
            let r = req(&p.sender, Op::Send, body.clone());
            match p.sending.send(r).await {
                Err(siggy_client::TransportError::Relay { code: got, .. }) => {
                    assert_eq!(got, *code, "{what} over {b:?}")
                }
                other => panic!("{what} over {b:?}: expected {code:?}, got {other:?}"),
            }
        }
        p.sentinel().await;
    }
}

fn text_ciphertext(n: usize) -> Vec<u8> {
    let sdp = b"{\"type\":\"offer\",\"sdp\":\"v=0\\r\\no=- 4611731400430051336 2 IN IP4 127.0.0.1\\r\\ns=-\\r\\nt=0 0\\r\\n\"}";
    sdp.iter().cycle().take(n).copied().collect()
}

#[tokio::test]
async fn unencrypted_ciphertexts_are_plaintext_suspected() {
    each_binding(vec![
        ("json plaintext", envelope_with(Role::Initiator, text_ciphertext(400)), ErrorCode::PlaintextSuspected),
        ("base64 of random bytes", envelope_with(Role::Initiator, b64::encode(&random(300)).into_bytes()), ErrorCode::PlaintextSuspected),
        ("zero-filled", envelope_with(Role::Initiator, vec![0; 300]), ErrorCode::PlaintextSuspected),
        ("repeated byte", envelope_with(Role::Initiator, vec![0xa5; 1000]), ErrorCode::PlaintextSuspected),
    ])
    .await;
}

fn fields(role: u64, ciphertext: Vec<u8>) -> Vec<Value> {
    vec![Value::Uint(1), Value::Uint(role), Value::bytes(&[7; 32]), Value::Null, Value::Uint(1), Value::Bytes(ciphertext)]
}

#[tokio::test]
async fn malformed_envelopes_are_bad_requests() {
    let mut extra = fields(0, random(200));
    extra.push(Value::Uint(0));
    let mut missing = fields(0, random(200));
    missing.pop();
    let mut version = fields(0, random(200));
    version[0] = Value::Uint(2);
    // The five-field layout with a 16-byte salt is gone (spec §11.1).
    let salt_layout = vec![Value::Uint(1), Value::Uint(0), Value::bytes(&[7; 16]), Value::Uint(1), Value::Bytes(random(200))];
    let mut short_sender = fields(0, random(200));
    short_sender[2] = Value::bytes(&[7; 31]);
    let mut short_receiver = fields(0, random(200));
    short_receiver[3] = Value::bytes(&[8; 16]);
    // A sequence number above 2^53 - 1 (spec §10.3, §11.1): the relay's
    // strict decode rejects it, as every SDK does.
    let mut big_sequence = fields(0, random(200));
    big_sequence[4] = Value::Uint(siggy_proto::MAX_SAFE_UINT + 1);
    let mut trailing = envelope(Role::Initiator);
    trailing.push(0);
    // A sequence number encoded with a needless length byte.
    let mut non_canonical = vec![0x86, 0x01, 0x00, 0x58, 0x20];
    non_canonical.extend_from_slice(&[7; 32]);
    non_canonical.push(0xf6);
    non_canonical.extend_from_slice(&[0x18, 0x01]);
    non_canonical.extend_from_slice(&cbor::encode(&Value::bytes(&random(200))));
    each_binding(vec![
        ("extra field", cbor::encode(&Value::Array(extra)), ErrorCode::BadRequest),
        ("missing field", cbor::encode(&Value::Array(missing)), ErrorCode::BadRequest),
        ("version 2", cbor::encode(&Value::Array(version)), ErrorCode::BadRequest),
        ("salt layout", cbor::encode(&Value::Array(salt_layout)), ErrorCode::BadRequest),
        ("31-byte sender key", cbor::encode(&Value::Array(short_sender)), ErrorCode::BadRequest),
        ("16-byte receiver key", cbor::encode(&Value::Array(short_receiver)), ErrorCode::BadRequest),
        ("trailing bytes", trailing, ErrorCode::BadRequest),
        ("sequence 2^53", cbor::encode(&Value::Array(big_sequence)), ErrorCode::BadRequest),
        ("non-canonical sequence", non_canonical, ErrorCode::BadRequest),
        ("143-byte ciphertext", envelope_with(Role::Initiator, random(MIN_CIPHERTEXT - 1)), ErrorCode::BadRequest),
        ("empty ciphertext", envelope_with(Role::Initiator, Vec::new()), ErrorCode::BadRequest),
        ("not CBOR", b"hello relay".to_vec(), ErrorCode::BadRequest),
        ("empty body", Vec::new(), ErrorCode::BadRequest),
    ])
    .await;
}

#[tokio::test]
async fn oversize_is_too_large() {
    each_binding(vec![
        ("49 153-byte ciphertext", envelope_with(Role::Initiator, random(MAX_CIPHERTEXT + 1)), ErrorCode::TooLarge),
        ("200 kB body", envelope_with(Role::Initiator, random(200_000)), ErrorCode::TooLarge),
    ])
    .await;
}

#[tokio::test]
async fn sender_role_spoof_is_forbidden() {
    each_binding(vec![("responder envelope from the initiator", envelope(Role::Responder), ErrorCode::Forbidden)]).await;
}

/// The boundaries are accepted and delivered byte for byte.
#[tokio::test]
async fn boundary_ciphertexts_are_forwarded_unchanged() {
    let server = start(|_| {}).await;
    let room = pk_room();
    for b in BINDINGS {
        let mut p = pair(&server, &room, b).await;
        for n in [MIN_CIPHERTEXT, MAX_CIPHERTEXT] {
            let env = envelope_with(Role::Initiator, random(n));
            let id = p.sending.send(req(&p.sender, Op::Send, env.clone())).await.unwrap();
            assert_eq!(id, siggy_proto::hash::message_id(&room.room, &env));
            assert_eq!(p.receiving.next_deliver(T).await.unwrap(), env, "{n} over {b:?}");
        }
    }
}

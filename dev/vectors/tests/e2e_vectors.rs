//! Reads the committed `vectors/v1/e2e.json` and checks every case against
//! `siggy-e2e`, independently of the generator: the way another
//! implementation (the TS SDK) consumes the vectors (spec Appendix C).
#![allow(clippy::unwrap_used)]

use aes_gcm::aead::{Aead, KeyInit, Payload};
use aes_gcm::{Aes256Gcm, Nonce};
use serde_json::Value as Json;
use siggy_e2e::{
    Candidate, DEFAULT_BUCKETS, Endpoint, EphemeralKeyPair, KeySchedule, OpenError, Padding, Path, PinChange, Pinning, Sas, SasCode,
    SasFailure, SasOutcome, SignalMessage, SignalingSecret, label, nonce, sas_commitment, sas_commitment_encoding, session_transcript,
    transcript_hash, x25519, x25519_base,
};
use siggy_proto::hash::message_id;
use siggy_proto::{Aad, Envelope, MAX_CIPHERTEXT, Role, RoomRef};

fn cases() -> Vec<Json> {
    let path = siggy_vectors::default_dir().join("e2e.json");
    let text = std::fs::read_to_string(path).unwrap();
    serde_json::from_str::<Json>(&text).unwrap().as_array().unwrap().clone()
}

fn kind<'a>(cases: &'a [Json], k: &str) -> Vec<&'a Json> {
    let v: Vec<&Json> = cases.iter().filter(|c| c["kind"] == k).collect();
    assert!(!v.is_empty(), "no {k} cases");
    v
}

fn bytes(v: &Json) -> Vec<u8> {
    hex::decode(v.as_str().unwrap()).unwrap()
}

fn b32(v: &Json) -> [u8; 32] {
    bytes(v).try_into().unwrap()
}

fn opt32(v: &Json) -> Option<[u8; 32]> {
    if v.is_null() { None } else { Some(b32(v)) }
}

fn num(v: &Json) -> u64 {
    v.as_u64().unwrap()
}

fn role(v: &Json) -> Role {
    Role::from_u64(num(v)).unwrap()
}

fn room(c: &Json) -> RoomRef {
    RoomRef::new(c["room"]["scheme"].as_str().unwrap(), bytes(&c["room"]["room_id"]))
}

fn secret(c: &Json) -> SignalingSecret {
    SignalingSecret::from_bytes(b32(&c["secret"]))
}

fn opt_str(v: &Json) -> Option<String> {
    v.as_str().map(str::to_owned)
}

fn message(m: &Json) -> SignalMessage {
    match m["type"].as_str().unwrap() {
        "hello" => SignalMessage::Hello { sent_at: num(&m["sent_at"]) },
        "offer" => SignalMessage::Offer(m["sdp"].as_str().unwrap().into()),
        "answer" => SignalMessage::Answer(m["sdp"].as_str().unwrap().into()),
        "candidates" => SignalMessage::Candidates(
            m["candidates"]
                .as_array()
                .unwrap()
                .iter()
                .map(|c| Candidate {
                    candidate: c["candidate"].as_str().unwrap().into(),
                    sdp_mid: opt_str(&c["sdp_mid"]),
                    sdp_mline_index: c["sdp_mline_index"].as_u64(),
                    username_fragment: opt_str(&c["username_fragment"]),
                })
                .collect(),
        ),
        "application" if m.get("data_pattern").is_some() => {
            SignalMessage::Application((0..num(&m["data_length"]) as usize).map(|i| (i % 251) as u8).collect())
        }
        "application" => SignalMessage::Application(bytes(&m["data"])),
        "handover" => SignalMessage::Handover,
        "close" => SignalMessage::Close { code: num(&m["code"]), reason: m["reason"].as_str().unwrap().into() },
        "fragment" => SignalMessage::Fragment {
            id: num(&m["fragment_id"]),
            index: num(&m["index"]),
            count: num(&m["count"]),
            data: bytes(&m["data"]),
        },
        "sas" => SignalMessage::Sas { step: num(&m["step"]) as u8, value: b32(&m["value"]) },
        t => panic!("unknown message type {t}"),
    }
}

fn padding(v: &Json) -> Padding {
    match v.as_str().unwrap() {
        "minimum" => Padding::Minimum,
        "buckets" => Padding::default(),
        p => panic!("unknown padding {p}"),
    }
}

fn endpoint(room: &RoomRef, secret: &SignalingSecret, role: Role, key: [u8; 32]) -> Endpoint {
    Endpoint::with_key_pair(room, secret, role, EphemeralKeyPair::from_secret_bytes(key))
}

fn open_error(name: &str) -> OpenError {
    match name {
        "malformed" => OpenError::Malformed,
        "wrong_role" => OpenError::WrongRole,
        "wrong_receiver" => OpenError::WrongReceiver,
        "not_pinned" => OpenError::NotPinned,
        "retired_key" => OpenError::RetiredKey,
        "replay" => OpenError::Replay,
        "cannot_pin" => OpenError::CannotPin,
        "throttled" => OpenError::Throttled,
        "small_order" => OpenError::SmallOrder,
        "no_secret" => OpenError::NoSecret,
        "decrypt" => OpenError::Decrypt,
        "bad_plaintext" => OpenError::BadPlaintext,
        "wrong_kind" => OpenError::WrongKind,
        "fragment" => OpenError::Fragment,
        "held" => OpenError::Held,
        "stale" => OpenError::Stale,
        "before_reference" => OpenError::BeforeReference,
        e => panic!("unknown error {e}"),
    }
}

fn decrypt(key: &[u8], n: &[u8], aad: &[u8], ct: &[u8]) -> Option<Vec<u8>> {
    let n: [u8; 12] = n.try_into().unwrap();
    Aes256Gcm::new_from_slice(key).unwrap().decrypt(&Nonce::from(n), Payload { msg: ct, aad }).ok()
}

#[test]
fn key_agreement() {
    let cases = cases();
    for c in kind(&cases, "x25519") {
        let (s, peer) = (b32(&c["secret"]), b32(&c["peer_public"]));
        assert_eq!(x25519_base(&s), b32(&c["public"]), "{}", c["name"]);
        let shared = x25519(&s, &peer);
        assert_eq!(shared, b32(&c["shared"]), "{}", c["name"]);
        assert_eq!(shared == [0; 32], c["all_zero"].as_bool().unwrap());
    }
    assert!(kind(&cases, "x25519").iter().filter(|c| c["all_zero"] == true).count() >= 3);
}

#[test]
fn key_schedule() {
    let cases = cases();
    for c in kind(&cases, "key_schedule") {
        assert_eq!(bytes(&c["room_ref"]), room(c).encode());
        assert_eq!(KeySchedule::new(&room(c), &secret(c)).master().to_vec(), bytes(&c["master"]), "{}", c["name"]);
    }
    for c in kind(&cases, "hello_keys") {
        let ks = KeySchedule::new(&room(c), &secret(c));
        assert_eq!(ks.master().to_vec(), bytes(&c["master"]));
        let (r, e) = (role(&c["sender_role"]), b32(&c["sender_ephemeral"]));
        let mut info = label(r).to_vec();
        info.extend_from_slice(b" hello key");
        info.extend_from_slice(&e);
        assert_eq!(info, bytes(&c["key_info"]));
        let k = ks.hello_keys(r, &e);
        assert_eq!(k.key().to_vec(), bytes(&c["key"]), "{}", c["name"]);
        assert_eq!(k.nonce_prefix().to_vec(), bytes(&c["nonce_prefix"]));
    }
    for c in kind(&cases, "session_transcript") {
        let (e_i, e_r) = (b32(&c["initiator_ephemeral"]), b32(&c["responder_ephemeral"]));
        assert_eq!(session_transcript(&room(c), &e_i, &e_r), bytes(&c["encoding"]));
        assert_eq!(transcript_hash(&room(c), &e_i, &e_r).to_vec(), bytes(&c["th"]));
    }
    for c in kind(&cases, "session_keys") {
        let (s_i, s_r) = (b32(&c["initiator_secret"]), b32(&c["responder_secret"]));
        let (e_i, e_r) = (x25519_base(&s_i), x25519_base(&s_r));
        assert_eq!(e_i, b32(&c["initiator_ephemeral"]));
        assert_eq!(e_r, b32(&c["responder_ephemeral"]));
        let dh = x25519(&s_i, &e_r);
        assert_eq!(dh, x25519(&s_r, &e_i));
        assert_eq!(dh, b32(&c["dh"]));
        let th = transcript_hash(&room(c), &e_i, &e_r);
        assert_eq!(th, b32(&c["th"]));
        let s = KeySchedule::new(&room(c), &secret(c)).session_secret(&dh);
        assert_eq!(s.as_bytes().to_vec(), bytes(&c["s"]), "{}", c["name"]);
        for d in c["directions"].as_array().unwrap() {
            let k = s.direction(role(&d["sender_role"]), &th);
            assert_eq!(k.key().to_vec(), bytes(&d["key"]));
            assert_eq!(k.nonce_prefix().to_vec(), bytes(&d["nonce_prefix"]));
        }
    }
}

#[test]
fn nonces_and_aad() {
    let cases = cases();
    for c in kind(&cases, "nonce") {
        let p: [u8; 4] = bytes(&c["nonce_prefix"]).try_into().unwrap();
        assert_eq!(nonce(&p, num(&c["sequence"])).to_vec(), bytes(&c["nonce"]));
    }
    let mut nulls = 0;
    for c in kind(&cases, "aad") {
        let a = Aad {
            room: room(c),
            sender_role: role(&c["sender_role"]),
            sender_ephemeral: b32(&c["sender_ephemeral"]),
            receiver_ephemeral: opt32(&c["receiver_ephemeral"]),
            sequence: num(&c["sequence"]),
        };
        nulls += usize::from(a.receiver_ephemeral.is_none());
        assert_eq!(a.encode(), bytes(&c["aad"]), "{}", c["name"]);
        assert_eq!(Aad::decode(&bytes(&c["aad"])).unwrap(), a);
    }
    assert!(nulls > 0);
}

#[test]
fn messages_and_padding() {
    let cases = cases();
    let buckets: Vec<usize> = kind(&cases, "padding_buckets")[0]["sizes"].as_array().unwrap().iter().map(|v| num(v) as usize).collect();
    assert_eq!(buckets, DEFAULT_BUCKETS);
    for c in kind(&cases, "signal_message") {
        let m = message(&c["message"]);
        let enc = bytes(&c["encoding"]);
        assert_eq!(SignalMessage::decode(&enc).unwrap(), m, "{}", c["name"]);
        let got = match padding(&c["padding"]) {
            Padding::Minimum => m.encode_padded(num(&c["min_length"]) as usize),
            p => m.encode_with(p),
        };
        assert_eq!(got, enc, "{}", c["name"]);
        assert_eq!(enc.len() as u64, num(&c["length"]));
        if let Some(bucket) = c.get("bucket").and_then(Json::as_u64) {
            assert!(enc.len() as u64 == bucket || enc.len() as u64 + 1 == bucket, "{}", c["name"]);
        }
    }
    for c in kind(&cases, "signal_message_invalid") {
        assert!(SignalMessage::decode(&bytes(&c["encoding"])).is_err(), "{}", c["name"]);
    }
}

#[test]
fn sealed_envelopes() {
    let cases = cases();
    for c in kind(&cases, "sealed") {
        let name = &c["name"];
        let (room, secret) = (room(c), secret(c));
        let r = role(&c["sender_role"]);
        let m = message(&c["message"]);
        let env_bytes = bytes(&c["envelope"]);
        let env = Envelope::decode(&env_bytes, MAX_CIPHERTEXT).unwrap();
        assert_eq!(env.sender_role, r);
        assert_eq!(env.sender_ephemeral, b32(&c["sender_ephemeral"]));
        assert_eq!(env.receiver_ephemeral, opt32(&c["receiver_ephemeral"]));
        assert_eq!(env.sequence, num(&c["sequence"]));
        assert_eq!(env.ciphertext, bytes(&c["ciphertext"]));
        assert_eq!(env.aad(&room), bytes(&c["aad"]));
        assert_eq!(message_id(&room, &env_bytes), c["message_id"].as_str().unwrap());
        // The listed key and nonce open it.
        let pt = decrypt(&bytes(&c["key"]), &bytes(&c["nonce"]), &bytes(&c["aad"]), &env.ciphertext).unwrap();
        assert_eq!(pt, bytes(&c["plaintext"]));
        assert_eq!(SignalMessage::decode(&pt).unwrap(), m);
        // Sealing again with the same keys, sequence and padding gives the same bytes.
        let sender_secret = b32(&c["sender_secret"]);
        let mut sender = endpoint(&room, &secret, r, sender_secret);
        sender.set_padding(padding(&c["padding"]));
        let now = match m {
            SignalMessage::Hello { sent_at } => sent_at,
            _ => 1_700_000_000,
        };
        let receiver_secret = opt32(&c["receiver_secret"]);
        if let Some(rs) = receiver_secret {
            let mut receiver = endpoint(&room, &secret, r.peer(), rs);
            let hello = receiver.seal_hello(now).unwrap();
            sender.open(&hello, now, Path::Relay, Pinning::HelloOrOffer).unwrap();
        }
        sender.set_next_sequence(env.sequence);
        let again = match &m {
            SignalMessage::Hello { sent_at } => sender.seal_hello(*sent_at).unwrap(),
            m => sender.seal(m).unwrap().remove(0),
        };
        assert_eq!(again, env_bytes, "{name}");
        // A receiver opens it: a fresh one for a hello, one that pinned the
        // sender from its hello for any other type (spec §10.5 "New keys").
        let rs = receiver_secret.unwrap_or([0x77; 32]);
        let mut receiver = endpoint(&room, &secret, r.peer(), rs);
        let pin = if m.is_hello() {
            PinChange::First
        } else {
            let mut hello_sender = endpoint(&room, &secret, r, sender_secret);
            hello_sender.set_next_sequence(if env.sequence == 0 { 1 } else { env.sequence - 1 });
            receiver.open(&hello_sender.seal_hello(now).unwrap(), now, Path::Relay, Pinning::HelloOnly).unwrap();
            PinChange::Unchanged
        };
        let o = receiver.open(&env_bytes, now, Path::Relay, Pinning::HelloOrOffer).unwrap();
        assert_eq!(o.message, Some(m), "{name}");
        assert_eq!(o.pin, pin);
    }
}

fn receiver_of(c: &Json) -> (Endpoint, u64, Path, Pinning) {
    let now = num(&c["now"]);
    let mut e = endpoint(&room(c), &secret(c), role(&c["receiver_role"]), b32(&c["receiver_secret"]));
    assert_eq!(e.own_key(), b32(&c["receiver_ephemeral"]));
    for a in c["accepted_first"].as_array().unwrap() {
        e.open(&bytes(a), now, Path::Relay, Pinning::HelloOrOffer).unwrap();
    }
    for a in c["held_first"].as_array().unwrap() {
        assert_eq!(e.open(&bytes(a), now, Path::Relay, Pinning::HelloOrOffer), Err(OpenError::Held));
    }
    let path = match c["path"].as_str().unwrap() {
        "relay" => Path::Relay,
        "data_channel" => Path::DataChannel,
        p => panic!("unknown path {p}"),
    };
    let pinning = match c["pinning"].as_str().unwrap() {
        "hello_only" => Pinning::HelloOnly,
        "hello_or_offer" => Pinning::HelloOrOffer,
        p => panic!("unknown pinning {p}"),
    };
    (e, now, path, pinning)
}

#[test]
fn receive_steps() {
    let cases = cases();
    let invalid = kind(&cases, "open_invalid");
    for c in &invalid {
        let (mut e, now, path, pinning) = receiver_of(c);
        let got = e.open(&bytes(&c["envelope"]), now, path, pinning);
        assert_eq!(got, Err(open_error(c["error"].as_str().unwrap())), "{}", c["name"]);
    }
    // Every check of spec §10.5 has a case, except the erased secret and
    // the cost bounds, which depend on the receiver's history.
    let errors: std::collections::BTreeSet<&str> = invalid.iter().map(|c| c["error"].as_str().unwrap()).collect();
    assert_eq!(errors.len(), 15, "{errors:?}");
    // Each pinning rule of spec §10.5 "New keys" has a case.
    for rule in ["hello_only", "hello_or_offer"] {
        assert!(invalid.iter().any(|c| c["pinning"] == rule && c["error"] == "cannot_pin"), "{rule}");
    }
    for c in kind(&cases, "open_accept") {
        let (mut e, now, path, pinning) = receiver_of(c);
        let o = e.open(&bytes(&c["envelope"]), now, path, pinning).unwrap();
        let pin = match o.pin {
            PinChange::First => "first",
            PinChange::Unchanged => "unchanged",
            PinChange::Replaced { .. } => "replaced",
        };
        assert_eq!(pin, c["pin"].as_str().unwrap(), "{}", c["name"]);
        assert_eq!(o.message, if c["message"].is_null() { None } else { Some(message(&c["message"])) });
        assert_eq!(o.sender_ephemeral, b32(&c["sender_ephemeral"]));
    }
}

#[test]
fn canonical_keys() {
    for c in kind(&cases(), "canonical_key") {
        assert_eq!(siggy_e2e::is_canonical_key(&b32(&c["key"])), c["canonical"].as_bool().unwrap(), "{}", c["name"]);
    }
}

#[test]
fn fragmentation() {
    let cases = cases();
    for c in kind(&cases, "fragmented") {
        let (room, secret) = (room(c), secret(c));
        let r = role(&c["sender_role"]);
        let (ss, rs) = (b32(&c["sender_secret"]), b32(&c["receiver_secret"]));
        let mut sender = endpoint(&room, &secret, r, ss);
        let mut receiver = endpoint(&room, &secret, r.peer(), rs);
        let now = 1_700_000_000;
        sender.open(&receiver.seal_hello(now).unwrap(), now, Path::Relay, Pinning::HelloOrOffer).unwrap();
        receiver.open(&sender.seal_hello(now).unwrap(), now, Path::Relay, Pinning::HelloOrOffer).unwrap();
        sender.set_next_sequence(num(&c["first_sequence"]));
        let m = message(&c["message"]);
        assert_eq!(m.encode().len() as u64, num(&c["message_length"]));
        assert_eq!(siggy_proto::hash::sha256(&m.encode()).to_vec(), bytes(&c["message_sha256"]));
        let envs = sender.seal(&m).unwrap();
        let frags = c["fragments"].as_array().unwrap();
        assert_eq!(envs.len(), frags.len(), "{}", c["name"]);
        let mut done = None;
        for (e, f) in envs.iter().zip(frags) {
            assert_eq!(e.len() as u64, num(&f["envelope_length"]));
            assert_eq!(siggy_proto::hash::sha256(e).to_vec(), bytes(&f["envelope_sha256"]));
            let o = receiver.open(e, now, Path::Relay, Pinning::HelloOrOffer).unwrap();
            assert_eq!(o.sequence, num(&f["sequence"]));
            assert_eq!(o.fragment_id, Some(num(&f["fragment_id"])));
            done = o.message;
        }
        assert_eq!(done, Some(m));
    }
}

#[test]
fn short_authentication_string() {
    let cases = cases();
    let c = kind(&cases, "sas")[0];
    let (room, secret) = (room(c), secret(c));
    let mut i = endpoint(&room, &secret, Role::Initiator, b32(&c["initiator_secret"]));
    let mut r = endpoint(&room, &secret, Role::Responder, b32(&c["responder_secret"]));
    let now = 1_700_000_000;
    r.open(&i.seal_hello(now).unwrap(), now, Path::Relay, Pinning::HelloOrOffer).unwrap();
    i.open(&r.seal_hello(now).unwrap(), now, Path::Relay, Pinning::HelloOrOffer).unwrap();
    let (ki, kr) = (i.take_sas_keys().unwrap(), r.take_sas_keys().unwrap());
    let th = b32(&c["th"]);
    assert_eq!(*ki.th(), th);
    let (r_i, r_r) = (b32(&c["r_i"]), b32(&c["r_r"]));
    assert_eq!(sas_commitment_encoding(&th, &r_i), bytes(&c["commitment_encoding"]));
    assert_eq!(sas_commitment(&th, &r_i), b32(&c["commitment"]));
    let mut si = Sas::with_random(Role::Initiator, ki, r_i);
    let mut sr = Sas::with_random(Role::Responder, kr, r_r);
    let steps = c["steps"].as_array().unwrap();
    let s0 = si.start().unwrap();
    let SasOutcome::Send(s1) = sr.receive(0, &b32(&steps[0]["value"])) else { panic!("step 1") };
    let SignalMessage::Sas { value: v1, .. } = s1 else { panic!() };
    let SasOutcome::SendAndComplete(s2, code) = si.receive(1, &v1) else { panic!("step 2") };
    let SignalMessage::Sas { value: v2, .. } = s2 else { panic!() };
    assert_eq!(sr.receive(2, &v2), SasOutcome::Complete(code));
    for (m, s) in [s0, s1, s2].iter().zip(steps) {
        assert_eq!(m, &message(&serde_json::json!({"type": "sas", "step": s["step"], "value": s["value"]})));
        assert_eq!(m.encode_with(Padding::default()), bytes(&s["plaintext"]));
    }
    assert_eq!(code.bytes().to_vec(), bytes(&c["code"]));
    assert_eq!(code.to_string(), c["code_text"].as_str().unwrap());
    for c in kind(&cases, "sas_code") {
        let code = SasCode(bytes(&c["code"]).try_into().unwrap());
        assert_eq!(code.to_string(), c["text"].as_str().unwrap());
    }
    assert!(kind(&cases, "sas_code").iter().any(|c| c["code"] == "0123456789" && c["text"] == "04HM ASW9"), "the spec's example");
    for c in kind(&cases, "sas_parse") {
        let got = SasCode::parse(c["text"].as_str().unwrap()).map(|c| hex::encode(c.bytes()));
        assert_eq!(got.as_deref(), c["code"].as_str(), "{}", c["name"]);
    }
}

#[test]
fn short_authentication_string_rules() {
    let cases = cases();
    let sas = kind(&cases, "sas")[0];
    let (room, secret) = (room(sas), secret(sas));
    for c in kind(&cases, "sas_rules") {
        let mut i = endpoint(&room, &secret, Role::Initiator, b32(&sas["initiator_secret"]));
        let mut r = endpoint(&room, &secret, Role::Responder, b32(&sas["responder_secret"]));
        let now = 1_700_000_000;
        r.open(&i.seal_hello(now).unwrap(), now, Path::Relay, Pinning::HelloOrOffer).unwrap();
        i.open(&r.seal_hello(now).unwrap(), now, Path::Relay, Pinning::HelloOrOffer).unwrap();
        let mut s = match role(&c["role"]) {
            Role::Initiator => Sas::with_random(Role::Initiator, i.take_sas_keys().unwrap(), b32(&sas["r_i"])),
            Role::Responder => Sas::with_random(Role::Responder, r.take_sas_keys().unwrap(), b32(&sas["r_r"])),
        };
        if c["start"].as_bool().unwrap() {
            s.start().unwrap();
        }
        let got: Vec<String> = c["received"]
            .as_array()
            .unwrap()
            .iter()
            .map(|st| match s.receive(num(&st["step"]) as u8, &b32(&st["value"])) {
                SasOutcome::Ignored => "ignored".into(),
                SasOutcome::Send(_) => "send".into(),
                SasOutcome::SendAndComplete(..) | SasOutcome::Complete(_) => "complete".into(),
                SasOutcome::Failed(f) => format!(
                    "failed:{}",
                    match f {
                        SasFailure::OutOfOrder => "out_of_order",
                        SasFailure::WrongRole => "wrong_role",
                        SasFailure::Conflict => "conflict",
                        SasFailure::CommitmentMismatch => "commitment_mismatch",
                        SasFailure::Timeout => "timeout",
                        SasFailure::NotStarted => "not_started",
                        SasFailure::NoKeys => "no_keys",
                        other => panic!("no vector name for {other:?}"),
                    }
                ),
            })
            .collect();
        let expect: Vec<&str> = c["outcomes"].as_array().unwrap().iter().map(|v| v.as_str().unwrap()).collect();
        assert_eq!(got, expect, "{}", c["name"]);
    }
}

//! `e2e.json`: ephemeral keys, the key schedule, nonces, AAD, padded
//! `SignalMessage` encodings, sealed envelopes, receiver rejections,
//! fragmentation and the short authentication string (spec §9–§11, §10.6).
//!
//! Every ephemeral secret and random value is fixed (fixtures); byte strings
//! are lowercase hex. Case kinds (field `"kind"`):
//!
//! - `x25519`: `secret`, `public = X25519(secret, 9)`, `peer_public` and
//!   `shared = X25519(secret, peer_public)`. `all_zero` marks a small-order
//!   peer key, which peers must refuse (spec §10.2).
//! - `key_schedule`: room and `signaling_secret` → `master` (spec §10.2).
//! - `hello_keys`: `master`, `sender_role`, `sender_ephemeral` → the HKDF
//!   infos, `key` and `nonce_prefix` (spec §10.2).
//! - `session_transcript`: room, `initiator_ephemeral`,
//!   `responder_ephemeral` → canonical `SessionTranscript` and `th`.
//! - `session_keys`: both ephemeral secrets → `dh`, `th`, `s`
//!   (`HKDF-Extract(master, dh)`) and the key and nonce prefix of each
//!   sender direction (spec §10.2).
//! - `nonce`: `nonce_prefix`, `sequence` → `nonce` (spec §10.3).
//! - `aad`: header fields → canonical `AAD`, with a null and a non-null
//!   `receiver_ephemeral` (spec §11.2).
//! - `padding_buckets`: the default size buckets (spec §11.4).
//! - `signal_message`: a message and a padding rule → `encoding`
//!   (spec §11.3, §11.4). `padding` is `"minimum"` (at least `min_length`,
//!   default 128, with the smallest padding that reaches it) or `"buckets"`
//!   (the smallest default bucket that fits, exactly or one byte less where
//!   the length prefix makes the exact size unreachable). `bucket` names the
//!   bucket.
//! - `signal_message_invalid`: an `encoding` receivers reject → `error`,
//!   among them integers above 2^53 − 1 (spec §10.3).
//! - `canonical_key`: a 32-byte `key` → `canonical`: whether it is a
//!   canonical X25519 encoding (bit 255 clear, u < 2^255 − 19; spec §10.1).
//! - `sealed`: sender and receiver keys, `sequence` and message → plaintext
//!   (bucket padding), AAD, key, nonce, ciphertext, envelope and message ID.
//!   A `hello` has a null `receiver_ephemeral` and is sealed under hello keys;
//!   every other type under session keys (spec §10.5).
//! - `open_accept` and `open_invalid`: a receiver (`receiver_role`,
//!   `receiver_secret`) opens `accepted_first` in order on the relay path at
//!   `now` as a peer that is not negotiating (pinning `hello_or_offer`),
//!   then each of `held_first`, which it holds (`held`), then `envelope` on
//!   `path` (`"relay"` or `"data_channel"`) with `pinning`: `"hello_only"`
//!   (an initiator, or a responder that is negotiating) or
//!   `"hello_or_offer"` (a responder that is not negotiating; spec §10.5
//!   "New keys"). An accepted envelope gives `message` and `pin`
//!   (`"first"`, `"unchanged"` or `"replaced"`); a rejected one gives the
//!   first failing check's `error` (spec §10.5): `malformed`, `wrong_role`,
//!   `wrong_receiver`, `not_pinned`, `retired_key`, `replay`, `cannot_pin`,
//!   `small_order`, `decrypt`, `bad_plaintext`, `wrong_kind`, `fragment`,
//!   `held`, `stale` or `before_reference`. (`throttled` depends on the
//!   receiver's recent history, so it has no case here.)
//! - `fragmented`: a large message split by the sender (spec §11.5). The
//!   message's `data` is given as a pattern: byte `i` = `i mod 251`. Each
//!   fragment lists its header and the SHA-256 of its plaintext and envelope.
//! - `sas`: a whole short-authentication-string exchange (spec §10.6): `th`,
//!   `s`, `r_i`, `r_r`, the canonical `SasCommitment` and `commitment`, the
//!   three `sas` messages (bucket-padded plaintexts), `code` and `code_text`.
//! - `sas_code`: `code` → `text`; `sas_parse`: typed `text` → `code` or null.
//! - `sas_rules`: one peer's exchange with the fixture keys and random values
//!   of the `sas` case: optionally `start` (the initiator sends step 0), then
//!   each `received` step → `outcomes` (`send`, `complete`, `ignored` or
//!   `failed:<reason>`, with reasons `out_of_order`, `wrong_role`,
//!   `conflict` and `commitment_mismatch`).
//!
//! Messages are JSON objects with a `"type"` of `hello` (with `sent_at`),
//! `offer`, `answer`, `candidates`, `application`, `handover`, `close`,
//! `fragment` or `sas` (with `step` and `value`).

use aes_gcm::aead::{Aead, KeyInit, Payload};
use aes_gcm::{Aes256Gcm, Nonce};
use siggy_e2e::{
    Candidate, DEFAULT_BUCKETS, DirectionKeys, Endpoint, EphemeralKeyPair, KeySchedule, OpenError, Padding, Path, PinChange, Pinning, Sas,
    SasCode, SasFailure, SasKeys, SasOutcome, SignalMessage, SignalingSecret, label, nonce, sas_commitment, sas_commitment_encoding,
    session_transcript, transcript_hash, x25519, x25519_base,
};
use siggy_proto::cbor::{self, Value};
use siggy_proto::hash::{message_id, sha256};
use siggy_proto::{Aad, Envelope, MAX_CIPHERTEXT, Role, RoomRef};

use crate::VectorFile;
use crate::fixtures::{self, arr, ephemeral_public, ephemeral_secret, pattern, pk_room, role_name, room_json};
use crate::json::{J, h, obj};

const NOW: u64 = fixtures::TIMESTAMP;

fn secret() -> SignalingSecret {
    SignalingSecret::from_bytes(arr(fixtures::SECRET))
}

fn restarted_secret() -> [u8; 32] {
    arr(fixtures::RESTARTED_EPHEMERAL)
}

/// A second responder key, for envelopes sealed to someone else.
fn other_secret() -> [u8; 32] {
    arr(0x70)
}

/// The fixed SAS random values (spec §10.6).
fn r_i() -> [u8; 32] {
    fixtures::stream("siggy-vectors sas r_i", 32).try_into().unwrap()
}

fn r_r() -> [u8; 32] {
    fixtures::stream("siggy-vectors sas r_r", 32).try_into().unwrap()
}

fn endpoint(room: &RoomRef, role: Role, key: [u8; 32]) -> Endpoint {
    Endpoint::with_key_pair(room, &secret(), role, EphemeralKeyPair::from_secret_bytes(key))
}

fn opt_str(s: &Option<String>) -> J {
    s.as_deref().map_or(J::Null, J::from)
}

fn opt_hex(k: Option<[u8; 32]>) -> J {
    k.map_or(J::Null, h)
}

/// The JSON description of a message.
pub fn message_json(m: &SignalMessage) -> J {
    match m {
        SignalMessage::Hello { sent_at } => obj([("type", "hello".into()), ("sent_at", (*sent_at).into())]),
        SignalMessage::Handover => obj([("type", "handover".into())]),
        SignalMessage::Offer(sdp) => obj([("type", "offer".into()), ("sdp", sdp.as_str().into())]),
        SignalMessage::Answer(sdp) => obj([("type", "answer".into()), ("sdp", sdp.as_str().into())]),
        SignalMessage::Candidates(c) => obj([
            ("type", "candidates".into()),
            (
                "candidates",
                J::Arr(
                    c.iter()
                        .map(|c| {
                            obj([
                                ("candidate", c.candidate.as_str().into()),
                                ("sdp_mid", opt_str(&c.sdp_mid)),
                                ("sdp_mline_index", c.sdp_mline_index.into()),
                                ("username_fragment", opt_str(&c.username_fragment)),
                            ])
                        })
                        .collect(),
                ),
            ),
        ]),
        SignalMessage::Application(d) => obj([("type", "application".into()), ("data", h(d))]),
        SignalMessage::Close { code, reason } => {
            obj([("type", "close".into()), ("code", (*code).into()), ("reason", reason.as_str().into())])
        }
        SignalMessage::Fragment { id, index, count, data } => obj([
            ("type", "fragment".into()),
            ("fragment_id", (*id).into()),
            ("index", (*index).into()),
            ("count", (*count).into()),
            ("data", h(data)),
        ]),
        SignalMessage::Sas { step, value } => obj([("type", "sas".into()), ("step", u64::from(*step).into()), ("value", h(value))]),
    }
}

const SDP: &str = "v=0\r\no=- 4611731400430051336 2 IN IP4 127.0.0.1\r\ns=-\r\nt=0 0\r\na=group:BUNDLE 0\r\na=msid-semantic: WMS\r\nm=application 9 UDP/DTLS/SCTP webrtc-datachannel\r\nc=IN IP4 0.0.0.0\r\na=ice-ufrag:Qx4b\r\na=ice-pwd:9sYF0ZqXk1bW3vQ7mYhP2aLx\r\na=ice-options:trickle\r\na=fingerprint:sha-256 6B:8B:5D:EA:59:04:20:23:29:C8:87:1C:CD:87:32:BE:DD:8C:66:A5:8E:50:55:EA:8C:D3:B6:5C:09:5E:A6:BC\r\na=setup:actpass\r\na=mid:0\r\na=sctp-port:5000\r\na=max-message-size:262144\r\n";

fn offer() -> SignalMessage {
    SignalMessage::Offer(SDP.into())
}

/// One message of every type.
pub fn sample_messages() -> Vec<(&'static str, SignalMessage)> {
    vec![
        ("hello", SignalMessage::Hello { sent_at: NOW }),
        ("offer", offer()),
        ("answer", SignalMessage::Answer(SDP.replace("actpass", "active"))),
        (
            "candidates",
            SignalMessage::Candidates(vec![
                Candidate {
                    candidate: "candidate:842163049 1 udp 1677729535 203.0.113.7 46154 typ srflx raddr 0.0.0.0 rport 0 generation 0".into(),
                    sdp_mid: Some("0".into()),
                    sdp_mline_index: Some(0),
                    username_fragment: Some("Qx4b".into()),
                },
                Candidate { candidate: String::new(), sdp_mid: None, sdp_mline_index: None, username_fragment: None },
            ]),
        ),
        ("application", SignalMessage::Application(b"app-defined bytes".to_vec())),
        ("handover", SignalMessage::Handover),
        ("close", SignalMessage::Close { code: 0, reason: "done".into() }),
        ("fragment", SignalMessage::Fragment { id: 7, index: 1, count: 3, data: pattern(0, 40) }),
        ("sas", SignalMessage::Sas { step: 1, value: arr(0x21) }),
    ]
}

/// Hello keys as the sender derives them.
fn hello_keys(room: &RoomRef, role: Role, sender: &[u8; 32]) -> DirectionKeys {
    KeySchedule::new(room, &secret()).hello_keys(role, sender)
}

/// `th` of a session between a sender of `role` and a receiver.
fn th_of(room: &RoomRef, role: Role, sender: &[u8; 32], receiver: &[u8; 32]) -> [u8; 32] {
    match role {
        Role::Initiator => transcript_hash(room, sender, receiver),
        Role::Responder => transcript_hash(room, receiver, sender),
    }
}

/// Session keys of the direction `role` → peer, from the sender's secret.
fn session_keys(room: &RoomRef, role: Role, sender_secret: &[u8; 32], receiver: &[u8; 32]) -> DirectionKeys {
    let sender = x25519_base(sender_secret);
    let dh = x25519(sender_secret, receiver);
    KeySchedule::new(room, &secret()).session_secret(&dh).direction(role, &th_of(room, role, &sender, receiver))
}

/// Encrypts `plaintext` into an envelope under `keys`, as any holder of the
/// keys can, for plaintexts `Endpoint::seal` would not produce.
fn raw(
    room: &RoomRef,
    role: Role,
    sender: [u8; 32],
    receiver: Option<[u8; 32]>,
    sequence: u64,
    keys: &DirectionKeys,
    plaintext: &[u8],
) -> Vec<u8> {
    let mut env = Envelope { sender_role: role, sender_ephemeral: sender, receiver_ephemeral: receiver, sequence, ciphertext: Vec::new() };
    env.ciphertext = Aes256Gcm::new(keys.key().into())
        .encrypt(&Nonce::from(keys.nonce(sequence)), Payload { msg: plaintext, aad: &env.aad(room) })
        .unwrap();
    env.encode()
}

fn x25519_case(name: &str, secret: [u8; 32], peer: [u8; 32]) -> J {
    let shared = x25519(&secret, &peer);
    obj([
        ("name", name.into()),
        ("kind", "x25519".into()),
        ("secret", h(secret)),
        ("public", h(x25519_base(&secret))),
        ("peer_public", h(peer)),
        ("shared", h(shared)),
        ("all_zero", (shared == [0; 32]).into()),
    ])
}

fn key_schedule_case(name: &str, room: &RoomRef, secret: &SignalingSecret) -> J {
    obj([
        ("name", name.into()),
        ("kind", "key_schedule".into()),
        ("room", room_json(room)),
        ("room_ref", h(room.encode())),
        ("secret", h(secret.as_bytes())),
        ("master", h(KeySchedule::new(room, secret).master())),
    ])
}

fn hello_keys_case(name: &str, room: &RoomRef, role: Role, sender: [u8; 32]) -> J {
    let ks = KeySchedule::new(room, &secret());
    let k = ks.hello_keys(role, &sender);
    let info = |suffix: &[u8]| {
        let mut v = label(role).to_vec();
        v.extend_from_slice(suffix);
        v.extend_from_slice(&sender);
        h(v)
    };
    obj([
        ("name", name.into()),
        ("kind", "hello_keys".into()),
        ("room", room_json(room)),
        ("secret", h(secret().as_bytes())),
        ("master", h(ks.master())),
        ("sender_role", u64::from(role.as_u8()).into()),
        ("sender_ephemeral", h(sender)),
        ("key_info", info(b" hello key")),
        ("nonce_info", info(b" hello nonce")),
        ("key", h(k.key())),
        ("nonce_prefix", h(k.nonce_prefix())),
    ])
}

fn transcript_case(name: &str, room: &RoomRef, e_i: [u8; 32], e_r: [u8; 32]) -> J {
    obj([
        ("name", name.into()),
        ("kind", "session_transcript".into()),
        ("room", room_json(room)),
        ("initiator_ephemeral", h(e_i)),
        ("responder_ephemeral", h(e_r)),
        ("encoding", h(session_transcript(room, &e_i, &e_r))),
        ("th", h(transcript_hash(room, &e_i, &e_r))),
    ])
}

fn session_keys_case(name: &str, room: &RoomRef, s_i: [u8; 32], s_r: [u8; 32]) -> J {
    let (e_i, e_r) = (x25519_base(&s_i), x25519_base(&s_r));
    let dh = x25519(&s_i, &e_r);
    assert_eq!(dh, x25519(&s_r, &e_i));
    let ks = KeySchedule::new(room, &secret());
    let th = transcript_hash(room, &e_i, &e_r);
    let s = ks.session_secret(&dh);
    let mut dirs = Vec::new();
    for role in [Role::Initiator, Role::Responder] {
        let d = s.direction(role, &th);
        // Both peers derive the same keys for each direction.
        let (own, peer) = if role == Role::Initiator { (s_i, e_r) } else { (s_r, e_i) };
        assert_eq!(session_keys(room, role, &own, &peer).key(), d.key());
        let mut key_info = label(role).to_vec();
        key_info.extend_from_slice(b" key");
        key_info.extend_from_slice(&th);
        dirs.push(obj([
            ("sender_role", u64::from(role.as_u8()).into()),
            ("key_info", h(key_info)),
            ("key", h(d.key())),
            ("nonce_prefix", h(d.nonce_prefix())),
        ]));
    }
    obj([
        ("name", name.into()),
        ("kind", "session_keys".into()),
        ("room", room_json(room)),
        ("secret", h(secret().as_bytes())),
        ("master", h(ks.master())),
        ("initiator_secret", h(s_i)),
        ("initiator_ephemeral", h(e_i)),
        ("responder_secret", h(s_r)),
        ("responder_ephemeral", h(e_r)),
        ("dh", h(dh)),
        ("th", h(th)),
        ("s", h(s.as_bytes())),
        ("directions", J::Arr(dirs)),
    ])
}

fn padding_name(p: Padding) -> &'static str {
    match p {
        Padding::Minimum => "minimum",
        Padding::Buckets(_) => "buckets",
    }
}

fn signal_message_case(name: &str, m: &SignalMessage, padding: Padding, min_len: Option<usize>) -> J {
    let e = match min_len {
        Some(n) => m.encode_padded(n),
        None => m.encode_with(padding),
    };
    assert_eq!(&SignalMessage::decode(&e).unwrap(), m);
    let padding_length = match min_len {
        Some(n) => m.padding_for(n),
        None => m.padding_length(padding),
    };
    assert_eq!(m.encode_with_padding(padding_length), e, "{name}");
    let mut c = obj([
        ("name", name.into()),
        ("kind", "signal_message".into()),
        ("message", message_json(m)),
        ("padding", padding_name(padding).into()),
    ]);
    if padding == Padding::Minimum {
        c = c.with("min_length", min_len.unwrap_or(128));
    } else {
        let natural = m.encode_with_padding(0).len();
        let bucket = DEFAULT_BUCKETS.iter().copied().find(|&b| b >= natural);
        c = c.with("bucket", bucket);
    }
    c.with("padding_length", padding_length).with("length", e.len()).with("encoding", h(&e))
}

fn invalid_message_case(name: &str, enc: Vec<u8>) -> J {
    let err = SignalMessage::decode(&enc).unwrap_err();
    obj([
        ("name", name.into()),
        ("kind", "signal_message_invalid".into()),
        ("encoding", h(&enc)),
        ("error", crate::cbor::error_name(err).into()),
    ])
}

/// A sealed envelope: `sender` (with a pinned receiver unless `m` is a
/// hello) seals `m` at `sequence`, and the case records every intermediate
/// value, checked independently with the raw AEAD.
fn sealed_case(
    name: &str,
    sender: &mut Endpoint,
    sender_secret: [u8; 32],
    receiver_secret: Option<[u8; 32]>,
    sequence: u64,
    m: &SignalMessage,
) -> J {
    let room = sender.room().clone();
    let role = sender.role();
    sender.set_next_sequence(sequence);
    let envelope = match m {
        SignalMessage::Hello { sent_at } => sender.seal_hello(*sent_at).unwrap(),
        m => {
            let mut v = sender.seal(m).unwrap();
            assert_eq!(v.len(), 1);
            v.remove(0)
        }
    };
    let env = Envelope::decode(&envelope, MAX_CIPHERTEXT).unwrap();
    assert_eq!(env.sequence, sequence);
    assert_eq!(env.sender_ephemeral, x25519_base(&sender_secret));
    let plaintext = m.encode_with(sender.padding());
    let keys = match env.receiver_ephemeral {
        None => hello_keys(&room, role, &env.sender_ephemeral),
        Some(r) => session_keys(&room, role, &sender_secret, &r),
    };
    let a = env.aad(&room);
    let n = nonce(keys.nonce_prefix(), sequence);
    let ct = Aes256Gcm::new(keys.key().into()).encrypt(&Nonce::from(n), Payload { msg: &plaintext, aad: &a }).unwrap();
    assert_eq!(ct, env.ciphertext, "{name}");
    assert_eq!(sender.inspect_sealed(&envelope).as_ref(), Some(m));
    obj([
        ("name", name.into()),
        ("kind", "sealed".into()),
        ("room", room_json(&room)),
        ("secret", h(secret().as_bytes())),
        ("sender_role", u64::from(role.as_u8()).into()),
        ("sender_secret", h(sender_secret)),
        ("sender_ephemeral", h(env.sender_ephemeral)),
        ("receiver_secret", opt_hex(receiver_secret)),
        ("receiver_ephemeral", opt_hex(env.receiver_ephemeral)),
        ("sequence", sequence.into()),
        ("message", message_json(m)),
        ("padding", padding_name(sender.padding()).into()),
        ("plaintext", h(&plaintext)),
        ("key", h(keys.key())),
        ("nonce", h(n)),
        ("aad", h(&a)),
        ("ciphertext", h(&env.ciphertext)),
        ("envelope", h(&envelope)),
        ("message_id", message_id(&room, &envelope).into()),
    ])
}

fn open_error_name(e: OpenError) -> &'static str {
    match e {
        OpenError::Malformed => "malformed",
        OpenError::WrongRole => "wrong_role",
        OpenError::WrongReceiver => "wrong_receiver",
        OpenError::NotPinned => "not_pinned",
        OpenError::RetiredKey => "retired_key",
        OpenError::Replay => "replay",
        OpenError::CannotPin => "cannot_pin",
        OpenError::Throttled => "throttled",
        OpenError::SmallOrder => "small_order",
        OpenError::NoSecret => "no_secret",
        OpenError::Decrypt => "decrypt",
        OpenError::BadPlaintext => "bad_plaintext",
        OpenError::WrongKind => "wrong_kind",
        OpenError::Fragment => "fragment",
        OpenError::Held => "held",
        OpenError::Stale => "stale",
        OpenError::BeforeReference => "before_reference",
        other => panic!("no vector name for {other:?}"),
    }
}

fn path_name(p: Path) -> &'static str {
    match p {
        Path::Relay => "relay",
        Path::DataChannel => "data_channel",
    }
}

fn pinning_name(p: Pinning) -> &'static str {
    match p {
        Pinning::HelloOnly => "hello_only",
        Pinning::HelloOrOffer => "hello_or_offer",
    }
}

/// The inputs common to `open_accept` and `open_invalid`.
struct OpenSetup<'a> {
    receiver_role: Role,
    receiver_secret: [u8; 32],
    accepted_first: &'a [Vec<u8>],
    held_first: &'a [Vec<u8>],
    path: Path,
    now: u64,
    pinning: Pinning,
}

impl OpenSetup<'_> {
    fn receiver(&self) -> Endpoint {
        let mut e = endpoint(&pk_room(), self.receiver_role, self.receiver_secret);
        for env in self.accepted_first {
            e.open(env, self.now, Path::Relay, Pinning::HelloOrOffer).unwrap();
        }
        for env in self.held_first {
            assert_eq!(e.open(env, self.now, Path::Relay, Pinning::HelloOrOffer), Err(OpenError::Held));
        }
        e
    }

    fn json(&self, name: &str, kind: &str, envelope: &[u8]) -> J {
        obj([
            ("name", name.into()),
            ("kind", kind.into()),
            ("room", room_json(&pk_room())),
            ("secret", h(secret().as_bytes())),
            ("receiver_role", u64::from(self.receiver_role.as_u8()).into()),
            ("receiver_secret", h(self.receiver_secret)),
            ("receiver_ephemeral", h(x25519_base(&self.receiver_secret))),
            ("now", self.now.into()),
            ("accepted_first", J::Arr(self.accepted_first.iter().map(h).collect())),
            ("held_first", J::Arr(self.held_first.iter().map(h).collect())),
            ("path", path_name(self.path).into()),
            ("pinning", pinning_name(self.pinning).into()),
            ("envelope", h(envelope)),
        ])
    }

    fn invalid(&self, name: &str, envelope: &[u8], expected: OpenError) -> J {
        let mut e = self.receiver();
        assert_eq!(e.open(envelope, self.now, self.path, self.pinning), Err(expected), "{name}");
        self.json(name, "open_invalid", envelope).with("error", open_error_name(expected))
    }

    fn accept(&self, name: &str, envelope: &[u8]) -> J {
        let mut e = self.receiver();
        let o = e.open(envelope, self.now, self.path, self.pinning).unwrap();
        let pin = match o.pin {
            PinChange::First => "first",
            PinChange::Unchanged => "unchanged",
            PinChange::Replaced { .. } => "replaced",
        };
        self.json(name, "open_accept", envelope)
            .with("message", o.message.as_ref().map_or(J::Null, message_json))
            .with("pin", pin)
            .with("sender_ephemeral", h(o.sender_ephemeral))
    }
}

fn fragmented_case(name: &str, role: Role, first_sequence: u64, data_len: usize) -> J {
    let room = pk_room();
    let (mut sender, mut receiver) = greeted(&room);
    if role == Role::Responder {
        std::mem::swap(&mut sender, &mut receiver);
    }
    let data: Vec<u8> = (0..data_len).map(|i| (i % 251) as u8).collect();
    let m = SignalMessage::Application(data);
    sender.set_next_sequence(first_sequence);
    let envs = sender.seal(&m).unwrap();
    let keys = session_keys(&room, role, &ephemeral_secret(role), &ephemeral_public(role.peer()));
    let mut frags = Vec::new();
    let mut done = None;
    for e in &envs {
        let env = Envelope::decode(e, MAX_CIPHERTEXT).unwrap();
        let pt = Aes256Gcm::new(keys.key().into())
            .decrypt(&Nonce::from(keys.nonce(env.sequence)), Payload { msg: &env.ciphertext, aad: &env.aad(&room) })
            .unwrap();
        let SignalMessage::Fragment { id, index, count, data } = SignalMessage::decode(&pt).unwrap() else { panic!("fragment") };
        frags.push(obj([
            ("sequence", env.sequence.into()),
            ("fragment_id", id.into()),
            ("index", index.into()),
            ("count", count.into()),
            ("data_length", data.len().into()),
            ("plaintext_length", pt.len().into()),
            ("plaintext_sha256", h(sha256(&pt))),
            ("envelope_length", e.len().into()),
            ("envelope_sha256", h(sha256(e))),
        ]));
        done = receiver.open(e, NOW, Path::Relay, Pinning::HelloOrOffer).unwrap().message;
    }
    assert_eq!(done.unwrap(), m);
    let encoded = m.encode();
    obj([
        ("name", name.into()),
        ("kind", "fragmented".into()),
        ("room", room_json(&room)),
        ("secret", h(secret().as_bytes())),
        ("sender_role", u64::from(role.as_u8()).into()),
        ("sender_secret", h(ephemeral_secret(role))),
        ("receiver_secret", h(ephemeral_secret(role.peer()))),
        ("padding", "buckets".into()),
        ("first_sequence", first_sequence.into()),
        ("message", obj([("type", "application".into()), ("data_pattern", "i mod 251".into()), ("data_length", data_len.into())])),
        ("message_length", encoded.len().into()),
        ("message_sha256", h(sha256(&encoded))),
        ("fragments", J::Arr(frags)),
    ])
}

/// The fixture initiator and responder after each opened the other's hello
/// (sent at `NOW`, sequence 0).
fn greeted(room: &RoomRef) -> (Endpoint, Endpoint) {
    let mut i = endpoint(room, Role::Initiator, ephemeral_secret(Role::Initiator));
    let mut r = endpoint(room, Role::Responder, ephemeral_secret(Role::Responder));
    let hi = i.seal_hello(NOW).unwrap();
    r.open(&hi, NOW, Path::Relay, Pinning::HelloOrOffer).unwrap();
    let hr = r.seal_hello(NOW).unwrap();
    i.open(&hr, NOW, Path::Relay, Pinning::HelloOrOffer).unwrap();
    (i, r)
}

fn sas_keys() -> (SasKeys, SasKeys) {
    let (mut i, mut r) = greeted(&pk_room());
    (i.take_sas_keys().unwrap(), r.take_sas_keys().unwrap())
}

fn sas_value(m: &SignalMessage) -> [u8; 32] {
    match m {
        SignalMessage::Sas { value, .. } => *value,
        other => panic!("not a sas message: {other:?}"),
    }
}

/// The whole exchange of the fixture session (spec §10.6).
fn sas_case() -> (J, [SignalMessage; 3]) {
    let room = pk_room();
    let (ki, kr) = sas_keys();
    let th = *ki.th();
    let dh = x25519(&ephemeral_secret(Role::Initiator), &ephemeral_public(Role::Responder));
    let s = KeySchedule::new(&room, &secret()).session_secret(&dh);
    let (mut si, mut sr) = (Sas::with_random(Role::Initiator, ki, r_i()), Sas::with_random(Role::Responder, kr, r_r()));
    let step0 = si.start().unwrap();
    let SasOutcome::Send(step1) = sr.receive(0, &sas_value(&step0)) else { panic!("step 1") };
    let SasOutcome::SendAndComplete(step2, code) = si.receive(1, &sas_value(&step1)) else { panic!("step 2") };
    assert_eq!(sr.receive(2, &sas_value(&step2)), SasOutcome::Complete(code));
    assert_eq!(sas_value(&step0), sas_commitment(&th, &r_i()));
    assert_eq!(sas_value(&step1), r_r());
    assert_eq!(sas_value(&step2), r_i());
    assert_eq!(SasKeys::from_parts(th, s).code(&r_i(), &r_r()), code);
    let steps = [step0, step1, step2];
    let steps_json = steps
        .iter()
        .map(|m| {
            let SignalMessage::Sas { step, value } = m else { panic!() };
            obj([
                ("step", u64::from(*step).into()),
                ("value", h(value)),
                ("sender_role", u64::from(if *step == 1 { 1u8 } else { 0 }).into()),
                ("plaintext", h(m.encode_with(Padding::default()))),
            ])
        })
        .collect();
    let s = KeySchedule::new(&room, &secret()).session_secret(&dh);
    let mut info = b"siggy-sas".to_vec();
    info.extend_from_slice(&th);
    info.extend_from_slice(&r_i());
    info.extend_from_slice(&r_r());
    let j = obj([
        ("name", "sas exchange of the fixture session".into()),
        ("kind", "sas".into()),
        ("room", room_json(&room)),
        ("secret", h(secret().as_bytes())),
        ("initiator_secret", h(ephemeral_secret(Role::Initiator))),
        ("responder_secret", h(ephemeral_secret(Role::Responder))),
        ("th", h(th)),
        ("s", h(s.as_bytes())),
        ("r_i", h(r_i())),
        ("r_r", h(r_r())),
        ("commitment_encoding", h(sas_commitment_encoding(&th, &r_i()))),
        ("commitment", h(sas_commitment(&th, &r_i()))),
        ("steps", J::Arr(steps_json)),
        ("code_info", h(info)),
        ("code", h(code.bytes())),
        ("code_text", code.to_string().into()),
    ]);
    (j, steps)
}

fn sas_failure_name(f: SasFailure) -> String {
    let n = match f {
        SasFailure::OutOfOrder => "out_of_order",
        SasFailure::WrongRole => "wrong_role",
        SasFailure::Conflict => "conflict",
        SasFailure::CommitmentMismatch => "commitment_mismatch",
        SasFailure::Timeout => "timeout",
        SasFailure::NotStarted => "not_started",
        SasFailure::NoKeys => "no_keys",
        other => panic!("no vector name for {other:?}"),
    };
    format!("failed:{n}")
}

fn sas_rules_case(name: &str, role: Role, start: bool, received: &[(u8, [u8; 32])], expect: &[&str]) -> J {
    let (ki, kr) = sas_keys();
    let mut sas = match role {
        Role::Initiator => Sas::with_random(role, ki, r_i()),
        Role::Responder => Sas::with_random(role, kr, r_r()),
    };
    if start {
        sas.start().unwrap();
    }
    let outcomes: Vec<String> = received
        .iter()
        .map(|(step, value)| match sas.receive(*step, value) {
            SasOutcome::Ignored => "ignored".into(),
            SasOutcome::Send(_) => "send".into(),
            SasOutcome::SendAndComplete(..) | SasOutcome::Complete(_) => "complete".into(),
            SasOutcome::Failed(f) => sas_failure_name(f),
        })
        .collect();
    assert_eq!(outcomes, expect, "{name}");
    obj([
        ("name", name.into()),
        ("kind", "sas_rules".into()),
        ("role", u64::from(role.as_u8()).into()),
        ("start", start.into()),
        ("received", J::Arr(received.iter().map(|(s, v)| obj([("step", u64::from(*s).into()), ("value", h(v))])).collect())),
        ("outcomes", J::Arr(outcomes.into_iter().map(J::from).collect())),
    ])
}

pub fn file() -> VectorFile {
    let room = pk_room();
    let secret = secret();
    let others = fixtures::other_rooms();
    let (s_i, s_r) = (ephemeral_secret(Role::Initiator), ephemeral_secret(Role::Responder));
    let (e_i, e_r) = (ephemeral_public(Role::Initiator), ephemeral_public(Role::Responder));
    let mut cases = Vec::new();

    // Key agreement (RFC 7748 §6.1), including small-order peer keys.
    let hex32 = |s: &str| -> [u8; 32] { hex::decode(s).unwrap().try_into().unwrap() };
    cases.push(x25519_case(
        "x25519 rfc 7748 section 6.1",
        hex32("77076d0a7318a57d3c16c17251b26645df4c2f87ebc0992ab177fba51db92c2a"),
        hex32("de9edb7d7b7dc1b4d35b61c2ece435373f8343c85b78674dadfc7e146f882b4f"),
    ));
    cases.push(x25519_case("x25519 fixture initiator with responder", s_i, e_r));
    cases.push(x25519_case("x25519 fixture responder with initiator", s_r, e_i));
    let mut one = [0u8; 32];
    one[0] = 1;
    let mut minus_one = [0xffu8; 32];
    minus_one[0] = 0xec;
    minus_one[31] = 0x7f;
    for (label, peer) in [
        ("u = 0", [0u8; 32]),
        ("u = 1", one),
        ("order 8", hex32("e0eb7a7c3b41b8ae1656e3faf19fc46ada098deb9c32b1fd866205165f49b800")),
        ("u = p - 1", minus_one),
    ] {
        let c = x25519_case(&format!("x25519 small-order peer key {label}"), s_i, peer);
        assert_eq!(x25519(&s_i, &peer), [0; 32], "{label}");
        cases.push(c);
    }

    // The key schedule (spec §10.2).
    cases.push(key_schedule_case("key schedule pk room", &room, &secret));
    cases.push(key_schedule_case("key schedule other pk room", &others[0], &secret));
    cases.push(key_schedule_case("key schedule x-test room", &others[1], &secret));
    cases.push(key_schedule_case("key schedule zero secret", &room, &SignalingSecret::from_bytes([0; 32])));
    cases.push(hello_keys_case("hello keys initiator", &room, Role::Initiator, e_i));
    cases.push(hello_keys_case("hello keys responder", &room, Role::Responder, e_r));
    cases.push(hello_keys_case("hello keys initiator after a restart", &room, Role::Initiator, x25519_base(&restarted_secret())));
    cases.push(hello_keys_case("hello keys responder label with the initiator key", &room, Role::Responder, e_i));
    cases.push(hello_keys_case("hello keys x-test room", &others[1], Role::Initiator, e_i));
    cases.push(transcript_case("session transcript pk room", &room, e_i, e_r));
    cases.push(transcript_case("session transcript keys swapped", &room, e_r, e_i));
    cases.push(transcript_case("session transcript x-test room", &others[1], e_i, e_r));
    cases.push(session_keys_case("session keys pk room", &room, s_i, s_r));
    cases.push(session_keys_case("session keys restarted initiator", &room, restarted_secret(), s_r));
    cases.push(session_keys_case("session keys x-test room", &others[1], s_i, s_r));

    // Nonces (spec §10.3).
    for (kind, prefix) in [
        ("hello", hello_keys(&room, Role::Initiator, &e_i).nonce_prefix()),
        ("session", session_keys(&room, Role::Initiator, &s_i, &e_r).nonce_prefix()),
    ] {
        for seq in [0u64, 1, 255, 4_294_967_296, crate::json::MAX_SAFE] {
            cases.push(obj([
                ("name", format!("nonce {kind} key sequence {seq}").into()),
                ("kind", "nonce".into()),
                ("nonce_prefix", h(prefix)),
                ("sequence", seq.into()),
                ("nonce", h(nonce(prefix, seq))),
            ]));
        }
    }

    // AAD (spec §11.2), null and non-null receiver keys.
    for (role, receiver, seq) in [
        (Role::Initiator, None, 0u64),
        (Role::Responder, None, 23),
        (Role::Initiator, Some(e_r), 1),
        (Role::Responder, Some(e_i), 24),
        (Role::Initiator, Some(e_r), 65_536),
    ] {
        for r in [&room, &others[1]] {
            let sender = if role == Role::Initiator { e_i } else { e_r };
            let a = Aad { room: r.clone(), sender_role: role, sender_ephemeral: sender, receiver_ephemeral: receiver, sequence: seq };
            let which = if receiver.is_some() { "session" } else { "hello" };
            cases.push(obj([
                ("name", format!("aad {} {} {which} sequence {seq}", r.scheme, role_name(role)).into()),
                ("kind", "aad".into()),
                ("room", room_json(r)),
                ("sender_role", u64::from(role.as_u8()).into()),
                ("sender_ephemeral", h(sender)),
                ("receiver_ephemeral", opt_hex(receiver)),
                ("sequence", seq.into()),
                ("aad", h(a.encode())),
            ]));
        }
    }

    // Padding (spec §11.4).
    cases.push(obj([
        ("name", "default padding buckets".into()),
        ("kind", "padding_buckets".into()),
        ("sizes", J::Arr(DEFAULT_BUCKETS.iter().map(|&b| J::from(b)).collect())),
    ]));
    for (name, m) in sample_messages() {
        cases.push(signal_message_case(&format!("message {name} minimum padding"), &m, Padding::Minimum, None));
        cases.push(signal_message_case(&format!("message {name} buckets"), &m, Padding::default(), None));
    }
    // Minimum-padding boundaries: application data lengths whose minimum
    // padding is 22, 23, 24 (both totals) and 25 bytes, plus none at all.
    for n in [101usize, 100, 99, 98, 97, 121, 122, 123, 200] {
        let m = SignalMessage::Application(pattern(0xa0, n));
        cases.push(signal_message_case(&format!("application data {n} bytes minimum padding"), &m, Padding::Minimum, None));
    }
    // Extra padding to hide lengths: the padding head grows at 256 bytes.
    for min in [260usize, 261, 262, 263, 1024] {
        let m = SignalMessage::Hello { sent_at: 0 };
        cases.push(signal_message_case(&format!("hello sent_at 0 padded to {min}"), &m, Padding::Minimum, Some(min)));
    }
    // Buckets: exact fills, the unreachable sizes (one byte less), each bucket
    // boundary, and a message larger than every bucket.
    for (label, n) in [
        ("fills 256", 1usize),
        ("256 unreachable, pads to 255", 227),
        ("fills 256 with 1 byte of padding", 250),
        ("fills 256 with no padding", 251),
        ("just over 256", 252),
        ("1024 unreachable, pads to 1023", 761),
        ("fills 1024", 762),
        ("fills 4096", 2_000),
        ("fills 16384", 10_000),
        ("fills 49136", 40_000),
        ("largest single envelope", 49_130),
        ("larger than every bucket", 49_136),
    ] {
        let m = SignalMessage::Application(pattern(0x30, n));
        cases.push(signal_message_case(&format!("application data {n} bytes buckets, {label}"), &m, Padding::default(), None));
    }

    let pad = || Value::bytes(&[0; 124]);
    let arr3 = |t: Value, b: Value, p: Value| cbor::encode(&Value::Array(vec![t, b, p]));
    cases.push(invalid_message_case("unknown type 9", arr3(Value::Uint(9), Value::Null, pad())));
    cases.push(invalid_message_case("hello without sent_at", arr3(Value::Uint(0), Value::Null, pad())));
    cases.push(invalid_message_case("hello sent_at as text", arr3(Value::Uint(0), Value::text("1700000000"), pad())));
    cases.push(invalid_message_case("offer sdp as bytes", arr3(Value::Uint(1), Value::bytes(b"v=0"), pad())));
    cases.push(invalid_message_case("padding as text", arr3(Value::Uint(0), Value::Uint(0), Value::text("pad"))));
    cases.push(invalid_message_case("missing padding", cbor::encode(&Value::Array(vec![Value::Uint(0), Value::Uint(0)]))));
    cases.push(invalid_message_case(
        "candidate with 3 fields",
        arr3(Value::Uint(3), Value::Array(vec![Value::Array(vec![Value::text(""), Value::Null, Value::Null])]), pad()),
    ));
    let frag = |count: u64| {
        arr3(Value::Uint(7), Value::Array(vec![Value::Uint(0), Value::Uint(0), Value::Uint(count), Value::bytes(b"x")]), pad())
    };
    cases.push(invalid_message_case("fragment count 1", frag(1)));
    cases.push(invalid_message_case("fragment count 17", frag(17)));
    let sas = |step: u64, value: Value| arr3(Value::Uint(8), Value::Array(vec![Value::Uint(step), value]), pad());
    cases.push(invalid_message_case("sas step 3", sas(3, Value::bytes(&[0; 32]))));
    cases.push(invalid_message_case("sas value 31 bytes", sas(0, Value::bytes(&[0; 31]))));
    cases.push(invalid_message_case("sas value as text", sas(1, Value::text("x"))));
    let mut trailing = SignalMessage::Hello { sent_at: NOW }.encode();
    trailing.push(0);
    cases.push(invalid_message_case("trailing byte", trailing));
    // Every uint of a SignalMessage is at most 2^53 − 1 (spec §10.3, §11.3).
    let over = siggy_proto::MAX_SAFE_UINT + 1;
    cases.push(invalid_message_case("hello sent_at 2^53", arr3(Value::Uint(0), Value::Uint(over), pad())));
    cases
        .push(invalid_message_case("close code 2^53", arr3(Value::Uint(6), Value::Array(vec![Value::Uint(over), Value::text("")]), pad())));
    let frag_at = |id: u64, index: u64| {
        arr3(Value::Uint(7), Value::Array(vec![Value::Uint(id), Value::Uint(index), Value::Uint(2), Value::bytes(b"x")]), pad())
    };
    cases.push(invalid_message_case("fragment fragment_id 2^53", frag_at(over, 0)));
    cases.push(invalid_message_case("fragment index 2^53", frag_at(0, over)));
    cases.push(invalid_message_case(
        "candidate sdp_mline_index 2^53",
        arr3(Value::Uint(3), Value::Array(vec![Value::Array(vec![Value::text(""), Value::Null, Value::Uint(over), Value::Null])]), pad()),
    ));
    cases.push(invalid_message_case("hello sent_at 2^64 - 1", arr3(Value::Uint(0), Value::Uint(u64::MAX), pad())));
    let max = siggy_proto::MAX_SAFE_UINT;
    cases.push(signal_message_case("message hello sent_at 2^53 - 1", &SignalMessage::Hello { sent_at: max }, Padding::Minimum, None));
    cases.push(signal_message_case(
        "message close code 2^53 - 1",
        &SignalMessage::Close { code: max, reason: String::new() },
        Padding::Minimum,
        None,
    ));

    // Sealed envelopes (spec §10.4, §10.5, §11).
    let (sas_json, sas_steps) = sas_case();
    {
        let mut i = endpoint(&room, Role::Initiator, s_i);
        let mut r = endpoint(&room, Role::Responder, s_r);
        cases.push(sealed_case("sealed hello initiator", &mut i, s_i, None, 0, &SignalMessage::Hello { sent_at: NOW }));
        cases.push(sealed_case("sealed hello responder", &mut r, s_r, None, 0, &SignalMessage::Hello { sent_at: NOW + 1 }));
        // Pin each other.
        let (gi, gr) = greeted(&room);
        let (mut i, mut r) = (gi, gr);
        for (k, (name, m)) in sample_messages().into_iter().enumerate() {
            if name == "hello" || name == "fragment" {
                continue;
            }
            let (sender, s, rs) = if k % 2 == 0 { (&mut i, s_i, s_r) } else { (&mut r, s_r, s_i) };
            let role = sender.role();
            cases.push(sealed_case(&format!("sealed {name} {}", role_name(role)), sender, s, Some(rs), 1 + k as u64, &m));
        }
        cases.push(sealed_case(
            "sealed hello responder sequence 2^32",
            &mut r,
            s_r,
            None,
            4_294_967_296,
            &SignalMessage::Hello { sent_at: NOW },
        ));
        cases.push(sealed_case("sealed hello initiator sent_at 0", &mut i, s_i, None, 11, &SignalMessage::Hello { sent_at: 0 }));
        cases.push(sealed_case("sealed offer initiator large sequence", &mut i, s_i, Some(s_r), crate::json::MAX_SAFE, &offer()));
        for (k, step) in sas_steps.iter().enumerate() {
            let (sender, s, rs) = if k == 1 { (&mut r, s_r, s_i) } else { (&mut i, s_i, s_r) };
            cases.push(sealed_case(&format!("sealed sas step {k}"), sender, s, Some(rs), 20 + k as u64, step));
        }
        i.set_padding(Padding::Minimum);
        cases.push(sealed_case("sealed offer initiator minimum padding", &mut i, s_i, Some(s_r), 30, &offer()));
        let (mut wi, _) = greeted(&others[1]);
        cases.push(sealed_case("sealed hello x-test room", &mut wi, s_i, None, 0, &SignalMessage::Hello { sent_at: NOW }));
        cases.push(sealed_case("sealed offer x-test room", &mut wi, s_i, Some(s_r), 1, &offer()));
    }

    // Receiving (spec §10.5): envelopes from the fixture initiator to the
    // fixture responder.
    let (mut i, _) = greeted(&room);
    let hi = {
        let mut fresh = endpoint(&room, Role::Initiator, s_i);
        fresh.seal_hello(NOW).unwrap()
    };
    i.set_next_sequence(1);
    let o1 = i.seal(&offer()).unwrap().remove(0);
    let c2 = i.seal(&SignalMessage::Candidates(vec![Candidate::default()])).unwrap().remove(0);
    let mut i2 = endpoint(&room, Role::Initiator, restarted_secret());
    let hi2 = i2.seal_hello(NOW + 10).unwrap();
    let early = i2.seal_hello(NOW - 1).unwrap();
    // The restarted initiator pins the responder from its hello.
    let hr = {
        let mut r = endpoint(&room, Role::Responder, s_r);
        r.seal_hello(NOW).unwrap()
    };
    i2.open(&hr, NOW, Path::Relay, Pinning::HelloOrOffer).unwrap();
    let o_from_i2 = i2.seal(&offer()).unwrap().remove(0);
    let tamper = |e: &[u8], f: &dyn Fn(&mut Envelope)| {
        let mut env = Envelope::decode(e, MAX_CIPHERTEXT).unwrap();
        f(&mut env);
        env.encode()
    };
    let at = |receiver_role: Role, receiver_secret: [u8; 32], accepted_first: &'static [usize], path: Path, now: u64| {
        (receiver_role, receiver_secret, accepted_first, path, now)
    };
    let pool: Vec<Vec<u8>> = vec![hi.clone(), o1.clone(), hi2.clone()];
    let setup = |(receiver_role, receiver_secret, idx, path, now): (Role, [u8; 32], &'static [usize], Path, u64)| {
        let accepted: Vec<Vec<u8>> = idx.iter().map(|&k| pool[k].clone()).collect();
        (receiver_role, receiver_secret, accepted, path, now)
    };
    let mut push_invalid = |name: &str, s: (Role, [u8; 32], Vec<Vec<u8>>, Path, u64), env: &[u8], err: OpenError| {
        let o = OpenSetup {
            receiver_role: s.0,
            receiver_secret: s.1,
            accepted_first: &s.2,
            held_first: &[],
            path: s.3,
            now: s.4,
            pinning: Pinning::HelloOrOffer,
        };
        cases.push(o.invalid(name, env, err));
    };
    let r_fresh = at(Role::Responder, s_r, &[], Path::Relay, NOW);
    let r_greeted = at(Role::Responder, s_r, &[0], Path::Relay, NOW);
    let mut trailing = hi.clone();
    trailing.push(0);
    push_invalid("step 1 envelope trailing byte", setup(r_fresh), &trailing, OpenError::Malformed);
    let short = tamper(&hi, &|e| e.ciphertext.truncate(143));
    push_invalid("step 1 ciphertext 143 bytes", setup(r_fresh), &short, OpenError::Malformed);
    let mut v2 = cbor::decode(&hi).unwrap().into_array("e").unwrap();
    v2[0] = Value::Uint(2);
    push_invalid("step 1 envelope version 2", setup(r_fresh), &cbor::encode(&Value::Array(v2)), OpenError::Malformed);
    let old_layout = cbor::encode(&Value::Array(vec![
        Value::Uint(1),
        Value::Uint(0),
        Value::bytes(&[0x50; 16]),
        Value::Uint(0),
        Value::bytes(&pattern(0, 144)),
    ]));
    push_invalid("step 1 five-field envelope with a salt", setup(r_fresh), &old_layout, OpenError::Malformed);
    push_invalid("step 1 hello reflected to its sender", setup(at(Role::Initiator, s_i, &[], Path::Relay, NOW)), &hi, OpenError::WrongRole);
    push_invalid(
        "step 2 sealed to another responder key",
        setup(at(Role::Responder, other_secret(), &[], Path::Relay, NOW)),
        &o1,
        OpenError::WrongReceiver,
    );
    let corrupt = tamper(&o1, &|e| e.ciphertext[0] ^= 1);
    push_invalid(
        "step 2 comes before decryption",
        setup(at(Role::Responder, other_secret(), &[], Path::Relay, NOW)),
        &corrupt,
        OpenError::WrongReceiver,
    );
    push_invalid(
        "step 2 hello on the data channel",
        setup(at(Role::Responder, s_r, &[0], Path::DataChannel, NOW)),
        &hi,
        OpenError::WrongReceiver,
    );
    push_invalid(
        "step 2 unpinned key on the data channel",
        setup(at(Role::Responder, s_r, &[0], Path::DataChannel, NOW)),
        &o_from_i2,
        OpenError::NotPinned,
    );
    push_invalid(
        "step 3 retired key after a restart",
        setup(at(Role::Responder, s_r, &[0, 2], Path::Relay, NOW)),
        &o1,
        OpenError::RetiredKey,
    );
    push_invalid("step 3 replayed offer", setup(at(Role::Responder, s_r, &[0, 1], Path::Relay, NOW)), &o1, OpenError::Replay);
    push_invalid("step 3 replayed hello", setup(r_greeted), &hi, OpenError::Replay);
    let zero_sender = tamper(&o1, &|e| e.sender_ephemeral = [0; 32]);
    push_invalid("step 4 small-order sender key", setup(r_fresh), &zero_sender, OpenError::SmallOrder);
    for (label, f) in [
        ("ciphertext bit flip", &(|e: &mut Envelope| e.ciphertext[0] ^= 1) as &dyn Fn(&mut Envelope)),
        ("tag bit flip", &|e: &mut Envelope| *e.ciphertext.last_mut().unwrap() ^= 1),
        ("sequence changed", &|e: &mut Envelope| e.sequence += 1),
    ] {
        push_invalid(&format!("step 5 offer {label}"), setup(r_greeted), &tamper(&o1, f), OpenError::Decrypt);
        push_invalid(&format!("step 5 hello {label}"), setup(r_fresh), &tamper(&hi, f), OpenError::Decrypt);
    }
    push_invalid("step 5 hello sender key changed", setup(r_fresh), &tamper(&hi, &|e| e.sender_ephemeral[0] ^= 1), OpenError::Decrypt);
    push_invalid(
        "step 5 hello relabelled to the responder",
        setup(at(Role::Initiator, s_i, &[], Path::Relay, NOW)),
        &tamper(&early, &|e| e.sender_role = Role::Responder),
        OpenError::Decrypt,
    );
    let sk = session_keys(&room, Role::Initiator, &s_i, &e_r);
    let hk = hello_keys(&room, Role::Initiator, &e_i);
    let unknown = arr3(Value::Uint(9), Value::Null, pad());
    push_invalid(
        "step 6 unknown message type",
        setup(r_greeted),
        &raw(&room, Role::Initiator, e_i, Some(e_r), 1, &sk, &unknown),
        OpenError::BadPlaintext,
    );
    let hello_pt = SignalMessage::Hello { sent_at: NOW }.encode();
    push_invalid(
        "step 6 hello under session keys",
        setup(r_greeted),
        &raw(&room, Role::Initiator, e_i, Some(e_r), 1, &sk, &hello_pt),
        OpenError::WrongKind,
    );
    push_invalid(
        "step 6 offer under hello keys",
        setup(r_greeted),
        &raw(&room, Role::Initiator, e_i, None, 1, &hk, &offer().encode()),
        OpenError::WrongKind,
    );
    let frag_msg = |index: u64, count: u64| SignalMessage::Fragment { id: 1, index, count, data: pattern(0, 60) }.encode();
    push_invalid(
        "step 6 fragment index equals count",
        setup(r_greeted),
        &raw(&room, Role::Initiator, e_i, Some(e_r), 1, &sk, &frag_msg(2, 2)),
        OpenError::Fragment,
    );
    {
        let first = raw(&room, Role::Initiator, e_i, Some(e_r), 1, &sk, &frag_msg(0, 2));
        let s = (Role::Responder, s_r, vec![hi.clone(), first], Path::Relay, NOW);
        push_invalid(
            "step 6 fragment count differs within a set",
            s,
            &raw(&room, Role::Initiator, e_i, Some(e_r), 2, &sk, &frag_msg(1, 3)),
            OpenError::Fragment,
        );
        let (a, b) = hello_pt.split_at(64);
        let part = |index: u64, d: &[u8]| SignalMessage::Fragment { id: 1, index, count: 2, data: d.to_vec() }.encode();
        let first = raw(&room, Role::Initiator, e_i, Some(e_r), 1, &sk, &part(0, a));
        let s = (Role::Responder, s_r, vec![hi.clone(), first], Path::Relay, NOW);
        push_invalid("step 6 reassembled hello", s, &raw(&room, Role::Initiator, e_i, Some(e_r), 2, &sk, &part(1, b)), OpenError::Fragment);
    }
    for (label, sent_at) in [("601 s old", NOW - 601), ("601 s ahead", NOW + 601)] {
        let mut e = endpoint(&room, Role::Initiator, s_i);
        push_invalid(&format!("step 7 hello {label}"), setup(r_fresh), &e.seal_hello(sent_at).unwrap(), OpenError::Stale);
    }
    push_invalid("step 7 hello under a new key before the reference time", setup(r_greeted), &early, OpenError::BeforeReference);
    let hello_plain = SignalMessage::Hello { sent_at: NOW }.encode();
    let small = raw(&room, Role::Initiator, [0; 32], None, 0, &hello_keys(&room, Role::Initiator, &[0; 32]), &hello_plain);
    push_invalid("step 8 hello under a small-order key", setup(r_fresh), &small, OpenError::SmallOrder);

    let mut push_accept = |name: &str, s: (Role, [u8; 32], Vec<Vec<u8>>, Path, u64), env: &[u8]| {
        let o = OpenSetup {
            receiver_role: s.0,
            receiver_secret: s.1,
            accepted_first: &s.2,
            held_first: &[],
            path: s.3,
            now: s.4,
            pinning: Pinning::HelloOrOffer,
        };
        cases.push(o.accept(name, env));
    };
    push_accept("accept first hello pins the key", setup(r_fresh), &hi);
    push_accept("accept offer pins the key when the hello was lost", setup(r_fresh), &o1);
    push_accept("accept offer under the pinned key", setup(r_greeted), &o1);
    push_accept("accept candidates on the data channel", setup(at(Role::Responder, s_r, &[0, 1], Path::DataChannel, NOW)), &c2);
    push_accept("accept hello of a restarted initiator", setup(r_greeted), &hi2);
    {
        let mut e = endpoint(&room, Role::Initiator, s_i);
        push_accept("accept hello 600 s old", setup(r_fresh), &e.seal_hello(NOW - 600).unwrap());
        push_accept("accept hello 600 s ahead", setup(r_fresh), &e.seal_hello(NOW + 600).unwrap());
    }
    push_accept("accept hello under the pinned key before its reference time", setup(r_greeted), &{
        let mut e = endpoint(&room, Role::Initiator, s_i);
        e.set_next_sequence(5);
        e.seal_hello(NOW - 5).unwrap()
    });

    // New keys (spec §10.5 "New keys"): one case for each pinning rule. The
    // restarted initiator i2 pinned the responder's key; the responder has
    // pinned the fixture initiator (r_greeted) or nothing (r_fresh).
    {
        let greeted_r = vec![hi.clone()];
        let open_case = |pinning: Pinning, receiver_role: Role, receiver_secret: [u8; 32], accepted: &[Vec<u8>], held: &[Vec<u8>]| {
            let accepted = accepted.to_vec();
            let held = held.to_vec();
            move |f: &dyn Fn(&OpenSetup<'_>) -> J| {
                f(&OpenSetup {
                    receiver_role,
                    receiver_secret,
                    accepted_first: &accepted,
                    held_first: &held,
                    path: Path::Relay,
                    now: NOW,
                    pinning,
                })
            }
        };
        let mut i2 = endpoint(&room, Role::Initiator, restarted_secret());
        i2.open(&hr, NOW, Path::Relay, Pinning::HelloOrOffer).unwrap();
        i2.set_next_sequence(40);
        let close_i2 = i2.seal(&SignalMessage::Close { code: 0, reason: "bye".into() }).unwrap().remove(0);
        let candidates_i2 = i2.seal(&SignalMessage::Candidates(vec![Candidate::default()])).unwrap().remove(0);
        // Fragments against a small sending limit, so the vectors stay small.
        i2.set_max_ciphertext(400);
        let offer_frags = i2.seal(&offer()).unwrap();
        assert_eq!(offer_frags.len(), 2);
        let app_frags = i2.seal(&SignalMessage::Application(pattern(0x40, 500))).unwrap();
        assert_eq!(app_frags.len(), 2);
        // A restarted responder that pinned the fixture initiator.
        let mut r2 = endpoint(&room, Role::Responder, other_secret());
        r2.open(&hi, NOW, Path::Relay, Pinning::HelloOrOffer).unwrap();
        let answer_r2 = r2.seal(&SignalMessage::Answer("a=".into())).unwrap().remove(0);

        let fresh_hello_only = open_case(Pinning::HelloOnly, Role::Responder, s_r, &[], &[]);
        cases.push(fresh_hello_only(&|o| o.accept("accept hello pins a new key at a negotiating responder", &hi)));
        let greeted_hello_only = open_case(Pinning::HelloOnly, Role::Responder, s_r, &greeted_r, &[]);
        cases.push(greeted_hello_only(&|o| o.accept("accept hello of a restarted initiator at a negotiating responder", &hi2)));
        cases
            .push(fresh_hello_only(&|o| o.invalid("step 4 a negotiating responder takes no key from an offer", &o1, OpenError::CannotPin)));
        cases.push(fresh_hello_only(&|o| {
            o.invalid("step 4 a negotiating responder computes no key agreement for a new key", &zero_sender, OpenError::CannotPin)
        }));
        let initiator = open_case(Pinning::HelloOrOffer, Role::Initiator, s_i, &[], &[]);
        cases.push(initiator(&|o| o.invalid("step 4 the initiator never pins from a session envelope", &answer_r2, OpenError::CannotPin)));
        let greeted = open_case(Pinning::HelloOrOffer, Role::Responder, s_r, &greeted_r, &[]);
        cases.push(greeted(&|o| o.invalid("step 6 a close under a new key cannot pin", &close_i2, OpenError::CannotPin)));
        cases.push(greeted(&|o| o.invalid("step 6 candidates under a new key cannot pin", &candidates_i2, OpenError::CannotPin)));
        cases.push(greeted(&|o| o.invalid("step 6 a fragment under a new key is held", &offer_frags[0], OpenError::Held)));
        let held_offer = open_case(Pinning::HelloOrOffer, Role::Responder, s_r, &greeted_r, &offer_frags[..1]);
        cases.push(held_offer(&|o| o.accept("accept a fragmented offer under a new key once its set completes", &offer_frags[1])));
        let held_app = open_case(Pinning::HelloOrOffer, Role::Responder, s_r, &greeted_r, &app_frags[..1]);
        cases.push(held_app(&|o| {
            o.invalid("step 6 a fragmented application under a new key cannot pin", &app_frags[1], OpenError::CannotPin)
        }));

        // Key fields must be canonical X25519 encodings (spec §10.1, §10.5 step 1).
        let mut e_i_high = e_i;
        e_i_high[31] |= 0x80;
        let mut p = [0xffu8; 32];
        p[0] = 0xed;
        p[31] = 0x7f;
        let fresh = open_case(Pinning::HelloOrOffer, Role::Responder, s_r, &[], &[]);
        for (label, key) in [("with bit 255 set", e_i_high), ("u = 2^255 - 19", p)] {
            let forged = raw(&room, Role::Initiator, key, None, 0, &hello_keys(&room, Role::Initiator, &key), &hello_plain);
            cases.push(fresh(&|o| o.invalid(&format!("step 1 sender key {label}"), &forged, OpenError::Malformed)));
        }
        let mut e_r_high = e_r;
        e_r_high[31] |= 0x80;
        let to_high = tamper(&o1, &|e| e.receiver_ephemeral = Some(e_r_high));
        cases.push(greeted(&|o| o.invalid("step 1 receiver key with bit 255 set", &to_high, OpenError::Malformed)));
        for (key, canonical) in [
            (e_i, true),
            (e_i_high, false),
            (p, false),
            (
                {
                    let mut k = p;
                    k[0] = 0xec;
                    k
                },
                true,
            ),
            ([0; 32], true),
            ([0xff; 32], false),
        ] {
            assert_eq!(siggy_e2e::is_canonical_key(&key), canonical);
            cases.push(obj([
                ("name", format!("canonical key {}", hex::encode(key)).into()),
                ("kind", "canonical_key".into()),
                ("key", h(key)),
                ("canonical", canonical.into()),
            ]));
        }

        // Integers above 2^53 − 1 (spec §10.3, §11).
        let over = tamper(&o1, &|e| e.sequence = siggy_proto::MAX_SAFE_UINT + 1);
        cases.push(greeted(&|o| o.invalid("step 1 sequence 2^53", &over, OpenError::Malformed)));
    }

    // Fragmentation (spec §11.5).
    cases.push(fragmented_case("fragmented 60000-byte application", Role::Initiator, 3, 60_000));
    cases.push(fragmented_case("fragmented 150000-byte application", Role::Responder, 1, 150_000));
    // Fragment overhead with id 1: 8 bytes, plus 2 for the 3-byte data head.
    let max = 16 * (siggy_e2e::MAX_PLAINTEXT - 10) - 8;
    assert_eq!(max + 8, siggy_e2e::max_fragmented_len(1));
    cases.push(fragmented_case("fragmented maximum size, 16 fragments", Role::Initiator, 1, max));

    // The short authentication string (spec §10.6).
    cases.push(sas_json);
    for (code, text) in [
        ([0x01, 0x23, 0x45, 0x67, 0x89], "04HM ASW9"),
        ([0; 5], "0000 0000"),
        ([0xff; 5], "ZZZZ ZZZZ"),
        ([0x84, 0x21, 0x08, 0x42, 0x10], "GGGG GGGG"),
        ([0xde, 0xad, 0xbe, 0xef, 0x42], "VTPV XVT2"),
    ] {
        let c = SasCode(code);
        assert_eq!(c.to_string(), text);
        cases.push(obj([
            ("name", format!("sas code {text}").into()),
            ("kind", "sas_code".into()),
            ("code", h(code)),
            ("text", text.into()),
        ]));
    }
    for text in
        ["04HM ASW9", "04hmasw9", "04HM-ASW9", "O4HM ASW9", "o4hm-asw9", "iIlL 1111", "04HM ASW", "04HM ASW99", "04HM ASWU", "04HM_ASW9"]
    {
        let parsed = SasCode::parse(text);
        cases.push(obj([
            ("name", format!("sas parse {text:?}").into()),
            ("kind", "sas_parse".into()),
            ("text", text.into()),
            ("code", parsed.map_or(J::Null, |c| h(c.bytes()))),
        ]));
    }
    let c = sas_commitment(sas_keys().0.th(), &r_i());
    let wrong = [0x5a; 32];
    cases.push(sas_rules_case(
        "sas rules responder, honest exchange",
        Role::Responder,
        false,
        &[(0, c), (2, r_i())],
        &["send", "complete"],
    ));
    cases.push(sas_rules_case("sas rules initiator, honest exchange", Role::Initiator, true, &[(1, r_r())], &["complete"]));
    cases.push(sas_rules_case(
        "sas rules responder, wrong reveal",
        Role::Responder,
        false,
        &[(0, c), (2, wrong), (2, r_i())],
        &["send", "failed:commitment_mismatch", "ignored"],
    ));
    cases.push(sas_rules_case(
        "sas rules responder, step 0 repeated",
        Role::Responder,
        false,
        &[(0, c), (0, c), (0, wrong)],
        &["send", "ignored", "failed:conflict"],
    ));
    cases.push(sas_rules_case(
        "sas rules initiator, step 1 repeated after completion",
        Role::Initiator,
        true,
        &[(1, r_r()), (1, r_r()), (1, wrong)],
        &["complete", "ignored", "failed:conflict"],
    ));
    cases.push(sas_rules_case(
        "sas rules responder, step 2 before step 0",
        Role::Responder,
        false,
        &[(2, r_i()), (0, c)],
        &["failed:out_of_order", "ignored"],
    ));
    cases.push(sas_rules_case(
        "sas rules initiator, step 1 before its step 0",
        Role::Initiator,
        false,
        &[(1, r_r())],
        &["failed:out_of_order"],
    ));
    cases.push(sas_rules_case(
        "sas rules responder, step 1 from the wrong role",
        Role::Responder,
        false,
        &[(1, r_r())],
        &["failed:wrong_role"],
    ));
    cases.push(sas_rules_case("sas rules initiator, step 0 from the wrong role", Role::Initiator, true, &[(0, c)], &["failed:wrong_role"]));
    cases.push(sas_rules_case(
        "sas rules initiator, step 2 from the wrong role",
        Role::Initiator,
        true,
        &[(2, r_i())],
        &["failed:wrong_role"],
    ));

    VectorFile { name: "e2e.json", cases }
}

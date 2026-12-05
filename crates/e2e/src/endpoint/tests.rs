//! Endpoint tests: sealing, every receive step of spec §10.5 with a negative
//! test, pinning and retirement, hello freshness, fragments, erasure, forward
//! secrecy and nonce uniqueness.

use super::*;
use crate::ephemeral::x25519;
use crate::keys::transcript_hash;
use crate::message::{Candidate, DEFAULT_BUCKETS};
use crate::sas::{Sas, SasOutcome};
use crate::{max_fragmented_len, x25519_base};
use proptest::prelude::*;
use siggy_proto::cbor::{self, Value};

const NOW: UnixTime = 1_700_000_000;
const I: Role = Role::Initiator;
const R: Role = Role::Responder;

fn room() -> RoomRef {
    RoomRef::new("pk", vec![0x5a; 32])
}

fn secret() -> SignalingSecret {
    SignalingSecret::from_bytes([0x33; 32])
}

fn ep(role: Role) -> Endpoint {
    Endpoint::new(&room(), &secret(), role)
}

fn offer() -> SignalMessage {
    SignalMessage::Offer("v=0\r\n".into())
}

fn hello() -> SignalMessage {
    SignalMessage::Hello { sent_at: NOW }
}

fn open(e: &mut Endpoint, env: &[u8]) -> Result<Opened, OpenError> {
    e.open(env, NOW, Path::Relay, Pinning::HelloOrOffer)
}

fn msg(e: &mut Endpoint, env: &[u8]) -> SignalMessage {
    open(e, env).unwrap().message.unwrap()
}

fn one(e: &mut Endpoint, m: &SignalMessage) -> Vec<u8> {
    let mut v = e.seal(m).unwrap();
    assert_eq!(v.len(), 1);
    v.remove(0)
}

fn header(env: &[u8]) -> Envelope {
    Envelope::decode(env, MAX_CIPHERTEXT).unwrap()
}

fn tamper(env: &[u8], f: impl Fn(&mut Envelope)) -> Vec<u8> {
    let mut e = header(env);
    f(&mut e);
    e.encode()
}

/// Both peers greeted each other: each pinned the other's key.
fn greeted() -> (Endpoint, Endpoint) {
    let (mut i, mut r) = (ep(I), ep(R));
    let h = i.seal_hello(NOW).unwrap();
    assert_eq!(open(&mut r, &h).unwrap().pin, PinChange::First);
    let h = r.seal_hello(NOW).unwrap();
    assert_eq!(open(&mut i, &h).unwrap().pin, PinChange::First);
    (i, r)
}

/// Seals `plaintext` with the hello keys of an arbitrary sender key, as any
/// holder of `signaling_secret` can.
fn forged_hello(role: Role, sender: [u8; 32], sequence: u64, plaintext: &[u8]) -> Vec<u8> {
    let keys = KeySchedule::new(&room(), &secret()).hello_keys(role, &sender);
    let mut env = Envelope { sender_role: role, sender_ephemeral: sender, receiver_ephemeral: None, sequence, ciphertext: Vec::new() };
    env.ciphertext = Aes256Gcm::new((&keys.key).into())
        .encrypt(&Nonce::from(keys.nonce(sequence)), Payload { msg: plaintext, aad: &env.aad(&room()) })
        .unwrap();
    env.encode()
}

// ---------------------------------------------------------------------------
// Sealing (spec §10.3, §10.5, §11.4)

#[test]
fn hello_is_sealed_under_hello_keys_with_a_null_receiver() {
    let mut i = ep(I);
    let env = header(&i.seal_hello(NOW).unwrap());
    assert_eq!(env.sender_role, I);
    assert_eq!(env.sender_ephemeral, i.own_key());
    assert_eq!(env.receiver_ephemeral, None);
    assert_eq!(env.sequence, 0);
    // Padded to the 256-byte bucket (spec §11.4).
    assert_eq!(env.ciphertext.len(), 256 + 16);
    // Independent decryption with the hello keys of spec §10.2.
    let keys = KeySchedule::new(&room(), &secret()).hello_keys(I, &i.own_key());
    let pt = Aes256Gcm::new((&keys.key).into())
        .decrypt(&Nonce::from(keys.nonce(0)), Payload { msg: &env.ciphertext, aad: &env.aad(&room()) })
        .unwrap();
    assert_eq!(SignalMessage::decode(&pt).unwrap(), hello());
}

#[test]
fn nothing_but_hello_before_a_key_is_pinned() {
    let mut i = ep(I);
    assert_eq!(i.seal(&offer()), Err(SealError::NoPeer));
    assert_eq!(i.seal(&hello()), Err(SealError::Hello));
    assert_eq!(i.next_sequence(), 0, "refusals consume no sequence number");
    let (mut i, _) = greeted();
    assert_eq!(i.seal(&hello()), Err(SealError::Hello), "hello never goes under session keys");
}

#[test]
fn session_envelopes_name_the_pinned_key_and_share_the_counter() {
    let (mut i, mut r) = greeted();
    assert_eq!(i.next_sequence(), 1);
    let o = one(&mut i, &offer());
    let h = header(&o);
    assert_eq!(h.receiver_ephemeral, Some(r.own_key()));
    assert_eq!(h.sequence, 1, "one counter across hello and session keys");
    assert_eq!(msg(&mut r, &o), offer());
    let again = i.seal_hello(NOW).unwrap();
    assert_eq!(header(&again).sequence, 2);
    // Independent derivation of the session keys (spec §10.2).
    let dh = {
        let (ip, rp) = (i.own.pair.as_ref().unwrap(), r.own.pair.as_ref().unwrap());
        assert_eq!(*ip.agree(rp.public()).unwrap(), *rp.agree(ip.public()).unwrap());
        *ip.agree(rp.public()).unwrap()
    };
    let ks = KeySchedule::new(&room(), &secret());
    let th = transcript_hash(&room(), &i.own_key(), &r.own_key());
    assert_eq!(i.transcript_hash(), Some(th));
    assert_eq!(r.transcript_hash(), Some(th));
    let keys = ks.session_secret(&dh).direction(I, &th);
    let pt = Aes256Gcm::new((&keys.key).into())
        .decrypt(&Nonce::from(keys.nonce(1)), Payload { msg: &h.ciphertext, aad: &h.aad(&room()) })
        .unwrap();
    assert_eq!(SignalMessage::decode(&pt).unwrap(), offer());
}

#[test]
fn every_type_roundtrips_both_ways() {
    let (mut i, mut r) = greeted();
    let msgs = [
        offer(),
        SignalMessage::Answer("a".into()),
        SignalMessage::Candidates(vec![Candidate::default()]),
        SignalMessage::Application(vec![1; 1000]),
        SignalMessage::Handover,
        SignalMessage::Close { code: 0, reason: String::new() },
        SignalMessage::Sas { step: 0, value: [9; 32] },
    ];
    for m in &msgs {
        let o = open(&mut r, &one(&mut i, m)).unwrap();
        assert_eq!(o.message.as_ref(), Some(m));
        assert_eq!(o.pin, PinChange::Unchanged);
        assert_eq!(o.sender_ephemeral, i.own_key());
        assert_eq!(msg(&mut i, &one(&mut r, m)), *m);
    }
}

#[test]
fn padding_is_configurable() {
    let (mut i, _) = greeted();
    assert_eq!(i.padding(), Padding::Buckets(&DEFAULT_BUCKETS));
    assert_eq!(header(&one(&mut i, &offer())).ciphertext.len(), 256 + 16);
    i.set_padding(Padding::Minimum);
    assert_eq!(header(&one(&mut i, &offer())).ciphertext.len(), 128 + 16);
    assert_eq!(header(&i.seal_hello(NOW).unwrap()).ciphertext.len(), 128 + 16);
    i.set_padding(Padding::default());
    let big = SignalMessage::Offer("x".repeat(3_000));
    assert_eq!(header(&one(&mut i, &big)).ciphertext.len(), 4_096 + 16);
}

/// Spec §10.3: the last sequence number is 2⁵³ − 1; a sender ends its
/// session rather than pass it.
#[test]
fn sequence_ends_at_2_pow_53_minus_1() {
    let (mut i, mut r) = greeted();
    let max = siggy_proto::MAX_SAFE_UINT;
    i.set_next_sequence(max);
    let last = one(&mut i, &offer());
    assert_eq!(header(&last).sequence, 9_007_199_254_740_991);
    assert_eq!(msg(&mut r, &last), offer(), "the receiver accepts 2^53 - 1");
    assert_eq!(i.seal(&offer()), Err(SealError::Exhausted));
    assert_eq!(i.seal_hello(NOW), Err(SealError::Exhausted));
    // A fragmented message must fit whole: two fragments need two numbers.
    let (mut i, _) = greeted();
    i.set_next_sequence(max);
    assert_eq!(i.seal(&big()), Err(SealError::Exhausted));
    assert_eq!(i.next_sequence(), max, "nothing consumed");
    i.set_next_sequence(max - 1);
    assert_eq!(i.seal(&big()).unwrap().len(), 2);
}

/// Spec §11.3: a sender never seals an integer above 2⁵³ − 1, which no
/// receiver would decode.
#[test]
fn refuses_integers_above_2_pow_53_minus_1() {
    let (mut i, _) = greeted();
    let before = i.next_sequence();
    let over = siggy_proto::MAX_SAFE_UINT + 1;
    assert_eq!(i.seal(&SignalMessage::Close { code: over, reason: String::new() }), Err(SealError::OutOfRange));
    assert_eq!(i.seal_hello(over), Err(SealError::OutOfRange));
    let c = Candidate { sdp_mline_index: Some(over), ..Candidate::default() };
    assert_eq!(i.seal(&SignalMessage::Candidates(vec![c])), Err(SealError::OutOfRange));
    assert_eq!(i.next_sequence(), before);
}

/// Spec §10.5 step 1: a sequence number above 2⁵³ − 1 is malformed, as in
/// the TS SDK, even under valid keys.
#[test]
fn step1_sequence_above_2_pow_53_minus_1() {
    let (mut i, mut r) = greeted();
    i.set_next_sequence(siggy_proto::MAX_SAFE_UINT);
    let o = one(&mut i, &offer());
    let over = tamper(&o, |e| e.sequence = siggy_proto::MAX_SAFE_UINT + 1);
    assert_eq!(open(&mut r, &over), Err(OpenError::Malformed));
    assert_eq!(msg(&mut r, &o), offer());
}

#[test]
fn guard_self_check_refuses_unencrypted_output() {
    let (mut i, _) = greeted();
    let pt = SignalMessage::Offer("v=0\r\no=- 1 2 IN IP4 127.0.0.1\r\ns=-\r\nt=0 0\r\n".into()).encode();
    // A "cipher" that forgets to encrypt and appends a zero tag.
    let broken = |_: &Aes256Gcm, _: &[u8; 12], _: &[u8], pt: &[u8]| {
        let mut v = pt.to_vec();
        v.extend_from_slice(&[0; 16]);
        Ok(v)
    };
    assert_eq!(i.seal_with(true, &pt, broken), Err(SealError::GuardRejected));
    // A "cipher" that outputs too little.
    assert_eq!(i.seal_with(true, &pt, |_, _, _, _| Ok(vec![0x5c; 100])), Err(SealError::GuardRejected));
    // The failed attempts consumed their sequence numbers; nonces are never reused.
    assert_eq!(i.next_sequence(), 3);
    // A zero-padded hello, unencrypted, is also caught (sparse model).
    let h = hello().encode();
    assert_eq!(i.seal_with(false, &h, broken), Err(SealError::GuardRejected));
    assert!(i.seal_hello(NOW).is_ok());
}

#[test]
fn identical_messages_give_distinct_ciphertexts() {
    let (mut i, _) = greeted();
    let a = header(&one(&mut i, &offer())).ciphertext;
    let b = header(&one(&mut i, &offer())).ciphertext;
    assert_ne!(a, b);
    let h1 = header(&i.seal_hello(NOW).unwrap()).ciphertext;
    let h2 = header(&i.seal_hello(NOW).unwrap()).ciphertext;
    assert_ne!(h1, h2);
}

// ---------------------------------------------------------------------------
// Receiving: one negative test per step (spec §10.5)

#[test]
fn step1_structure() {
    let (mut i, mut r) = greeted();
    let good = one(&mut i, &offer());
    let mut trailing = good.clone();
    trailing.push(0);
    assert_eq!(open(&mut r, &trailing), Err(OpenError::Malformed));
    assert_eq!(open(&mut r, &good[..good.len() - 1]), Err(OpenError::Malformed));
    assert_eq!(open(&mut r, &[]), Err(OpenError::Malformed));
    let mut v = cbor::decode(&good).unwrap().into_array("e").unwrap();
    v[0] = Value::Uint(2);
    assert_eq!(open(&mut r, &cbor::encode(&Value::Array(v))), Err(OpenError::Malformed));
    let short = tamper(&good, |e| e.ciphertext.truncate(143));
    assert_eq!(open(&mut r, &short), Err(OpenError::Malformed));
    // The good one still opens: nothing was committed.
    assert_eq!(msg(&mut r, &good), offer());
}

#[test]
fn step1_role_stops_reflection() {
    // An envelope reflected back to its sender would open under the sender's
    // own hello keys without the role check (spec §10.5 step 1).
    let mut i = ep(I);
    let h = i.seal_hello(NOW).unwrap();
    assert_eq!(open(&mut i, &h), Err(OpenError::WrongRole));
    let (mut i, mut r) = greeted();
    let o = one(&mut i, &offer());
    assert_eq!(open(&mut i, &o), Err(OpenError::WrongRole));
    // Relabelled to the peer's role: the AAD and keys differ.
    assert_eq!(open(&mut i, &tamper(&o, |e| e.sender_role = R)), Err(OpenError::WrongReceiver));
    let h = r.seal_hello(NOW).unwrap();
    assert_eq!(open(&mut r, &tamper(&h, |e| e.sender_role = I)), Err(OpenError::Decrypt));
}

/// Spec §10.1, §10.5 step 1: key fields must be canonical X25519
/// encodings. X25519 ignores bit 255, so a variant of the live initiator's
/// key with bit 255 set would give the same `dh` while comparing as a new
/// key: pinned, it would retire the live key and make the responder seal to
/// a key the live initiator does not recognise.
#[test]
fn step1_non_canonical_key_fields_are_malformed() {
    let b = [0x22u8; 32];
    let pb = x25519_base(&b);
    let mut pb_hi = pb;
    pb_hi[31] |= 0x80;
    assert_eq!(x25519(&[0x11; 32], &pb), x25519(&[0x11; 32], &pb_hi), "same dh");
    let mut r = ep(R);
    let mut live = Endpoint::with_key_pair(&room(), &secret(), I, EphemeralKeyPair::from_secret_bytes(b));
    assert_eq!(open(&mut r, &live.seal_hello(NOW).unwrap()).unwrap().pin, PinChange::First);
    // A holder of signaling_secret forges a hello under the variant.
    assert_eq!(open(&mut r, &forged_hello(I, pb_hi, 0, &hello().encode())), Err(OpenError::Malformed));
    assert_eq!(r.pinned(), Some(pb), "the live key stays pinned");
    // The responder still seals to the live key, which opens it.
    open(&mut live, &r.seal_hello(NOW).unwrap()).unwrap();
    let reply = one(&mut r, &SignalMessage::Answer("a".into()));
    assert_eq!(msg(&mut live, &reply), SignalMessage::Answer("a".into()));
    // u ≥ 2²⁵⁵ − 19, with bit 255 clear, is not canonical either; neither is a
    // non-canonical receiver key, which is malformed before step 2 compares it.
    let mut p = [0xffu8; 32];
    p[0] = 0xed;
    p[31] = 0x7f;
    assert_eq!(open(&mut r, &forged_hello(I, p, 0, &hello().encode())), Err(OpenError::Malformed));
    let o = one(&mut live, &offer());
    let mut own_hi = r.own_key();
    own_hi[31] |= 0x80;
    assert_eq!(open(&mut r, &tamper(&o, |e| e.receiver_ephemeral = Some(own_hi))), Err(OpenError::Malformed));
    assert_eq!(open(&mut r, &tamper(&o, |e| e.sender_ephemeral = pb_hi)), Err(OpenError::Malformed));
    assert_eq!(msg(&mut r, &o), offer());
}

#[test]
fn step2_receiver_key_comes_first() {
    let (mut i, mut r) = greeted();
    let o = one(&mut i, &offer());
    // Sealed to another holder of the role: discarded before decryption,
    // even with a corrupt ciphertext.
    let mut other = ep(R);
    assert_eq!(open(&mut other, &o), Err(OpenError::WrongReceiver));
    assert_eq!(open(&mut other, &tamper(&o, |e| e.ciphertext[0] ^= 1)), Err(OpenError::WrongReceiver));
    // Sealed to an earlier session of the receiver.
    r.new_session();
    assert_eq!(open(&mut r, &o), Err(OpenError::WrongReceiver));
    // A header naming the receiver's current key instead: authentication fails.
    let mut r2 = ep(R);
    let k2 = r2.own_key();
    assert_eq!(open(&mut r2, &tamper(&o, |e| e.receiver_ephemeral = Some(k2))), Err(OpenError::Decrypt));
}

#[test]
fn step2_data_channel_accepts_only_the_pinned_key() {
    let (mut i, mut r) = greeted();
    // hello never travels on the data channel.
    let h = i.seal_hello(NOW).unwrap();
    assert_eq!(r.open(&h, NOW, Path::DataChannel, Pinning::HelloOrOffer), Err(OpenError::WrongReceiver));
    // A session envelope from the pinned key is fine.
    let o = one(&mut i, &offer());
    assert_eq!(r.open(&o, NOW, Path::DataChannel, Pinning::HelloOrOffer).unwrap().message, Some(offer()));
    // A second holder of the initiator role, sealing to the responder's key.
    let mut other = ep(I);
    open(&mut other, &r.seal_hello(NOW).unwrap()).unwrap();
    let theirs = one(&mut other, &SignalMessage::Handover);
    assert_eq!(r.open(&theirs, NOW, Path::DataChannel, Pinning::HelloOrOffer), Err(OpenError::NotPinned));
    assert_eq!(r.pinned(), Some(i.own_key()), "only the relay path changes the pin");
    // On the relay path only an offer replaces the pin (spec §10.5).
    assert_eq!(open(&mut r, &theirs), Err(OpenError::CannotPin));
    let their_offer = one(&mut other, &offer());
    assert_eq!(r.open(&their_offer, NOW, Path::DataChannel, Pinning::HelloOrOffer), Err(OpenError::NotPinned));
    assert_eq!(open(&mut r, &their_offer).unwrap().pin, PinChange::Replaced { retired: i.own_key() });
}

#[test]
fn step3_replay_window_and_reordering() {
    let (mut i, mut r) = greeted();
    let envs: Vec<_> = (0..70).map(|_| one(&mut i, &offer())).collect();
    assert!(open(&mut r, &envs[5]).is_ok());
    assert_eq!(open(&mut r, &envs[5]), Err(OpenError::Replay));
    // Earlier, inside the window: accepted once.
    assert!(open(&mut r, &envs[2]).is_ok());
    assert_eq!(open(&mut r, &envs[2]), Err(OpenError::Replay));
    assert!(open(&mut r, &envs[69]).is_ok());
    // Sequence 70 minus 64 is outside the window now.
    assert_eq!(open(&mut r, &envs[4]), Err(OpenError::Replay), "too old");
    assert!(open(&mut r, &envs[7]).is_ok());
    assert!(open(&mut r, &envs[68]).is_ok());
    // A duplicate hello.
    let (mut i, mut r) = (ep(I), ep(R));
    let h = i.seal_hello(NOW).unwrap();
    open(&mut r, &h).unwrap();
    assert_eq!(open(&mut r, &h), Err(OpenError::Replay));
}

#[test]
fn step3_retired_keys() {
    let (mut i, mut r) = greeted();
    let later = one(&mut i, &offer());
    // The initiator restarts.
    let mut i2 = ep(I);
    let h = i2.seal_hello(NOW).unwrap();
    let o = open(&mut r, &h).unwrap();
    assert_eq!(o.pin, PinChange::Replaced { retired: i.own_key() });
    assert!(r.is_retired(&i.own_key()));
    // In-flight envelopes of the old session are rejected, sequence unseen or not.
    assert_eq!(open(&mut r, &later), Err(OpenError::RetiredKey));
}

#[test]
fn step4_small_order_session_key() {
    let (mut i, mut r) = greeted();
    let o = one(&mut i, &offer());
    // A small-order sender key fails at step 4, before decryption.
    let mut fresh = ep(R);
    let aimed = tamper(&o, |e| {
        e.sender_ephemeral = [0; 32];
        e.receiver_ephemeral = Some(fresh.own_key());
    });
    assert_eq!(open(&mut fresh, &aimed), Err(OpenError::SmallOrder));
    let mut one_point = [0u8; 32];
    one_point[0] = 1;
    let aimed = tamper(&o, |e| {
        e.sender_ephemeral = one_point;
        e.receiver_ephemeral = Some(fresh.own_key());
    });
    assert_eq!(open(&mut fresh, &aimed), Err(OpenError::SmallOrder));
    assert_eq!(fresh.pinned(), None);
    assert_eq!(msg(&mut r, &o), offer());
}

#[test]
fn step4_new_keys_need_the_secret() {
    let (mut i, mut r) = greeted();
    r.erase_secret();
    assert!(!r.has_secret());
    // The pinned key still works, on both paths and both directions.
    assert_eq!(msg(&mut r, &one(&mut i, &offer())), offer());
    assert_eq!(msg(&mut i, &one(&mut r, &SignalMessage::Handover)), SignalMessage::Handover);
    // A new key cannot be opened any more.
    let mut i2 = ep(I);
    let rh = ep(R).seal_hello(NOW).unwrap();
    open(&mut i2, &rh).unwrap();
    let mut forged = one(&mut i2, &offer());
    forged = tamper(&forged, |e| e.receiver_ephemeral = Some(r.own_key()));
    assert_eq!(open(&mut r, &forged), Err(OpenError::NoSecret));
    assert_eq!(open(&mut r, &i2.seal_hello(NOW).unwrap()), Err(OpenError::NoSecret));
}

// ---------------------------------------------------------------------------
// New keys (spec §10.5 "New keys", "Cost of new keys")

/// An initiator session whose hello reached the responder, but whose later
/// envelopes the relay dropped and recorded; then a live session.
fn recorded_and_live(r: &mut Endpoint) -> (Endpoint, Endpoint) {
    let h = r.seal_hello(NOW).unwrap();
    let mut old = ep(I);
    open(&mut old, &h).unwrap();
    let mut live = ep(I);
    assert!(open(r, &live.seal_hello(NOW).unwrap()).is_ok());
    open(&mut live, &r.seal_hello(NOW).unwrap()).unwrap();
    (old, live)
}

/// Only a hello, or an offer at a responder that is not negotiating, pins a
/// new key. A recorded `close` or answer from a peer session the receiver
/// never saw can neither end its session nor retire the live key.
#[test]
fn only_a_hello_or_an_offer_pins_a_new_key() {
    let mut r = ep(R);
    let (mut old, live) = recorded_and_live(&mut r);
    let recorded_close = one(&mut old, &SignalMessage::Close { code: 0, reason: "bye".into() });
    let recorded_candidates = one(&mut old, &SignalMessage::Candidates(vec![Candidate::default()]));
    let recorded_offer = one(&mut old, &offer());
    for (label, env) in [("close", &recorded_close), ("candidates", &recorded_candidates)] {
        // Greeting responder: decrypted, then discarded without pinning.
        assert_eq!(open(&mut r, env), Err(OpenError::CannotPin), "{label}");
        assert_eq!(r.pinned(), Some(live.own_key()), "{label}");
        // Negotiating responder: discarded before the key agreement.
        assert_eq!(r.open(env, NOW, Path::Relay, Pinning::HelloOnly), Err(OpenError::CannotPin), "{label}");
    }
    // Nothing was marked: the same envelopes are discarded the same way again,
    // and the old key is neither pinned nor retired.
    assert_eq!(open(&mut r, &recorded_close), Err(OpenError::CannotPin));
    assert!(!r.is_retired(&old.own_key()));
    // A negotiating responder does not take an offer's key either...
    assert_eq!(r.open(&recorded_offer, NOW, Path::Relay, Pinning::HelloOnly), Err(OpenError::CannotPin));
    assert_eq!(r.pinned(), Some(live.own_key()));
    // ...a greeting one does (the initiator's hello may have been lost).
    let o = open(&mut r, &recorded_offer).unwrap();
    assert_eq!(o.pin, PinChange::Replaced { retired: live.own_key() });
    assert_eq!(o.message, Some(offer()));
}

/// The initiator never pins a key from a session envelope, whatever the
/// session passes: a responder always greets first.
#[test]
fn the_initiator_never_pins_from_a_session_envelope() {
    let (mut i, mut r) = greeted();
    let mut r2 = ep(R);
    open(&mut r2, &i.seal_hello(NOW).unwrap()).unwrap();
    for m in [SignalMessage::Answer("a".into()), offer(), SignalMessage::Close { code: 0, reason: String::new() }] {
        let env = one(&mut r2, &m);
        for pinning in [Pinning::HelloOnly, Pinning::HelloOrOffer] {
            assert_eq!(i.open(&env, NOW, Path::Relay, pinning), Err(OpenError::CannotPin), "{m:?}");
        }
    }
    // Before the key agreement: a small-order key is not even looked at.
    let aimed = tamper(&one(&mut r, &offer()), |e| e.sender_ephemeral = [0; 32]);
    assert_eq!(i.open(&aimed, NOW, Path::Relay, Pinning::HelloOrOffer), Err(OpenError::CannotPin));
    assert_eq!(i.pinned(), Some(r.own_key()));
    // The restarted responder's hello pins as usual.
    assert!(matches!(open(&mut i, &r2.seal_hello(NOW).unwrap()).unwrap().pin, PinChange::Replaced { .. }));
}

/// Spec §10.5 "Cost of new keys": at a greeting responder, every session
/// envelope under a new key costs a key agreement before anything
/// authenticates it. The responder computes at most 16 per second, and
/// skips keys whose envelopes recently failed decryption.
#[test]
fn key_agreements_with_new_keys_are_bounded() {
    let mut r = ep(R);
    let own = r.own_key();
    let forged = |n: u8| {
        Envelope {
            sender_role: I,
            sender_ephemeral: x25519_base(&[n.wrapping_add(1); 32]),
            receiver_ephemeral: Some(own),
            sequence: 0,
            ciphertext: vec![0x5a; 272],
        }
        .encode()
    };
    for n in 0..32u8 {
        let expect = if u32::from(n) < NEW_KEY_AGREEMENTS_PER_SECOND { OpenError::Decrypt } else { OpenError::Throttled };
        assert_eq!(open(&mut r, &forged(n)), Err(expect), "{n}");
    }
    // The next second has a new budget; a key that failed recently is
    // skipped without a key agreement, the others are tried again.
    let at = |r: &mut Endpoint, env: &[u8], now| r.open(env, now, Path::Relay, Pinning::HelloOrOffer);
    assert_eq!(at(&mut r, &forged(15), NOW + 1), Err(OpenError::Throttled), "the last failure: remembered");
    assert_eq!(at(&mut r, &forged(8), NOW + 1), Err(OpenError::Throttled), "among the last 8 failures");
    assert_eq!(at(&mut r, &forged(3), NOW + 1), Err(OpenError::Decrypt), "forgotten: tried again");
    assert_eq!(at(&mut r, &forged(31), NOW + 1), Err(OpenError::Decrypt), "throttled before, never tried: tried now");
    // A negotiating responder computes none at all.
    assert_eq!(r.open(&forged(40), NOW + 2, Path::Relay, Pinning::HelloOnly), Err(OpenError::CannotPin));
    // A genuine offer from a new key still pins within the budget, and hellos
    // are not bounded: they need signaling_secret before any key agreement.
    let mut i = ep(I);
    open(&mut i, &r.seal_hello(NOW).unwrap()).unwrap();
    assert_eq!(at(&mut r, &one(&mut i, &offer()), NOW + 3).unwrap().pin, PinChange::First);
    for _ in 0..40 {
        let mut i = ep(I);
        assert!(at(&mut r, &i.seal_hello(NOW + 3).unwrap(), NOW + 3).is_ok());
    }
}

/// Spec §10.1: a new own session starts without a reference time, so a
/// stepped-back clock is accepted again once the receiver starts one (a
/// waiting receiver does within 600 s, spec §13.2).
#[test]
fn reference_time_resets_with_a_new_own_session() {
    let mut r = ep(R);
    let mut i1 = ep(I);
    open(&mut r, &i1.seal_hello(NOW + 30).unwrap()).unwrap();
    assert_eq!(r.reference_time(), Some(NOW + 30));
    // The initiator restarts with its clock 40 s back.
    let mut i2 = ep(I);
    assert_eq!(open(&mut r, &i2.seal_hello(NOW - 10).unwrap()), Err(OpenError::BeforeReference));
    r.new_session();
    assert_eq!(r.reference_time(), None);
    assert!(matches!(open(&mut r, &i2.seal_hello(NOW - 5).unwrap()).unwrap().pin, PinChange::Replaced { .. }));
}

#[test]
fn step5_authentication() {
    let (mut i, mut r) = greeted();
    let good = one(&mut i, &offer());
    for bad in [
        tamper(&good, |e| e.ciphertext[0] ^= 1),
        tamper(&good, |e| *e.ciphertext.last_mut().unwrap() ^= 0x80), // tag
        tamper(&good, |e| e.sequence = 9),                            // AAD and nonce
    ] {
        assert_eq!(open(&mut r, &bad), Err(OpenError::Decrypt));
    }
    // A different sender key: different session keys.
    let other = *EphemeralKeyPair::generate().public();
    assert_eq!(open(&mut r, &tamper(&good, |e| e.sender_ephemeral = other)), Err(OpenError::Decrypt));
    assert_eq!(r.pinned(), Some(i.own_key()), "a forged new key never gets pinned");
    // Wrong room or secret: AAD and keys differ.
    let h = i.seal_hello(NOW).unwrap();
    let mut other_room = Endpoint::new(&RoomRef::new("pk", vec![0x5b; 32]), &secret(), R);
    assert_eq!(open(&mut other_room, &h), Err(OpenError::Decrypt));
    let mut other_secret = Endpoint::new(&room(), &SignalingSecret::from_bytes([0; 32]), R);
    assert_eq!(open(&mut other_secret, &h), Err(OpenError::Decrypt));
    // Nothing was committed: the genuine envelope opens.
    assert_eq!(msg(&mut r, &good), offer());
}

#[test]
fn step6_plaintext_and_kind() {
    let (mut i, mut r) = greeted();
    // Unknown type 9, correctly encrypted under session keys.
    let pt = cbor::encode(&Value::Array(vec![Value::Uint(9), Value::Null, Value::bytes(&[0; 124])]));
    let e = i.seal_plaintext(true, &pt).unwrap();
    assert_eq!(open(&mut r, &e), Err(OpenError::BadPlaintext));
    // Not accepted, so not marked as seen either.
    assert_eq!(open(&mut r, &e), Err(OpenError::BadPlaintext));
    // A hello under session keys.
    let e = i.seal_plaintext(true, &hello().encode()).unwrap();
    assert_eq!(open(&mut r, &e), Err(OpenError::WrongKind));
    // Another type under hello keys.
    let e = i.seal_plaintext(false, &offer().encode()).unwrap();
    assert_eq!(open(&mut r, &e), Err(OpenError::WrongKind));
    let frag = SignalMessage::Fragment { id: 0, index: 0, count: 2, data: vec![1; 60] }.encode();
    let e = i.seal_plaintext(false, &frag).unwrap();
    assert_eq!(open(&mut r, &e), Err(OpenError::WrongKind));
    // An offer under the hello keys of a new key does not pin it.
    let mut fresh = ep(R);
    let e = forged_hello(I, [7; 32], 0, &offer().encode());
    assert_eq!(open(&mut fresh, &e), Err(OpenError::WrongKind));
    assert_eq!(fresh.pinned(), None);
}

#[test]
fn step7_hello_freshness() {
    let mut i = ep(I);
    let mut r = ep(R);
    for (sent_at, ok) in
        [(NOW - 601, false), (NOW - 600, true), (NOW + 600, true), (NOW + 601, false), (0, false), (siggy_proto::MAX_SAFE_UINT, false)]
    {
        let h = i.seal_hello(sent_at).unwrap();
        let got = r.peek(&h, NOW, Path::Relay, Pinning::HelloOrOffer);
        if ok {
            assert_eq!(got, Ok(SignalMessage::Hello { sent_at }), "{sent_at}");
        } else {
            assert_eq!(got, Err(OpenError::Stale), "{sent_at}");
            assert_eq!(open(&mut r, &h), Err(OpenError::Stale));
        }
    }
    assert_eq!(r.pinned(), None, "a stale hello pins nothing");
}

#[test]
fn step7_reference_time() {
    let mut r = ep(R);
    let mut i1 = ep(I);
    let h = i1.seal_hello(NOW).unwrap();
    open(&mut r, &h).unwrap();
    assert_eq!(r.reference_time(), Some(NOW));
    // A later hello under the pinned key does not move the reference.
    open(&mut r, &i1.seal_hello(NOW + 5).unwrap()).unwrap();
    assert_eq!(r.reference_time(), Some(NOW));
    // A recording of an earlier session: older than the reference.
    let mut old = ep(I);
    let replayed = old.seal_hello(NOW - 1).unwrap();
    assert_eq!(open(&mut r, &replayed), Err(OpenError::BeforeReference));
    assert_eq!(r.pinned(), Some(i1.own_key()), "the live key stays pinned");
    // A real restart comes later on the same clock.
    let mut i2 = ep(I);
    let h2 = i2.seal_hello(NOW + 10).unwrap();
    assert_eq!(open(&mut r, &h2).unwrap().pin, PinChange::Replaced { retired: i1.own_key() });
    assert_eq!(r.reference_time(), Some(NOW + 10));
    // The reference applies under the pinned key's own hellos only as a reference.
    open(&mut r, &i2.seal_hello(NOW + 2).unwrap()).unwrap();
    // A pin from an offer (lost hello) has no reference.
    let (mut i, mut r) = (ep(I), ep(R));
    open(&mut i, &r.seal_hello(NOW).unwrap()).unwrap();
    open(&mut r, &one(&mut i, &offer())).unwrap();
    assert_eq!(r.reference_time(), None);
    // Then the next hello under the pinned key sets it.
    open(&mut r, &i.seal_hello(NOW + 3).unwrap()).unwrap();
    assert_eq!(r.reference_time(), Some(NOW + 3));
    // A new own session starts without a reference.
    r.new_session();
    assert_eq!(r.reference_time(), None);
    assert_eq!(r.pinned(), Some(i.own_key()), "the pin carries over");
}

#[test]
fn step8_small_order_hello_is_not_pinned() {
    let mut r = ep(R);
    for key in [[0u8; 32], {
        let mut k = [0u8; 32];
        k[0] = 1;
        k
    }] {
        let e = forged_hello(I, key, 0, &hello().encode());
        // It decrypts (hello keys need no X25519), but must not pin.
        assert_eq!(open(&mut r, &e), Err(OpenError::SmallOrder));
        assert_eq!(r.pinned(), None);
    }
    // A normal key under the same forgery path is accepted.
    let key = *EphemeralKeyPair::generate().public();
    assert_eq!(open(&mut r, &forged_hello(I, key, 0, &hello().encode())).unwrap().pin, PinChange::First);
}

// ---------------------------------------------------------------------------
// Pinning, restarts and retired keys (spec §9, §10.1)

#[test]
fn a_restart_retires_the_old_key_and_keeps_the_own_key() {
    let (mut i, mut r) = greeted();
    let own = r.own_key();
    let mut i2 = ep(I);
    let o = open(&mut r, &i2.seal_hello(NOW).unwrap()).unwrap();
    assert_eq!(o.pin, PinChange::Replaced { retired: i.own_key() });
    assert_eq!(r.own_key(), own, "only the own timeout changes the key pair");
    assert_eq!(r.pinned(), Some(i2.own_key()));
    // The responder now seals to the new key.
    let reply = r.seal_hello(NOW).unwrap();
    open(&mut i2, &reply).unwrap();
    assert_eq!(msg(&mut r, &one(&mut i2, &offer())), offer());
    let answer = one(&mut r, &SignalMessage::Answer("a".into()));
    assert_eq!(header(&answer).receiver_ephemeral, Some(i2.own_key()));
    assert_eq!(open(&mut i, &answer), Err(OpenError::WrongReceiver), "the old session cannot read it");
    assert_eq!(msg(&mut i2, &answer), SignalMessage::Answer("a".into()));
}

#[test]
fn sixty_four_retired_keys_are_remembered() {
    // The threat model's gap for F-09: cycling more than 4 retired keys.
    let mut r = ep(R);
    let mut recorded = Vec::new();
    let mut keys = Vec::new();
    for _ in 0..(RETIRED_KEYS + 2) {
        let mut i = ep(I);
        let h = i.seal_hello(NOW).unwrap();
        open(&mut r, &i.seal_hello(NOW).unwrap()).unwrap();
        recorded.push(h);
        keys.push(i.own_key());
    }
    // Pinned: the last key. Retired: the 64 before it. The oldest one fell out.
    assert_eq!(r.pinned(), keys.last().copied());
    for (n, (k, h)) in keys.iter().zip(&recorded).enumerate().rev().skip(1) {
        if n >= 1 {
            assert!(r.is_retired(k), "key {n}");
            assert_eq!(r.peek(h, NOW, Path::Relay, Pinning::HelloOrOffer), Err(OpenError::RetiredKey), "key {n}");
        } else {
            assert!(!r.is_retired(k));
        }
    }
    // The forgotten key authenticates again, as a replacement: only its
    // hello freshness and the reference time stop a replay now (spec §10.1).
    assert_eq!(open(&mut r, &recorded[0]).unwrap().pin, PinChange::Replaced { retired: keys[RETIRED_KEYS + 1] });
}

#[test]
fn cycling_more_than_four_keys_cannot_bring_back_a_session() {
    let mut r = ep(R);
    let mut first = ep(I);
    let old_hello = first.seal_hello(NOW).unwrap();
    open(&mut r, &old_hello).unwrap();
    open(&mut first, &r.seal_hello(NOW).unwrap()).unwrap();
    let old_offer = one(&mut first, &offer());
    // Ten restarts of the initiator.
    for k in 1..=10 {
        let mut i = ep(I);
        open(&mut r, &i.seal_hello(NOW + k).unwrap()).unwrap();
    }
    assert_eq!(open(&mut r, &old_offer), Err(OpenError::RetiredKey));
    assert_eq!(open(&mut r, &old_hello), Err(OpenError::RetiredKey));
}

#[test]
fn a_recorded_session_replayed_into_a_fresh_receiver() {
    // Record a whole session from initiator to responder.
    let (mut i, mut r) = (ep(I), ep(R));
    let rec_hello = i.seal_hello(NOW).unwrap();
    open(&mut r, &rec_hello).unwrap();
    open(&mut i, &r.seal_hello(NOW).unwrap()).unwrap();
    let rec: Vec<Vec<u8>> = [offer(), SignalMessage::Candidates(vec![Candidate::default()]), SignalMessage::Application(vec![5; 30])]
        .iter()
        .map(|m| one(&mut i, m))
        .collect();
    for e in &rec {
        open(&mut r, e).unwrap();
    }
    // The responder reloads: a fresh endpoint with a new key pair.
    let mut fresh = ep(R);
    for e in &rec {
        assert_eq!(open(&mut fresh, e), Err(OpenError::WrongReceiver));
    }
    // A recent hello can still pass for the peer without a reference
    // (spec §13.5, §18 limit); one older than 600 s cannot.
    assert!(fresh.peek(&rec_hello, NOW + 600, Path::Relay, Pinning::HelloOrOffer).is_ok());
    assert_eq!(fresh.peek(&rec_hello, NOW + 601, Path::Relay, Pinning::HelloOrOffer), Err(OpenError::Stale));
    // A receiver that did not restart rejects it all as duplicates.
    assert_eq!(open(&mut r, &rec_hello), Err(OpenError::Replay));
    for e in &rec {
        assert_eq!(open(&mut r, e), Err(OpenError::Replay));
    }
}

#[test]
fn a_new_own_session_resets_the_counter_and_keeps_the_receiving_state() {
    let (mut i, mut r) = greeted();
    let seen = one(&mut i, &offer());
    open(&mut r, &seen).unwrap();
    let before = r.own_key();
    let old_th = r.transcript_hash();
    r.new_session();
    assert_ne!(r.own_key(), before);
    assert_eq!(r.next_sequence(), 0);
    assert_eq!(r.pinned(), Some(i.own_key()));
    assert_ne!(r.transcript_hash(), old_th, "session keys for the new key pair");
    // The peer's envelopes to the old key are discarded first.
    assert_eq!(open(&mut r, &seen), Err(OpenError::WrongReceiver));
    // The new hello announces the key; the peer sees a restart.
    let h = r.seal_hello(NOW).unwrap();
    assert_eq!(header(&h).sequence, 0);
    assert_eq!(open(&mut i, &h).unwrap().pin, PinChange::Replaced { retired: before });
    // The initiator's sequence continues, and the window with it.
    let o = one(&mut i, &offer());
    assert_eq!(header(&o).sequence, 2);
    assert_eq!(open(&mut r, &o).unwrap().pin, PinChange::Unchanged);
}

// ---------------------------------------------------------------------------
// Fragments (spec §11.5)

fn big() -> SignalMessage {
    SignalMessage::Offer("a=".repeat(40_000))
}

fn frags(e: &mut Endpoint, m: &SignalMessage) -> Vec<Vec<u8>> {
    let v = e.seal(m).unwrap();
    assert!(v.len() >= 2);
    v
}

#[test]
fn fragments_reassemble_in_any_order() {
    let (mut i, mut r) = greeted();
    let m = SignalMessage::Application(vec![3; 150_000]);
    let envs = frags(&mut i, &m);
    assert_eq!(envs.len(), 4);
    for (n, e) in envs.iter().enumerate() {
        let h = header(e);
        assert_eq!(h.sequence, 1 + n as u64);
        // Full fragments fill the largest bucket.
        assert!(h.ciphertext.len() <= MAX_CIPHERTEXT);
    }
    for k in [2, 0, 3] {
        let o = open(&mut r, &envs[k]).unwrap();
        assert_eq!(o.message, None);
        assert_eq!(o.fragment_id, Some(1));
    }
    let o = open(&mut r, &envs[1]).unwrap();
    assert_eq!(o.message, Some(m));
    assert_eq!(o.fragment_id, Some(1), "fragment_id = sequence of index 0");
}

/// Seals a raw fragment message directly.
fn frag(e: &mut Endpoint, id: u64, index: u64, count: u64, data: &[u8]) -> Vec<u8> {
    one(e, &SignalMessage::Fragment { id, index, count, data: data.to_vec() })
}

#[test]
fn fragment_duplicates_are_ignored() {
    let (mut i, mut r) = greeted();
    let m = SignalMessage::Answer("x".into()).encode();
    let (a, b) = m.split_at(50);
    assert_eq!(open(&mut r, &frag(&mut i, 0, 0, 2, a)).unwrap().message, None);
    // The same index again in a new envelope: ignored.
    assert_eq!(open(&mut r, &frag(&mut i, 0, 0, 2, b"junk")).unwrap().message, None);
    assert_eq!(open(&mut r, &frag(&mut i, 0, 1, 2, b)).unwrap().message, Some(SignalMessage::Answer("x".into())));
}

#[test]
fn fragment_violations() {
    let (mut i, mut r) = greeted();
    let m = offer().encode();
    let (a, b) = m.split_at(60);
    // index ≥ count.
    assert_eq!(open(&mut r, &frag(&mut i, 0, 2, 2, a)), Err(OpenError::Fragment));
    // count differing within one set.
    assert_eq!(open(&mut r, &frag(&mut i, 10, 0, 2, a)).unwrap().message, None);
    assert_eq!(open(&mut r, &frag(&mut i, 10, 1, 3, b)), Err(OpenError::Fragment));
    // The set survives the bad fragment and completes.
    assert_eq!(open(&mut r, &frag(&mut i, 10, 1, 2, b)).unwrap().message, Some(offer()));
    // Reassembled fragment, hello and handover are rejected.
    for inner in [SignalMessage::Fragment { id: 1, index: 0, count: 2, data: vec![1] }, hello(), SignalMessage::Handover] {
        let m = inner.encode();
        let (a, b) = m.split_at(64);
        let id = i.next_sequence();
        assert_eq!(open(&mut r, &frag(&mut i, id, 0, 2, a)).unwrap().message, None);
        assert_eq!(open(&mut r, &frag(&mut i, id, 1, 2, b)), Err(OpenError::Fragment), "{inner:?}");
    }
    // Reassembled garbage is bad plaintext.
    let id = i.next_sequence();
    open(&mut r, &frag(&mut i, id, 0, 2, &[0xff; 70])).unwrap();
    assert_eq!(open(&mut r, &frag(&mut i, id, 1, 2, &[0xff; 70])), Err(OpenError::BadPlaintext));
}

#[test]
fn incomplete_sets_expire_after_30s() {
    let (mut i, mut r) = greeted();
    let envs = frags(&mut i, &big());
    open(&mut r, &envs[0]).unwrap();
    // 29 s later it still completes.
    assert_eq!(r.open(&envs[1], NOW + 29, Path::Relay, Pinning::HelloOrOffer).unwrap().message, Some(big()));
    let envs = frags(&mut i, &big());
    r.open(&envs[0], NOW, Path::Relay, Pinning::HelloOrOffer).unwrap();
    // At 30 s the set is gone: the last fragment starts a new, incomplete set.
    assert_eq!(r.open(&envs[1], NOW + 30, Path::Relay, Pinning::HelloOrOffer).unwrap().message, None);
}

#[test]
fn pending_sets_are_bounded() {
    let (mut i, mut r) = greeted();
    let first = frags(&mut i, &big());
    open(&mut r, &first[0]).unwrap();
    for _ in 0..crate::MAX_PENDING_SETS {
        let e = frags(&mut i, &big());
        open(&mut r, &e[0]).unwrap();
    }
    // The first set was evicted.
    assert_eq!(open(&mut r, &first[1]).unwrap().message, None);
    assert!(r.fragments.pending() <= crate::MAX_PENDING_SETS);
}

#[test]
fn retirement_drops_the_old_keys_sets() {
    let (mut i, mut r) = greeted();
    let pending = frags(&mut i, &big());
    open(&mut r, &pending[0]).unwrap();
    assert_eq!(r.fragments.pending(), 1);
    let mut i2 = ep(I);
    open(&mut r, &i2.seal_hello(NOW).unwrap()).unwrap();
    assert_eq!(r.fragments.pending(), 0);
    assert_eq!(open(&mut r, &pending[1]), Err(OpenError::RetiredKey));
    // The new key's fragments reassemble; the restart was reported with the hello.
    open(&mut i2, &r.seal_hello(NOW).unwrap()).unwrap();
    let envs = frags(&mut i2, &big());
    let first = open(&mut r, &envs[0]).unwrap();
    assert_eq!(first.pin, PinChange::Unchanged);
    assert_eq!(open(&mut r, &envs[1]).unwrap().message, Some(big()));
}

#[test]
fn a_restarted_peers_fragmented_offer_pins_once_its_set_completes() {
    // The initiator restarts and its hello is lost. The first fragment of
    // the offer is held, without pinning the key or marking its sequence
    // number; the fragment that completes the set pins it, and marks both
    // (spec §10.5 "New keys", §11.5).
    let (i, mut r) = greeted();
    let mut i2 = ep(I);
    open(&mut i2, &r.seal_hello(NOW).unwrap()).unwrap();
    let envs = frags(&mut i2, &big());
    assert_eq!(open(&mut r, &envs[0]), Err(OpenError::Held));
    assert_eq!(r.pinned(), Some(i.own_key()), "held, not pinned");
    assert_eq!(open(&mut r, &envs[0]), Err(OpenError::Held), "a duplicate is held again");
    let o = open(&mut r, &envs[1]).unwrap();
    assert_eq!(o.pin, PinChange::Replaced { retired: i.own_key() });
    assert_eq!(o.message, Some(big()));
    for e in &envs {
        assert_eq!(open(&mut r, e), Err(OpenError::Replay), "every fragment's sequence is marked");
    }
    // Under Pinning::HelloOnly (a negotiating responder) the fragments are
    // discarded before the key agreement instead.
    let (_, mut r) = greeted();
    let mut i3 = ep(I);
    open(&mut i3, &r.seal_hello(NOW).unwrap()).unwrap();
    let envs = frags(&mut i3, &big());
    assert_eq!(r.open(&envs[0], NOW, Path::Relay, Pinning::HelloOnly), Err(OpenError::CannotPin));
    assert_eq!(r.fragments.pending(), 0);
}

#[test]
fn a_fragmented_non_offer_under_a_new_key_is_discarded_when_complete() {
    let (i, mut r) = greeted();
    let mut i2 = ep(I);
    open(&mut i2, &r.seal_hello(NOW).unwrap()).unwrap();
    let m = SignalMessage::Application(vec![7; 60_000]);
    let envs = frags(&mut i2, &m);
    assert_eq!(open(&mut r, &envs[0]), Err(OpenError::Held));
    assert_eq!(open(&mut r, &envs[1]), Err(OpenError::CannotPin));
    assert_eq!(r.pinned(), Some(i.own_key()));
    assert!(!r.is_retired(&i.own_key()));
    // A held fragment's sequence was never marked: the envelope can arrive
    // again once the key is pinned by a hello.
    open(&mut r, &i2.seal_hello(NOW).unwrap()).unwrap();
    assert!(open(&mut r, &envs[0]).is_ok());
}

/// Spec §11.5: the sender respects the deployment's lower ciphertext limit,
/// fragmenting against it, while receivers accept up to 49 152 bytes on
/// either path whatever their own limit.
#[test]
fn a_lower_ciphertext_limit_fragments_earlier() {
    let (mut i, mut r) = greeted();
    i.set_max_ciphertext(4_096);
    r.set_max_ciphertext(1_000);
    assert_eq!(i.max_ciphertext(), 4_096);
    let m = SignalMessage::Offer("a=".repeat(5_000));
    let envs = frags(&mut i, &m);
    assert_eq!(envs.len(), 3);
    for e in &envs {
        assert!(header(e).ciphertext.len() <= 4_096, "{}", header(e).ciphertext.len());
    }
    let mut out = None;
    for e in &envs {
        out = open(&mut r, e).unwrap().message;
    }
    assert_eq!(out, Some(m));
    // A small message pads to its bucket, capped at the limit.
    let hello_len = header(&i.seal_hello(NOW).unwrap()).ciphertext.len();
    assert_eq!(hello_len, 256 + 16);
    let mid = SignalMessage::Offer("x".repeat(3_000));
    assert_eq!(header(&one(&mut i, &mid)).ciphertext.len(), 4_096, "the 4 096 bucket, capped at 4 080 + 16");
    // The peer with the full limit sends 49 152-byte envelopes; the
    // receiver with a 1 000-byte limit still opens them, on the data channel too.
    let full = SignalMessage::Application(vec![1; 40_000]);
    let big_env = one(i2_full(&mut i), &full);
    assert!(header(&big_env).ciphertext.len() > 16_384);
    assert_eq!(r.open(&big_env, NOW, Path::DataChannel, Pinning::HelloOnly).unwrap().message, Some(full));
    // The limit is clamped to 144..=49 152.
    i.set_max_ciphertext(10);
    assert_eq!(i.max_ciphertext(), 144);
    i.set_max_ciphertext(100_000);
    assert_eq!(i.max_ciphertext(), MAX_CIPHERTEXT);
}

/// The endpoint with its limit back at the maximum.
fn i2_full(i: &mut Endpoint) -> &mut Endpoint {
    i.set_max_ciphertext(MAX_CIPHERTEXT);
    i
}

#[test]
fn max_size_fragmentation() {
    let (mut i, mut r) = greeted();
    let max = max_fragmented_len(i.next_sequence());
    // Application encoding overhead for a > 65 535-byte payload: 1 + 1 + 5 + 1.
    let m = SignalMessage::Application(vec![0x61; max - 8]);
    assert_eq!(m.encode().len(), max);
    let envs = i.seal(&m).unwrap();
    assert_eq!(envs.len(), 16);
    let mut out = None;
    for e in envs.iter().rev() {
        out = open(&mut r, e).unwrap().message;
    }
    assert_eq!(out, Some(m));
    let too_big = SignalMessage::Application(vec![0x61; max - 7]);
    let before = i.next_sequence();
    assert_eq!(i.seal(&too_big), Err(SealError::TooLarge));
    assert_eq!(i.next_sequence(), before, "no sequence consumed");
    // A fragment message that does not fit is not fragmented again.
    let f = SignalMessage::Fragment { id: 0, index: 0, count: 2, data: vec![0; MAX_PLAINTEXT] };
    assert_eq!(i.seal(&f), Err(SealError::TooLarge));
    // Fragments need the remaining sequence space.
    i.set_next_sequence(u64::MAX - 2);
    assert_eq!(i.seal(&SignalMessage::Application(vec![1; 100_000])), Err(SealError::Exhausted));
    assert_eq!(i.next_sequence(), u64::MAX - 2);
}

// ---------------------------------------------------------------------------
// Erasure, forward secrecy, the SAS keys (spec §10.1, §10.6, §18)

#[test]
fn forward_secrecy_signaling_secret_alone_does_not_open_the_offer() {
    let (mut i, mut r) = (ep(I), ep(R));
    let h_i = i.seal_hello(NOW).unwrap();
    open(&mut r, &h_i).unwrap();
    let h_r = r.seal_hello(NOW).unwrap();
    open(&mut i, &h_r).unwrap();
    let rec_offer = one(&mut i, &offer());
    let rec_answer = one(&mut r, &SignalMessage::Answer("a=secret".into()));
    // Both peers end their sessions: secrets and session keys are erased.
    drop((i, r));
    // An attacker holding signaling_secret and every recorded envelope.
    let ks = KeySchedule::new(&room(), &secret());
    let attempt = |env: &[u8]| -> bool {
        let e = header(env);
        let aad = e.aad(&room());
        let mut keys = vec![ks.hello_keys(I, &e.sender_ephemeral), ks.hello_keys(R, &e.sender_ephemeral)];
        if let Some(rk) = e.receiver_ephemeral {
            keys.push(ks.hello_keys(I, &rk));
            keys.push(ks.hello_keys(R, &rk));
            // "dh" guesses from public values only.
            for guess in [[0u8; 32], e.sender_ephemeral, rk, x25519(&e.sender_ephemeral, &rk)] {
                let s = ks.session_secret(&guess);
                for th in [transcript_hash(&room(), &e.sender_ephemeral, &rk), transcript_hash(&room(), &rk, &e.sender_ephemeral)] {
                    keys.push(s.direction(I, &th));
                    keys.push(s.direction(R, &th));
                }
            }
        }
        keys.iter().any(|k| {
            Aes256Gcm::new((&k.key).into()).decrypt(&Nonce::from(k.nonce(e.sequence)), Payload { msg: &e.ciphertext, aad: &aad }).is_ok()
        })
    };
    assert!(!attempt(&rec_offer), "the offer stays sealed");
    assert!(!attempt(&rec_answer), "the answer stays sealed");
    // hello is not forward secret, and carries only its send time.
    assert!(attempt(&h_i) && attempt(&h_r));
    // A fresh endpoint of either role, with the secret, cannot open them either.
    for mut e in [ep(R), ep(I)] {
        assert!(open(&mut e, &rec_offer).is_err());
        assert!(open(&mut e, &rec_answer).is_err());
    }
}

#[test]
fn erase_ends_the_session() {
    let (mut i, mut r) = greeted();
    let o = one(&mut i, &offer());
    r.erase();
    assert!(!r.has_secret());
    assert_eq!(open(&mut r, &o), Err(OpenError::NoSecret));
    assert_eq!(r.seal(&offer()), Err(SealError::NoKeys));
    assert!(r.take_sas_keys().is_none());
    assert_eq!(r.transcript_hash(), None);
}

#[test]
fn sas_keys_match_and_leave_the_endpoint() {
    let (mut i, mut r) = greeted();
    let (ki, kr) = (i.take_sas_keys().unwrap(), r.take_sas_keys().unwrap());
    assert_eq!(ki.th(), kr.th());
    assert!(i.take_sas_keys().is_none(), "S is taken once");
    let (mut si, mut sr) = (Sas::new(I, ki), Sas::new(R, kr));
    let SignalMessage::Sas { value: c, .. } = si.start().unwrap() else { panic!() };
    let SasOutcome::Send(SignalMessage::Sas { value: r_r, .. }) = sr.receive(0, &c) else { panic!() };
    let SasOutcome::SendAndComplete(SignalMessage::Sas { value: r_i, .. }, code) = si.receive(1, &r_r) else { panic!() };
    assert_eq!(sr.receive(2, &r_i), SasOutcome::Complete(code));
    // Session keys still work after S left.
    assert_eq!(msg(&mut r, &one(&mut i, &offer())), offer());
    // A new own session derives new keys, with a new S.
    i.new_session();
    assert!(i.take_sas_keys().is_some());
}

#[test]
fn debug_is_redacted() {
    let (i, _) = greeted();
    let d = format!("{i:?}");
    assert!(d.starts_with("Endpoint") && !d.contains("master") && !d.contains("pair"));
}

#[test]
fn inspect_and_peek_do_not_change_state() {
    let (mut i, mut r) = greeted();
    let o = one(&mut i, &offer());
    assert_eq!(i.inspect_sealed(&o), Some(offer()));
    let h = i.seal_hello(NOW).unwrap();
    assert_eq!(i.inspect_sealed(&h), Some(SignalMessage::Hello { sent_at: NOW }));
    assert_eq!(r.inspect_sealed(&o), None);
    assert_eq!(r.peek(&o, NOW, Path::Relay, Pinning::HelloOrOffer), Ok(offer()));
    assert_eq!(r.peek(&o, NOW, Path::Relay, Pinning::HelloOrOffer), Ok(offer()));
    assert_eq!(msg(&mut r, &o), offer());
}

// ---------------------------------------------------------------------------
// Nonce uniqueness (spec §10.3, §18)

/// A key pair from known secret bytes, so the test can derive every key itself.
fn known_pair(seed: u64) -> ([u8; 32], EphemeralKeyPair) {
    let mut s = [0u8; 32];
    s[..8].copy_from_slice(&seed.to_be_bytes());
    s[8] = 0x40;
    (s, EphemeralKeyPair::from_secret_bytes(s))
}

/// The AES key and nonce that sealed `env`, derived independently from the
/// secrets the test knows (spec §10.2, §10.3).
fn key_and_nonce(env: &[u8], secrets: &std::collections::HashMap<[u8; 32], [u8; 32]>) -> ([u8; 32], [u8; 12]) {
    let e = header(env);
    let ks = KeySchedule::new(&room(), &secret());
    let keys = match e.receiver_ephemeral {
        None => ks.hello_keys(e.sender_role, &e.sender_ephemeral),
        Some(rk) => {
            let dh = x25519(&secrets[&e.sender_ephemeral], &rk);
            let th = match e.sender_role {
                Role::Initiator => transcript_hash(&room(), &e.sender_ephemeral, &rk),
                Role::Responder => transcript_hash(&room(), &rk, &e.sender_ephemeral),
            };
            ks.session_secret(&dh).direction(e.sender_role, &th)
        }
    };
    // The derived key really sealed it.
    Aes256Gcm::new((&keys.key).into())
        .decrypt(&Nonce::from(keys.nonce(e.sequence)), Payload { msg: &e.ciphertext, aad: &e.aad(&room()) })
        .unwrap();
    (keys.key, keys.nonce(e.sequence))
}

#[derive(Clone, Copy, Debug)]
enum Op {
    Hello(bool),
    Session(bool),
    Restart(bool),
    Deliver(bool),
}

fn op() -> impl Strategy<Value = Op> {
    prop_oneof![
        any::<bool>().prop_map(Op::Hello),
        any::<bool>().prop_map(Op::Session),
        any::<bool>().prop_map(Op::Restart),
        any::<bool>().prop_map(Op::Deliver),
    ]
}

proptest! {
    #![proptest_config(ProptestConfig { cases: 48, ..ProptestConfig::default() })]

    /// Across hello and session keys, both directions, own restarts and the
    /// peer's restarts, no AES key ever seals two envelopes under one nonce.
    #[test]
    fn no_key_nonce_pair_repeats(ops in proptest::collection::vec(op(), 1..60)) {
        let mut secrets = std::collections::HashMap::new();
        let mut seed = 0u64;
        let mut fresh = |secrets: &mut std::collections::HashMap<[u8; 32], [u8; 32]>| {
            seed += 1;
            let (s, pair) = known_pair(seed);
            secrets.insert(*pair.public(), s);
            pair
        };
        let mut peers = [
            Endpoint::with_key_pair(&room(), &secret(), I, fresh(&mut secrets)),
            Endpoint::with_key_pair(&room(), &secret(), R, fresh(&mut secrets)),
        ];
        let mut sent: Vec<Vec<u8>> = Vec::new();
        let mut inflight: [Vec<Vec<u8>>; 2] = [Vec::new(), Vec::new()];
        for op in ops {
            match op {
                Op::Hello(who) => {
                    let e = peers[who as usize].seal_hello(NOW).unwrap();
                    sent.push(e.clone());
                    inflight[who as usize].push(e);
                }
                Op::Session(who) => {
                    if let Ok(v) = peers[who as usize].seal(&offer()) {
                        sent.extend(v.iter().cloned());
                        inflight[who as usize].extend(v);
                    }
                }
                Op::Restart(who) => {
                    let pair = fresh(&mut secrets);
                    peers[who as usize].new_session_with(pair);
                }
                Op::Deliver(who) => {
                    let to = 1 - who as usize;
                    for e in std::mem::take(&mut inflight[who as usize]) {
                        let _ = peers[to].open(&e, NOW, Path::Relay, Pinning::HelloOrOffer);
                    }
                }
            }
        }
        let mut seen = std::collections::HashSet::new();
        for e in &sent {
            prop_assert!(seen.insert(key_and_nonce(e, &secrets)), "a key and nonce repeated");
        }
    }
}

#[test]
fn keys_differ_across_sessions_kinds_and_directions() {
    let mut secrets = std::collections::HashMap::new();
    let mut pairs = Vec::new();
    for seed in 1..=4 {
        let (s, p) = known_pair(seed);
        secrets.insert(*p.public(), s);
        pairs.push(p);
    }
    let mut it = pairs.into_iter();
    let (a, b, c, d) = (it.next().unwrap(), it.next().unwrap(), it.next().unwrap(), it.next().unwrap());
    let (mut i, mut r) = (Endpoint::with_key_pair(&room(), &secret(), I, a), Endpoint::with_key_pair(&room(), &secret(), R, b));
    let mut keys = std::collections::HashSet::new();
    let mut add = |e: &[u8]| keys.insert(key_and_nonce(e, &secrets).0);
    let hi = i.seal_hello(NOW).unwrap();
    open(&mut r, &hi).unwrap();
    let hr = r.seal_hello(NOW).unwrap();
    open(&mut i, &hr).unwrap();
    assert!(add(&hi) && add(&hr));
    let oi = one(&mut i, &offer());
    let or = one(&mut r, &offer());
    assert!(add(&oi) && add(&or), "the two directions differ from each other and from hello keys");
    // The initiator reloads: its hello keys and session keys are new.
    i.new_session_with(c);
    let hi2 = i.seal_hello(NOW).unwrap();
    open(&mut r, &hi2).unwrap();
    assert!(add(&hi2));
    assert!(add(&one(&mut i, &offer())) && add(&one(&mut r, &offer())));
    // The responder reloads too.
    r.new_session_with(d);
    let hr2 = r.seal_hello(NOW).unwrap();
    open(&mut i, &hr2).unwrap();
    assert!(add(&hr2) && add(&one(&mut i, &offer())) && add(&one(&mut r, &offer())));
    assert_eq!(x25519_base(&known_pair(1).0), *known_pair(1).1.public());
}

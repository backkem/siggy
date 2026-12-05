//! Single-session tests: one real `Session` against a hand-driven peer that
//! seals and opens envelopes itself, with exact timing assertions.

use super::*;
use crate::testkit::{T0, pk_room};
use siggy_e2e::SasKeys;

const EXP: UnixTime = T0 / 1000 + 60;
const SECS: UnixTime = T0 / 1000;

/// The other peer, driven by hand.
struct Remote {
    room: RoomRef,
    secret: [u8; 32],
    role: Role,
    e2e: Endpoint,
}

impl Remote {
    fn new(room: &RoomRef, secret: [u8; 32], role: Role) -> Remote {
        Remote { room: room.clone(), secret, role, e2e: Endpoint::new(room, &SignalingSecret::from_bytes(secret), role) }
    }

    /// A restarted process: a new key pair and a fresh receiving state.
    fn restart(&mut self) {
        *self = Remote::new(&self.room, self.secret, self.role);
    }

    fn key(&self) -> [u8; 32] {
        self.e2e.own_key()
    }

    fn hello(&mut self) -> Vec<u8> {
        self.e2e.seal_hello(SECS).unwrap()
    }

    /// Seals a non-hello message under session keys (the remote must have
    /// pinned the session's key).
    fn seal(&mut self, msg: SignalMessage) -> Vec<u8> {
        let mut v = self.e2e.seal(&msg).unwrap();
        assert_eq!(v.len(), 1);
        v.remove(0)
    }

    fn open(&mut self, env: &[u8]) -> SignalMessage {
        self.e2e.open(env, SECS, Path::Relay, Pinning::HelloOrOffer).unwrap().message.unwrap()
    }

    fn open_dc(&mut self, env: &[u8]) -> SignalMessage {
        self.e2e.open(env, SECS, Path::DataChannel, Pinning::HelloOrOffer).unwrap().message.unwrap()
    }

    /// Decrypts without touching the replay window (for identical resends).
    fn peek(&self, env: &[u8]) -> SignalMessage {
        self.e2e.peek(env, SECS, Path::Relay, Pinning::HelloOrOffer).unwrap()
    }
}

fn is_hello(m: &SignalMessage) -> bool {
    matches!(m, SignalMessage::Hello { .. })
}

fn cont() -> SessionConfig {
    SessionConfig { presence: Presence::Continuous, ..SessionConfig::default() }
}

fn setup(role: Role, config: SessionConfig) -> (Session, Remote) {
    let r = pk_room();
    let s = Session::new(r.room.clone(), role, &r.secret(), config, T0).unwrap();
    let remote = Remote::new(&r.room, r.secret, role.peer());
    (s, remote)
}

fn relay_sends(outs: &[Output]) -> Vec<Vec<u8>> {
    outs.iter()
        .filter_map(|o| match o {
            Output::RelaySend(e) => Some(e.clone()),
            _ => None,
        })
        .collect()
}

fn dc_sends(outs: &[Output]) -> Vec<Vec<u8>> {
    outs.iter()
        .filter_map(|o| match o {
            Output::SignalingSend(e) => Some(e.clone()),
            _ => None,
        })
        .collect()
}

/// Connects and subscribes; returns the greeting hello envelope.
fn subscribe(s: &mut Session, at: Millis) -> Vec<u8> {
    assert_eq!(s.handle(at, Input::Tick), [Output::Connect]);
    let outs = s.handle(at, Input::Subscribed { expires_at: to_secs(at) + 60 });
    let sends = relay_sends(&outs);
    assert_eq!(sends.len(), 1, "{outs:?}");
    sends[0].clone()
}

/// Brings an initiator to AwaitingAnswer; returns the offer envelope and the
/// responder hello that started it.
fn initiator_offering(s: &mut Session, remote: &mut Remote, at: Millis) -> (Vec<u8>, Vec<u8>) {
    let hello = subscribe(s, at);
    assert!(is_hello(&remote.open(&hello)));
    let rh = remote.hello();
    assert_eq!(s.handle(at + 100, Input::RelayEnvelope(rh.clone())), [Output::CreateOffer]);
    assert_eq!(s.peer_key(), Some(remote.key()));
    let outs = s.handle(at + 110, Input::LocalOffer("offer-sdp".into()));
    let sends = relay_sends(&outs);
    assert_eq!(sends.len(), 1);
    assert_eq!(remote.open(&sends[0]), SignalMessage::Offer("offer-sdp".into()));
    assert_eq!(s.state(), State::AwaitingAnswer);
    (sends[0].clone(), rh)
}

/// Brings a responder to Negotiated; returns (offer, answer) envelopes.
fn responder_answered(s: &mut Session, remote: &mut Remote, at: Millis) -> (Vec<u8>, Vec<u8>) {
    let hello = subscribe(s, at);
    assert!(is_hello(&remote.open(&hello)));
    let offer = remote.seal(SignalMessage::Offer("offer-sdp".into()));
    let outs = s.handle(at + 100, Input::RelayEnvelope(offer.clone()));
    assert_eq!(outs, [Output::SetRemote { sdp: "offer-sdp".into(), is_offer: true }, Output::CreateAnswer]);
    let outs = s.handle(at + 110, Input::LocalAnswer("answer-sdp".into()));
    let sends = relay_sends(&outs);
    assert_eq!(sends.len(), 1);
    assert_eq!(remote.open(&sends[0]), SignalMessage::Answer("answer-sdp".into()));
    (offer, sends[0].clone())
}

// ---------------------------------------------------------------------------
// Greeting (spec §13.1)

#[test]
fn hello_on_subscribed_and_one_identical_resend_after_2s() {
    let (mut s, mut remote) = setup(Role::Initiator, cont());
    assert_eq!(s.relay_state(), RelayState::Idle);
    let hello = subscribe(&mut s, T0);
    assert_eq!(s.relay_state(), RelayState::Up { expires_at: EXP });
    assert_eq!(remote.open(&hello), SignalMessage::Hello { sent_at: SECS });
    assert_eq!(s.poll_timeout(), Some(T0 + 2_000));
    assert!(s.handle(T0 + 1_999, Input::Tick).is_empty());
    assert_eq!(s.handle(T0 + 2_000, Input::Tick), [Output::RelaySend(hello.clone())]);
    // Once only.
    assert!(relay_sends(&s.handle(T0 + 10_000, Input::Tick)).is_empty());
    // A new Subscribed while not negotiating: a new hello, sent at that time.
    let outs = s.handle(T0 + 11_000, Input::Subscribed { expires_at: EXP + 30 });
    let again = relay_sends(&outs);
    assert_eq!(again.len(), 1);
    assert_ne!(again[0], hello);
    assert_eq!(remote.peek(&again[0]), SignalMessage::Hello { sent_at: SECS + 11 });
}

#[test]
fn hello_is_sealed_under_hello_keys_to_nobody() {
    let (mut s, _) = setup(Role::Responder, cont());
    let hello = subscribe(&mut s, T0);
    let env = siggy_proto::Envelope::decode(&hello, siggy_proto::MAX_CIPHERTEXT).unwrap();
    assert_eq!(env.receiver_ephemeral, None);
    assert_eq!(env.sender_ephemeral, s.own_key());
    assert_eq!(env.sender_role, Role::Responder);
    assert_eq!(env.ciphertext.len(), 256 + 16, "padded to the first bucket (spec §11.4)");
}

#[test]
fn nothing_is_sent_before_subscribed() {
    let (mut s, mut remote) = setup(Role::Initiator, cont());
    assert_eq!(s.handle(T0, Input::Tick), [Output::Connect]);
    assert_eq!(s.relay_state(), RelayState::Connecting);
    // A delivery can precede Subscribed: the initiator starts negotiating
    // but holds the offer until it is subscribed.
    let rh = remote.hello();
    assert_eq!(s.handle(T0 + 5, Input::RelayEnvelope(rh)), [Output::CreateOffer]);
    let outs = s.handle(T0 + 6, Input::LocalOffer("sdp".into()));
    assert!(relay_sends(&outs).is_empty());
    assert!(relay_sends(&s.handle(T0 + 3_000, Input::Tick)).is_empty());
    let outs = s.handle(T0 + 3_001, Input::Subscribed { expires_at: EXP });
    let sends = relay_sends(&outs);
    assert_eq!(sends.len(), 1);
    // The responder pins the initiator's key from the offer's header.
    assert_eq!(remote.open(&sends[0]), SignalMessage::Offer("sdp".into()));
    assert_eq!(remote.e2e.pinned(), Some(s.own_key()));
}

#[test]
fn responder_replies_to_any_hello_at_most_once_per_second() {
    let (mut s, mut remote) = setup(Role::Responder, cont());
    subscribe(&mut s, T0);
    let ih = remote.hello();
    let outs = s.handle(T0 + 100, Input::RelayEnvelope(ih.clone()));
    let sends = relay_sends(&outs);
    assert_eq!(sends.len(), 1);
    assert!(is_hello(&remote.peek(&sends[0])));
    assert!(s.in_contact());
    // Another hello under the same key: a reply, deferred to 1 s after the last.
    let ih2 = remote.hello();
    assert!(relay_sends(&s.handle(T0 + 300, Input::RelayEnvelope(ih2))).is_empty());
    assert_eq!(s.poll_timeout(), Some(T0 + 1_100));
    // The initiator restarts meanwhile: still one reply at T0 + 1.1 s.
    remote.restart();
    let ih3 = remote.hello();
    let outs = s.handle(T0 + 500, Input::RelayEnvelope(ih3.clone()));
    assert!(relay_sends(&outs).is_empty(), "{outs:?}");
    assert_eq!(s.peer_key(), Some(remote.key()));
    assert_eq!(s.poll_timeout(), Some(T0 + 1_100));
    let sends = relay_sends(&s.handle(T0 + 1_100, Input::Tick));
    assert_eq!(sends.len(), 1);
    assert!(is_hello(&remote.open(&sends[0])));
    // A duplicate (the initiator's 2 s resend, rejected by the replay window)
    // is recognised by its bytes and answered too, with a new envelope (spec §13.1).
    let sends = relay_sends(&s.handle(T0 + 2_500, Input::RelayEnvelope(ih3.clone())));
    assert_eq!(sends.len(), 1);
    assert!(is_hello(&remote.open(&sends[0])), "a new envelope, not a resend");
    // An old hello under the retired key is rejected and ignored.
    assert!(relay_sends(&s.handle(T0 + 4_000, Input::RelayEnvelope(ih))).is_empty());
}

#[test]
fn initiator_negotiates_again_on_a_new_hello_under_the_pinned_key() {
    // After its own timeout the initiator greets again; the responder's next
    // hello under its unchanged key starts negotiation (spec §13.1).
    let (mut s, mut remote) = setup(Role::Initiator, cont());
    let (_offer, rh) = initiator_offering(&mut s, &mut remote, T0);
    s.handle(T0 + 60_100, Input::Tick);
    assert_eq!(s.state(), State::Greeting);
    // A duplicate never starts negotiation.
    assert!(s.handle(T0 + 60_150, Input::RelayEnvelope(rh)).is_empty());
    let rh2 = remote.hello();
    assert_eq!(s.handle(T0 + 60_200, Input::RelayEnvelope(rh2.clone())), [Output::CreateOffer]);
    // Its duplicate while offering changes nothing.
    assert!(s.handle(T0 + 60_300, Input::RelayEnvelope(rh2)).is_empty());
}

// ---------------------------------------------------------------------------
// Negotiation and retransmission (spec §13.2, §13.3)

#[test]
fn offer_retransmits_identically_with_backoff_until_the_answer() {
    let (mut s, mut remote) = setup(Role::Initiator, cont());
    let (offer, _) = initiator_offering(&mut s, &mut remote, T0);
    let t = T0 + 110;
    let mut resent_at = Vec::new();
    let mut now = t;
    while now <= t + 40_000 {
        let outs = s.handle(now, Input::Tick);
        for e in relay_sends(&outs) {
            assert_eq!(e, offer, "a retransmission is the identical envelope");
            resent_at.push(now - t);
        }
        now += 100;
    }
    // 1, 2, 4, 8, 8, 8 … seconds (spec §13.3).
    assert_eq!(resent_at, [1_000, 3_000, 7_000, 15_000, 23_000, 31_000, 39_000]);
    let answer = remote.seal(SignalMessage::Answer("answer-sdp".into()));
    let outs = s.handle(now, Input::RelayEnvelope(answer));
    assert_eq!(outs, [Output::SetRemote { sdp: "answer-sdp".into(), is_offer: false }]);
    assert_eq!(s.state(), State::Negotiated);
    for k in 1..20 {
        assert!(relay_sends(&s.handle(now + k * 1_000, Input::Tick)).is_empty());
    }
}

#[test]
fn a_responder_hello_resends_the_offer_at_most_once_per_second() {
    let (mut s, mut remote) = setup(Role::Initiator, cont());
    let (offer, rh) = initiator_offering(&mut s, &mut remote, T0);
    // The responder's 2 s hello resend: identical bytes (a replay).
    assert_eq!(relay_sends(&s.handle(T0 + 200, Input::RelayEnvelope(rh.clone()))), [offer.clone()]);
    assert!(relay_sends(&s.handle(T0 + 700, Input::RelayEnvelope(rh.clone()))).is_empty());
    // The timed retransmission is independent.
    assert_eq!(relay_sends(&s.handle(T0 + 1_110, Input::Tick)), [offer.clone()]);
    // A new responder hello under the pinned key (for example after its rollover) also counts.
    let rh2 = remote.hello();
    assert_eq!(relay_sends(&s.handle(T0 + 1_250, Input::RelayEnvelope(rh2))), [offer.clone()]);
    // After the answer, hellos are ignored.
    let answer = remote.seal(SignalMessage::Answer("a".into()));
    s.handle(T0 + 1_300, Input::RelayEnvelope(answer));
    assert!(relay_sends(&s.handle(T0 + 5_000, Input::RelayEnvelope(rh))).is_empty());
    assert!(relay_sends(&s.handle(T0 + 5_000, Input::RelayEnvelope(remote.hello()))).is_empty());
}

#[test]
fn duplicate_offer_resends_the_answer_at_most_once_per_second() {
    let (mut s, mut remote) = setup(Role::Responder, cont());
    let (offer, answer) = responder_answered(&mut s, &mut remote, T0);
    assert_eq!(relay_sends(&s.handle(T0 + 1_110, Input::RelayEnvelope(offer.clone()))), [answer.clone()]);
    assert!(relay_sends(&s.handle(T0 + 1_500, Input::RelayEnvelope(offer.clone()))).is_empty());
    assert_eq!(relay_sends(&s.handle(T0 + 2_110, Input::RelayEnvelope(offer.clone()))), [answer]);
    // The responder never retransmits on its own.
    for k in 1..30 {
        assert!(relay_sends(&s.handle(T0 + 2_110 + k * 1_000, Input::Tick)).is_empty());
    }
}

#[test]
fn responder_answers_an_offer_when_the_initiators_hello_was_lost() {
    let (mut s, mut remote) = setup(Role::Responder, cont());
    let (_offer, _answer) = responder_answered(&mut s, &mut remote, T0);
    assert_eq!(s.state(), State::Negotiated);
    assert_eq!(s.peer_key(), Some(remote.key()), "the offer's header pinned the key");
    // While negotiating, an initiator hello gets no reply.
    let ih = remote.hello();
    assert!(relay_sends(&s.handle(T0 + 300, Input::RelayEnvelope(ih))).is_empty());
}

#[test]
fn candidates_are_coalesced_within_50ms_and_follow_the_description() {
    let (mut s, mut remote) = setup(Role::Initiator, cont());
    let h = subscribe(&mut s, T0);
    remote.open(&h);
    let rh = remote.hello();
    s.handle(T0 + 100, Input::RelayEnvelope(rh));
    let c = |n: u32| Candidate {
        candidate: format!("candidate:{n}"),
        sdp_mid: Some("0".into()),
        sdp_mline_index: Some(0),
        username_fragment: None,
    };
    // Gathered before the offer is sent: held.
    assert!(s.handle(T0 + 101, Input::LocalCandidate(c(1))).is_empty());
    assert!(relay_sends(&s.handle(T0 + 200, Input::Tick)).is_empty());
    let outs = s.handle(T0 + 300, Input::LocalOffer("o".into()));
    let sends = relay_sends(&outs);
    assert_eq!(sends.len(), 2, "offer, then the held candidates");
    assert!(matches!(remote.open(&sends[0]), SignalMessage::Offer(_)));
    assert_eq!(remote.open(&sends[1]), SignalMessage::Candidates(vec![c(1)]));
    // The offer's first retransmission, with the candidates sent since
    // (spec §13.3), identical bytes.
    assert_eq!(relay_sends(&s.handle(T0 + 1_300, Input::Tick)), sends);
    // Three candidates within 50 ms: one message at +50 ms.
    let t = T0 + 1_400;
    for (k, dt) in [0, 10, 30].iter().enumerate() {
        assert!(relay_sends(&s.handle(t + dt, Input::LocalCandidate(c(10 + k as u32)))).is_empty());
    }
    assert_eq!(s.poll_timeout(), Some(t + 50));
    assert!(relay_sends(&s.handle(t + 49, Input::Tick)).is_empty());
    let sends = relay_sends(&s.handle(t + 50, Input::Tick));
    assert_eq!(sends.len(), 1);
    assert_eq!(remote.open(&sends[0]), SignalMessage::Candidates(vec![c(10), c(11), c(12)]));
    // A later candidate starts a new window.
    s.handle(t + 200, Input::LocalCandidate(c(20)));
    let sends = relay_sends(&s.handle(t + 250, Input::Tick));
    assert_eq!(remote.open(&sends[0]), SignalMessage::Candidates(vec![c(20)]));
}

#[test]
fn remote_candidates_wait_for_the_remote_description() {
    let (mut s, mut remote) = setup(Role::Responder, cont());
    let h = subscribe(&mut s, T0);
    remote.open(&h);
    // The responder pinned the initiator from its hello.
    s.handle(T0 + 5, Input::RelayEnvelope(remote.hello()));
    let c = Candidate { candidate: "candidate:1".into(), sdp_mid: None, sdp_mline_index: Some(0), username_fragment: None };
    let early = remote.seal(SignalMessage::Candidates(vec![c.clone()]));
    let offer = remote.seal(SignalMessage::Offer("o".into()));
    // Reordered: candidates first.
    assert!(s.handle(T0 + 10, Input::RelayEnvelope(early)).is_empty());
    let outs = s.handle(T0 + 20, Input::RelayEnvelope(offer));
    assert_eq!(outs, [Output::SetRemote { sdp: "o".into(), is_offer: true }, Output::CreateAnswer, Output::AddCandidates(vec![c.clone()])]);
    let later = remote.seal(SignalMessage::Candidates(vec![c.clone()]));
    assert_eq!(s.handle(T0 + 30, Input::RelayEnvelope(later)), [Output::AddCandidates(vec![c])]);
}

/// Spec §10.5 "New keys", §13.3: without the initiator's hello, candidates
/// that overtake the offer come under a new key, which only an offer pins:
/// they are discarded, unmarked, and accepted when the initiator resends
/// them with its offer.
#[test]
fn candidates_before_an_offer_under_a_new_key_are_discarded_until_resent() {
    let (mut s, mut remote) = setup(Role::Responder, cont());
    let h = subscribe(&mut s, T0);
    remote.open(&h);
    let c = Candidate { candidate: "candidate:1".into(), sdp_mid: None, sdp_mline_index: Some(0), username_fragment: None };
    let offer = remote.seal(SignalMessage::Offer("o".into()));
    let early = remote.seal(SignalMessage::Candidates(vec![c.clone()]));
    assert!(s.handle(T0 + 10, Input::RelayEnvelope(early.clone())).is_empty());
    assert_eq!(s.peer_key(), None, "candidates pin nothing");
    assert!(!s.in_contact());
    let outs = s.handle(T0 + 20, Input::RelayEnvelope(offer));
    assert_eq!(outs, [Output::SetRemote { sdp: "o".into(), is_offer: true }, Output::CreateAnswer]);
    assert_eq!(s.peer_key(), Some(remote.key()));
    // The resend of the identical envelope is accepted now.
    assert_eq!(s.handle(T0 + 1_020, Input::RelayEnvelope(early)), [Output::AddCandidates(vec![c])]);
}

// ---------------------------------------------------------------------------
// Handover (spec §14)

fn negotiated_initiator(config: SessionConfig) -> (Session, Remote) {
    let (mut s, mut remote) = setup(Role::Initiator, config);
    initiator_offering(&mut s, &mut remote, T0);
    let answer = remote.seal(SignalMessage::Answer("a".into()));
    s.handle(T0 + 200, Input::RelayEnvelope(answer));
    (s, remote)
}

fn negotiated_responder(config: SessionConfig) -> (Session, Remote) {
    let (mut s, mut remote) = setup(Role::Responder, config);
    responder_answered(&mut s, &mut remote, T0);
    (s, remote)
}

#[test]
fn handover_on_the_data_channel_then_relay_close() {
    let (mut s, mut remote) = negotiated_initiator(SessionConfig { sas: false, ..cont() });
    // Queued application data goes on the data channel after handover.
    assert!(s.handle(T0 + 250, Input::App(b"early".to_vec())).is_empty());
    let outs = s.handle(T0 + 300, Input::SignalingOpen);
    let dc = dc_sends(&outs);
    assert_eq!(dc.len(), 2);
    assert_eq!(remote.open_dc(&dc[0]), SignalMessage::Handover);
    assert_eq!(remote.open_dc(&dc[1]), SignalMessage::Application(b"early".to_vec()));
    assert!(relay_sends(&outs).is_empty());
    assert!(s.handover_sent());
    // Nothing goes via the relay after our own handover (spec §14).
    let rh = remote.hello();
    assert!(relay_sends(&s.handle(T0 + 350, Input::RelayEnvelope(rh))).is_empty());
    let c = Candidate { candidate: "candidate:9".into(), sdp_mid: None, sdp_mline_index: None, username_fragment: None };
    s.handle(T0 + 360, Input::LocalCandidate(c.clone()));
    let outs = s.handle(T0 + 410, Input::Tick);
    assert!(relay_sends(&outs).is_empty());
    assert_eq!(remote.open_dc(&dc_sends(&outs)[0]), SignalMessage::Candidates(vec![c]));
    assert!(!s.is_done());
    // Relay events while waiting for the peer's handover are fine.
    assert!(relay_sends(&s.handle(T0 + 420, Input::Subscribed { expires_at: EXP + 60 })).is_empty());
    // The peer's handover arrives: close the relay, done.
    let ho = remote.seal(SignalMessage::Handover);
    let outs = s.handle(T0 + 500, Input::SignalingMessage(ho));
    assert_eq!(outs, [Output::CloseRelay, Output::Done]);
    assert!(s.is_done());
    assert_eq!(s.state(), State::Done);
    assert_eq!(s.relay_state(), RelayState::Idle);
    // Spec §10.1: the ephemeral secret is gone; the session keys stay.
    assert!(!s.endpoint().has_secret());
    // Done: no reconnection, no timers, application data on the data channel.
    assert!(s.handle(T0 + 200_000, Input::Tick).is_empty());
    let outs = s.handle(T0 + 200_001, Input::App(b"late".to_vec()));
    assert_eq!(remote.open_dc(&dc_sends(&outs)[0]), SignalMessage::Application(b"late".to_vec()));
    let app = remote.seal(SignalMessage::Application(b"hi".to_vec()));
    assert_eq!(s.handle(T0 + 200_002, Input::SignalingMessage(app)), [Output::App(b"hi".to_vec())]);
    // Relay deliveries after handover are ignored.
    assert!(s.handle(T0 + 200_003, Input::RelayEnvelope(remote.seal(SignalMessage::Application(vec![1])))).is_empty());
}

#[test]
fn peer_handover_first_then_ours() {
    let (mut s, mut remote) = negotiated_initiator(SessionConfig { sas: false, ..cont() });
    let ho = remote.seal(SignalMessage::Handover);
    assert!(s.handle(T0 + 300, Input::SignalingMessage(ho)).is_empty());
    let outs = s.handle(T0 + 310, Input::SignalingOpen);
    assert_eq!(dc_sends(&outs).len(), 1);
    assert_eq!(outs[1..], [Output::CloseRelay, Output::Done]);
}

#[test]
fn messages_on_the_wrong_path_are_discarded() {
    let (mut s, mut remote) = negotiated_initiator(cont());
    // hello on the data channel, handover via the relay (spec §11.3).
    assert!(s.handle(T0 + 300, Input::SignalingMessage(remote.hello())).is_empty());
    assert!(s.handle(T0 + 310, Input::RelayEnvelope(remote.seal(SignalMessage::Handover))).is_empty());
    s.handle(T0 + 320, Input::SignalingOpen);
    assert!(!s.is_done());
    // An offer from the responder via the relay is not allowed.
    assert!(s.handle(T0 + 330, Input::RelayEnvelope(remote.seal(SignalMessage::Offer("x".into())))).is_empty());
    // A sas step via the relay is discarded without failing the SAS.
    assert!(s.handle(T0 + 335, Input::RelayEnvelope(remote.seal(SignalMessage::Sas { step: 1, value: [1; 32] }))).is_empty());
    assert_eq!(s.sas_failure(), None);
    // Garbage and wrong-role envelopes are discarded.
    assert!(s.handle(T0 + 340, Input::RelayEnvelope(vec![0x86, 1, 2])).is_empty());
    let own = Endpoint::new(&remote.room, &SignalingSecret::from_bytes(remote.secret), Role::Initiator).seal_hello(SECS).unwrap();
    assert!(s.handle(T0 + 350, Input::RelayEnvelope(own)).is_empty());
}

#[test]
fn the_data_channel_accepts_only_the_pinned_key() {
    let (mut s, mut remote) = negotiated_initiator(SessionConfig { sas: false, ..cont() });
    s.handle(T0 + 300, Input::SignalingOpen);
    s.handle(T0 + 310, Input::SignalingMessage(remote.seal(SignalMessage::Handover)));
    assert!(s.is_done());
    // Another responder key in the header: not the pinned key.
    let other = Remote::new(&remote.room, remote.secret, Role::Responder);
    let before = s.peer_key();
    let forged = {
        let mut e = siggy_proto::Envelope::decode(&remote.seal(SignalMessage::Application(vec![7])), siggy_proto::MAX_CIPHERTEXT).unwrap();
        e.sender_ephemeral = other.key();
        e.encode()
    };
    assert!(s.handle(T0 + 400, Input::SignalingMessage(forged)).is_empty());
    assert_eq!(s.peer_key(), before, "the data channel never changes the pin");
    // The pinned peer still gets through.
    let app = remote.seal(SignalMessage::Application(vec![8]));
    assert_eq!(s.handle(T0 + 410, Input::SignalingMessage(app)), [Output::App(vec![8])]);
}

#[test]
fn renegotiation_after_handover_uses_the_data_channel() {
    let (mut s, mut remote) = negotiated_initiator(SessionConfig { sas: false, ..cont() });
    let outs = s.handle(T0 + 300, Input::SignalingOpen);
    assert_eq!(remote.open_dc(&dc_sends(&outs)[0]), SignalMessage::Handover);
    let ho = remote.seal(SignalMessage::Handover);
    assert!(s.handle(T0 + 350, Input::SignalingMessage(ho)).contains(&Output::Done));
    // Our renegotiation offer.
    let outs = s.handle(T0 + 400, Input::LocalOffer("re-offer".into()));
    assert!(relay_sends(&outs).is_empty());
    let dc = dc_sends(&outs);
    assert_eq!(remote.open_dc(&dc[0]), SignalMessage::Offer("re-offer".into()));
    // Glare: the impolite initiator ignores the responder's offer.
    let glare = remote.seal(SignalMessage::Offer("their-offer".into()));
    assert!(s.handle(T0 + 410, Input::SignalingMessage(glare)).is_empty());
    let ans = remote.seal(SignalMessage::Answer("re-answer".into()));
    assert_eq!(s.handle(T0 + 420, Input::SignalingMessage(ans)), [Output::SetRemote { sdp: "re-answer".into(), is_offer: false }]);
    // Their offer when we are not offering: answer it.
    let offer = remote.seal(SignalMessage::Offer("o2".into()));
    assert_eq!(
        s.handle(T0 + 500, Input::SignalingMessage(offer)),
        [Output::SetRemote { sdp: "o2".into(), is_offer: true }, Output::CreateAnswer]
    );
    let outs = s.handle(T0 + 510, Input::LocalAnswer("a2".into()));
    assert_eq!(remote.open_dc(&dc_sends(&outs)[0]), SignalMessage::Answer("a2".into()));
    // An unsolicited answer is ignored.
    assert!(s.handle(T0 + 520, Input::SignalingMessage(remote.seal(SignalMessage::Answer("x".into())))).is_empty());
}

#[test]
fn polite_responder_accepts_an_offer_during_glare() {
    let (mut s, mut remote) = negotiated_responder(cont());
    s.handle(T0 + 300, Input::SignalingOpen);
    s.handle(T0 + 310, Input::SignalingMessage(remote.seal(SignalMessage::Handover)));
    assert!(s.is_done());
    s.handle(T0 + 400, Input::LocalOffer("mine".into()));
    let theirs = remote.seal(SignalMessage::Offer("theirs".into()));
    assert_eq!(
        s.handle(T0 + 410, Input::SignalingMessage(theirs)),
        [Output::SetRemote { sdp: "theirs".into(), is_offer: true }, Output::CreateAnswer]
    );
}

// ---------------------------------------------------------------------------
// The short authentication string (spec §10.6)

/// The initiator session after both handovers, with the step 0 it sent.
fn sas_initiator(config: SessionConfig) -> (Session, Remote, Option<Vec<u8>>) {
    let (mut s, mut remote) = negotiated_initiator(config);
    s.handle(T0 + 300, Input::SignalingOpen);
    let outs = s.handle(T0 + 310, Input::SignalingMessage(remote.seal(SignalMessage::Handover)));
    assert_eq!(outs[..2], [Output::CloseRelay, Output::Done]);
    let step0 = dc_sends(&outs).pop();
    (s, remote, step0)
}

fn sas_value(m: &SignalMessage) -> (u8, [u8; 32]) {
    match m {
        SignalMessage::Sas { step, value } => (*step, *value),
        other => panic!("not sas: {other:?}"),
    }
}

fn remote_sas(remote: &mut Remote) -> Sas {
    let keys: SasKeys = remote.e2e.take_sas_keys().unwrap();
    Sas::new(remote.role, keys)
}

#[test]
fn sas_completes_after_handover_initiator() {
    let (mut s, mut remote, step0) = sas_initiator(cont());
    let step0 = step0.expect("the initiator starts the SAS by default");
    let (n, c) = sas_value(&remote.open_dc(&step0));
    assert_eq!(n, 0);
    let mut rs = remote_sas(&mut remote);
    let SasOutcome::Send(step1) = rs.receive(0, &c) else { panic!("step 1") };
    let outs = s.handle(T0 + 400, Input::SignalingMessage(remote.seal(step1.clone())));
    let code = match outs.last() {
        Some(Output::SasCode(c)) => *c,
        other => panic!("{other:?}"),
    };
    let step2 = remote.open_dc(&dc_sends(&outs)[0]);
    let (n, r_i) = sas_value(&step2);
    assert_eq!(n, 2);
    assert_eq!(rs.receive(2, &r_i), SasOutcome::Complete(code));
    assert_eq!(s.sas_code(), Some(code));
    // A repeated step with the same value is ignored; the code stays.
    assert!(s.handle(T0 + 500, Input::SignalingMessage(remote.seal(step1))).is_empty());
    assert_eq!(s.sas_code(), Some(code));
    assert_eq!(s.poll_timeout(), None, "no SAS timer after completion");
}

#[test]
fn sas_completes_after_handover_responder() {
    let (mut s, mut remote) = negotiated_responder(cont());
    s.handle(T0 + 300, Input::SignalingOpen);
    let outs = s.handle(T0 + 310, Input::SignalingMessage(remote.seal(SignalMessage::Handover)));
    assert_eq!(outs, [Output::CloseRelay, Output::Done], "the responder waits for step 0");
    let mut rs = remote_sas(&mut remote);
    let step0 = rs.start().unwrap();
    let outs = s.handle(T0 + 400, Input::SignalingMessage(remote.seal(step0)));
    let step1 = remote.open_dc(&dc_sends(&outs)[0]);
    let SasOutcome::SendAndComplete(step2, code) = rs.receive(1, &sas_value(&step1).1) else { panic!("step 2") };
    let outs = s.handle(T0 + 500, Input::SignalingMessage(remote.seal(step2)));
    assert_eq!(outs, [Output::SasCode(code)]);
    assert_eq!(s.sas_code(), Some(code));
}

#[test]
fn sas_disabled_initiator_does_not_start_but_a_responder_always_answers() {
    let (mut s, mut remote, step0) = sas_initiator(SessionConfig { sas: false, ..cont() });
    assert!(step0.is_none());
    // Without its own step 0, any step is out of order.
    let outs = s.handle(T0 + 400, Input::SignalingMessage(remote.seal(SignalMessage::Sas { step: 1, value: [1; 32] })));
    assert_eq!(outs, [Output::SasFailed(SasFailure::OutOfOrder)]);
    let (mut s, mut remote) = negotiated_responder(SessionConfig { sas: false, ..cont() });
    s.handle(T0 + 300, Input::SignalingOpen);
    s.handle(T0 + 310, Input::SignalingMessage(remote.seal(SignalMessage::Handover)));
    let mut rs = remote_sas(&mut remote);
    let outs = s.handle(T0 + 400, Input::SignalingMessage(remote.seal(rs.start().unwrap())));
    assert_eq!(dc_sends(&outs).len(), 1, "step 1");
}

#[test]
fn sas_fails_on_a_wrong_reveal() {
    let (mut s, mut remote) = negotiated_responder(cont());
    s.handle(T0 + 300, Input::SignalingOpen);
    s.handle(T0 + 310, Input::SignalingMessage(remote.seal(SignalMessage::Handover)));
    let mut rs = remote_sas(&mut remote);
    s.handle(T0 + 400, Input::SignalingMessage(remote.seal(rs.start().unwrap())));
    let outs = s.handle(T0 + 500, Input::SignalingMessage(remote.seal(SignalMessage::Sas { step: 2, value: [9; 32] })));
    assert_eq!(outs, [Output::SasFailed(SasFailure::CommitmentMismatch)]);
    assert_eq!(s.sas_code(), None);
    // Nothing more is shown.
    assert!(s.handle(T0 + 600, Input::SignalingMessage(remote.seal(SignalMessage::Sas { step: 2, value: [9; 32] }))).is_empty());
}

#[test]
fn sas_fails_on_a_conflicting_repeat_out_of_order_or_wrong_role() {
    // A repeated step 0 with another value.
    let (mut s, mut remote) = negotiated_responder(cont());
    s.handle(T0 + 300, Input::SignalingOpen);
    s.handle(T0 + 310, Input::SignalingMessage(remote.seal(SignalMessage::Handover)));
    let mut rs = remote_sas(&mut remote);
    let step0 = rs.start().unwrap();
    s.handle(T0 + 400, Input::SignalingMessage(remote.seal(step0.clone())));
    assert!(s.handle(T0 + 401, Input::SignalingMessage(remote.seal(step0))).is_empty(), "same value: ignored");
    let outs = s.handle(T0 + 402, Input::SignalingMessage(remote.seal(SignalMessage::Sas { step: 0, value: [1; 32] })));
    assert_eq!(outs, [Output::SasFailed(SasFailure::Conflict)]);
    // Step 2 before step 0.
    let (mut s, mut remote) = negotiated_responder(cont());
    s.handle(T0 + 300, Input::SignalingOpen);
    s.handle(T0 + 310, Input::SignalingMessage(remote.seal(SignalMessage::Handover)));
    let outs = s.handle(T0 + 400, Input::SignalingMessage(remote.seal(SignalMessage::Sas { step: 2, value: [1; 32] })));
    assert_eq!(outs, [Output::SasFailed(SasFailure::OutOfOrder)]);
    // Step 1 at the responder: the wrong role.
    let (mut s, mut remote) = negotiated_responder(cont());
    s.handle(T0 + 300, Input::SignalingOpen);
    s.handle(T0 + 310, Input::SignalingMessage(remote.seal(SignalMessage::Handover)));
    let outs = s.handle(T0 + 400, Input::SignalingMessage(remote.seal(SignalMessage::Sas { step: 1, value: [1; 32] })));
    assert_eq!(outs, [Output::SasFailed(SasFailure::WrongRole)]);
    // Step 0 at the initiator: the wrong role.
    let (mut s, mut remote, _) = sas_initiator(cont());
    let outs = s.handle(T0 + 400, Input::SignalingMessage(remote.seal(SignalMessage::Sas { step: 0, value: [1; 32] })));
    assert_eq!(outs, [Output::SasFailed(SasFailure::WrongRole)]);
}

#[test]
fn sas_step_before_handover_is_out_of_order() {
    // The responder accepts step 0 only once it has both sent and received
    // handover (spec §10.6).
    let (mut s, mut remote) = negotiated_responder(cont());
    s.handle(T0 + 300, Input::SignalingOpen);
    let outs = s.handle(T0 + 305, Input::SignalingMessage(remote.seal(SignalMessage::Sas { step: 0, value: [3; 32] })));
    assert_eq!(outs, [Output::SasFailed(SasFailure::OutOfOrder)]);
    // Handover completes, but the SAS stays failed: no code for this session.
    let outs = s.handle(T0 + 310, Input::SignalingMessage(remote.seal(SignalMessage::Handover)));
    assert_eq!(outs, [Output::CloseRelay, Output::Done]);
    assert_eq!(s.sas_failure(), Some(SasFailure::OutOfOrder));
    assert!(s.handle(T0 + 400, Input::SignalingMessage(remote.seal(SignalMessage::Sas { step: 0, value: [3; 32] }))).is_empty());
}

/// Spec §10.6: with the exchange enabled, a responder whose step 0 has not
/// come within `sas_timeout` after both handovers reports `not_started`, so
/// the application can say that no code will appear.
#[test]
fn a_responder_reports_not_started_when_step_0_never_comes() {
    let (mut s, mut remote) = negotiated_responder(cont());
    s.handle(T0 + 300, Input::SignalingOpen);
    assert_eq!(s.handle(T0 + 310, Input::SignalingMessage(remote.seal(SignalMessage::Handover))), [Output::CloseRelay, Output::Done]);
    assert_eq!(s.poll_timeout(), Some(T0 + 310 + 30_000));
    assert!(s.handle(T0 + 310 + 29_999, Input::Tick).is_empty());
    assert_eq!(s.handle(T0 + 310 + 30_000, Input::Tick), [Output::SasFailed(SasFailure::NotStarted)]);
    assert_eq!(s.sas_failure(), Some(SasFailure::NotStarted));
    assert_eq!(s.poll_timeout(), None);
    // A step 0 after that shows no code.
    let mut rs = remote_sas(&mut remote);
    assert!(s.handle(T0 + 40_000, Input::SignalingMessage(remote.seal(rs.start().unwrap()))).is_empty());
    assert_eq!(s.sas_code(), None);
    // Once step 0 came, a stalled exchange is a timeout, as at the initiator.
    let (mut s, mut remote) = negotiated_responder(cont());
    s.handle(T0 + 300, Input::SignalingOpen);
    s.handle(T0 + 310, Input::SignalingMessage(remote.seal(SignalMessage::Handover)));
    let mut rs = remote_sas(&mut remote);
    s.handle(T0 + 20_000, Input::SignalingMessage(remote.seal(rs.start().unwrap())));
    assert_eq!(s.poll_timeout(), Some(T0 + 50_000), "restarted when the exchange started");
    assert_eq!(s.handle(T0 + 50_000, Input::Tick), [Output::SasFailed(SasFailure::Timeout)]);
    // A responder with the exchange disabled expects nothing.
    let (mut s, mut remote) = negotiated_responder(SessionConfig { sas: false, ..cont() });
    s.handle(T0 + 300, Input::SignalingOpen);
    s.handle(T0 + 310, Input::SignalingMessage(remote.seal(SignalMessage::Handover)));
    assert_eq!(s.poll_timeout(), None);
    assert_eq!(s.sas_failure(), None);
}

/// Spec §10.6: the SAS belongs to one session. A `sas` step received on the
/// data channel before handover, in an attempt that is then abandoned, must
/// not disable the exchange of a later attempt of the same `Session`.
#[test]
fn an_early_sas_step_does_not_disable_the_next_attempts_sas() {
    let (mut s, mut peer) = setup(Role::Responder, cont());
    // Attempt 1: a holder of the initiator role opens the data channel and
    // sends a step before its handover.
    let hello = subscribe(&mut s, T0);
    peer.open(&hello);
    s.handle(T0 + 100, Input::RelayEnvelope(peer.seal(SignalMessage::Offer("o1".into()))));
    s.handle(T0 + 110, Input::LocalAnswer("a1".into()));
    s.handle(T0 + 120, Input::SignalingOpen);
    let outs = s.handle(T0 + 130, Input::SignalingMessage(peer.seal(SignalMessage::Sas { step: 0, value: [7; 32] })));
    assert_eq!(outs, [Output::SasFailed(SasFailure::OutOfOrder)]);
    // The initiator restarts: the attempt is abandoned (spec §13.2).
    peer.restart();
    let outs = s.handle(T0 + 1_500, Input::RelayEnvelope(peer.e2e.seal_hello(SECS + 1).unwrap()));
    assert!(outs.contains(&Output::ResetPeer), "{outs:?}");
    assert_eq!(s.sas_failure(), None, "attempt 1's failure is gone");
    peer.open(&relay_sends(&outs)[0]);
    // Attempt 2: offer, answer, handover.
    s.handle(T0 + 2_000, Input::RelayEnvelope(peer.seal(SignalMessage::Offer("o2".into()))));
    let outs = s.handle(T0 + 2_010, Input::LocalAnswer("a2".into()));
    assert_eq!(peer.open(&relay_sends(&outs)[0]), SignalMessage::Answer("a2".into()));
    let outs = s.handle(T0 + 2_100, Input::SignalingOpen);
    assert_eq!(peer.open_dc(&dc_sends(&outs)[0]), SignalMessage::Handover);
    assert_eq!(s.handle(T0 + 2_110, Input::SignalingMessage(peer.seal(SignalMessage::Handover))), [Output::CloseRelay, Output::Done]);
    // The initiator's step 0 of this session is answered, and both get the code.
    let mut hs = remote_sas(&mut peer);
    let outs = s.handle(T0 + 2_200, Input::SignalingMessage(peer.seal(hs.start().unwrap())));
    let step1 = peer.open_dc(&dc_sends(&outs)[0]);
    let SasOutcome::SendAndComplete(step2, code) = hs.receive(1, &sas_value(&step1).1) else { panic!("step 2") };
    assert_eq!(s.handle(T0 + 2_300, Input::SignalingMessage(peer.seal(step2))), [Output::SasCode(code)]);
    assert_eq!(s.sas_failure(), None);
}

#[test]
fn sas_times_out() {
    let (mut s, _remote, step0) = sas_initiator(cont());
    assert!(step0.is_some());
    assert_eq!(s.poll_timeout(), Some(T0 + 310 + 30_000));
    assert!(s.handle(T0 + 310 + 29_999, Input::Tick).is_empty());
    assert_eq!(s.handle(T0 + 310 + 30_000, Input::Tick), [Output::SasFailed(SasFailure::Timeout)]);
    assert_eq!(s.poll_timeout(), None);
}

// ---------------------------------------------------------------------------
// Abandonment and restarts (spec §10.1, §13.2)

#[test]
fn rendezvous_timeout_starts_a_new_key_pair_and_greets_again() {
    let (mut s, mut remote) = setup(Role::Initiator, cont());
    let (_, rh) = initiator_offering(&mut s, &mut remote, T0);
    let key = s.own_key();
    let contact = T0 + 100;
    assert!(s.in_contact());
    let outs = s.handle(contact + 59_999, Input::Tick);
    assert!(!outs.contains(&Output::ResetPeer));
    let outs = s.handle(contact + 60_000, Input::Tick);
    assert_eq!(outs[0], Output::ResetPeer);
    assert_ne!(s.own_key(), key);
    assert_eq!(s.state(), State::Greeting);
    assert!(!s.in_contact());
    let sends = relay_sends(&outs);
    assert_eq!(sends.len(), 1);
    // The new hello comes under a new key: the remote sees a restart.
    let opened = remote.e2e.open(&sends[0], SECS + 60, Path::Relay, Pinning::HelloOrOffer).unwrap();
    assert!(matches!(opened.message, Some(SignalMessage::Hello { .. })));
    assert!(matches!(opened.pin, PinChange::Replaced { .. }));
    assert_eq!(opened.sender_ephemeral, s.own_key());
    // The receiving state carried over: the responder's old hello is a
    // duplicate, its new one starts the next attempt.
    assert!(s.handle(contact + 60_050, Input::RelayEnvelope(rh)).is_empty());
    let rh2 = remote.hello();
    assert_eq!(s.handle(contact + 60_100, Input::RelayEnvelope(rh2)), [Output::CreateOffer]);
}

/// Spec §13.2 "Waiting": without contact, a new session with a new key pair
/// once the key pair is 600 s old, and a hello under it at once when
/// subscribed. The receiving state carries over.
#[test]
fn a_waiting_peer_starts_a_new_session_every_600_s() {
    let (mut s, mut remote) = setup(Role::Responder, cont());
    subscribe(&mut s, T0);
    let k0 = s.own_key();
    assert_eq!(s.poll_timeout().map(|t| t <= T0 + WAITING_KEY_LIFETIME), Some(true));
    s.handle(T0 + 599_999, Input::Tick);
    assert_eq!(s.own_key(), k0);
    let outs = s.handle(T0 + 600_000, Input::Tick);
    let k1 = s.own_key();
    assert_ne!(k1, k0);
    let hellos = relay_sends(&outs);
    assert_eq!(hellos.len(), 1, "{outs:?}");
    let opened = remote.e2e.open(&hellos[0], SECS + 600, Path::Relay, Pinning::HelloOrOffer).unwrap();
    assert_eq!(opened.sender_ephemeral, k1);
    assert!(matches!(opened.message, Some(SignalMessage::Hello { .. })));
    // The next one 600 s later.
    s.handle(T0 + 1_199_999, Input::Tick);
    assert_eq!(s.own_key(), k1);
    s.handle(T0 + 1_200_000, Input::Tick);
    assert_ne!(s.own_key(), k1);
    // Contact defers it: the attempt's own timeout gives the next key pair.
    let (mut s, mut remote) = setup(Role::Responder, cont());
    let h = subscribe(&mut s, T0);
    remote.open(&h);
    s.handle(T0 + 590_000, Input::RelayEnvelope(remote.hello()));
    let k = s.own_key();
    s.handle(T0 + 600_000, Input::Tick);
    assert_eq!(s.own_key(), k, "in contact");
    s.handle(T0 + 650_000, Input::Tick);
    assert_ne!(s.own_key(), k, "rendezvous_timeout");
    // Unsubscribed, the key pair still changes; the next greeting uses the new one.
    let (mut s, _) = setup(Role::Initiator, cont());
    let k = s.own_key();
    s.handle(T0 + 600_000, Input::Tick);
    assert_ne!(s.own_key(), k);
}

/// Spec §13.2 "Waiting", §18: a waiting receiver keeps no key pair for more
/// than 600 s, so envelopes recorded while it waited (sealed to its key by
/// an initiator session whose sends the relay dropped) are useless a day
/// later: a recorded `close` cannot end its session, and a recorded offer
/// cannot retire the live initiator's key.
#[test]
fn a_day_old_recording_is_sealed_to_an_expired_key() {
    let (mut s, mut remote) = setup(Role::Responder, cont());
    let hello = subscribe(&mut s, T0);
    let own = s.own_key();
    let mut old = Remote::new(&remote.room, remote.secret, Role::Initiator);
    old.open(&hello);
    let recorded_offer = old.seal(SignalMessage::Offer("stale".into()));
    let recorded_close = old.seal(SignalMessage::Close { code: 0, reason: "bye".into() });
    // One day later: the first thing the session does is replace the key
    // pair, before it opens anything.
    let later = T0 + 86_400_000;
    s.handle(later, Input::RelayEnvelope(recorded_close.clone()));
    assert!(!s.is_terminal());
    assert_ne!(s.own_key(), own);
    let outs = s.handle(later + 10, Input::Subscribed { expires_at: to_secs(later) + 60 });
    let hello = relay_sends(&outs).pop().unwrap();
    // A live initiator meets the responder and negotiates.
    remote.e2e.open(&hello, to_secs(later), Path::Relay, Pinning::HelloOrOffer).unwrap();
    let outs = s.handle(later + 100, Input::RelayEnvelope(remote.e2e.seal_hello(to_secs(later)).unwrap()));
    assert_eq!(relay_sends(&outs).len(), 1, "the reply hello");
    s.handle(later + 200, Input::RelayEnvelope(remote.seal(SignalMessage::Offer("live".into()))));
    s.handle(later + 210, Input::LocalAnswer("answer".into()));
    assert_eq!(s.state(), State::Negotiated);
    // The relay injects the recordings: discarded.
    for env in [recorded_close, recorded_offer] {
        assert!(s.handle(later + 300, Input::RelayEnvelope(env)).is_empty());
    }
    assert!(!s.is_terminal());
    assert_eq!(s.peer_key(), Some(remote.key()));
    assert!(!s.endpoint().is_retired(&remote.key()));
}

/// Spec §13.2, §18: every time-based transition already due comes before an
/// input. A responder in contact but still greeting, suspended past its
/// `rendezvous_timeout`, gives up the attempt and its key pair before it
/// opens anything on wake, so a day-old recorded offer sealed to that key is
/// discarded instead of answered.
#[test]
fn a_suspended_responder_in_contact_does_not_answer_a_day_old_offer() {
    let (mut s, mut remote) = setup(Role::Responder, cont());
    let hello = subscribe(&mut s, T0);
    remote.open(&hello);
    // Contact: the initiator's hello, answered with a reply hello.
    let outs = s.handle(T0 + 100, Input::RelayEnvelope(remote.hello()));
    assert_eq!(relay_sends(&outs).len(), 1);
    assert!(s.in_contact());
    assert_eq!(s.state(), State::Greeting);
    let own = s.own_key();
    // The initiator's offer, sealed to this key, is recorded, not delivered.
    let recorded = remote.seal(SignalMessage::Offer("stale".into()));
    // The device sleeps for a day; on wake the relay delivers the recording first.
    let later = T0 + 86_400_000;
    let outs = s.handle(later, Input::RelayEnvelope(recorded));
    assert!(!outs.iter().any(|o| matches!(o, Output::SetRemote { .. } | Output::CreateAnswer)), "{outs:?}");
    assert!(outs.contains(&Output::ResetPeer), "{outs:?}");
    assert_ne!(s.own_key(), own, "a new key pair before anything was opened");
    assert_eq!(s.state(), State::Greeting);
    assert!(!s.in_contact());
}

/// Spec §9, §10.1: `sent_at` and hello freshness use the OS clock given with
/// each input. After the clock steps back 1 000 s (a clock that ran ahead,
/// corrected), the session's hellos carry the corrected time, so a peer
/// whose clock is right accepts them; it accepts that peer's hellos; and its
/// timers keep running.
#[test]
fn a_clock_step_back_still_gives_hellos_a_peer_accepts() {
    let (mut s, mut remote) = setup(Role::Responder, cont());
    subscribe(&mut s, T0);
    let back = T0 - 1_000_000;
    let now = SECS - 1_000;
    // The next Subscribed (a reconnect, a rollover) greets at the corrected time.
    let outs = s.handle(back, Input::Subscribed { expires_at: now + 60 });
    let hello = relay_sends(&outs).pop().unwrap();
    let opened = remote.e2e.open(&hello, now, Path::Relay, Pinning::HelloOrOffer).unwrap();
    assert_eq!(opened.message, Some(SignalMessage::Hello { sent_at: now }));
    // Its 2 s resend comes 2 s later on the corrected clock.
    assert_eq!(relay_sends(&s.handle(back + 2_000, Input::Tick)), [hello]);
    // The peer's hello, sealed at the corrected time, is fresh here; so is the reply.
    let outs = s.handle(back + 2_100, Input::RelayEnvelope(remote.e2e.seal_hello(now + 2).unwrap()));
    let reply = relay_sends(&outs);
    assert_eq!(reply.len(), 1, "{outs:?}");
    assert!(s.in_contact());
    let opened = remote.e2e.open(&reply[0], now + 2, Path::Relay, Pinning::HelloOrOffer).unwrap();
    assert_eq!(opened.message, Some(SignalMessage::Hello { sent_at: now + 2 }));
}

/// Spec §10.1: the reference time lasts only as long as the own session. A
/// peer that backs off after role contention has no contact but keeps its
/// key pair and reference, until the key pair is 600 s old.
#[test]
fn a_waiting_key_pair_takes_the_reference_time_with_it() {
    let (mut s, r) = setup(Role::Initiator, cont());
    subscribe(&mut s, T0);
    // A pin, then three fresh replacements.
    for i in 0..4u64 {
        let h = Remote::new(&r.room, r.secret, Role::Responder).e2e.seal_hello(SECS + 30).unwrap();
        s.handle(T0 + 100 + i * 100, Input::RelayEnvelope(h));
    }
    assert!(s.backing_off());
    assert_eq!(s.endpoint().reference_time(), Some(SECS + 30));
    // A responder that restarts with its clock 40 s back is discarded for now...
    let mut stepped = Remote::new(&r.room, r.secret, Role::Responder);
    let h = stepped.e2e.seal_hello(SECS - 10).unwrap();
    s.handle(T0 + 70_000, Input::RelayEnvelope(h));
    assert_ne!(s.peer_key(), Some(stepped.key()));
    // ...until the waiting key pair is replaced, at most 600 s after its start.
    s.handle(T0 + 600_000, Input::Tick);
    assert_eq!(s.endpoint().reference_time(), None);
    let outs = s.handle(T0 + 600_010, Input::RelayEnvelope(stepped.e2e.seal_hello(SECS + 590).unwrap()));
    assert_eq!(s.peer_key(), Some(stepped.key()), "{outs:?}");
}

#[test]
fn a_restarted_peer_returns_the_attempt_to_greeting() {
    let (mut s, mut remote) = setup(Role::Initiator, cont());
    let (old_offer, _) = initiator_offering(&mut s, &mut remote, T0);
    let key = s.own_key();
    let old_answer = remote.seal(SignalMessage::Answer("stale".into()));
    remote.restart();
    let rh = remote.hello();
    let outs = s.handle(T0 + 500, Input::RelayEnvelope(rh));
    assert_eq!(outs, [Output::ResetPeer, Output::CreateOffer]);
    assert_eq!(s.own_key(), key, "our key pair is kept");
    let outs = s.handle(T0 + 510, Input::LocalOffer("second".into()));
    assert_eq!(remote.open(&relay_sends(&outs)[0]), SignalMessage::Offer("second".into()));
    // An envelope still in flight from the old session is rejected as retired.
    assert!(s.handle(T0 + 520, Input::RelayEnvelope(old_answer)).is_empty());
    assert_eq!(s.state(), State::AwaitingAnswer);
    // The old offer, sealed to the responder's old key, means nothing to it.
    assert!(remote.e2e.open(&old_offer, SECS, Path::Relay, Pinning::HelloOrOffer).is_err());
}

#[test]
fn a_restarted_initiator_is_answered_again() {
    let (mut s, mut remote) = setup(Role::Responder, cont());
    let hello = subscribe(&mut s, T0);
    remote.open(&hello);
    let offer = remote.seal(SignalMessage::Offer("first".into()));
    s.handle(T0 + 100, Input::RelayEnvelope(offer));
    s.handle(T0 + 110, Input::LocalAnswer("a".into()));
    remote.restart();
    // The restarted initiator's hello was lost; it pinned the responder's
    // key from a (recorded) responder hello.
    remote.open(&hello);
    let offer = remote.seal(SignalMessage::Offer("again".into()));
    // Spec §10.5: a negotiating responder takes no key from an offer; it
    // discards it before the key agreement.
    assert!(s.handle(T0 + 1_000, Input::RelayEnvelope(offer.clone())).is_empty());
    assert_eq!(s.state(), State::Negotiated);
    // Its attempt ends at rendezvous_timeout, with a new session and hello.
    let outs = s.handle(T0 + 100 + 60_000, Input::Tick);
    assert!(outs.contains(&Output::ResetPeer));
    let new_hello = relay_sends(&outs);
    assert_eq!(new_hello.len(), 1);
    // Greeting again, the responder answers the next offer under the new key.
    remote.open(&new_hello[0]);
    let offer = remote.seal(SignalMessage::Offer("again".into()));
    let outs = s.handle(T0 + 61_000, Input::RelayEnvelope(offer));
    assert_eq!(outs, [Output::SetRemote { sdp: "again".into(), is_offer: true }, Output::CreateAnswer]);
    assert_eq!(s.peer_key(), Some(remote.key()));
}

/// Spec §10.5 "New keys", §18: a recorded session envelope from a peer
/// session the responder never accepted anything from cannot pin its key:
/// a recorded `close` does not end the session, and a recorded answer or
/// candidate batch does not retire the live key.
#[test]
fn a_recorded_close_from_an_unseen_peer_session_is_discarded() {
    let (mut s, mut remote) = setup(Role::Responder, cont());
    let hello = subscribe(&mut s, T0);
    // An initiator session got the hello; the relay recorded what it sent.
    let mut old = Remote::new(&remote.room, remote.secret, Role::Initiator);
    old.open(&hello);
    let recorded_close = old.seal(SignalMessage::Close { code: 0, reason: "bye".into() });
    let recorded_candidates = old.seal(SignalMessage::Candidates(vec![Candidate::default()]));
    // The live initiator negotiates.
    remote.open(&hello);
    s.handle(T0 + 100, Input::RelayEnvelope(remote.hello()));
    s.handle(T0 + 200, Input::RelayEnvelope(remote.seal(SignalMessage::Offer("live".into()))));
    s.handle(T0 + 210, Input::LocalAnswer("answer".into()));
    assert_eq!(s.state(), State::Negotiated);
    for env in [recorded_close, recorded_candidates] {
        assert!(s.handle(T0 + 300, Input::RelayEnvelope(env)).is_empty());
    }
    assert!(!s.is_terminal());
    assert_eq!(s.state(), State::Negotiated);
    assert_eq!(s.peer_key(), Some(remote.key()));
}

#[test]
fn a_replayed_hello_cannot_displace_the_live_key() {
    let (mut s, mut remote) = setup(Role::Responder, cont());
    subscribe(&mut s, T0);
    // A recording of an earlier initiator session, sealed before the live one.
    let mut old = Endpoint::new(&remote.room, &SignalingSecret::from_bytes(remote.secret), Role::Initiator);
    let recorded = old.seal_hello(SECS - 5).unwrap();
    let too_old = old.seal_hello(SECS - 601).unwrap();
    let live = remote.hello();
    s.handle(T0 + 100, Input::RelayEnvelope(live));
    let pinned = s.peer_key();
    // The greeting hello's resend, out of the way.
    assert_eq!(relay_sends(&s.handle(T0 + 2_000, Input::Tick)).len(), 1);
    // Older than the live key's reference time: discarded (spec §10.1).
    assert!(s.handle(T0 + 5_000, Input::RelayEnvelope(recorded)).is_empty());
    // Older than 600 s: discarded.
    assert!(s.handle(T0 + 5_100, Input::RelayEnvelope(too_old)).is_empty());
    assert_eq!(s.peer_key(), pinned);
}

#[test]
fn peer_failure_abandons_before_handover_and_fails_after() {
    let (mut s, mut remote) = setup(Role::Initiator, cont());
    initiator_offering(&mut s, &mut remote, T0);
    let key = s.own_key();
    let outs = s.handle(T0 + 1_000, Input::PeerFailed);
    assert_eq!(outs[0], Output::ResetPeer);
    assert_ne!(s.own_key(), key);
    // Greeting: a failure report changes nothing.
    assert!(s.handle(T0 + 1_001, Input::PeerFailed).iter().all(|o| !matches!(o, Output::ResetPeer)));
    let (mut d, mut remote) = negotiated_initiator(SessionConfig { sas: false, ..cont() });
    d.handle(T0 + 300, Input::SignalingOpen);
    d.handle(T0 + 310, Input::SignalingMessage(remote.seal(SignalMessage::Handover)));
    assert_eq!(d.handle(T0 + 400, Input::PeerFailed), [Output::Failed(FailReason::PeerConnection)]);
    assert!(d.is_terminal());
    assert!(d.handle(T0 + 500, Input::Tick).is_empty());
    assert_eq!(d.poll_timeout(), None);
    // The session ended: its keys are erased (spec §10.1).
    assert_eq!(d.endpoint().transcript_hash(), None);
}

// ---------------------------------------------------------------------------
// Role contention (spec §13.2)

#[test]
fn role_contention_is_reported_and_backs_off() {
    let (mut s, mut remote) = setup(Role::Initiator, cont());
    subscribe(&mut s, T0);
    // Two parties hold the responder role, and keep restarting.
    let mut others: Vec<Remote> = (0..3).map(|_| Remote::new(&remote.room, remote.secret, Role::Responder)).collect();
    assert_eq!(s.handle(T0 + 100, Input::RelayEnvelope(remote.hello())), [Output::CreateOffer]);
    let outs = s.handle(T0 + 1_000, Input::RelayEnvelope(others[0].hello()));
    assert_eq!(outs, [Output::ResetPeer, Output::CreateOffer], "replacement 1");
    let outs = s.handle(T0 + 2_000, Input::RelayEnvelope(others[1].hello()));
    assert_eq!(outs, [Output::ResetPeer, Output::CreateOffer], "replacement 2");
    assert!(!s.backing_off());
    let outs = s.handle(T0 + 3_000, Input::RelayEnvelope(others[2].hello()));
    assert_eq!(outs, [Output::ResetPeer, Output::RoleContention, Output::CloseRelay], "replacement 3");
    assert!(s.backing_off());
    assert_eq!(s.relay_state(), RelayState::Idle);
    assert_eq!(s.state(), State::Greeting);
    // A delivery still in flight during the back-off starts nothing.
    let mut late = Remote::new(&remote.room, remote.secret, Role::Responder);
    assert!(s.handle(T0 + 3_500, Input::RelayEnvelope(late.hello())).is_empty());
    assert!(!s.in_contact());
    // Back off for one rendezvous_timeout, then greet again.
    assert_eq!(s.poll_timeout(), Some(T0 + 3_000 + 60_000));
    assert!(s.handle(T0 + 62_999, Input::Tick).is_empty());
    assert_eq!(s.handle(T0 + 63_000, Input::Tick), [Output::Connect]);
    let outs = s.handle(T0 + 63_010, Input::Subscribed { expires_at: SECS + 120 });
    assert_eq!(relay_sends(&outs).len(), 1, "a hello");
    // Not a failure.
    assert!(!s.is_terminal());
}

/// Spec §13.2: only fresh replacements count toward role contention. A
/// relay that recorded hellos of recent initiator sessions (page reloads
/// while the responder was away) and replays them in order still displaces
/// the pin, as before, but cannot make the responder report contention and
/// back off.
#[test]
fn replayed_old_hellos_do_not_count_toward_role_contention() {
    let (mut s, r) = setup(Role::Responder, cont());
    let recorded: Vec<Vec<u8>> =
        (0..3u64).map(|i| Remote::new(&r.room, r.secret, Role::Initiator).e2e.seal_hello(SECS - 300 + 60 * i).unwrap()).collect();
    subscribe(&mut s, T0);
    let mut contention = false;
    let mut keys = Vec::new();
    for (i, env) in recorded.into_iter().enumerate() {
        let outs = s.handle(T0 + 100 + i as u64 * 100, Input::RelayEnvelope(env));
        contention |= outs.contains(&Output::RoleContention);
        keys.push(s.peer_key());
    }
    assert!(keys.windows(2).all(|w| w[0] != w[1]), "each replay is accepted and replaces the pin");
    let mut live = Remote::new(&r.room, r.secret, Role::Initiator);
    let outs = s.handle(T0 + 1_000, Input::RelayEnvelope(live.hello()));
    contention |= outs.contains(&Output::RoleContention);
    assert!(!contention);
    assert!(!s.backing_off());
    assert_eq!(s.peer_key(), Some(live.key()));
    // Hellos sealed within 60 s of the receiver's clock do count.
    let (mut s, r) = setup(Role::Responder, cont());
    subscribe(&mut s, T0);
    let mut outs = Vec::new();
    for i in 0..4u64 {
        let h = Remote::new(&r.room, r.secret, Role::Initiator).e2e.seal_hello(SECS - 60 + i).unwrap();
        outs.extend(s.handle(T0 + 100 + i * 100, Input::RelayEnvelope(h)));
    }
    assert!(outs.contains(&Output::RoleContention));
}

#[test]
fn replacements_spread_over_more_than_a_timeout_are_not_contention() {
    let (mut s, r) = setup(Role::Responder, cont());
    subscribe(&mut s, T0);
    // A replacement every 31 s: never three within 60 s.
    let mut t = T0;
    for _ in 0..6 {
        t += 31_000;
        let mut i = Remote::new(&r.room, r.secret, Role::Initiator);
        let h = i.e2e.seal_hello(to_secs(t)).unwrap();
        let outs = s.handle(t, Input::RelayEnvelope(h));
        assert!(!outs.contains(&Output::RoleContention), "{outs:?}");
        assert_eq!(s.peer_key(), Some(i.key()));
    }
    assert!(!s.backing_off());
}

// ---------------------------------------------------------------------------
// Connection lifetime (spec §13.4, §15)

#[test]
fn rollover_15s_before_expiry_and_retry() {
    let (mut s, _remote) = setup(Role::Initiator, cont());
    subscribe(&mut s, T0);
    let due = to_millis(EXP) - 15_000;
    assert!(s.poll_timeout().is_some_and(|t| t <= due));
    assert!(!s.handle(due - 1, Input::Tick).contains(&Output::Rollover));
    assert_eq!(s.handle(due, Input::Tick), [Output::Rollover]);
    assert!(!s.handle(due + 4_999, Input::Tick).contains(&Output::Rollover));
    // No Subscribed after 5 s: ask again.
    assert_eq!(s.handle(due + 5_000, Input::Tick), [Output::Rollover]);
    // The new connection: greeting hello again, next rollover later.
    let outs = s.handle(due + 5_100, Input::Subscribed { expires_at: EXP + 50 });
    assert_eq!(relay_sends(&outs).len(), 1);
    assert!(!s.handle(due + 20_000, Input::Tick).contains(&Output::Rollover));
    assert_eq!(s.handle(to_millis(EXP + 50) - 15_000, Input::Tick), [Output::Rollover]);
}

#[test]
fn negotiation_survives_a_rollover_without_a_new_hello() {
    let (mut s, mut remote) = setup(Role::Initiator, cont());
    let (offer, _) = initiator_offering(&mut s, &mut remote, T0);
    let outs = s.handle(to_millis(EXP) - 15_000, Input::Tick);
    assert!(outs.contains(&Output::Rollover));
    // Rollover Subscribed while negotiating: no hello, no extra offer.
    let outs = s.handle(to_millis(EXP) - 14_000, Input::Subscribed { expires_at: EXP + 45 });
    assert!(relay_sends(&outs).is_empty());
    assert!(relay_sends(&s.handle(to_millis(EXP) - 13_000, Input::Tick)).iter().all(|e| *e == offer));
}

#[test]
fn reconnect_after_expiry_and_backoff_after_failures() {
    let (mut s, _remote) = setup(Role::Initiator, cont());
    subscribe(&mut s, T0);
    // The relay closes at expires_at: reconnect at once.
    assert_eq!(s.handle(T0 + 60_000, Input::RelayClosed(Some(ErrorCode::SessionExpired))), [Output::Connect]);
    // Transient connect failures back off 1, 2, 4 s.
    let mut t = T0 + 60_100;
    for delay in [1_000, 2_000, 4_000] {
        assert!(s.handle(t, Input::RelayClosed(Some(ErrorCode::Unavailable))).is_empty());
        assert_eq!(s.poll_timeout(), Some(t + delay));
        assert!(s.handle(t + delay - 1, Input::Tick).is_empty());
        assert_eq!(s.handle(t + delay, Input::Tick), [Output::Connect]);
        t += delay + 10;
    }
    // A dropped connection without a code: reconnect at once after Subscribed.
    s.handle(t, Input::Subscribed { expires_at: to_secs(t) + 60 });
    assert_eq!(s.handle(t + 10, Input::RelayClosed(None)), [Output::Connect]);
}

#[test]
fn fatal_codes_are_retried_once_then_fail() {
    for code in [ErrorCode::ClockSkew, ErrorCode::Unauthorized, ErrorCode::AdmissionRequired, ErrorCode::NotFound] {
        let (mut s, _remote) = setup(Role::Responder, cont());
        assert_eq!(s.handle(T0, Input::Tick), [Output::Connect]);
        assert!(s.handle(T0 + 50, Input::RelayClosed(Some(code))).is_empty());
        assert_eq!(s.handle(T0 + 1_050, Input::Tick), [Output::Connect]);
        assert_eq!(s.handle(T0 + 1_100, Input::RelayClosed(Some(code))), [Output::Failed(FailReason::Relay(code))]);
        assert_eq!(s.state(), State::Failed);
    }
    assert!(FailReason::Relay(ErrorCode::ClockSkew).to_string().contains("clock"));
    assert!(FailReason::Relay(ErrorCode::Forbidden).to_string().contains("forbidden"));
}

#[test]
fn authorization_expiry_ends_the_wait() {
    let config = SessionConfig { authorization_expiry: Some(SECS + 100), ..cont() };
    let (mut s, _remote) = setup(Role::Initiator, config);
    subscribe(&mut s, T0);
    assert!(s.poll_timeout().is_some_and(|t| t <= T0 + 100_000));
    let outs = s.handle(T0 + 100_000, Input::Tick);
    assert_eq!(outs, [Output::CloseRelay, Output::Failed(FailReason::AuthorizationExpired)]);
    assert!(s.is_terminal());
    assert_eq!(s.poll_timeout(), None, "terminal: nothing more to do");
}

#[test]
fn close_tells_the_peer_and_peer_close_ends_the_session() {
    let (mut s, mut remote) = setup(Role::Initiator, cont());
    let (_, _) = initiator_offering(&mut s, &mut remote, T0);
    let outs = s.handle(T0 + 300, Input::Close { code: 0, reason: "bye".into() });
    assert_eq!(remote.open(&relay_sends(&outs)[0]), SignalMessage::Close { code: 0, reason: "bye".into() });
    assert_eq!(outs.last(), Some(&Output::CloseRelay));
    assert_eq!(s.state(), State::Closed);
    // Closing before contact tells nobody.
    let (mut s, _) = setup(Role::Initiator, cont());
    subscribe(&mut s, T0);
    assert_eq!(s.handle(T0 + 10, Input::Close { code: 0, reason: "bye".into() }), [Output::CloseRelay]);
    let (mut s, mut remote) = setup(Role::Responder, cont());
    let h = subscribe(&mut s, T0);
    remote.open(&h);
    // A close under a key the responder never accepted pins nothing and ends
    // nothing (spec §10.5); under the pinned key it ends the session.
    let close = remote.seal(SignalMessage::Close { code: 3, reason: "gone".into() });
    assert!(s.handle(T0 + 5, Input::RelayEnvelope(close)).is_empty());
    s.handle(T0 + 6, Input::RelayEnvelope(remote.hello()));
    let close = remote.seal(SignalMessage::Close { code: 3, reason: "gone".into() });
    assert_eq!(s.handle(T0 + 10, Input::RelayEnvelope(close)), [Output::PeerClosed { code: 3, reason: "gone".into() }, Output::CloseRelay]);
    assert!(s.is_terminal());
}

// ---------------------------------------------------------------------------
// Presence schedule (specs/presence-schedule.md)

#[test]
fn schedule_connects_in_windows_and_disconnects_without_contact() {
    let config = SessionConfig { presence: Presence::Schedule { max_level: 5 }, ..SessionConfig::default() };
    let (mut s, mut remote) = setup(Role::Responder, config);
    let sched = *s.schedule().unwrap();
    let first = sched.next_window(SECS);
    let t_connect = T0.max(to_millis(first.start));
    if t_connect > T0 {
        assert!(s.handle(T0, Input::Tick).is_empty());
        assert_eq!(s.poll_timeout(), Some(t_connect));
    }
    assert_eq!(s.handle(t_connect, Input::Tick), [Output::Connect]);
    // A long connection age, so the run of windows ends first.
    s.handle(t_connect + 50, Input::Subscribed { expires_at: to_secs(t_connect) + 300 });
    let run_end = sched.presence_until(to_secs(t_connect)).end;
    // Level 0 windows touch: connected across them, then disconnect.
    assert!(run_end >= first.end + 30);
    let mut t = t_connect + 100;
    let mut closed_at = None;
    while t < to_millis(run_end) + 1_000 {
        let outs = s.handle(t, Input::Tick);
        assert!(!outs.contains(&Output::Rollover));
        if outs.contains(&Output::CloseRelay) {
            closed_at = Some(t);
            break;
        }
        t = s.poll_timeout().unwrap().max(t + 1);
    }
    assert_eq!(closed_at, Some(to_millis(run_end)));
    // The next window: connect at its start.
    let next = sched.next_window(run_end);
    assert!(next.start > run_end);
    assert_eq!(s.poll_timeout(), Some(to_millis(next.start)));
    assert!(s.handle(to_millis(next.start) - 1, Input::Tick).is_empty());
    assert_eq!(s.handle(to_millis(next.start), Input::Tick), [Output::Connect]);
    s.handle(to_millis(next.start) + 50, Input::Subscribed { expires_at: next.start + 60 });
    // Contact keeps the connection past the window, with rollover.
    let ih = remote.e2e.seal_hello(next.slot).unwrap();
    s.handle(to_millis(next.slot), Input::RelayEnvelope(ih));
    assert!(s.in_contact());
    assert!(!s.handle(to_millis(next.end) + 1, Input::Tick).contains(&Output::CloseRelay));
    assert_eq!(s.handle(to_millis(next.start + 60) - 15_000, Input::Tick), [Output::Rollover]);
}

#[test]
fn schedule_rejects_levels_above_6() {
    let r = pk_room();
    let config = SessionConfig { presence: Presence::Schedule { max_level: 7 }, ..SessionConfig::default() };
    assert!(Session::new(r.room.clone(), Role::Initiator, &r.secret(), config, T0).is_err());
}

#[test]
fn accessors_and_debug() {
    let (s, _) = setup(Role::Initiator, cont());
    assert_eq!(s.role(), Role::Initiator);
    assert_eq!(s.room().scheme, "pk");
    assert_eq!(s.config().rendezvous_timeout, 60_000);
    assert!(s.config().sas);
    assert_eq!(s.config().padding, Padding::default());
    assert!(s.schedule().is_none());
    assert_eq!(s.peer_key(), None);
    assert_eq!(s.keys().presence_phase(), s.keys().presence_phase());
    assert!(!format!("{s:?}").contains("key"));
    assert_eq!(Presence::default(), Presence::Schedule { max_level: 5 });
}

/// Spec §11.5: messages on the relay path respect the deployment's lower
/// ciphertext limit, from configuration or `Info.max_ciphertext`.
#[test]
fn relay_messages_respect_the_deployments_ciphertext_limit() {
    let config = SessionConfig { max_ciphertext: 2_000, ..cont() };
    let (mut s, mut remote) = setup(Role::Initiator, config);
    assert_eq!(s.max_ciphertext(), 2_000);
    let h = subscribe(&mut s, T0);
    remote.open(&h);
    s.handle(T0 + 100, Input::RelayEnvelope(remote.hello()));
    s.set_max_ciphertext(1_200);
    assert_eq!(s.max_ciphertext(), 1_200);
    s.set_max_ciphertext(49_152);
    assert_eq!(s.max_ciphertext(), 2_000, "Info never raises the configured limit");
    s.set_max_ciphertext(1_200);
    let sdp = "a=x\r\n".repeat(700);
    let envs = relay_sends(&s.handle(T0 + 110, Input::LocalOffer(sdp.clone())));
    assert!(envs.len() >= 3, "{}", envs.len());
    let mut out = None;
    for e in &envs {
        assert!(siggy_proto::Envelope::decode(e, 1_200).is_ok(), "within the limit");
        out = remote.e2e.open(e, SECS, Path::Relay, Pinning::HelloOrOffer).unwrap().message;
    }
    assert_eq!(out, Some(SignalMessage::Offer(sdp)));
}

#[test]
fn fragmented_offers_retransmit_every_fragment_and_duplicates_are_recognised() {
    let (mut s, mut remote) = setup(Role::Responder, cont());
    let h = subscribe(&mut s, T0);
    remote.open(&h);
    // A 60 kB offer needs two fragments (spec §11.5).
    let sdp = "a".repeat(60_000);
    let frags = remote.e2e.seal(&SignalMessage::Offer(sdp.clone())).unwrap();
    assert_eq!(frags.len(), 2);
    assert!(s.handle(T0 + 10, Input::RelayEnvelope(frags[0].clone())).is_empty());
    let outs = s.handle(T0 + 11, Input::RelayEnvelope(frags[1].clone()));
    assert_eq!(outs[0], Output::SetRemote { sdp, is_offer: true });
    let outs = s.handle(T0 + 20, Input::LocalAnswer("b".repeat(60_000)));
    let answer = relay_sends(&outs);
    assert_eq!(answer.len(), 2);
    // Both fragments are marked once the set pinned the key (spec §10.5). A
    // retransmitted offer is a duplicate: the fragment that completed the set
    // is recognised by its bytes and resends the whole answer.
    assert!(s.handle(T0 + 1_100, Input::RelayEnvelope(frags[0].clone())).is_empty());
    assert_eq!(relay_sends(&s.handle(T0 + 1_101, Input::RelayEnvelope(frags[1].clone()))), answer);
    // With the initiator's hello seen first, every fragment is remembered.
    let (mut s, mut remote) = setup(Role::Responder, cont());
    let h = subscribe(&mut s, T0);
    remote.open(&h);
    s.handle(T0 + 5, Input::RelayEnvelope(remote.hello()));
    let sdp = "a".repeat(60_000);
    let frags = remote.e2e.seal(&SignalMessage::Offer(sdp.clone())).unwrap();
    assert!(s.handle(T0 + 10, Input::RelayEnvelope(frags[0].clone())).is_empty());
    assert_eq!(s.handle(T0 + 11, Input::RelayEnvelope(frags[1].clone()))[0], Output::SetRemote { sdp, is_offer: true });
    let answer = relay_sends(&s.handle(T0 + 20, Input::LocalAnswer("b".repeat(60_000))));
    assert_eq!(relay_sends(&s.handle(T0 + 1_100, Input::RelayEnvelope(frags[0].clone()))), answer);
}

/// The doorbell's attempt (specs/doorbell.md §6.5): a waiting session on the
/// schedule connects at once, stays until the attempt ends, and a later
/// `AttemptUntil` extends it.
#[test]
fn an_attempt_connects_outside_the_windows_and_ends_on_time() {
    let room = pk_room();
    let mut s = Session::new(room.room.clone(), Role::Initiator, &room.secret(), SessionConfig::default(), T0).unwrap();
    // Long after the start, on level 5: find a moment outside any window.
    let mut t = T0 + 3 * 3600 * 1000;
    while s.schedule().unwrap().next_window(t / 1000).contains(t / 1000)
        || s.schedule().unwrap().next_window(t / 1000).start * 1000 < t + 120_000
    {
        t += 1000;
    }
    assert!(!s.handle(t, Input::Tick).contains(&Output::Connect));
    assert!(s.handle(t, Input::AttemptUntil(t + 30_000)).contains(&Output::Connect));
    s.handle(t + 1_000, Input::Subscribed { expires_at: (t + 61_000) / 1000 });
    assert!(!s.handle(t + 29_000, Input::Tick).contains(&Output::CloseRelay));
    s.handle(t + 29_000, Input::AttemptUntil(t + 40_000));
    assert!(!s.handle(t + 35_000, Input::Tick).contains(&Output::CloseRelay));
    assert_eq!(s.poll_timeout(), Some(t + 40_000));
    assert!(s.handle(t + 40_000, Input::Tick).contains(&Output::CloseRelay));
}

/// The doorbell hands the schedule its maximum level (specs/doorbell.md §8).
#[test]
fn the_maximum_level_follows_the_doorbell() {
    let room = pk_room();
    let mut s = Session::new(room.room.clone(), Role::Initiator, &room.secret(), SessionConfig::default(), T0).unwrap();
    let far = T0 / 1000 + 86_400;
    assert_eq!(s.schedule().unwrap().level_at(far), 5);
    s.handle(T0 + 1, Input::MaxLevel(6));
    assert_eq!(s.schedule().unwrap().level_at(far), 6);
    s.handle(T0 + 2, Input::MaxLevel(7));
    assert_eq!(s.schedule().unwrap().level_at(far), 6, "above 6 is ignored");
    s.handle(T0 + 3, Input::MaxLevel(5));
    assert_eq!(s.schedule().unwrap().level_at(far), 5);
}

/// The doorbell alone (specs/doorbell.md §8): nothing until an attempt,
/// connected for the attempt, closed after it.
#[test]
fn on_demand_connects_only_for_attempts() {
    let room = pk_room();
    let config = SessionConfig { presence: Presence::OnDemand, ..SessionConfig::default() };
    let mut s = Session::new(room.room.clone(), Role::Responder, &room.secret(), config, T0).unwrap();
    assert!(!s.handle(T0, Input::Tick).contains(&Output::Connect));
    // While waiting, the only timer is the key pair's age (spec §13.2): it
    // rotates the key and connects nothing.
    assert_eq!(s.poll_timeout(), Some(T0 + WAITING_KEY_LIFETIME), "nothing but the key pair's age to wake for while waiting");
    assert!(!s.handle(T0 + WAITING_KEY_LIFETIME, Input::Tick).contains(&Output::Connect));
    assert!(!s.handle(T0 + 3_600_000, Input::Tick).contains(&Output::Connect));
    let t = T0 + 3_600_000;
    assert!(s.handle(t, Input::AttemptUntil(t + 30_000)).contains(&Output::Connect));
    s.handle(t + 500, Input::Subscribed { expires_at: (t + 60_500) / 1000 });
    assert!(!s.handle(t + 20_000, Input::Tick).contains(&Output::CloseRelay));
    assert!(s.handle(t + 30_000, Input::Tick).contains(&Output::CloseRelay));
    assert!(!s.handle(t + 40_000, Input::Tick).contains(&Output::Connect));
}

/// The doorbell alone, with the doorbell down for five minutes (specs/
/// doorbell.md §8 "Back to the schedule"): the session waits on the presence
/// schedule at its slowest level, from its next slot, and goes back to
/// waiting on demand once the doorbell is healthy again.
#[test]
fn on_demand_falls_back_to_the_slowest_schedule_while_the_doorbell_is_down() {
    let room = pk_room();
    let config = SessionConfig { presence: Presence::OnDemand, ..SessionConfig::default() };
    let mut s = Session::new(room.room.clone(), Role::Responder, &room.secret(), config, T0).unwrap();
    assert!(s.schedule().is_none());
    let down = T0 + 300_000;
    // The room is random, so the window may lie ahead or be open already: a Connect counts from
    // the moment the schedule comes back.
    let mut connected = s.handle(down, Input::FallbackSchedule(Some(6))).contains(&Output::Connect);
    let schedule = *s.schedule().expect("a schedule while the doorbell is down");
    let w = schedule.next_window(down / 1000);
    assert_eq!((w.level, schedule.max_level()), (6, 6), "the slowest level from the start, without climbing");
    // The doorbell's own level changes do not touch it.
    connected |= s.handle(down + 1, Input::MaxLevel(5)).contains(&Output::Connect);
    assert_eq!(s.schedule().unwrap().max_level(), 6);
    // It connects for that window, and not before.
    let start = w.start * 1000;
    if start > down + 1 {
        assert!(!connected, "no connection before the window");
        assert!(!s.handle(start - 1, Input::Tick).contains(&Output::Connect));
    }
    connected |= s.handle(start.max(down + 1), Input::Tick).contains(&Output::Connect);
    assert!(connected, "it connects for that window");
    s.handle(start.max(down + 1) + 100, Input::Subscribed { expires_at: w.end + 60 });
    assert!(s.handle(w.end * 1000, Input::Tick).contains(&Output::CloseRelay));
    // Healthy again: back to waiting on demand.
    let up = w.end * 1000 + 1_000;
    s.handle(up, Input::FallbackSchedule(None));
    assert!(s.schedule().is_none());
    assert!(!s.handle(up + 3_600_000, Input::Tick).contains(&Output::Connect));
}

/// A session that runs the schedule anyway ignores the fallback.
#[test]
fn the_fallback_is_for_on_demand_sessions_only() {
    let room = pk_room();
    let config = SessionConfig { presence: Presence::Schedule { max_level: 5 }, ..SessionConfig::default() };
    let mut s = Session::new(room.room.clone(), Role::Responder, &room.secret(), config, T0).unwrap();
    let before = *s.schedule().unwrap();
    s.handle(T0 + 300_000, Input::FallbackSchedule(Some(6)));
    assert_eq!(*s.schedule().unwrap(), before);
    s.handle(T0 + 300_001, Input::FallbackSchedule(None));
    assert_eq!(*s.schedule().unwrap(), before);
}

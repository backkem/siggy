//! Two real sessions wired through a real relay-core relay (with request
//! verification and the guard) and a fake peer-connection pair, on a
//! simulated clock. The harness itself asserts that no envelope is sent
//! before `Subscribed` or via the relay after the sender's `handover`.

use std::sync::Arc;

use super::*;
use crate::schedule::period;
use crate::testkit::{Net, T0};

fn cont() -> SessionConfig {
    SessionConfig { presence: Presence::Continuous, ..SessionConfig::default() }
}

const I: Role = Role::Initiator;
const R: Role = Role::Responder;

/// Both done, relays closed, nothing failed.
fn assert_rendezvous(net: &Net) {
    for p in &net.peers {
        assert!(p.done_at.is_some(), "{:?} not done: {:?}", p.role, p.session.as_ref().map(|s| s.state()));
        assert!(p.failed.is_none());
        assert!(!p.subscribed(), "{:?} still connected", p.role);
        assert!(p.handover_at.unwrap() <= p.done_at.unwrap());
        assert!(p.count(|o| *o == Output::CloseRelay) >= 1);
        assert!(p.session().is_done());
        assert!(p.pc.is_open());
    }
}

fn two(first: Role, gap: Millis) -> Net {
    let mut net = Net::new(cont(), cont());
    net.arrive(first, T0);
    net.arrive(first.peer(), T0 + gap);
    net
}

#[test]
fn initiator_arrives_first() {
    let mut net = two(I, 10_000);
    net.run_until_done(T0 + 60_000);
    assert_rendezvous(&net);
    // The responder's hello starts the rendezvous; one offer, no retransmission.
    assert!(net.peer(I).done_at.unwrap() < T0 + 11_000);
    assert_eq!(net.peer(I).sends_of("offer").len(), 1);
    assert_eq!(net.peer(R).sends_of("answer").len(), 1);
    // The initiator's first hello reached nobody; the responder never replied
    // with a hello because it received an offer first.
    assert_eq!(net.peer(R).sends_of("hello").len(), 1);
}

#[test]
fn responder_arrives_first() {
    let mut net = two(R, 10_000);
    net.run_until_done(T0 + 60_000);
    assert_rendezvous(&net);
    assert!(net.peer(I).done_at.unwrap() < T0 + 11_000);
    // The responder replied to the initiator's hello.
    assert!(net.peer(R).sends_of("hello").len() >= 2);
    assert_eq!(net.peer(I).sends_of("offer").len(), 1);
}

#[test]
fn simultaneous_arrival() {
    let mut net = two(I, 0);
    net.run_until_done(T0 + 60_000);
    assert_rendezvous(&net);
    assert!(net.peer(R).done_at.unwrap() < T0 + 3_000);
    // At most the responsive resends of spec §13.3.
    assert!(net.peer(I).sends_of("offer").len() <= 2);
}

#[test]
fn either_order_with_many_gaps() {
    for gap in [0, 1, 19, 20, 21, 500, 1_999, 2_000, 2_001, 30_000, 44_000, 61_000] {
        for first in [I, R] {
            let mut net = two(first, gap);
            net.run_until_done(T0 + gap + 60_000);
            assert_rendezvous(&net);
        }
    }
}

#[test]
fn lost_second_hello_is_recovered_by_the_2s_resend() {
    let mut net = two(I, 10_000);
    // The responder's greeting hello, sent while the initiator listens.
    net.drop = Box::new(|d| d.from == R && d.kind == "hello" && d.nth == 0);
    net.run_until_done(T0 + 60_000);
    assert_rendezvous(&net);
    assert_eq!(net.dropped.len(), 1);
    let done = net.peer(I).done_at.unwrap();
    assert!(done >= T0 + 12_000 && done < T0 + 13_000, "{done}");
}

#[test]
fn lost_reply_hello_is_repaired_by_the_initiators_resend() {
    let mut net = two(R, 10_000);
    // The responder's reply to the initiator's hello (its hellos 0 and 1
    // went out before the initiator arrived).
    net.drop = Box::new(|d| d.from == R && d.kind == "hello" && d.nth == 2);
    net.run_until_done(T0 + 120_000);
    assert_rendezvous(&net);
    assert_eq!(net.dropped.len(), 1);
    // The initiator's 2 s hello resend is a duplicate; the responder replies
    // to it (spec §13.1), without waiting for a new Subscribed.
    let done = net.peer(I).done_at.unwrap();
    assert!(done > T0 + 12_000 && done < T0 + 13_000, "{done}");
    assert_eq!(net.peer(R).sends_of("hello").len(), 4);
    assert_eq!(net.peer(R).rollovers, 0);
    assert_eq!(net.peer(I).connects + net.peer(R).connects, 2);
}

#[test]
fn a_lost_reply_and_a_lost_resend_recover_at_the_next_subscribed() {
    let mut net = two(R, 10_000);
    // The reply and the initiator's resend are both lost.
    net.drop = Box::new(|d| (d.from == R && d.kind == "hello" && d.nth == 2) || (d.from == I && d.kind == "hello" && d.nth == 1));
    net.run_until_done(T0 + 120_000);
    assert_rendezvous(&net);
    // In contact, the responder rolls over ~45 s after connecting; its
    // Subscribed hello reaches the listening initiator.
    let done = net.peer(I).done_at.unwrap();
    assert!(done > T0 + 44_000 && done < T0 + 50_000, "{done}");
}

#[test]
fn lost_offer_is_retransmitted_after_1s() {
    let mut net = two(I, 5_000);
    net.drop = Box::new(|d| d.from == I && d.kind == "offer" && d.nth == 0);
    net.run_until_done(T0 + 60_000);
    assert_rendezvous(&net);
    let offers = net.peer(I).sends_of("offer");
    assert_eq!(offers.len(), 2);
    assert_eq!(offers[1] - offers[0], 1_000);
}

#[test]
fn lost_offers_back_off_1_2_4_seconds() {
    let mut net = two(I, 5_000);
    net.drop = Box::new(|d| d.from == I && d.kind == "offer" && d.nth < 3);
    net.run_until_done(T0 + 60_000);
    assert_rendezvous(&net);
    let offers = net.peer(I).sends_of("offer");
    let gaps: Vec<Millis> = offers.windows(2).map(|w| w[1] - w[0]).collect();
    // The responder's 2 s hello resend also triggers one responsive resend.
    assert!(gaps.contains(&1_000));
    assert!(offers.len() >= 4);
    let done = net.peer(I).done_at.unwrap();
    assert!(done > offers[0] + 3_000 && done < offers[0] + 8_000, "{gaps:?}");
}

#[test]
fn lost_answer_is_resent_on_the_duplicate_offer() {
    let mut net = two(I, 5_000);
    net.drop = Box::new(|d| d.from == R && d.kind == "answer" && d.nth == 0);
    net.run_until_done(T0 + 60_000);
    assert_rendezvous(&net);
    assert_eq!(net.peer(R).sends_of("answer").len(), 2);
    assert!(net.peer(I).sends_of("offer").len() >= 2);
}

#[test]
fn duplicate_and_reordered_deliveries() {
    for first in [I, R] {
        let mut net = two(first, 3_000);
        net.duplicate = true;
        net.jitter = 45;
        net.run_until_done(T0 + 60_000);
        assert_rendezvous(&net);
    }
}

#[test]
fn a_peer_restart_during_negotiation() {
    let mut net = two(I, 1_000);
    // Negotiation cannot complete while the network is "unreachable".
    net.peers[0].pc.set_reachable(false);
    net.run_until(T0 + 10_000, |_| false);
    assert_eq!(net.peer(I).session().state(), State::Negotiated);
    // The responder's process restarts: new session, new key pair.
    net.leave(R, T0 + 10_000);
    net.arrive(R, T0 + 12_000);
    net.run_until(T0 + 12_500, |_| false);
    net.peers[0].pc.set_reachable(true);
    net.run_until_done(T0 + 60_000);
    assert_rendezvous(&net);
    // The initiator saw the restart and negotiated again with a fresh peer connection.
    assert!(net.peer(I).count(|o| *o == Output::ResetPeer) >= 1);
    assert_eq!(net.peer(I).count(|o| *o == Output::CreateOffer), 2);
    assert!(net.peer(I).done_at.unwrap() < T0 + 15_000);
}

#[test]
fn timeout_recovery_with_new_keys() {
    // The responder's timeout is a little shorter: with equal timeouts, its
    // new hello reaches the initiator exactly at the initiator's own deadline
    // (contact one latency later, the hello one latency on the way), which
    // comes first (spec §13.2) and gives the initiator a new key pair too.
    let mut net = Net::new(cont(), SessionConfig { rendezvous_timeout: 59_000, ..cont() });
    net.arrive(R, T0);
    net.arrive(I, T0 + 1_000);
    net.peers[0].pc.set_reachable(false);
    net.run_until(T0 + 5_000, |_| false);
    let key_i = net.peer(I).session().own_key();
    let key_r = net.peer(R).session().own_key();
    net.run_until(T0 + 70_000, |_| false);
    // The responder, first in contact, abandoned at its timeout with a new
    // key pair. Its hello under the new key told the initiator, which abandoned
    // too and kept its own key pair (a timeout, not a restart, starts a new
    // key pair).
    assert_ne!(net.peer(R).session().own_key(), key_r);
    assert_eq!(net.peer(I).session().own_key(), key_i);
    assert!(net.peer(I).count(|o| *o == Output::ResetPeer) >= 1);
    assert!(net.peer(R).count(|o| *o == Output::ResetPeer) >= 1);
    assert_eq!(net.peer(I).count(|o| *o == Output::CreateOffer), 2);
    net.peers[0].pc.set_reachable(true);
    net.run_until_done(T0 + 140_000);
    assert_rendezvous(&net);
}

#[test]
fn both_at_once_with_every_initiator_hello_lost() {
    // Spec §13.5 "Lost initiator hello": the offer's header gives the
    // responder the initiator's key.
    let mut net = two(I, 0);
    net.drop = Box::new(|d| d.from == I && d.kind == "hello");
    net.run_until_done(T0 + 60_000);
    assert_rendezvous(&net);
    assert!(!net.dropped.is_empty());
}

#[test]
fn an_initiator_restart_during_negotiation() {
    let mut net = two(R, 1_000);
    net.peers[0].pc.set_reachable(false);
    net.run_until(T0 + 10_000, |_| false);
    assert_eq!(net.peer(R).session().state(), State::Negotiated);
    let key_r = net.peer(R).session().own_key();
    // The initiator's process restarts.
    net.leave(I, T0 + 10_000);
    net.arrive(I, T0 + 12_000);
    net.run_until(T0 + 12_500, |_| false);
    net.peers[0].pc.set_reachable(true);
    net.run_until_done(T0 + 60_000);
    assert_rendezvous(&net);
    // The responder saw the restart, kept its key pair, and answered the new offer.
    assert_eq!(net.peer(R).session().own_key(), key_r);
    assert!(net.peer(R).count(|o| *o == Output::ResetPeer) >= 1);
    assert!(net.peer(R).done_at.unwrap() < T0 + 15_000);
}

#[test]
fn a_replayed_hello_of_an_old_session_is_discarded() {
    // Spec §13.5: envelopes of a superseded session of the peer are
    // rejected as retired, even when the relay replays them.
    let mut net = two(R, 1_000);
    net.peers[0].pc.set_reachable(false);
    net.run_until(T0 + 10_000, |_| false);
    let recorded = net.peer(R).published.clone();
    assert!(!recorded.is_empty());
    net.leave(R, T0 + 10_000);
    net.arrive(R, T0 + 12_000);
    net.run_until(T0 + 12_500, |_| false);
    for (k, env) in recorded.iter().enumerate() {
        net.inject(I, T0 + 13_000 + k as Millis, env.clone());
    }
    let resets = net.peer(I).count(|o| *o == Output::ResetPeer);
    net.peers[0].pc.set_reachable(true);
    net.run_until_done(T0 + 60_000);
    assert_rendezvous(&net);
    // The replays changed nothing: no further restart was seen.
    assert_eq!(net.peer(I).count(|o| *o == Output::ResetPeer), resets);
    assert!(
        net.peer(I)
            .session()
            .endpoint()
            .is_retired(&siggy_proto::Envelope::decode(&recorded[0], siggy_proto::MAX_CIPHERTEXT).unwrap().sender_ephemeral)
    );
}

#[test]
fn a_replayed_offer_into_a_restarted_responder_is_discarded() {
    // A recorded session cannot be replayed into a peer that has since
    // restarted: its session envelopes name a receiver key that is gone.
    let mut net = two(I, 1_000);
    net.peers[0].pc.set_reachable(false);
    net.run_until(T0 + 8_000, |_| false);
    let recorded: Vec<Vec<u8>> = net.peer(I).published.clone();
    assert_eq!(net.peer(I).sends_of("offer").len(), 1);
    // Both leave; the responder comes back alone, with a new key pair.
    net.leave(I, T0 + 8_000);
    net.leave(R, T0 + 8_000);
    net.arrive(R, T0 + 30_000);
    net.run_until(T0 + 30_100, |_| false);
    let before = net.peer(R).outputs.len();
    for (k, env) in recorded.iter().enumerate() {
        net.inject(R, T0 + 30_200 + k as Millis, env.clone());
    }
    net.run_until(T0 + 31_000, |_| false);
    let after = &net.peer(R).outputs[before..];
    assert!(after.iter().all(|(_, o)| !matches!(o, Output::SetRemote { .. } | Output::CreateAnswer)), "{after:?}");
    // The replayed initiator hellos (recent, and no reference yet) pass for
    // the peer: the responder replies to a session that no longer exists
    // (spec §13.5, §18 limit). The live initiator repairs it.
    net.peers[0].pc.set_reachable(true);
    net.arrive(I, T0 + 32_000);
    net.run_until_done(T0 + 120_000);
    assert_rendezvous(&net);
}

#[test]
fn sas_completes_after_handover_with_matching_codes() {
    for first in [I, R] {
        let mut net = two(first, 2_000);
        net.run_until(T0 + 60_000, |n| n.peers.iter().all(|p| p.sas.is_some() || p.sas_failed.is_some()));
        assert_rendezvous(&net);
        let (a, b) = (net.peer(I), net.peer(R));
        assert_eq!(a.sas_failed, None);
        assert_eq!(b.sas_failed, None);
        assert!(a.sas.is_some());
        assert_eq!(a.sas, b.sas, "both peers show the same code");
        assert_eq!(a.session().sas_code(), a.sas);
        // The relay was closed first: the SAS ran on the data channel only.
        assert_eq!(a.relay_sends.iter().filter(|(_, k)| *k == "sas").count(), 0);
    }
    // A fresh session gets a new code.
    let mut n1 = two(I, 2_000);
    n1.run_until(T0 + 60_000, |n| n.peers.iter().all(|p| p.sas.is_some()));
    let mut n2 = two(I, 2_000);
    n2.run_until(T0 + 60_000, |n| n.peers.iter().all(|p| p.sas.is_some()));
    assert_ne!(n1.peer(I).sas, n2.peer(I).sas);
}

#[test]
fn handover_closes_the_relay_and_later_signaling_uses_the_data_channel() {
    let mut net = two(I, 2_000);
    net.run_until_done(T0 + 60_000);
    assert_rendezvous(&net);
    let relay_before: Vec<usize> = net.peers.iter().map(|p| p.relay_sends.len()).collect();
    // Application data after handover travels on the data channel.
    let now = net.now;
    net.input(I, now + 10, Input::App(b"ping".to_vec()));
    net.input(R, now + 10, Input::App(b"pong".to_vec()));
    // Renegotiation started by the responder's application.
    net.peers[1].pc.inject(crate::peer::PeerEvent::NegotiationNeeded);
    net.run_until(now + 5_000, |_| false);
    assert_eq!(net.peer(R).app, [b"ping".to_vec()]);
    assert_eq!(net.peer(I).app, [b"pong".to_vec()]);
    let relay_after: Vec<usize> = net.peers.iter().map(|p| p.relay_sends.len()).collect();
    assert_eq!(relay_before, relay_after);
    // The renegotiation completed over the data channel.
    assert!(net.peer(I).count(|o| matches!(o, Output::SetRemote { is_offer: true, .. })) == 1);
    assert!(net.peer(R).count(|o| matches!(o, Output::SetRemote { is_offer: false, .. })) == 1);
    // No reconnection after done.
    assert_eq!(net.peer(I).connects, 1);
}

#[test]
fn candidates_are_coalesced_into_one_message() {
    let mut net = two(I, 2_000);
    net.run_until_done(T0 + 60_000);
    assert_rendezvous(&net);
    // Two candidates and end-of-candidates, 10 ms apart: one message each.
    assert_eq!(net.peer(I).sends_of("candidates").len(), 1);
    assert_eq!(net.peer(R).sends_of("candidates").len(), 1);
}

#[test]
fn rollover_during_a_long_negotiation_loses_nothing() {
    let config = siggy_relay_core::Config { max_connection_age: 30, ..siggy_relay_core::Config::default() };
    let mut net = Net::with_relay(cont(), cont(), config, siggy_admission::Policy::default());
    net.arrive(R, T0);
    net.arrive(I, T0 + 1_000);
    net.peers[0].pc.set_reachable(false);
    net.run_until(T0 + 50_000, |_| false);
    net.peers[0].pc.set_reachable(true);
    net.run_until_done(T0 + 60_000);
    assert_rendezvous(&net);
    // 30 s connections, rolled over 15 s before expiry while in contact.
    assert!(net.peer(I).rollovers >= 2, "{}", net.peer(I).rollovers);
    assert!(net.peer(R).rollovers >= 2);
    assert!(net.peer(I).done_at.unwrap() < T0 + 51_000);
    // The overlap delivered some envelopes twice; the replay window dropped them.
    assert_eq!(net.peer(I).count(|o| matches!(o, Output::Failed(_))), 0);
}

#[test]
fn late_arrival_meets_within_the_waiting_peers_period() {
    let sched = SessionConfig::default();
    let mut net = Net::new(sched, sched);
    net.arrive(I, T0);
    let late = T0 + 45 * 60_000;
    net.arrive(R, late);
    net.run_until_done(late + 20 * 60_000);
    assert_rendezvous(&net);
    let s = *net.peer(I).session().schedule().unwrap();
    let level = s.next_window(late / 1000).level;
    let done = net.peer(I).done_at.unwrap();
    assert!(done - late <= (period(level) + 30) * 1000, "waited {} s at level {level}", (done - late) / 1000);
    // The waiting initiator connected once per run of windows, not continuously.
    let windows = s.windows().take_while(|w| w.start * 1000 <= done).count();
    assert!(net.peer(I).connects <= windows, "{} connects for {windows} windows", net.peer(I).connects);
    assert!(net.peer(I).connects >= 8);
}

#[test]
fn pow_admission_through_the_relay() {
    use siggy_admission::{Policy, PolicyEntry};
    let policy = Policy {
        connect: vec![PolicyEntry::new(Arc::new(siggy_admission_pow::PowScheme { bits: 8 }))],
        send: vec![PolicyEntry::new(Arc::new(siggy_admission_pow::PowScheme { bits: 4 }))],
        ..Policy::default()
    };
    let mut net = Net::with_relay(cont(), cont(), siggy_relay_core::Config::default(), policy.clone());
    for p in &mut net.peers {
        p.admission = Box::new(crate::admission::PowProvider::with_fallback(Some(8), Some(4)));
    }
    net.arrive(I, T0);
    net.arrive(R, T0 + 3_000);
    net.run_until_done(T0 + 60_000);
    assert_rendezvous(&net);

    // Without a matching strategy the session fails with a clear reason.
    let mut net = Net::with_relay(cont(), cont(), siggy_relay_core::Config::default(), policy);
    net.arrive(I, T0);
    net.run_until(T0 + 10_000, |n| n.peers[0].failed.is_some());
    assert_eq!(net.peer(I).failed, Some(FailReason::Relay(ErrorCode::AdmissionRequired)));
    assert_eq!(net.peer(I).connects, 2, "retried once");
}

#[test]
fn authorization_expiry_during_the_wait() {
    let config = SessionConfig { authorization_expiry: Some(T0 / 1000 + 30), ..cont() };
    let mut net = Net::new(config, config);
    net.arrive(I, T0);
    net.run_until(T0 + 60_000, |n| n.peers[0].failed.is_some());
    assert_eq!(net.peer(I).failed, Some(FailReason::AuthorizationExpired));
    assert!(!net.peer(I).subscribed());
}

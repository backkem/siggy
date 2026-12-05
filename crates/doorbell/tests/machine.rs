//! The machine's rules as readable examples (specs/doorbell.md §6 to §9).
#![allow(clippy::unwrap_used)]

use siggy_doorbell::{
    AttemptReason, Command, Config, Doorbell, Health, Input, Millis, RingKeys, SubId, TransportConfig, TransportEvent, TransportId,
};
use siggy_proto::Role;

const MASTER: [u8; 32] = [7; 32];
const T0: Millis = 1_800_000_000_000;

/// A doorbell on one transport. Keepalives are left out (the transport is
/// assumed to report a dead connection itself) except where a test uses
/// [`bell_with_keepalive`].
fn bell(role: Role, config: Config) -> (Doorbell, TransportId) {
    let mut d = Doorbell::new(&MASTER, role, config, 1).unwrap();
    let t = d.add_transport(TransportConfig { keepalive: false, ..TransportConfig::RELAY });
    (d, t)
}

fn bell_with_keepalive(role: Role, config: Config) -> (Doorbell, TransportId) {
    let mut d = Doorbell::new(&MASTER, role, config, 1).unwrap();
    let t = d.add_transport(TransportConfig::RELAY);
    (d, t)
}

fn subscribed(d: &mut Doorbell, now: Millis, sub: SubId) -> Vec<Command> {
    d.handle(now, Input::Transport(TransportEvent::Subscribed { sub, expires_at: now / 1000 + 4 * 3600 }))
}

fn sub_of(cmds: &[Command]) -> SubId {
    cmds.iter().find_map(|c| if let Command::Subscribe { sub, .. } = c { Some(*sub) } else { None }).unwrap()
}

fn rings(cmds: &[Command]) -> usize {
    cmds.iter().filter(|c| matches!(c, Command::Publish { .. })).count()
}

fn attempts(cmds: &[Command]) -> Vec<(Millis, AttemptReason)> {
    cmds.iter().filter_map(|c| if let Command::AttemptNow { until, reason } = c { Some((*until, *reason)) } else { None }).collect()
}

/// The peer's ring at `now`, as bytes.
fn peer_ring(role: Role, now: Millis) -> Vec<u8> {
    RingKeys::from_master(&MASTER).ring(role, now / 1000).encode()
}

#[test]
fn on_start_it_listens_attempts_and_rings_then_retries_once() {
    let (mut d, _) = bell(Role::Responder, Config::default());
    let c = d.handle(T0, Input::Start);
    assert!(c.iter().any(|c| matches!(c, Command::Subscribe { .. })));
    assert_eq!(attempts(&c), vec![(T0 + 30_000, AttemptReason::Wanting)]);
    assert_eq!(rings(&c), 1);
    assert_eq!(d.poll_timeout(), Some(T0 + 2_000));
    assert_eq!(rings(&d.handle(T0 + 2_000, Input::Tick)), 1);
    // At most two rings per transport per attempt.
    assert_eq!(rings(&d.handle(T0 + 4_000, Input::Tick)), 0);
}

#[test]
fn contact_stops_the_retry() {
    let (mut d, _) = bell(Role::Responder, Config::default());
    d.handle(T0, Input::Start);
    d.handle(T0 + 1_000, Input::Contact(true));
    assert_eq!(rings(&d.handle(T0 + 2_000, Input::Tick)), 0);
}

#[test]
fn a_valid_ring_starts_an_attempt_and_is_never_answered_with_a_ring() {
    let (mut d, _) = bell(Role::Initiator, Config::default());
    let sub = sub_of(&d.handle(T0, Input::Start));
    subscribed(&mut d, T0 + 100, sub);
    // Let the own attempt of the start end.
    d.handle(T0 + 31_000, Input::Tick);
    let at = T0 + 60_000;
    let c = d.handle(at, Input::Transport(TransportEvent::Delivered { sub, bytes: peer_ring(Role::Responder, at) }));
    assert_eq!(attempts(&c), vec![(at + 30_000, AttemptReason::Ring)]);
    assert_eq!(rings(&c), 0);
}

#[test]
fn a_ring_during_an_attempt_extends_it() {
    let (mut d, _) = bell(Role::Initiator, Config::default());
    let sub = sub_of(&d.handle(T0, Input::Start));
    subscribed(&mut d, T0 + 100, sub);
    let at = T0 + 25_000;
    let c = d.handle(at, Input::Transport(TransportEvent::Delivered { sub, bytes: peer_ring(Role::Responder, at) }));
    assert_eq!(attempts(&c), vec![(at + 30_000, AttemptReason::Ring)]);
    assert_eq!(d.attempt_until(), Some(at + 30_000));
}

#[test]
fn copies_own_rings_stale_rings_and_forgeries_are_dropped() {
    let (mut d, _) = bell(Role::Initiator, Config::default());
    let sub = sub_of(&d.handle(T0, Input::Start));
    subscribed(&mut d, T0 + 100, sub);
    d.handle(T0 + 31_000, Input::Tick);
    let at = T0 + 60_000;
    let deliver = |d: &mut Doorbell, now, bytes| attempts(&d.handle(now, Input::Transport(TransportEvent::Delivered { sub, bytes })));
    assert!(deliver(&mut d, at, peer_ring(Role::Initiator, at)).is_empty(), "own role");
    assert!(deliver(&mut d, at, peer_ring(Role::Responder, at - 31_000)).is_empty(), "stale");
    let mut forged = RingKeys::from_master(&[8; 32]).ring(Role::Responder, at / 1000).encode();
    assert!(deliver(&mut d, at, forged.clone()).is_empty(), "wrong key");
    forged.truncate(10);
    assert!(deliver(&mut d, at, forged).is_empty(), "truncated");
    assert_eq!(deliver(&mut d, at, peer_ring(Role::Responder, at)).len(), 1);
    // The same ring again, after the attempt it caused ended: a replay.
    d.handle(at + 31_000, Input::Contact(true));
    d.handle(at + 31_000, Input::Contact(false));
    assert!(deliver(&mut d, at + 31_000, peer_ring(Role::Responder, at)).is_empty(), "replay");
}

#[test]
fn a_forged_ring_does_not_poison_the_replay_memory() {
    let (mut d, _) = bell(Role::Initiator, Config::default());
    let sub = sub_of(&d.handle(T0, Input::Start));
    subscribed(&mut d, T0 + 100, sub);
    d.handle(T0 + 31_000, Input::Tick);
    let at = T0 + 60_000;
    // A transport predicts the next ring's created_at and sends a bad tag first.
    let mut bad = RingKeys::from_master(&MASTER).ring(Role::Responder, at / 1000);
    bad.tag[0] ^= 1;
    d.handle(at, Input::Transport(TransportEvent::Delivered { sub, bytes: bad.encode() }));
    let c = d.handle(at, Input::Transport(TransportEvent::Delivered { sub, bytes: peer_ring(Role::Responder, at) }));
    assert_eq!(attempts(&c).len(), 1);
}

#[test]
fn fruitless_ring_triggered_attempts_are_paced() {
    let (mut d, _) = bell(Role::Initiator, Config::default());
    let sub = sub_of(&d.handle(T0, Input::Start));
    subscribed(&mut d, T0 + 100, sub);
    d.handle(T0 + 31_000, Input::Tick);
    let mut now = T0 + 60_000;
    let ring = |d: &mut Doorbell, now| {
        attempts(&d.handle(now, Input::Transport(TransportEvent::Delivered { sub, bytes: peer_ring(Role::Responder, now) }))).len()
    };
    assert_eq!(ring(&mut d, now), 1);
    now += 30_000; // the attempt ends without contact: quiet for 30 s
    d.handle(now, Input::Tick);
    assert_eq!(ring(&mut d, now + 10_000), 0);
    now += 31_000;
    assert_eq!(ring(&mut d, now), 1);
    now += 30_000; // again without contact: quiet for 60 s
    d.handle(now, Input::Tick);
    assert_eq!(ring(&mut d, now + 45_000), 0);
    assert_eq!(ring(&mut d, now + 61_000), 1);
}

#[test]
fn it_listens_again_when_the_connection_looks_unwell_and_lingers_after_recovery() {
    let (mut d, _) = bell(Role::Initiator, Config::default());
    let sub = sub_of(&d.handle(T0, Input::Start));
    subscribed(&mut d, T0 + 100, sub);
    let c = d.handle(T0 + 20_000, Input::Handover);
    assert!(!c.iter().any(|c| matches!(c, Command::Close { .. })), "lingers");
    let c = d.handle(T0 + 30_001, Input::Tick);
    assert!(c.iter().any(|c| matches!(c, Command::Close { .. })), "stops after linger");
    assert!(!d.listening());
    let c = d.handle(T0 + 100_000, Input::PeerConnection(Health::Unwell));
    assert!(c.iter().any(|c| matches!(c, Command::Subscribe { .. })));
    assert_eq!(rings(&c), 1);
    assert_eq!(attempts(&c).len(), 1);
}

#[test]
fn keepalive_renewal_and_backoff() {
    let (mut d, _) = bell_with_keepalive(Role::Initiator, Config::default());
    let sub = sub_of(&d.handle(T0, Input::Start));
    // Held for 60 s only.
    d.handle(T0 + 100, Input::Transport(TransportEvent::Subscribed { sub, expires_at: (T0 + 60_100) / 1000 }));
    let c = d.handle(T0 + 30_100, Input::Tick);
    assert!(c.contains(&Command::Keepalive { sub }));
    assert!(c.iter().any(|c| matches!(c, Command::Subscribe { .. })), "renews 30 s before the end");
    let renewed = sub_of(&c);
    d.handle(T0 + 30_200, Input::Transport(TransportEvent::KeepaliveAnswered { sub }));
    let c = subscribed(&mut d, T0 + 30_300, renewed);
    assert!(c.contains(&Command::Close { sub }), "the old one closes once the new one is up");
    // The renewed one stops answering: dead after 30 + 10 s, then a backoff of about 1 s.
    let c = d.handle(T0 + 60_300, Input::Tick);
    assert!(c.contains(&Command::Keepalive { sub: renewed }));
    let c = d.handle(T0 + 70_300, Input::Tick);
    assert!(c.contains(&Command::Close { sub: renewed }));
    assert!(!c.iter().any(|c| matches!(c, Command::Subscribe { .. })));
    let retry = d.poll_timeout().unwrap();
    assert!((T0 + 71_100..=T0 + 71_500).contains(&retry), "{}", retry - T0);
    assert!(d.handle(retry, Input::Tick).iter().any(|c| matches!(c, Command::Subscribe { .. })));
}

#[test]
fn the_fallback_level_needs_a_healthy_doorbell_and_a_peer_that_rings() {
    let (mut d, _) = bell(Role::Initiator, Config { peer_rings: true, ..Config::default() });
    let c = d.handle(T0, Input::Start);
    assert!(c.contains(&Command::MaxLevel(5)));
    let sub = sub_of(&c);
    assert!(subscribed(&mut d, T0 + 100, sub).contains(&Command::MaxLevel(6)));
    assert!(d.handle(T0 + 100, Input::Transport(TransportEvent::Closed { sub })).contains(&Command::MaxLevel(5)));
    // Without knowing that the peer rings, never 6.
    let (mut d, _) = bell(Role::Initiator, Config::default());
    let sub = sub_of(&d.handle(T0, Input::Start));
    assert!(!subscribed(&mut d, T0 + 100, sub).contains(&Command::MaxLevel(6)));
}

#[test]
fn windows_ring_up_to_level_three() {
    let (mut d, _) = bell(Role::Responder, Config::default());
    d.handle(T0, Input::Start);
    d.handle(T0 + 31_000, Input::Tick);
    assert_eq!(rings(&d.handle(T0 + 60_000, Input::WindowStarted { level: 1 })), 1);
    assert_eq!(rings(&d.handle(T0 + 600_000, Input::WindowStarted { level: 4 })), 0);
    // During its own attempt a window starts nothing.
    let (mut d, _) = bell(Role::Responder, Config::default());
    d.handle(T0, Input::Start);
    d.handle(T0 + 2_000, Input::Tick); // the retry
    assert_eq!(rings(&d.handle(T0 + 10_000, Input::WindowStarted { level: 0 })), 0);
}

#[test]
fn the_configuration_is_checked() {
    assert!(Doorbell::new(&MASTER, Role::Initiator, Config { tolerance: 61, ..Config::default() }, 0).is_err());
    assert!(Doorbell::new(&MASTER, Role::Initiator, Config { rings_per_attempt: 3, ..Config::default() }, 0).is_err());
    assert!(Doorbell::new(&MASTER, Role::Initiator, Config { fallback_level: 7, ..Config::default() }, 0).is_err());
    assert!(Doorbell::new(&MASTER, Role::Initiator, Config { replay_memory: 59_000, ..Config::default() }, 0).is_err());
}

#[test]
fn pacing_comes_before_extending_an_active_attempt() {
    let (mut d, _) = bell(Role::Initiator, Config::default());
    let sub = sub_of(&d.handle(T0, Input::Start));
    subscribed(&mut d, T0 + 100, sub);
    d.handle(T0 + 31_000, Input::Tick);
    let at = T0 + 60_000;
    let ring = |d: &mut Doorbell, now| {
        attempts(&d.handle(now, Input::Transport(TransportEvent::Delivered { sub, bytes: peer_ring(Role::Responder, now) }))).len()
    };
    assert_eq!(ring(&mut d, at), 1);
    d.handle(at + 30_000, Input::Tick); // ends without contact: quiet for 30 s
    // A presence window has the client on the signaller: an active attempt.
    d.handle(at + 35_000, Input::Signaller(true));
    assert_eq!(ring(&mut d, at + 40_000), 0, "quiet: no extension either");
    assert_eq!(ring(&mut d, at + 61_000), 1, "after the quiet, a ring extends the active attempt");
}

/// Finding #34 (docs/security/README.md): a relay grants a Listen no
/// longer than the credential lives (doorbell-relay.md §5.2). A Listen
/// granted for less than `renew_ahead` is kept to its end: renewing it
/// would get the same end again, and renewed at once, in a loop of Listens
/// for the credential's last 30 s.
#[test]
fn a_listen_granted_less_than_renew_ahead_is_not_renewed_in_a_loop() {
    let (mut d, _) = bell(Role::Initiator, Config::default());
    let mut sub = sub_of(&d.handle(T0, Input::Start));
    let end = (T0 + 20_000) / 1000;
    let mut subscribes = 0;
    let mut now = T0;
    for _ in 0..50 {
        now += 100;
        let mut c = d.handle(now, Input::Transport(TransportEvent::Subscribed { sub, expires_at: end }));
        c.extend(d.handle(now, Input::Tick));
        if let Some(renewed) = c.iter().find_map(|c| if let Command::Subscribe { sub, .. } = c { Some(*sub) } else { None }) {
            subscribes += 1;
            sub = renewed;
        }
    }
    assert_eq!(subscribes, 0, "renewed {subscribes} times in 5 s");
    // At its end it is gone, and a new Listen follows the backoff.
    let c = d.handle(end * 1000, Input::Tick);
    assert!(c.contains(&Command::Close { sub }));
}

fn fallbacks(cmds: &[Command]) -> Vec<Option<u8>> {
    cmds.iter().filter_map(|c| if let Command::FallbackSchedule(f) = c { Some(*f) } else { None }).collect()
}

/// §8 "Back to the schedule": five minutes without a healthy subscription,
/// whatever the reason, asks for the schedule at the fallback level; a
/// healthy subscription ends it.
#[test]
fn five_minutes_without_a_healthy_doorbell_bring_back_the_schedule() {
    let (mut d, _) = bell(Role::Responder, Config::default());
    let sub = sub_of(&d.handle(T0, Input::Start));
    // Healthy at once: nothing to ask, however long.
    assert!(fallbacks(&subscribed(&mut d, T0 + 100, sub)).is_empty());
    assert!(fallbacks(&d.handle(T0 + 3_600_000, Input::Tick)).is_empty());

    // The subscription dies and every attempt to subscribe again fails.
    let lost = T0 + 3_600_000;
    let mut c = d.handle(lost, Input::Transport(TransportEvent::Closed { sub }));
    let mut now = lost;
    while now < lost + 300_000 {
        assert!(fallbacks(&c).is_empty(), "nothing before 5 minutes ({} ms)", now - lost);
        let next = d.poll_timeout().unwrap();
        assert!(next <= lost + 300_000, "the machine wakes for the deadline");
        now = next;
        c = d.handle(now, Input::Tick);
        if let Some(s) = c.iter().find_map(|c| if let Command::Subscribe { sub, .. } = c { Some(*sub) } else { None }) {
            let refused = d.handle(now, Input::Transport(TransportEvent::Closed { sub: s }));
            c.extend(refused);
        }
    }
    assert_eq!(now, lost + 300_000);
    assert_eq!(fallbacks(&c), vec![Some(6)], "at 5 minutes, the schedule at its slowest level");
    // Asked once.
    assert!(fallbacks(&d.handle(now + 60_000, Input::Tick)).is_empty());

    // A healthy subscription again ends it.
    let c = d.handle(now + 120_000, Input::Tick);
    let again = c.iter().find_map(|c| if let Command::Subscribe { sub, .. } = c { Some(*sub) } else { None });
    let again = again.unwrap_or_else(|| sub_of(&d.handle(d.poll_timeout().unwrap(), Input::Tick)));
    let t = d.poll_timeout().unwrap_or(now + 120_000).max(now + 120_000);
    assert_eq!(fallbacks(&subscribed(&mut d, t, again)), vec![None]);
}

/// A machine that stops listening (handover) ends the fallback; one that
/// never listened never asks.
#[test]
fn the_fallback_ends_when_listening_ends() {
    let (mut d, _) = bell(Role::Responder, Config::default());
    assert!(fallbacks(&d.handle(T0, Input::Tick)).is_empty());
    assert!(fallbacks(&d.handle(T0 + 600_000, Input::Tick)).is_empty(), "not listening: nothing");
    let sub = sub_of(&d.handle(T0 + 600_000, Input::Start));
    d.handle(T0 + 600_000, Input::Transport(TransportEvent::Closed { sub }));
    let mut c = Vec::new();
    let mut now = T0 + 600_000;
    while fallbacks(&c).is_empty() {
        now = d.poll_timeout().unwrap();
        c = d.handle(now, Input::Tick);
        if let Some(s) = c.iter().find_map(|c| if let Command::Subscribe { sub, .. } = c { Some(*sub) } else { None }) {
            c.extend(d.handle(now, Input::Transport(TransportEvent::Closed { sub: s })));
        }
        assert!(now <= T0 + 900_000);
    }
    assert_eq!(fallbacks(&c), vec![Some(6)]);
    d.handle(now + 1, Input::Handover);
    let c = d.handle(now + 20_000, Input::Tick);
    assert_eq!(fallbacks(&c), vec![None], "after the linger, it stops listening");
}

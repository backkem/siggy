//! Two machines over simulated doorbell transports (lossy, delaying, down
//! for stretches) and a simulated signaller with the presence schedule.
//! Properties:
//!
//! 1. whenever one transport delivers, two peers meet within 10 s of the
//!    second arrival (specs/doorbell.md §12, bound 1);
//! 2. a machine never runs two attempts at once for its room: every
//!    `AttemptNow` during an active attempt only extends it;
//! 3. with every transport down, the machine keeps the schedule at its
//!    normal level, and the schedule alone brings the peers together within
//!    the waiting peer's period (specs/doorbell.md §8);
//! 4. no input, from a transport or a peer, in any order, makes it panic.
#![allow(clippy::unwrap_used)]

use std::cmp::Reverse;
use std::collections::{BTreeMap, BinaryHeap};

use proptest::prelude::*;
use siggy_doorbell::{Command, Config, Doorbell, Health, Input, Millis, RingKeys, SubId, TransportConfig, TransportEvent};
use siggy_proto::Role;

const SEC: u64 = 1_000;
const T0: Millis = 1_800_000_000_000;
const STEP: u64 = 100;
const MASTER: [u8; 32] = [3; 32];

/// The presence schedule (specs/presence-schedule.md §2, §3), in ms:
/// `(start, end, level)` of each window from `since` until `until`.
fn windows(phase: u64, cap: u8, since: u64, until: u64) -> Vec<(u64, u64, u8)> {
    let period = |l: u8| (30 * SEC) << l;
    let slot_at_or_after = |l: u8, t: u64| {
        let p = period(l);
        let b = t - t % p + phase % p;
        if b >= t { b } else { b + p }
    };
    let (mut out, mut level, mut count, mut next) = (Vec::new(), 0u8, 0, since - 25 * SEC + 1);
    loop {
        let slot = slot_at_or_after(level, next);
        if slot - 5 * SEC > until {
            return out;
        }
        out.push((slot - 5 * SEC, slot + 25 * SEC, level));
        next = slot + 1;
        if level < cap {
            count += 1;
            if count == 2 {
                level += 1;
                count = 0;
            }
        }
    }
}

struct Rng(u64);
impl Rng {
    fn next(&mut self) -> u64 {
        self.0 = self.0.wrapping_add(0x9e37_79b9_7f4a_7c15);
        let mut z = self.0;
        z = (z ^ (z >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
        z ^ (z >> 31)
    }
    fn between(&mut self, lo: u64, hi: u64) -> u64 {
        lo + self.next() % (hi - lo + 1)
    }
    fn chance(&mut self, per_mille: u64) -> bool {
        self.next() % 1000 < per_mille
    }
}

#[derive(Clone, Debug)]
struct TransportSim {
    down: Vec<(u64, u64)>,
    loss: u64,
    dup: u64,
    delay: (u64, u64),
}

impl TransportSim {
    fn perfect() -> Self {
        TransportSim { down: vec![], loss: 0, dup: 0, delay: (50, 500) }
    }
    fn dead() -> Self {
        TransportSim { down: vec![(0, u64::MAX)], loss: 1000, dup: 0, delay: (50, 500) }
    }
    fn is_down(&self, t: u64) -> bool {
        self.down.iter().any(|&(s, e)| s <= t && t < e)
    }
    fn alive_since(&self, born: u64, t: u64) -> bool {
        !self.down.iter().any(|&(s, e)| s < t && born < e)
    }
}

struct Peer {
    db: Doorbell,
    arrive: u64,
    started: bool,
    windows: BTreeMap<u8, Vec<(u64, u64, u8)>>,
    level: u8,
    levels_seen: Vec<u8>,
    attempt_until: u64,
    connected_since: Option<u64>,
    latency: u64,
}

impl Peer {
    fn in_window(&self, t: u64) -> Option<u8> {
        self.windows.get(&self.level).and_then(|ws| ws.iter().find(|w| w.0 <= t && t < w.1)).map(|w| w.2)
    }
    fn connected(&self, t: u64) -> bool {
        self.started && (self.in_window(t).is_some() || t < self.attempt_until)
    }
    fn subscribed(&self, t: u64) -> bool {
        self.connected_since.is_some_and(|s| t >= s + self.latency)
    }
}

struct Sim {
    rng: Rng,
    transports: Vec<TransportSim>,
    peers: Vec<Peer>,
    subs: BTreeMap<(usize, SubId), (usize, u64)>,
    queue: BinaryHeap<Reverse<(u64, u64, usize, Ev)>>,
    seq: u64,
}

#[derive(Clone, PartialEq, Eq, PartialOrd, Ord, Debug)]
enum Ev {
    Subscribed(SubId, u64),
    Delivered(SubId, Vec<u8>),
    Answered(SubId),
    Closed(SubId),
}

impl Sim {
    /// Peer 0 has waited for two days; peer 1 arrives at `arrive`.
    fn new(seed: u64, transports: Vec<TransportSim>, arrive: u64, roles: [Role; 2], peer_rings: bool) -> Sim {
        let mut rng = Rng(seed);
        let phase = rng.between(0, 1919) * SEC;
        let horizon = arrive + 40 * 60 * SEC;
        let config = Config { peer_rings, ..Config::default() };
        let mut peers = Vec::new();
        for (i, role) in roles.iter().enumerate() {
            let mut db = Doorbell::new(&MASTER, *role, config, rng.next()).unwrap();
            for _ in &transports {
                db.add_transport(TransportConfig::RELAY);
            }
            let (since, at) = if i == 0 { (T0 - 2 * 86_400 * SEC, T0) } else { (arrive, arrive) };
            let windows = [5u8, 6].iter().map(|&cap| (cap, windows(phase, cap, since, horizon))).collect();
            peers.push(Peer {
                db,
                arrive: at,
                started: false,
                windows,
                level: 5,
                levels_seen: vec![],
                attempt_until: 0,
                connected_since: None,
                latency: rng.between(500, 2_000),
            });
        }
        Sim { rng, transports, peers, subs: BTreeMap::new(), queue: BinaryHeap::new(), seq: 0 }
    }

    fn push(&mut self, at: u64, peer: usize, ev: Ev) {
        self.seq += 1;
        self.queue.push(Reverse((at, self.seq, peer, ev)));
    }

    fn feed(&mut self, p: usize, t: u64, input: Input) {
        let cmds = self.peers[p].db.handle(t, input);
        self.run(p, t, cmds);
    }

    fn run(&mut self, p: usize, t: u64, cmds: Vec<Command>) {
        for c in cmds {
            match c {
                Command::Subscribe { transport, sub } => {
                    let tr = self.transports[transport.0 as usize].clone();
                    let d = self.rng.between(tr.delay.0, tr.delay.1);
                    if tr.is_down(t) {
                        self.push(t + d, p, Ev::Closed(sub));
                    } else {
                        self.subs.insert((p, sub), (transport.0 as usize, t + d));
                        self.push(t + d, p, Ev::Subscribed(sub, (t + d) / SEC + 4 * 3600));
                    }
                }
                Command::Close { sub } => {
                    self.subs.remove(&(p, sub));
                }
                Command::Keepalive { sub } => {
                    if let Some(&(ti, born)) = self.subs.get(&(p, sub)) {
                        let tr = self.transports[ti].clone();
                        if tr.alive_since(born, t) {
                            let d = self.rng.between(tr.delay.0, tr.delay.1);
                            self.push(t + d, p, Ev::Answered(sub));
                        }
                    }
                }
                Command::Publish { transport, ring } => {
                    let ti = transport.0 as usize;
                    let tr = self.transports[ti].clone();
                    if tr.is_down(t) || self.rng.chance(tr.loss) {
                        continue;
                    }
                    let targets: Vec<(usize, SubId)> = self
                        .subs
                        .iter()
                        .filter(|&(&(q, _), &(tj, born))| q != p && tj == ti && born <= t && tr.alive_since(born, t))
                        .map(|(&k, _)| k)
                        .collect();
                    for (q, sub) in targets {
                        let d = self.rng.between(tr.delay.0, tr.delay.1);
                        self.push(t + d, q, Ev::Delivered(sub, ring.clone()));
                        if self.rng.chance(tr.dup) {
                            let d2 = self.rng.between(tr.delay.0, 3 * tr.delay.1);
                            self.push(t + d2, q, Ev::Delivered(sub, ring.clone()));
                        }
                    }
                }
                Command::AttemptNow { until, .. } => {
                    let peer = &mut self.peers[p];
                    // Property 2: during an active attempt, only an extension.
                    if peer.attempt_until > t {
                        assert!(until >= peer.attempt_until, "a second attempt while one was active");
                    }
                    peer.attempt_until = peer.attempt_until.max(until);
                }
                Command::MaxLevel(l) => {
                    self.peers[p].level = l;
                    self.peers[p].levels_seen.push(l);
                }
                _ => {}
            }
        }
    }

    /// Runs until first contact or `until`; returns the contact time.
    fn run_until(&mut self, until: u64) -> Option<u64> {
        let mut t = T0 - 120 * SEC;
        while t < until {
            while self.queue.peek().is_some_and(|Reverse((at, ..))| *at <= t) {
                let Reverse((_, _, p, ev)) = self.queue.pop().unwrap();
                let ev = match ev {
                    Ev::Subscribed(sub, expires_at) => TransportEvent::Subscribed { sub, expires_at },
                    Ev::Delivered(sub, bytes) => TransportEvent::Delivered { sub, bytes },
                    Ev::Answered(sub) => TransportEvent::KeepaliveAnswered { sub },
                    Ev::Closed(sub) => TransportEvent::Closed { sub },
                };
                self.feed(p, t, Input::Transport(ev));
            }
            for p in 0..self.peers.len() {
                if !self.peers[p].started && t >= self.peers[p].arrive {
                    self.peers[p].started = true;
                    self.feed(p, t, Input::Start);
                }
                if !self.peers[p].started {
                    continue;
                }
                let starting = {
                    let peer = &self.peers[p];
                    peer.windows.get(&peer.level).and_then(|ws| ws.iter().find(|w| w.0 + STEP > t && w.0 <= t)).map(|w| w.2)
                };
                if let Some(level) = starting {
                    self.feed(p, t, Input::WindowStarted { level });
                }
                let on = self.peers[p].connected(t);
                if on != self.peers[p].connected_since.is_some() {
                    self.peers[p].connected_since = on.then_some(t);
                    self.feed(p, t, Input::Signaller(on));
                }
                if self.peers[p].db.poll_timeout().is_some_and(|w| w <= t) {
                    self.feed(p, t, Input::Tick);
                }
            }
            if self.peers.iter().all(|p| p.subscribed(t)) {
                for p in 0..self.peers.len() {
                    self.feed(p, t, Input::Contact(true));
                }
                return Some(t);
            }
            t += STEP;
        }
        None
    }
}

fn roles(first_initiator: bool) -> [Role; 2] {
    if first_initiator { [Role::Initiator, Role::Responder] } else { [Role::Responder, Role::Initiator] }
}

fn any_transport() -> impl Strategy<Value = TransportSim> {
    (0u64..=1000, 0u64..=300, 0u64..3_000, proptest::collection::vec((0u64..3_600, 0u64..1_800), 0..4)).prop_map(
        |(loss, dup, delay, downs)| TransportSim {
            down: downs.into_iter().map(|(s, l)| (T0 - 600 * SEC + s * SEC, T0 - 600 * SEC + (s + l) * SEC)).collect(),
            loss,
            dup,
            delay: (50, 50 + delay),
        },
    )
}

proptest! {
    #![proptest_config(ProptestConfig::with_cases(48))]

    /// Properties 1 and 2: one transport delivers, the other does anything.
    #[test]
    fn one_delivering_transport_meets_within_ten_seconds(
        seed in any::<u64>(),
        gap in 60u64..3_600,
        other in any_transport(),
        perfect_first in any::<bool>(),
        first_initiator in any::<bool>(),
        peer_rings in any::<bool>(),
    ) {
        let ts = if perfect_first { vec![TransportSim::perfect(), other] } else { vec![other, TransportSim::perfect()] };
        let arrive = T0 + gap * SEC;
        let mut sim = Sim::new(seed, ts, arrive, roles(first_initiator), peer_rings);
        let met = sim.run_until(arrive + 60 * SEC);
        prop_assert!(met.is_some(), "no contact within a minute");
        prop_assert!(met.unwrap() - arrive <= 10 * SEC, "contact after {} ms", met.unwrap() - arrive);
    }

    /// Properties 2 and 3: every transport down.
    #[test]
    fn with_every_transport_down_the_schedule_still_fires(
        seed in any::<u64>(),
        gap in 60u64..7_200,
        first_initiator in any::<bool>(),
    ) {
        let arrive = T0 + gap * SEC;
        let mut sim = Sim::new(seed, vec![TransportSim::dead(), TransportSim::dead()], arrive, roles(first_initiator), true);
        let met = sim.run_until(arrive + 20 * 60 * SEC);
        prop_assert!(sim.peers.iter().all(|p| p.levels_seen.iter().all(|&l| l == 5)));
        prop_assert!(met.is_some(), "no contact");
        // The waiting peer's next slot at level 5, its lead, a connection.
        prop_assert!(met.unwrap() - arrive <= 960 * SEC + 7 * SEC, "contact after {} s", (met.unwrap() - arrive) / SEC);
    }
}

#[derive(Clone, Debug)]
enum Fuzz {
    Tick,
    Start,
    GiveUp,
    Health(u8),
    Handover,
    Contact(bool),
    Signaller(bool),
    Window(u8),
    Network,
    Subscribed(u64, u64),
    Bytes(u64, Vec<u8>),
    Ring(u64, u8, u64),
    Answered(u64),
    Closed(u64),
}

fn fuzz() -> impl Strategy<Value = Fuzz> {
    prop_oneof![
        Just(Fuzz::Tick),
        Just(Fuzz::Start),
        Just(Fuzz::GiveUp),
        (0u8..3).prop_map(Fuzz::Health),
        Just(Fuzz::Handover),
        any::<bool>().prop_map(Fuzz::Contact),
        any::<bool>().prop_map(Fuzz::Signaller),
        any::<u8>().prop_map(Fuzz::Window),
        Just(Fuzz::Network),
        (0u64..8, any::<u64>()).prop_map(|(s, e)| Fuzz::Subscribed(s, e)),
        (0u64..8, proptest::collection::vec(any::<u8>(), 0..100)).prop_map(|(s, b)| Fuzz::Bytes(s, b)),
        (0u64..8, 0u8..3, 0u64..200).prop_map(|(s, r, d)| Fuzz::Ring(s, r, d)),
        (0u64..8).prop_map(Fuzz::Answered),
        (0u64..8).prop_map(Fuzz::Closed),
    ]
}

proptest! {
    #![proptest_config(ProptestConfig::with_cases(512))]

    /// Property 4: any inputs in any order, at any times, never panic; the
    /// machine's own invariant holds throughout.
    #[test]
    fn no_input_makes_it_panic(
        steps in proptest::collection::vec((0u64..120_000, fuzz()), 0..120),
        start in any::<u64>(),
        transports in 0usize..3,
    ) {
        let mut d = Doorbell::new(&MASTER, Role::Initiator, Config { peer_rings: true, ..Config::default() }, start).unwrap();
        for i in 0..transports {
            d.add_transport(TransportConfig { publish_needs_subscription: i == 1, keepalive: i != 2 });
        }
        let keys = RingKeys::from_master(&MASTER);
        let mut now = start % (u64::MAX / 2);
        let mut until = 0;
        for (dt, f) in steps {
            now = now.saturating_add(dt);
            let input = match f {
                Fuzz::Tick => Input::Tick,
                Fuzz::Start => Input::Start,
                Fuzz::GiveUp => Input::GiveUp,
                Fuzz::Health(h) => Input::PeerConnection([Health::Well, Health::Unwell, Health::Failed][h as usize]),
                Fuzz::Handover => Input::Handover,
                Fuzz::Contact(c) => Input::Contact(c),
                Fuzz::Signaller(s) => Input::Signaller(s),
                Fuzz::Window(l) => Input::WindowStarted { level: l },
                Fuzz::Network => Input::NetworkChanged,
                Fuzz::Subscribed(s, e) => Input::Transport(TransportEvent::Subscribed { sub: SubId(s), expires_at: e }),
                Fuzz::Bytes(s, b) => Input::Transport(TransportEvent::Delivered { sub: SubId(s), bytes: b }),
                Fuzz::Ring(s, r, d) => {
                    let role = if r == 0 { Role::Initiator } else { Role::Responder };
                    let at = (now / 1000).saturating_sub(d);
                    Input::Transport(TransportEvent::Delivered { sub: SubId(s), bytes: keys.ring(role, at).encode() })
                }
                Fuzz::Answered(s) => Input::Transport(TransportEvent::KeepaliveAnswered { sub: SubId(s) }),
                Fuzz::Closed(s) => Input::Transport(TransportEvent::Closed { sub: SubId(s) }),
            };
            for c in d.handle(now, input) {
                if let Command::AttemptNow { until: u, .. } = c {
                    if until > now {
                        prop_assert!(u >= until);
                    }
                    until = until.max(u);
                }
            }
            let _ = d.poll_timeout();
            let _ = d.max_level();
        }
    }
}

/// A control for property 1: without a delivering transport, meeting within
/// 10 s of arrival is luck (the waiting peer's window happens to be open),
/// so the harness does tell a working doorbell from a dead one.
#[test]
fn without_rings_meeting_in_ten_seconds_is_the_exception() {
    let mut quick = 0;
    for seed in 0..40u64 {
        let arrive = T0 + (600 + seed * 97) * SEC;
        let mut sim = Sim::new(seed, vec![TransportSim::dead()], arrive, roles(seed % 2 == 0), true);
        let met = sim.run_until(arrive + 20 * 60 * SEC).unwrap();
        if met - arrive <= 10 * SEC {
            quick += 1;
        }
    }
    assert!(quick <= 6, "{quick} of 40 met within 10 s without a doorbell");
}

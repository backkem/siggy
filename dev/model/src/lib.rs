//! A timing model of rendezvous: the presence schedule alone, against the
//! schedule with a doorbell ([`specs/doorbell.md`]).
//!
//! The model draws random arrivals, builds each peer's presence on the
//! signaller from the presence schedule (`specs/presence-schedule.md`), adds
//! the doorbell's rings, transport outages, lost rings and sockets that die
//! silently, and measures the time from the second arrival to first contact.
//! It also states what a waiting peer costs per day. It runs no protocol code:
//! it is the arithmetic of who is connected when, at millisecond resolution,
//! with a seeded generator so that every run prints the same table.
//!
//! The schedule here is a copy of the client's (`siggy_client::schedule`)
//! that also allows levels above 6; a test checks the two agree on every
//! level the client allows.
//!
//! It does not run `siggy-doorbell`'s machine, whose step-by-step state does
//! not fit this interval arithmetic cheaply; it takes the machine's defaults
//! instead. What it leaves out: subscription renewals, backoff jitter, the
//! replay memory and pacing (no row has spurious rings). It treats a
//! ring-triggered attempt as running 30 s from the ring, which the machine's
//! rule that a ring extends an active attempt (specs/doorbell.md §6.4) makes
//! true. `siggy-doorbell`'s `tests/sim.rs` runs the real machine for the
//! bounds.
//!
//! [`specs/doorbell.md`]: ../../specs/doorbell.md
#![forbid(unsafe_code)]

pub mod rng;
pub mod schedule;

use rng::Rng;
use schedule::{Iv, first_overlap, merge, period_ms, presence, windows};

const SECOND: u64 = 1_000;
const MINUTE: u64 = 60 * SECOND;
const HOUR: u64 = 60 * MINUTE;
const DAY: u64 = 24 * HOUR;

/// An arbitrary epoch for the model's clock, far from zero so that nothing
/// saturates (2027-01-15, in milliseconds).
const T0: u64 = 1_800_000_000 * SECOND;

/// The largest clock difference between two peers (presence-schedule.md §4: under 10 s).
const MAX_SKEW_MS: u64 = 9 * SECOND;

/// A page's listening socket dies this many times as often as a machine's
/// (sleep, a change of network): case B.
pub const PAGE_DEATH_FACTOR: f64 = 4.0;

/// How long a peer stays on the signaller for one ring-triggered attempt
/// (`specs/doorbell.md` §6.5: one connection at the minimum age).
pub const ATTEMPT_MS: u64 = D.attempt;

/// The machine's defaults (siggy-doorbell), which the model takes rather
/// than copying.
const D: siggy_doorbell::Config = siggy_doorbell::Config::DEFAULT;

/// How the first peer's arrival precedes the second's.
#[derive(Clone, Copy, Debug)]
pub enum Gap {
    /// Uniform on a logarithmic scale between two gaps (milliseconds).
    LogUniform(u64, u64),
    /// Uniform between two gaps (milliseconds).
    Uniform(u64, u64),
}

impl Gap {
    fn draw(self, r: &mut Rng) -> u64 {
        match self {
            Gap::LogUniform(lo, hi) => {
                let (l, h) = ((lo as f64).ln(), (hi as f64).ln());
                (l + (h - l) * r.unit()).exp() as u64
            }
            Gap::Uniform(lo, hi) => r.between(lo, hi),
        }
    }
}

/// The doorbell, its transport and its faults. `None` in a [`Row`] is the
/// schedule alone.
#[derive(Clone, Copy, Debug)]
pub struct Doorbell {
    /// The listener's schedule cap while its doorbell is healthy
    /// (`specs/doorbell.md` §8). While it is known unhealthy the listener
    /// also keeps the slots of the normal cap (5).
    pub fallback_level: u8,
    /// Share of rings lost, each independently.
    pub loss: f64,
    /// Share of time the doorbell transport is down for everyone.
    pub down_share: f64,
    /// Mean length of one outage (milliseconds).
    pub mean_down_ms: u64,
    /// Listening sockets that die silently per day (address translators,
    /// proxies, relay restarts), each found by the keepalive.
    pub deaths_per_day: f64,
    /// A second ring this long after the first, if there is no contact yet;
    /// `None`: one ring only.
    pub retry_ms: Option<u64>,
    /// Also ring once at the start of each of one's own presence windows up
    /// to this level, while there is no contact; `None`: never.
    pub ring_to_level: Option<u8>,
    /// Keepalive: one ping this often (milliseconds) ...
    pub ping_ms: u64,
    /// ... answered within this (milliseconds), or the socket is dead.
    pub pong_timeout_ms: u64,
    /// The connection age a listen connection is granted (milliseconds).
    pub listen_age_ms: u64,
    /// Case C: whether a peer listens again as soon as the peer connection
    /// looks unwell (true) or only once it has failed (false).
    pub listen_when_unwell: bool,
}

impl Doorbell {
    /// The relay's doorbell with nothing going wrong, and the proposed
    /// defaults of `specs/doorbell.md`.
    pub const IDEAL: Doorbell = Doorbell {
        fallback_level: D.fallback_level,
        loss: 0.0,
        down_share: 0.0,
        mean_down_ms: 30 * MINUTE,
        deaths_per_day: 0.0,
        retry_ms: Some(D.ring_retry),
        ring_to_level: Some(D.ring_levels),
        ping_ms: D.keepalive,
        pong_timeout_ms: D.keepalive_timeout,
        listen_age_ms: 4 * HOUR,
        listen_when_unwell: true,
    };
}

/// Which situation a row models.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Case {
    /// The arrivals that reproduce the specification's quoted simulation.
    Baseline,
    /// (A) An always-on machine that has waited for hours, and a page that
    /// turns up.
    AlwaysOnAndPage,
    /// (B) Two pages opened hours apart, both still running.
    TwoPages,
    /// (C) Two always-on machines that were connected; one restarts.
    Restart,
}

impl Case {
    /// The row label's first column.
    pub fn name(self) -> &'static str {
        match self {
            Case::Baseline => "baseline",
            Case::AlwaysOnAndPage => "A machine+page",
            Case::TwoPages => "B two pages",
            Case::Restart => "C restart",
        }
    }
}

/// One line of the table.
#[derive(Clone, Copy, Debug)]
pub struct Row {
    /// The situation.
    pub case: Case,
    /// What varies, in a few words.
    pub label: &'static str,
    /// The doorbell, or `None` for the schedule alone.
    pub doorbell: Option<Doorbell>,
}

/// What a row measured.
#[derive(Clone, Debug)]
pub struct Outcome {
    /// Seconds from the second arrival to first contact, sorted.
    pub waits_s: Vec<f64>,
    /// Trials in which the wait exceeded the bound the configuration promises.
    pub over_bound: usize,
    /// The bound, in seconds.
    pub bound_s: f64,
    /// A waiting peer's signaller connections per day.
    pub signaller_per_day: f64,
    /// A waiting peer's doorbell connections per day.
    pub doorbell_per_day: f64,
    /// A waiting peer's keepalive pings per day.
    pub pings_per_day: f64,
}

impl Outcome {
    /// The `q` quantile (0 to 1) of the waits, in seconds (nearest rank).
    pub fn quantile(&self, q: f64) -> f64 {
        let n = self.waits_s.len();
        if n == 0 {
            return f64::NAN;
        }
        let i = ((q * n as f64).ceil() as usize).clamp(1, n) - 1;
        self.waits_s[i]
    }

    /// The median wait, in seconds.
    pub fn median(&self) -> f64 {
        self.quantile(0.5)
    }

    /// The 95th percentile wait, in seconds.
    pub fn p95(&self) -> f64 {
        self.quantile(0.95)
    }

    /// The longest wait, in seconds.
    pub fn worst(&self) -> f64 {
        self.waits_s.last().copied().unwrap_or(f64::NAN)
    }
}

/// Latencies, the same in every row.
#[derive(Clone, Copy, Debug)]
pub struct Latency {
    /// From deciding to connect to `Subscribed`: TLS, admission, the request.
    pub connect: (u64, u64),
    /// From deciding to ring to the ring leaving the relay: admission and the request.
    pub ring: (u64, u64),
    /// From the relay to a listener.
    pub deliver: (u64, u64),
}

/// The latencies the table uses.
pub const LATENCY: Latency = Latency { connect: (500, 2 * SECOND), ring: (300, 1_500), deliver: (50, 300) };

/// The baseline's arrivals: gaps log-uniform from 10 s to 3 days, and each
/// peer's maximum level drawn from 3 to 6. These inputs are a reconstruction:
/// the original simulation was not kept, and these reproduce its quoted
/// figures (median 92 s, 95th percentile about 15 minutes; see `calibrate`).
pub const BASELINE_GAP: Gap = Gap::LogUniform(10 * SECOND, 3 * DAY);
/// The baseline's maximum levels, drawn uniformly per peer.
pub const BASELINE_LEVELS: &[u8] = &[3, 4, 5, 6];

/// One peer as the model sees it, in true time.
struct Peer {
    /// Subscribed on the signaller (merged intervals).
    present: Vec<Iv>,
    /// Its doorbell subscription is not live (rings to it are lost).
    deaf: Vec<Iv>,
    /// When it rings, in order; each ring after the first is sent only if
    /// there is no contact yet.
    rings: Vec<u64>,
}

fn inside(ivs: &[Iv], t: u64) -> bool {
    ivs.iter().any(|&(s, e)| s <= t && t < e)
}

/// Down intervals of an alternating up/down process over `[from, to)`.
fn outages(r: &mut Rng, d: &Doorbell, from: u64, to: u64) -> Vec<Iv> {
    if d.down_share <= 0.0 {
        return Vec::new();
    }
    let mean_down = d.mean_down_ms as f64;
    let mean_up = mean_down * (1.0 - d.down_share) / d.down_share;
    let mut down = r.unit() < d.down_share;
    let mut t = from;
    let mut out = Vec::new();
    while t < to {
        let len = r.exp(if down { mean_down } else { mean_up }).max(1.0) as u64;
        if down {
            out.push((t, t + len));
        }
        t += len;
        down = !down;
    }
    out
}

/// A listener's doorbell over `[from, to)`: when it cannot hear rings, and
/// when it knows that (and so keeps the normal cap's slots).
fn listener(r: &mut Rng, d: &Doorbell, l: &Latency, down: &[Iv], from: u64, to: u64) -> (Vec<Iv>, Vec<Iv>) {
    let mut deaf = Vec::new();
    let mut unhealthy = Vec::new();
    let detect = |r: &mut Rng| r.between(0, d.ping_ms) + d.pong_timeout_ms;
    for &(s, e) in down {
        // Reconnect attempts back off to 60 s; one lands somewhere in the
        // last backoff interval after the transport returns.
        let back = r.between(0, (e - s).min(60 * SECOND)) + r.between(l.connect.0, l.connect.1);
        deaf.push((s, e + back));
        let found = s + detect(r);
        if found < e + back {
            unhealthy.push((found, e + back));
        }
    }
    if d.deaths_per_day > 0.0 {
        let mean = DAY as f64 / d.deaths_per_day;
        let mut t = from + r.exp(mean) as u64;
        while t < to {
            let found = t + detect(r);
            let back = found + r.between(l.connect.0, l.connect.1);
            deaf.push((t, back));
            unhealthy.push((found, back));
            t += r.exp(mean) as u64;
        }
    }
    (merge(deaf), merge(unhealthy))
}

/// The time of first contact, from both peers' presence and their rings.
fn contact(r: &mut Rng, peers: &[Peer; 2], down: &[Iv], loss: f64, l: &Latency, from: u64) -> u64 {
    let mut best = first_overlap(&peers[0].present, &peers[1].present, from).unwrap_or(u64::MAX);
    // Every ring of both peers, in time order; each needs no contact before it.
    let mut rings: Vec<(u64, usize)> = peers.iter().enumerate().flat_map(|(i, p)| p.rings.iter().map(move |&t| (t, i))).collect();
    rings.sort_unstable();
    for (t, i) in rings {
        if t >= best {
            break;
        }
        let lost = r.unit() < loss;
        let at = t + r.between(l.deliver.0, l.deliver.1);
        let other = &peers[1 - i];
        if lost || inside(down, t) || inside(&other.deaf, at) {
            continue;
        }
        // The listener starts a 30-second attempt at once; the ringer is
        // present, since it rings during its own attempt.
        let joined = at + r.between(l.connect.0, l.connect.1);
        let attempt = [(joined, at + ATTEMPT_MS)];
        if let Some(c) = first_overlap(&attempt, &peers[i].present, t) {
            best = best.min(c);
        }
    }
    best
}

/// Rings a peer sends from `since`: once on arrival, the retry, and once at
/// each own window up to `ring_to_level`.
fn ring_times(r: &mut Rng, d: &Doorbell, l: &Latency, since: u64, own: &[schedule::Window], skew: i64) -> Vec<u64> {
    let first = since + r.between(l.ring.0, l.ring.1);
    let mut out = vec![first];
    if let Some(retry) = d.retry_ms {
        out.push(first + retry);
    }
    if let Some(top) = d.ring_to_level {
        for w in own.iter().skip(1) {
            if w.level > top {
                break;
            }
            let start = schedule::to_true(w.start, skew).max(since);
            out.push(start + r.between(l.ring.0, l.ring.1));
        }
    }
    out.sort_unstable();
    out
}

/// The schedule's promise (presence-schedule.md §4): a peer that starts
/// waiting at `t` meets the one already waiting by that one's next slot at or
/// after `t`, which is at most one period of its level away. Returned as a
/// wait from `t`: the newcomer, its clock up to 9 s behind, may join that
/// window up to 4 s after the slot, then needs a connection.
fn bound_from(first: &[schedule::Window], skew: i64, t: u64) -> u64 {
    let slot = first.iter().map(|w| schedule::to_true(w.slot, skew)).find(|&s| s >= t).unwrap_or(u64::MAX / 2);
    slot - t + MAX_SKEW_MS - schedule::BEFORE_MS + LATENCY.connect.1
}

/// Runs one row for `trials` arrivals from `seed`.
pub fn run(row: &Row, trials: usize, seed: u64) -> Outcome {
    let mut r = Rng::new(seed);
    let l = LATENCY;
    let mut waits = Vec::with_capacity(trials);
    let mut over = 0;
    let mut worst_bound = 0u64;
    for _ in 0..trials {
        let (wait, bound) = match row.case {
            Case::Restart => restart(&mut r, row, &l),
            _ => arrival(&mut r, row, &l),
        };
        if wait > bound {
            over += 1;
        }
        worst_bound = worst_bound.max(bound);
        waits.push(wait as f64 / SECOND as f64);
    }
    waits.sort_by(f64::total_cmp);
    let (signaller, doorbell, pings) = cost(row);
    Outcome {
        waits_s: waits,
        over_bound: over,
        bound_s: worst_bound as f64 / SECOND as f64,
        signaller_per_day: signaller,
        doorbell_per_day: doorbell,
        pings_per_day: pings,
    }
}

/// Cases A, B and the baseline: a first peer that waits, a second that
/// arrives. Returns the wait and its bound, in milliseconds.
fn arrival(r: &mut Rng, row: &Row, l: &Latency) -> (u64, u64) {
    arrival_with(r, row, l, BASELINE_GAP, BASELINE_LEVELS)
}

fn arrival_with(r: &mut Rng, row: &Row, l: &Latency, base_gap: Gap, base_levels: &[u8]) -> (u64, u64) {
    let (gap, max_a, max_b, deaths_scale) = match row.case {
        Case::Baseline => {
            let a = base_levels[r.below(base_levels.len() as u64) as usize];
            let b = base_levels[r.below(base_levels.len() as u64) as usize];
            (base_gap, a, b, 1.0)
        }
        Case::AlwaysOnAndPage => (Gap::Uniform(HOUR, 3 * DAY), 5, 5, 1.0),
        // A page on a laptop or phone loses its socket more often (sleep, a
        // change of network) than a machine on a wire.
        Case::TwoPages => (Gap::Uniform(HOUR, 12 * HOUR), 5, 5, PAGE_DEATH_FACTOR),
        Case::Restart => unreachable!("restart() handles case C"),
    };
    let phase = r.below(1920) * SECOND;
    let t_a = T0 + r.below(DAY);
    let t_b = t_a + gap.draw(r);
    // The second peer's clock is off by up to 9 s either way.
    let skew = r.between(0, 2 * MAX_SKEW_MS) as i64 - MAX_SKEW_MS as i64;
    let c_a = r.between(l.connect.0, l.connect.1);
    let c_b = r.between(l.connect.0, l.connect.1);
    let horizon = t_b + 2 * period_ms(7) + HOUR;

    let cap_a = row.doorbell.map_or(max_a, |d| d.fallback_level.max(max_a));
    let wa = windows(phase, cap_a, t_a, horizon);
    let b_since_local = schedule::to_local(t_b, skew);
    let wb = windows(phase, max_b, b_since_local, schedule::to_local(horizon, skew));
    let present_b = presence(&wb, skew, t_b, c_b);

    let Some(mut d) = row.doorbell else {
        let present_a = presence(&wa, 0, t_a, c_a);
        let peers = [
            Peer { present: present_a, deaf: Vec::new(), rings: Vec::new() },
            Peer { present: present_b, deaf: Vec::new(), rings: Vec::new() },
        ];
        return (contact(r, &peers, &[], 0.0, l, t_b) - t_b, bound_from(&wa, 0, t_b));
    };
    d.deaths_per_day *= deaths_scale;
    let from = t_b.saturating_sub(4 * HOUR);
    let down = outages(r, &d, from, horizon);
    let (deaf_a, unhealthy_a) = listener(r, &d, l, &down, from, horizon);
    // The listener keeps its fallback cap's windows always, and the normal
    // cap's while it knows its doorbell is unhealthy.
    let mut present_a = presence(&wa, 0, t_a, c_a);
    if cap_a > max_a {
        let normal = windows(phase, max_a, t_a, horizon);
        let extra: Vec<schedule::Window> =
            normal.into_iter().filter(|w| unhealthy_a.iter().any(|&(s, e)| w.start < e && s < w.end)).collect();
        present_a.extend(presence(&extra, 0, t_a, c_a));
        present_a = merge(present_a);
    }
    let rings_b = ring_times(r, &d, l, t_b, &wb, skew);
    let peers = [
        Peer { present: present_a, deaf: deaf_a, rings: Vec::new() },
        Peer {
            present: present_b,
            // The second peer listens too, but nobody rings it here.
            deaf: Vec::new(),
            rings: rings_b,
        },
    ];
    // The bound: the listener's schedule at its fallback cap, whatever the doorbell does.
    (contact(r, &peers, &down, d.loss, l, t_b) - t_b, bound_from(&wa, 0, t_b))
}

/// Case C: X and Y were connected; at `T` X goes away and returns `back`
/// later. Y notices the peer connection is unwell after `unwell` and that it
/// failed after `failed`. Returns the wait from X's return to first contact,
/// and its bound.
fn restart(r: &mut Rng, row: &Row, l: &Latency) -> (u64, u64) {
    let phase = r.below(1920) * SECOND;
    let t = T0 + r.below(DAY);
    // Half are a process restart (seconds), half a reboot or a new address (minutes).
    let back = if r.unit() < 0.5 { r.between(5 * SECOND, 30 * SECOND) } else { r.between(MINUTE, 10 * MINUTE) };
    // ICE `disconnected` or a missed application heartbeat (10 s apart):
    // 5 to 15 s. ICE `failed`: about 30 s after that (inferred, not measured).
    let unwell = r.between(5 * SECOND, 15 * SECOND);
    let failed = unwell + r.between(20 * SECOND, 40 * SECOND);
    let c_x = r.between(l.connect.0, l.connect.1);
    let c_y = r.between(l.connect.0, l.connect.1);
    let x_since = t + back;
    let horizon = x_since + 2 * period_ms(7) + HOUR;
    let skew = r.between(0, 2 * MAX_SKEW_MS) as i64 - MAX_SKEW_MS as i64;

    let Some(d) = row.doorbell else {
        // Each starts waiting on the schedule when it knows it lost the peer:
        // X on its return, Y when the connection failed.
        let y_since = t + failed;
        let wx = windows(phase, 5, schedule::to_local(x_since, skew), schedule::to_local(horizon, skew));
        let wy = windows(phase, 5, y_since, horizon);
        let peers = [
            Peer { present: presence(&wx, skew, x_since, c_x), deaf: Vec::new(), rings: Vec::new() },
            Peer { present: presence(&wy, 0, y_since, c_y), deaf: Vec::new(), rings: Vec::new() },
        ];
        let bound = restart_bound(x_since, y_since, &wx, &wy, skew);
        return (contact(r, &peers, &[], 0.0, l, x_since) - x_since, bound);
    };
    // Y wants the peer back, listens and rings once it judges the connection
    // unwell (or only failed); its schedule starts then too.
    let y_since = t + if d.listen_when_unwell { unwell } else { failed };
    let wx = windows(phase, 5, schedule::to_local(x_since, skew), schedule::to_local(horizon, skew));
    let wy = windows(phase, 5, y_since, horizon);
    let from = t.saturating_sub(4 * HOUR);
    let down = outages(r, &d, from, horizon);
    let (mut deaf_x, _) = listener(r, &d, l, &down, from, horizon);
    let (mut deaf_y, _) = listener(r, &d, l, &down, from, horizon);
    // X hears nothing until it is back and subscribed; Y until it listens.
    deaf_x.push((from, x_since + r.between(l.connect.0, l.connect.1)));
    deaf_y.push((from, y_since + r.between(l.connect.0, l.connect.1)));
    let rings_x = ring_times(r, &d, l, x_since, &wx, skew);
    let rings_y = ring_times(r, &d, l, y_since, &wy, 0);
    let peers = [
        Peer { present: presence(&wx, skew, x_since, c_x), deaf: merge(deaf_x), rings: rings_x },
        Peer { present: presence(&wy, 0, y_since, c_y), deaf: merge(deaf_y), rings: rings_y },
    ];
    let bound = restart_bound(x_since, y_since, &wx, &wy, skew);
    (contact(r, &peers, &down, d.loss, l, x_since) - x_since, bound)
}

/// The schedule's promise in case C, measured from X's return: the second of
/// the two to start waiting meets the first within the first's period then.
fn restart_bound(x_since: u64, y_since: u64, wx: &[schedule::Window], wy: &[schedule::Window], skew: i64) -> u64 {
    let second = x_since.max(y_since);
    let first = if y_since <= x_since { bound_from(wy, 0, second) } else { bound_from(wx, skew, second) };
    second - x_since + first
}

/// What a peer waiting at rest costs per day: signaller connections,
/// doorbell connections, keepalive pings.
fn cost(row: &Row) -> (f64, f64, f64) {
    let day = DAY as f64;
    let windows = |level: u8| day / period_ms(level) as f64;
    match row.doorbell {
        // The baseline and A, B, C without a doorbell: the default cap, 5.
        None => (windows(5), 0.0, 0.0),
        Some(d) => {
            let mut d = d;
            if row.case == Case::TwoPages {
                d.deaths_per_day *= PAGE_DEATH_FACTOR;
            }
            let detect = (d.ping_ms / 2 + d.pong_timeout_ms) as f64;
            let unhealthy = (d.down_share + d.deaths_per_day * detect / day).min(1.0);
            let f = d.fallback_level;
            let signaller = windows(f) + unhealthy * (windows(5) - windows(f)).max(0.0);
            let outages_per_day = if d.down_share > 0.0 { day * d.down_share * (1.0 - d.down_share) / d.mean_down_ms as f64 } else { 0.0 };
            let doorbell = day / d.listen_age_ms as f64 + outages_per_day + d.deaths_per_day;
            let pings = day / d.ping_ms as f64;
            (signaller, doorbell, pings)
        }
    }
}

/// The rows of the table `siggy-rendezvous-model` prints.
pub fn rows() -> Vec<Row> {
    let ideal = Doorbell::IDEAL;
    let lossy = Doorbell { loss: 0.1, ..ideal };
    let very_lossy = Doorbell { loss: 0.5, ..ideal };
    let down = Doorbell { down_share: 0.05, deaths_per_day: 4.0, ..ideal };
    let both = Doorbell { loss: 0.1, down_share: 0.05, deaths_per_day: 4.0, ..ideal };
    let mut out = vec![Row { case: Case::Baseline, label: "schedule alone (reconstructed)", doorbell: None }];
    for case in [Case::AlwaysOnAndPage, Case::TwoPages] {
        out.extend([
            Row { case, label: "schedule alone, cap 5", doorbell: None },
            Row { case, label: "doorbell, cap 5", doorbell: Some(Doorbell { fallback_level: 5, ..ideal }) },
            Row { case, label: "doorbell, cap 6", doorbell: Some(ideal) },
            Row { case, label: "doorbell, cap 7", doorbell: Some(Doorbell { fallback_level: 7, ..ideal }) },
            Row { case, label: "cap 6, 10% rings lost", doorbell: Some(lossy) },
            Row { case, label: "cap 6, 50% lost", doorbell: Some(very_lossy) },
            Row { case, label: "cap 6, 50% lost, no retry", doorbell: Some(Doorbell { retry_ms: None, ..very_lossy }) },
            Row { case, label: "cap 6, down 5%, sockets die", doorbell: Some(down) },
            Row { case, label: "cap 6, down 5%, ring on arrival only", doorbell: Some(Doorbell { ring_to_level: None, ..down }) },
            Row { case, label: "cap 6, 10% lost, down 5%", doorbell: Some(both) },
            Row { case, label: "cap 7, 10% lost, down 5%", doorbell: Some(Doorbell { fallback_level: 7, ..both }) },
        ]);
    }
    out.extend([
        Row { case: Case::Restart, label: "schedule alone, cap 5", doorbell: None },
        Row { case: Case::Restart, label: "doorbell, listen when unwell", doorbell: Some(ideal) },
        Row { case: Case::Restart, label: "doorbell, listen when failed", doorbell: Some(Doorbell { listen_when_unwell: false, ..ideal }) },
        Row { case: Case::Restart, label: "unwell, 10% lost, down 5%", doorbell: Some(both) },
    ]);
    out
}

/// Formats seconds as `92 s`, `15.2 min` or `1.3 h`.
pub fn human(s: f64) -> String {
    if s < 100.0 {
        format!("{s:.1} s")
    } else if s < 6000.0 {
        format!("{:.1} min", s / 60.0)
    } else {
        format!("{:.1} h", s / 3600.0)
    }
}

/// The table, as printed.
pub fn table(trials: usize, seed: u64) -> String {
    let mut s = String::new();
    s.push_str(&format!(
        "{trials} arrivals per row, seed {seed}. Wait: second arrival to first contact (C: the restarted peer's return).\n"
    ));
    s.push_str("Cost: one peer waiting at rest, per day.\n\n");
    s.push_str(&format!(
        "| {:<14} | {:<38} | {:>9} | {:>9} | {:>9} | {:>7} | {:>10} | {:>8} | {:>7} |\n",
        "case", "configuration", "median", "p95", "worst", "> bound", "signaller", "doorbell", "pings"
    ));
    s.push_str(&format!("|{:-<16}|{:-<40}|{:->11}|{:->11}|{:->11}|{:->9}|{:->12}|{:->10}|{:->9}|\n", "", "", "", "", "", "", "", "", ""));
    for (i, row) in rows().iter().enumerate() {
        let o = run(row, trials, seed.wrapping_add(i as u64));
        s.push_str(&format!(
            "| {:<14} | {:<38} | {:>9} | {:>9} | {:>9} | {:>7} | {:>10.1} | {:>8.1} | {:>7.0} |\n",
            row.case.name(),
            row.label,
            human(o.median()),
            human(o.p95()),
            human(o.worst()),
            o.over_bound,
            o.signaller_per_day,
            o.doorbell_per_day,
            o.pings_per_day
        ));
    }
    s
}

/// The baseline under other arrival assumptions, to show which inputs
/// reproduce the specification's quoted figures and how much they move.
pub fn calibrate(trials: usize, seed: u64) -> String {
    let row = Row { case: Case::Baseline, label: "", doorbell: None };
    let gaps: [(&str, Gap); 8] = [
        ("log-uniform 1 s .. 3 d", Gap::LogUniform(SECOND, 3 * DAY)),
        ("log-uniform 10 s .. 3 d", Gap::LogUniform(10 * SECOND, 3 * DAY)),
        ("log-uniform 15 s .. 3 d", Gap::LogUniform(15 * SECOND, 3 * DAY)),
        ("log-uniform 20 s .. 3 d", Gap::LogUniform(20 * SECOND, 3 * DAY)),
        ("log-uniform 30 s .. 3 d", Gap::LogUniform(30 * SECOND, 3 * DAY)),
        ("log-uniform 60 s .. 3 d", Gap::LogUniform(MINUTE, 3 * DAY)),
        ("log-uniform 10 s .. 1 d", Gap::LogUniform(10 * SECOND, DAY)),
        ("uniform 10 s .. 3 d", Gap::Uniform(10 * SECOND, 3 * DAY)),
    ];
    let levels: [(&str, &[u8]); 5] = [("3..6", &[3, 4, 5, 6]), ("5", &[5]), ("3..5", &[3, 4, 5]), ("4..6", &[4, 5, 6]), ("4..5", &[4, 5])];
    let mut s = format!("{trials} arrivals per line, seed {seed}; clocks within 9 s.\n\n");
    s.push_str(&format!("| {:<24} | {:<10} | {:>9} | {:>9} | {:>9} | {:>7} |\n", "gap", "max levels", "median", "p95", "worst", "> bound"));
    s.push_str(&format!("|{:-<26}|{:-<12}|{:->11}|{:->11}|{:->11}|{:->9}|\n", "", "", "", "", "", ""));
    for (gname, gap) in gaps {
        for (lname, lv) in levels {
            let mut r = Rng::new(seed);
            let l = LATENCY;
            let mut waits = Vec::with_capacity(trials);
            let mut over = 0;
            for _ in 0..trials {
                let (w, b) = arrival_with(&mut r, &row, &l, gap, lv);
                over += usize::from(w > b);
                waits.push(w as f64 / SECOND as f64);
            }
            waits.sort_by(f64::total_cmp);
            let o = Outcome {
                waits_s: waits,
                over_bound: over,
                bound_s: 0.0,
                signaller_per_day: 0.0,
                doorbell_per_day: 0.0,
                pings_per_day: 0.0,
            };
            s.push_str(&format!(
                "| {:<24} | {:<10} | {:>9} | {:>9} | {:>9} | {:>7} |\n",
                gname,
                lname,
                human(o.median()),
                human(o.p95()),
                human(o.worst()),
                over
            ));
        }
    }
    s
}

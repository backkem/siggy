//! The doorbell as a sans-IO machine (specs/doorbell.md §6 to §9).

use alloc::vec::Vec;

use siggy_proto::{Role, UnixTime};

use crate::keys::{Reject, RingKeys, validate};
use crate::replay::ReplayMemory;

/// Milliseconds since the Unix epoch.
pub type Millis = u64;

/// Timers and limits (specs/doorbell.md §9). The defaults are the
/// specification's.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct Config {
    /// `T`: the ring tolerance, seconds (at most 60).
    pub tolerance: u64,
    /// `M`: how long the replay memory keeps a value, ms (at least `2T`).
    pub replay_memory: Millis,
    /// Values the replay memory holds (at least 8).
    pub replay_capacity: usize,
    /// A second ring this long after the first if there is no contact.
    pub ring_retry: Millis,
    /// Rings per transport per attempt (at most 2).
    pub rings_per_attempt: u8,
    /// Ring at the start of later presence windows up to this level.
    pub ring_levels: u8,
    /// The shortest attempt (at least 30 s).
    pub attempt: Millis,
    /// Pacing of ring-triggered attempts without contact: first step, cap.
    pub quiet_min: Millis,
    /// See `quiet_min`.
    pub quiet_max: Millis,
    /// Keep listening this long after handover or recovery.
    pub linger: Millis,
    /// Send a keepalive after this long without hearing from a subscription
    /// (at least 15 s).
    pub keepalive: Millis,
    /// A keepalive unanswered this long means the subscription died.
    pub keepalive_timeout: Millis,
    /// Reconnect backoff: first delay and cap, each times 0.8 to 1.2.
    pub backoff_initial: Millis,
    /// See `backoff_initial`.
    pub backoff_max: Millis,
    /// Renew a subscription this long before its hold ends.
    pub renew_ahead: Millis,
    /// A subscription not confirmed within this long has failed.
    pub subscribe_timeout: Millis,
    /// The schedule's maximum level without a healthy doorbell (default 5).
    pub normal_level: u8,
    /// The schedule's maximum level with one (default 6, at most 6).
    pub fallback_level: u8,
    /// Whether the application knows the other peer rings
    /// (specs/doorbell.md §8, condition 2). Without it the level stays normal.
    pub peer_rings: bool,
    /// `doorbell_down`: how long the machine listens without a healthy
    /// subscription before it asks for the schedule as a fallback
    /// ([`Command::FallbackSchedule`], specs/doorbell.md §8).
    pub down_after: Millis,
}

impl Default for Config {
    fn default() -> Self {
        Config::DEFAULT
    }
}

impl Config {
    /// The specification's defaults (specs/doorbell.md §9).
    pub const DEFAULT: Config = Config {
        tolerance: 30,
        replay_memory: 120_000,
        replay_capacity: 64,
        ring_retry: 2_000,
        rings_per_attempt: 2,
        ring_levels: 3,
        attempt: 30_000,
        quiet_min: 30_000,
        quiet_max: 900_000,
        linger: 10_000,
        keepalive: 30_000,
        keepalive_timeout: 10_000,
        backoff_initial: 1_000,
        backoff_max: 60_000,
        renew_ahead: 30_000,
        subscribe_timeout: 30_000,
        normal_level: 5,
        fallback_level: 6,
        peer_rings: false,
        down_after: 300_000,
    };
}

/// A configuration the specification does not allow (specs/doorbell.md §9).
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
#[non_exhaustive]
pub enum ConfigError {
    /// `tolerance` above 60 s.
    Tolerance,
    /// `replay_memory` below `2 · tolerance`, or `replay_capacity` below 8.
    ReplayMemory,
    /// `rings_per_attempt` above 2.
    Rings,
    /// `attempt` below 30 s.
    Attempt,
    /// `keepalive` below 15 s.
    Keepalive,
    /// A level above 6, or `fallback_level` below `normal_level`.
    Level,
}

impl Config {
    /// Checks the rules of specs/doorbell.md §9.
    pub fn check(&self) -> Result<(), ConfigError> {
        if self.tolerance > 60 {
            return Err(ConfigError::Tolerance);
        }
        if self.replay_memory < self.tolerance.saturating_mul(2_000) || self.replay_capacity < 8 {
            return Err(ConfigError::ReplayMemory);
        }
        if self.rings_per_attempt > 2 {
            return Err(ConfigError::Rings);
        }
        if self.attempt < 30_000 {
            return Err(ConfigError::Attempt);
        }
        if self.keepalive < 15_000 {
            return Err(ConfigError::Keepalive);
        }
        if self.normal_level > 6 || self.fallback_level > 6 || self.fallback_level < self.normal_level {
            return Err(ConfigError::Level);
        }
        Ok(())
    }
}

/// A doorbell transport, as the caller numbers them ([`Doorbell::add_transport`]).
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Debug)]
pub struct TransportId(pub u32);

/// One subscription, numbered by the machine.
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Debug)]
pub struct SubId(pub u64);

/// What the machine needs to know of a transport (specs/transports.md §3).
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct TransportConfig {
    /// Rings can only be published on a confirmed subscription (Nostr), not
    /// as a request of their own (the relay's Ring).
    pub publish_needs_subscription: bool,
    /// The machine sends keepalives and expects answers. When false the
    /// transport finds dead connections itself and reports them closed.
    pub keepalive: bool,
}

impl TransportConfig {
    /// The relay's doorbell (specs/doorbell-relay.md): Ring is a request of
    /// its own; keepalives are answered (§7.3).
    pub const RELAY: TransportConfig = TransportConfig { publish_needs_subscription: false, keepalive: true };
}

/// The peer connection's health (specs/doorbell.md §6.7).
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
#[non_exhaustive]
pub enum Health {
    /// Carrying traffic.
    Well,
    /// ICE `disconnected`, or nothing heard for `unwell_after`.
    Unwell,
    /// ICE `failed` or `closed`.
    Failed,
}

/// An event from a doorbell transport.
#[derive(Clone, PartialEq, Eq, Debug)]
#[non_exhaustive]
pub enum TransportEvent {
    /// The subscription is active until `expires_at` (seconds).
    Subscribed {
        /// The subscription.
        sub: SubId,
        /// When the transport ends it.
        expires_at: UnixTime,
    },
    /// Bytes delivered on a subscription: a ring, or anything else.
    Delivered {
        /// The subscription.
        sub: SubId,
        /// The bytes, as delivered.
        bytes: Vec<u8>,
    },
    /// A keepalive was answered.
    KeepaliveAnswered {
        /// The subscription.
        sub: SubId,
    },
    /// The subscription ended, or could not be made.
    Closed {
        /// The subscription.
        sub: SubId,
    },
}

/// What goes into the machine.
#[derive(Clone, PartialEq, Eq, Debug)]
#[non_exhaustive]
pub enum Input {
    /// Time passed.
    Tick,
    /// The application wants the peer (specs/doorbell.md §2 "wanting"). It
    /// wants for as long as it has no well peer connection.
    Start,
    /// The application gave up: stop listening and ringing.
    GiveUp,
    /// The peer connection's health changed (§6.7).
    PeerConnection(Health),
    /// Handover completed (core §14): the peer connection is well.
    Handover,
    /// Whether the signaller session is in contact (core §13.2).
    Contact(bool),
    /// Whether the client is connected, or connecting, to the signaller for
    /// this room, for any reason (an attempt, or a presence window).
    Signaller(bool),
    /// A presence window of this level started (presence-schedule.md §3).
    WindowStarted {
        /// Its level.
        level: u8,
    },
    /// The device woke from sleep or changed network (§6.8).
    NetworkChanged,
    /// A transport event.
    Transport(TransportEvent),
}

/// Why the machine asks for an attempt.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
#[non_exhaustive]
pub enum AttemptReason {
    /// The client started wanting (§6.3, 1).
    Wanting,
    /// A valid ring (§6.4).
    Ring,
}

/// What comes out of the machine, for the caller to execute
/// (specs/transports.md §6 `Command`).
#[derive(Clone, PartialEq, Eq, Debug)]
#[non_exhaustive]
pub enum Command {
    /// Subscribe on a transport with a long hold; report `Subscribed` or
    /// `Closed` for `sub`.
    Subscribe {
        /// The transport.
        transport: TransportId,
        /// The new subscription's number.
        sub: SubId,
    },
    /// Send a keepalive on a subscription; report `KeepaliveAnswered`.
    Keepalive {
        /// The subscription.
        sub: SubId,
    },
    /// Close a subscription. Do not report the close.
    Close {
        /// The subscription.
        sub: SubId,
    },
    /// Publish a ring (its canonical bytes) on a transport.
    Publish {
        /// The transport.
        transport: TransportId,
        /// The encoded `Ring`.
        ring: Vec<u8>,
    },
    /// Be on the signaller now, until at least `until` (an attempt, §6.5). A
    /// later `AttemptNow` with a later `until` extends the same attempt.
    AttemptNow {
        /// Stay connected until at least this time.
        until: Millis,
        /// Why.
        reason: AttemptReason,
    },
    /// The presence schedule's maximum level from now on (§8).
    MaxLevel(u8),
    /// No subscription has been healthy for `down_after` while listening:
    /// `Some(level)` asks a listener that waits on the doorbell alone to run
    /// the presence schedule at `level` (`fallback_level`, its slowest),
    /// starting at that level; `None`, sent once a subscription is healthy
    /// again or the machine stops listening, ends that (§8 "Back to the
    /// schedule"). A listener that also runs the schedule ignores both.
    FallbackSchedule(Option<u8>),
}

#[derive(Clone, Copy, Debug)]
enum SubState {
    Pending {
        since: Millis,
    },
    /// `renews`: whether to renew it `renew_ahead` before `expires`. A
    /// subscription confirmed with less than that left (its credential ends
    /// sooner) is kept to its end: a renewal would end no later.
    Up {
        expires: Millis,
        heard: Millis,
        ping: Option<Millis>,
        renews: bool,
    },
}

#[derive(Clone, Copy, Debug)]
struct Sub {
    id: SubId,
    state: SubState,
}

#[derive(Clone, Debug)]
struct Transport {
    config: TransportConfig,
    subs: Vec<Sub>,
    failures: u32,
    retry_at: Millis,
    ring_pending: bool,
    rings: u8,
}

#[derive(Clone, Copy, Debug)]
struct Attempt {
    until: Millis,
    ring_triggered: bool,
    contact: bool,
}

enum Target {
    All,
    One(usize),
}

/// One room's doorbell (specs/doorbell.md). Feed it [`Input`]s with the time;
/// execute the [`Command`]s it returns; call again by [`Doorbell::poll_timeout`].
pub struct Doorbell {
    role: Role,
    keys: RingKeys,
    config: Config,
    transports: Vec<Transport>,
    next_sub: u64,

    started: bool,
    health: Option<Health>,
    linger_until: Millis,
    contact: bool,
    signaller: bool,
    attempt: Option<Attempt>,
    ring_at: Option<Millis>,
    retry_at: Option<Millis>,
    last_created_at: UnixTime,
    quiet_until: Millis,
    quiet_step: Millis,
    memory: ReplayMemory,
    level: Option<u8>,
    /// Since when it has listened without a healthy subscription.
    unhealthy_since: Option<Millis>,
    /// Whether it has asked for the fallback schedule.
    down: bool,
    rng: u64,
    now: Millis,
    out: Vec<Command>,
}

impl core::fmt::Debug for Doorbell {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("Doorbell").field("role", &self.role).field("wanting", &self.wanting()).finish_non_exhaustive()
    }
}

impl Doorbell {
    /// A doorbell for `role` in the room whose E2E master key is `master`
    /// (core §10.2). `seed` drives the backoff jitter; pass random bytes.
    pub fn new(master: &[u8; 32], role: Role, config: Config, seed: u64) -> Result<Self, ConfigError> {
        config.check()?;
        Ok(Doorbell {
            role,
            keys: RingKeys::from_master(master),
            config,
            transports: Vec::new(),
            next_sub: 0,
            started: false,
            health: None,
            linger_until: 0,
            contact: false,
            signaller: false,
            attempt: None,
            ring_at: None,
            retry_at: None,
            last_created_at: 0,
            quiet_until: 0,
            quiet_step: config.quiet_min,
            memory: ReplayMemory::new(config.replay_memory, config.replay_capacity),
            level: None,
            unhealthy_since: None,
            down: false,
            rng: seed ^ 0x5851_f42d_4c95_7f2d,
            now: 0,
            out: Vec::new(),
        })
    }

    /// Adds a doorbell transport. Call before [`Input::Start`].
    pub fn add_transport(&mut self, config: TransportConfig) -> TransportId {
        self.transports.push(Transport { config, subs: Vec::new(), failures: 0, retry_at: 0, ring_pending: false, rings: 0 });
        TransportId(u32::try_from(self.transports.len() - 1).unwrap_or(u32::MAX))
    }

    /// This peer's role.
    pub fn role(&self) -> Role {
        self.role
    }

    /// Whether the client wants contact (specs/doorbell.md §2).
    pub fn wanting(&self) -> bool {
        self.started && self.health != Some(Health::Well)
    }

    /// Whether it listens now (§6.2).
    pub fn listening(&self) -> bool {
        self.wanting() || self.now < self.linger_until
    }

    /// Whether an attempt is active (§6.5): an attempt of this machine, or
    /// the signaller for any reason.
    pub fn attempt_active(&self) -> bool {
        self.signaller || self.attempt.is_some_and(|a| a.until > self.now)
    }

    /// The end of the machine's current attempt, if any.
    pub fn attempt_until(&self) -> Option<Millis> {
        self.attempt.map(|a| a.until)
    }

    /// Whether at least one subscription is healthy (§6.8).
    pub fn healthy(&self) -> bool {
        let now = self.now;
        let timeout = self.config.keepalive_timeout;
        self.transports.iter().any(|t| {
            t.subs.iter().any(|s| match s.state {
                SubState::Up { expires, ping, .. } => now < expires && ping.is_none_or(|p| now < p.saturating_add(timeout)),
                SubState::Pending { .. } => false,
            })
        })
    }

    /// The level to hand the presence schedule (§8).
    pub fn max_level(&self) -> u8 {
        if self.config.peer_rings && self.healthy() { self.config.fallback_level } else { self.config.normal_level }
    }

    /// The configuration.
    pub fn config(&self) -> &Config {
        &self.config
    }

    /// Feeds one input at `now` and returns the commands to execute, in
    /// order. Timers due at `now` are processed on every call.
    pub fn handle(&mut self, now: Millis, input: Input) -> Vec<Command> {
        self.now = self.now.max(now);
        let now = self.now;
        self.on_input(now, input);
        self.on_timers(now);
        self.manage(now);
        let level = self.max_level();
        if self.level != Some(level) {
            self.level = Some(level);
            self.out.push(Command::MaxLevel(level));
        }
        self.watch_health(now);
        core::mem::take(&mut self.out)
    }

    /// When to call [`Doorbell::handle`] with [`Input::Tick`] next.
    pub fn poll_timeout(&self) -> Option<Millis> {
        let mut t: Option<Millis> = None;
        let mut at = |x: Millis| t = Some(t.map_or(x, |t| t.min(x)));
        if let Some(r) = self.ring_at {
            at(r);
        }
        if let Some(r) = self.retry_at {
            at(r);
        }
        if let Some(a) = self.attempt {
            at(a.until);
        }
        if self.linger_until > self.now {
            at(self.linger_until);
        }
        if let (Some(since), false) = (self.unhealthy_since, self.down) {
            at(since.saturating_add(self.config.down_after));
        }
        let listening = self.listening();
        for tr in &self.transports {
            if listening && tr.subs.is_empty() {
                at(tr.retry_at);
            }
            for s in &tr.subs {
                match s.state {
                    SubState::Pending { since } => at(since.saturating_add(self.config.subscribe_timeout)),
                    SubState::Up { expires, heard, ping, renews } => {
                        if renews {
                            at(expires.saturating_sub(self.config.renew_ahead));
                        }
                        at(expires);
                        if tr.config.keepalive {
                            match ping {
                                None => at(heard.saturating_add(self.config.keepalive)),
                                Some(p) => at(p.saturating_add(self.config.keepalive_timeout)),
                            }
                        }
                    }
                }
            }
        }
        t
    }

    // ---------------------------------------------------------------------

    fn on_input(&mut self, now: Millis, input: Input) {
        match input {
            Input::Tick => {}
            Input::Start => {
                let was = self.wanting();
                self.started = true;
                if !was && self.wanting() {
                    self.start_wanting(now);
                }
            }
            Input::GiveUp => {
                self.started = false;
                self.linger_until = 0;
                self.attempt = None;
                self.ring_at = None;
                self.retry_at = None;
                self.close_all();
            }
            Input::PeerConnection(h) => self.set_health(now, h),
            Input::Handover => {
                self.set_health(now, Health::Well);
                self.contact = false;
                self.attempt = None;
                self.reset_quiet();
            }
            Input::Contact(c) => {
                self.contact = c;
                if c {
                    if let Some(a) = self.attempt.as_mut() {
                        a.contact = true;
                    }
                    self.ring_at = None;
                    self.retry_at = None;
                    for t in &mut self.transports {
                        t.ring_pending = false;
                    }
                    self.reset_quiet();
                }
            }
            Input::Signaller(on) => self.signaller = on,
            Input::WindowStarted { level } => {
                let own_active = self.attempt.is_some_and(|a| a.until > now);
                if self.wanting() && !self.contact && level <= self.config.ring_levels && !own_active {
                    for t in &mut self.transports {
                        t.rings = 0;
                    }
                    self.ring(now, Target::All);
                }
            }
            Input::NetworkChanged => {
                self.close_all();
                for t in &mut self.transports {
                    t.failures = 0;
                    t.retry_at = now;
                }
            }
            Input::Transport(ev) => self.on_transport(now, ev),
        }
    }

    fn set_health(&mut self, now: Millis, h: Health) {
        let was = self.wanting();
        let recovering = h == Health::Well && self.health.is_some_and(|p| p != Health::Well);
        self.health = Some(h);
        if recovering || (h == Health::Well && was) {
            self.linger_until = now.saturating_add(self.config.linger);
            self.ring_at = None;
            self.retry_at = None;
        }
        if !was && self.wanting() {
            self.start_wanting(now);
        }
    }

    /// §6.3, 1: an own attempt at once, and a ring on every transport.
    fn start_wanting(&mut self, now: Millis) {
        self.contact = false;
        let until = now.saturating_add(self.config.attempt);
        match self.attempt.as_mut() {
            Some(a) if a.until > now => a.until = a.until.max(until),
            _ => self.attempt = Some(Attempt { until, ring_triggered: false, contact: false }),
        }
        let until = self.attempt.map_or(until, |a| a.until);
        self.out.push(Command::AttemptNow { until, reason: AttemptReason::Wanting });
        for t in &mut self.transports {
            t.rings = 0;
        }
        self.ring(now, Target::All);
        self.retry_at = Some(now.saturating_add(self.config.ring_retry));
    }

    fn on_transport(&mut self, now: Millis, ev: TransportEvent) {
        match ev {
            TransportEvent::Subscribed { sub, expires_at } => {
                let Some((ti, si)) = self.find(sub) else {
                    return;
                };
                let expires = expires_at.saturating_mul(1_000);
                let t = &mut self.transports[ti];
                let renews = expires > now.saturating_add(self.config.renew_ahead);
                t.subs[si].state = SubState::Up { expires, heard: now, ping: None, renews };
                t.failures = 0;
                // A renewal is complete: close the older subscriptions.
                let older: Vec<SubId> = t.subs.iter().filter(|s| s.id != sub).map(|s| s.id).collect();
                t.subs.retain(|s| s.id == sub);
                for id in older {
                    self.out.push(Command::Close { sub: id });
                }
                if self.transports[ti].ring_pending && self.wanting() && !self.contact && self.attempt_active() {
                    self.ring(now, Target::One(ti));
                }
            }
            TransportEvent::Delivered { sub, bytes } => {
                let Some((ti, si)) = self.find(sub) else {
                    return;
                };
                if let SubState::Up { heard, .. } = &mut self.transports[ti].subs[si].state {
                    *heard = now;
                }
                let checked = validate(&self.keys, self.role, now / 1_000, self.config.tolerance, &bytes, Some((&mut self.memory, now)));
                if checked.is_ok() {
                    self.on_ring(now);
                }
            }
            TransportEvent::KeepaliveAnswered { sub } => {
                if let Some((ti, si)) = self.find(sub)
                    && let SubState::Up { heard, ping, .. } = &mut self.transports[ti].subs[si].state
                {
                    *heard = now;
                    *ping = None;
                }
            }
            TransportEvent::Closed { sub } => {
                if let Some((ti, si)) = self.find(sub) {
                    self.transports[ti].subs.remove(si);
                    if self.transports[ti].subs.is_empty() {
                        self.fail(ti, now);
                    }
                }
            }
        }
    }

    /// §6.4.
    fn on_ring(&mut self, now: Millis) {
        if !self.started && now >= self.linger_until {
            return;
        }
        if now < self.quiet_until {
            return;
        }
        let until = now.saturating_add(self.config.attempt);
        let active = self.attempt_active();
        match self.attempt.as_mut() {
            Some(a) if a.until > now => {
                a.until = a.until.max(until);
                a.ring_triggered = true;
            }
            _ => self.attempt = Some(Attempt { until, ring_triggered: true, contact: active && self.contact }),
        }
        let until = self.attempt.map_or(until, |a| a.until);
        self.out.push(Command::AttemptNow { until, reason: AttemptReason::Ring });
    }

    fn on_timers(&mut self, now: Millis) {
        if let Some(a) = self.attempt
            && a.until <= now
        {
            if a.ring_triggered && !a.contact {
                self.quiet_until = now.saturating_add(self.quiet_step);
                self.quiet_step = self.quiet_step.saturating_mul(2).min(self.config.quiet_max);
            }
            self.attempt = None;
        }
        if self.ring_at.is_some_and(|r| r <= now) {
            self.ring_at = None;
            if self.wanting() && !self.contact {
                self.ring(now, Target::All);
            }
        }
        if self.retry_at.is_some_and(|r| r <= now) {
            self.retry_at = None;
            if self.wanting() && !self.contact {
                self.ring(now, Target::All);
            }
        }
    }

    /// Sends one ring on the target transports (§5.2, §6.3), deferring to the
    /// next second when `created_at` would not increase.
    fn ring(&mut self, now: Millis, target: Target) {
        let created_at = now / 1_000;
        if created_at <= self.last_created_at {
            let next = self.last_created_at.saturating_add(1).saturating_mul(1_000);
            self.ring_at = Some(self.ring_at.map_or(next, |r| r.min(next)));
            if let Target::One(i) = target {
                self.transports[i].ring_pending = true;
            } else {
                for t in &mut self.transports {
                    t.ring_pending = true;
                }
            }
            return;
        }
        let bytes = self.keys.ring(self.role, created_at).encode();
        let limit = self.config.rings_per_attempt;
        let mut sent = false;
        for (i, t) in self.transports.iter_mut().enumerate() {
            if let Target::One(j) = target
                && i != j
            {
                continue;
            }
            if t.rings >= limit {
                t.ring_pending = false;
                continue;
            }
            let up = t.subs.iter().any(|s| matches!(s.state, SubState::Up { .. }));
            if t.config.publish_needs_subscription && !up {
                t.ring_pending = true;
                continue;
            }
            t.ring_pending = false;
            t.rings += 1;
            sent = true;
            self.out.push(Command::Publish { transport: TransportId(i as u32), ring: bytes.clone() });
        }
        if sent {
            self.last_created_at = created_at;
        }
    }

    /// §8 "Back to the schedule": tracks how long it has listened without a
    /// healthy subscription, and asks for the fallback schedule after
    /// `down_after`, and for its end once a subscription is healthy again.
    fn watch_health(&mut self, now: Millis) {
        if self.listening() && !self.healthy() {
            let since = *self.unhealthy_since.get_or_insert(now);
            if !self.down && now >= since.saturating_add(self.config.down_after) {
                self.down = true;
                self.out.push(Command::FallbackSchedule(Some(self.config.fallback_level)));
            }
        } else {
            self.unhealthy_since = None;
            if self.down {
                self.down = false;
                self.out.push(Command::FallbackSchedule(None));
            }
        }
    }

    fn manage(&mut self, now: Millis) {
        let listening = self.listening();
        let cfg = self.config;
        let mut failed: Vec<usize> = Vec::new();
        for (ti, t) in self.transports.iter_mut().enumerate() {
            if !listening {
                for s in t.subs.drain(..) {
                    self.out.push(Command::Close { sub: s.id });
                }
                continue;
            }
            let mut dead = Vec::new();
            for s in &mut t.subs {
                match &mut s.state {
                    SubState::Pending { since } => {
                        if now >= since.saturating_add(cfg.subscribe_timeout) {
                            dead.push(s.id);
                        }
                    }
                    SubState::Up { expires, heard, ping, .. } => {
                        if now >= *expires {
                            dead.push(s.id);
                        } else if t.config.keepalive {
                            match ping {
                                Some(p) if now >= p.saturating_add(cfg.keepalive_timeout) => dead.push(s.id),
                                Some(_) => {}
                                None if now >= heard.saturating_add(cfg.keepalive) => {
                                    *ping = Some(now);
                                    self.out.push(Command::Keepalive { sub: s.id });
                                }
                                None => {}
                            }
                        }
                    }
                }
            }
            if !dead.is_empty() {
                t.subs.retain(|s| !dead.contains(&s.id));
                for id in dead {
                    self.out.push(Command::Close { sub: id });
                }
                if t.subs.is_empty() {
                    failed.push(ti);
                }
            }
        }
        for ti in failed {
            self.fail(ti, now);
        }
        if !listening {
            return;
        }
        for ti in 0..self.transports.len() {
            let t = &self.transports[ti];
            let renew = t.subs.len() == 1
                && matches!(t.subs[0].state, SubState::Up { expires, renews: true, .. } if now >= expires.saturating_sub(cfg.renew_ahead));
            let fresh = t.subs.is_empty() && now >= t.retry_at;
            if renew || fresh {
                let id = SubId(self.next_sub);
                self.next_sub = self.next_sub.wrapping_add(1);
                self.transports[ti].subs.push(Sub { id, state: SubState::Pending { since: now } });
                self.out.push(Command::Subscribe { transport: TransportId(ti as u32), sub: id });
            }
        }
    }

    fn fail(&mut self, ti: usize, now: Millis) {
        let cfg = self.config;
        let jitter = 800 + self.random() % 401; // per mille: 0.8 to 1.2
        let t = &mut self.transports[ti];
        t.failures = t.failures.saturating_add(1);
        let shift = t.failures.saturating_sub(1).min(16);
        let base = cfg.backoff_initial.saturating_mul(1 << shift).min(cfg.backoff_max);
        t.retry_at = now.saturating_add(base.saturating_mul(jitter) / 1_000);
    }

    fn close_all(&mut self) {
        for t in &mut self.transports {
            for s in t.subs.drain(..) {
                self.out.push(Command::Close { sub: s.id });
            }
            t.ring_pending = false;
        }
    }

    fn reset_quiet(&mut self) {
        self.quiet_until = 0;
        self.quiet_step = self.config.quiet_min;
    }

    fn find(&self, sub: SubId) -> Option<(usize, usize)> {
        self.transports.iter().enumerate().find_map(|(ti, t)| t.subs.iter().position(|s| s.id == sub).map(|si| (ti, si)))
    }

    /// SplitMix64 over the caller's seed.
    fn random(&mut self) -> u64 {
        self.rng = self.rng.wrapping_add(0x9e37_79b9_7f4a_7c15);
        let mut z = self.rng;
        z = (z ^ (z >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
        z ^ (z >> 31)
    }
}

/// The checks of §5.3 without a replay memory, as the vectors' `ring_check`
/// states them: `Ok(())` or the first check that fails.
pub fn check_ring(master: &[u8; 32], receiver: Role, now: UnixTime, bytes: &[u8]) -> Result<(), Reject> {
    let keys = RingKeys::from_master(master);
    validate(&keys, receiver, now, Config::default().tolerance, bytes, None).map(|_| ())
}

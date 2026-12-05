//! In-memory counters for the limits of spec §16 and §17
//! (host-standalone.md §5).
//!
//! - **Connections per source:** an exact count of open sessions per source,
//!   including WebTransport sessions that have not authenticated yet
//!   (binding-webtransport.md §2). The host takes a [`SessionPermit`] from
//!   [`Limits::session`] once a connection's handshake is complete and holds
//!   it until the connection ends.
//! - **Sockets per source and connections in total:** every TCP connection
//!   and every QUIC connection holds a [`ConnectionPermit`] from
//!   [`Limits::connection`] from the moment it is accepted. The global
//!   ceiling spans both bindings.
//! - **Pending QUIC handshakes:** [`Limits::handshake`] caps them globally,
//!   asks for address validation (QUIC Retry) above a threshold, and caps
//!   validated ones per source.
//! - **Sends in flight per source:** the permit of [`Gate::SourcePublish`].
//! - **Simultaneous connections per room and role:** an exact count per
//!   room and role, held by the permit of [`Gate::RoomConnect`] inside the
//!   relay-core `Subscription`. Counting per role keeps a second holder of
//!   one role from taking the other role's slots (spec §16).
//! - **Rates:** token buckets for connects per source, and for messages and
//!   bytes per source and per room.
//! - **The doorbell** (specs/doorbell-relay.md §9): an exact count of Listens
//!   per doorbell channel (room and receiving role), held by the permit of
//!   [`DoorbellGate::RoomListen`]; the rings of the last minute per room
//!   and sender role; and the deployment's daily allowance
//!   (specs/doorbell-relay.md §4.5), counted per UTC day in memory.
//!
//! **Sources.** A source is a client address ([`source_of`](crate::source::source_of)).
//! An IPv4 address is counted as itself. An IPv6 address is counted at its
//! /64, and also at its /56 and /48 against limits [`Ipv6Aggregation`] times
//! higher, so an address-rich client gains a bounded budget, not one per /64.
//!
//! Counters are released when their permits drop (RAII), and idle buckets are
//! swept, so memory follows live traffic. Rooms are keyed by a hash of their
//! `RoomRef`, never by the reference itself. The [`Blocklist`] is checked at
//! every gate.

use std::collections::{HashMap, VecDeque};
use std::sync::{Arc, Mutex, MutexGuard, RwLock};
use std::time::{Duration, Instant};

use siggy_proto::hash::sha256;
use siggy_proto::{Role, RoomRef, UnixTime};
use siggy_relay_core::{DoorbellGate, Gate, Limited, Limiter, Source};

use crate::blocklist::Blocklist;
use crate::replay::DEFAULT_REPLAY_ENTRIES;

/// A token-bucket rate: `per_sec` tokens refill each second, up to `burst`.
#[derive(Clone, Copy, PartialEq, Debug)]
pub struct Rate {
    /// Sustained rate, tokens per second.
    pub per_sec: f64,
    /// Bucket capacity: the largest burst.
    pub burst: f64,
}

impl Rate {
    /// A rate of `per_sec` with capacity `burst`.
    pub const fn new(per_sec: f64, burst: f64) -> Rate {
        Rate { per_sec, burst }
    }

    fn times(self, factor: u32) -> Rate {
        Rate { per_sec: self.per_sec * f64::from(factor), burst: self.burst * f64::from(factor) }
    }
}

/// How much more an IPv6 /56 and /48 may use than one /64 (TM-F-05,
/// OW-F-04). A /56 is typically one subscriber, a /48 one site.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct Ipv6Aggregation {
    /// Multiplier of every per-source limit for a /56. Default 4.
    pub per_56: u32,
    /// Multiplier of every per-source limit for a /48. Default 16.
    pub per_48: u32,
}

impl Default for Ipv6Aggregation {
    fn default() -> Self {
        Ipv6Aggregation { per_56: 4, per_48: 16 }
    }
}

/// The counter-based limits of spec §16 and §17.
#[derive(Clone, Copy, PartialEq, Debug)]
pub struct LimitsConfig {
    /// Open connections per source, authenticated or not. Default 16. Also
    /// the cap on validated QUIC handshakes pending per source.
    pub connections_per_source: u32,
    /// TCP connections per source on the HTTPS + WebSocket listener, before
    /// any request (connections from a trusted proxy are not counted per
    /// source). Default 32.
    pub sockets_per_source: u32,
    /// Sends in flight per source, from before the body is read until the
    /// response. Default 16.
    pub sends_in_flight_per_source: u32,
    /// Simultaneous authenticated connections per room and role. Default 4
    /// for each role, which leaves room for rollover overlap (spec §13.4)
    /// and keeps one role's holders from taking the other's slots (spec §16).
    pub connections_per_room_role: u32,
    /// Connect attempts (and `Info` requests) per source. Default 2/s, burst 30.
    pub connect_rate_per_source: Rate,
    /// Sends per source. Default 20/s, burst 60.
    pub publish_rate_per_source: Rate,
    /// Sends per room, both roles together. Default 20/s, burst 60.
    pub publish_rate_per_room: Rate,
    /// Envelope bytes published per source. Default 128 KiB/s, burst 2 MiB.
    pub publish_bytes_per_source: Rate,
    /// Envelope bytes published per room. Default 64 KiB/s, burst 1 MiB:
    /// with at most `connections_per_room_role` receivers per role, this
    /// bounds a room's fan-out (TM-F-13).
    pub publish_bytes_per_room: Rate,
    /// IPv6 prefix aggregation.
    pub ipv6: Ipv6Aggregation,
    /// Open connections in total, TCP and QUIC, pending handshakes included.
    /// Default 4 096.
    pub max_connections: u32,
    /// QUIC handshakes in progress in total. Default 512.
    pub max_pending_handshakes: u32,
    /// Pending QUIC handshakes above which a client must validate its
    /// address with a Retry first. Default 64; 0 always asks.
    pub retry_threshold: u32,
    /// Requests the nonce cache remembers at once (spec §9). Default
    /// 262 144, about 14 MiB. When full, new requests get `rate_limited`
    /// until entries expire.
    pub replay_entries: usize,
}

impl Default for LimitsConfig {
    fn default() -> Self {
        LimitsConfig {
            connections_per_source: 16,
            sockets_per_source: 32,
            sends_in_flight_per_source: 16,
            connections_per_room_role: 4,
            connect_rate_per_source: Rate::new(2.0, 30.0),
            publish_rate_per_source: Rate::new(20.0, 60.0),
            publish_rate_per_room: Rate::new(20.0, 60.0),
            publish_bytes_per_source: Rate::new(128.0 * 1024.0, 2.0 * 1024.0 * 1024.0),
            publish_bytes_per_room: Rate::new(64.0 * 1024.0, 1024.0 * 1024.0),
            ipv6: Ipv6Aggregation::default(),
            max_connections: 4096,
            max_pending_handshakes: 512,
            retry_threshold: 64,
            replay_entries: DEFAULT_REPLAY_ENTRIES,
        }
    }
}

/// Why a [`LimitsConfig`] cannot work.
#[derive(Clone, Copy, PartialEq, Eq, Debug, thiserror::Error)]
pub enum LimitsError {
    /// A byte bucket cannot hold one maximum-size envelope, so such an
    /// envelope could never be sent.
    #[error("the byte burst of {0} is below the largest Send body ({1} bytes)")]
    ByteBurstTooSmall(&'static str, usize),
    /// An IPv6 aggregation factor is zero.
    #[error("IPv6 aggregation factors must be at least 1")]
    Aggregation,
    /// The Retry threshold is above the pending-handshake cap, so handshakes
    /// would be refused before any client is asked for a Retry.
    #[error("--retry-threshold {threshold} is above --max-pending-handshakes {max}: QUIC Retry would never be used")]
    RetryThreshold {
        /// The Retry threshold.
        threshold: u32,
        /// The pending-handshake cap.
        max: u32,
    },
}

impl LimitsConfig {
    /// Limits so high that tests never hit them.
    pub fn unlimited() -> Self {
        let r = Rate::new(1e12, 1e12);
        LimitsConfig {
            connections_per_source: u32::MAX,
            sockets_per_source: u32::MAX,
            sends_in_flight_per_source: u32::MAX,
            connections_per_room_role: u32::MAX,
            connect_rate_per_source: r,
            publish_rate_per_source: r,
            publish_rate_per_room: r,
            publish_bytes_per_source: r,
            publish_bytes_per_room: r,
            ipv6: Ipv6Aggregation::default(),
            max_connections: u32::MAX,
            max_pending_handshakes: u32::MAX,
            retry_threshold: u32::MAX,
            replay_entries: usize::MAX,
        }
    }

    /// Checks that a Send of `max_body` bytes can pass the byte buckets, and
    /// that QUIC Retry can start before the pending-handshake cap refuses
    /// clients (host-standalone.md §5.3).
    pub fn validate(&self, max_body: usize) -> Result<(), LimitsError> {
        if self.ipv6.per_56 == 0 || self.ipv6.per_48 == 0 {
            return Err(LimitsError::Aggregation);
        }
        if self.retry_threshold > self.max_pending_handshakes {
            return Err(LimitsError::RetryThreshold { threshold: self.retry_threshold, max: self.max_pending_handshakes });
        }
        for (name, rate) in
            [("publish_bytes_per_source", self.publish_bytes_per_source), ("publish_bytes_per_room", self.publish_bytes_per_room)]
        {
            if rate.burst < max_body as f64 {
                return Err(LimitsError::ByteBurstTooSmall(name, max_body));
            }
        }
        Ok(())
    }
}

/// The doorbell's limits and the allowance (specs/doorbell-relay.md §4.5, §9),
/// beside the signaller's [`LimitsConfig`].
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct DoorbellLimits {
    /// Simultaneous Listens per doorbell channel (room and receiving role).
    pub listeners_per_channel: u32,
    /// Rings per minute per room and sender role; 0 = not counted.
    pub rings_per_minute: u32,
    /// Simultaneous Listens in all (host-standalone.md §7).
    pub max_listens: u32,
    /// Simultaneous Listens per source, with the IPv6 factors.
    pub listens_per_source: u32,
    /// Authenticated and admitted requests per UTC day the deployment may
    /// serve before it answers `unavailable` to everything; `None` = no
    /// allowance. Requests anyone can make without credentials (`Info`,
    /// `DoorbellInfo`, refused requests) are not counted.
    pub daily_allowance: Option<u64>,
}

impl Default for DoorbellLimits {
    /// Four listeners per channel, six rings a minute (§9), Listens up to a
    /// quarter of the default connections and four per source, no allowance.
    fn default() -> Self {
        DoorbellLimits { listeners_per_channel: 4, rings_per_minute: 6, max_listens: 1024, listens_per_source: 4, daily_allowance: None }
    }
}

/// How often idle buckets are swept, at most.
const SWEEP_INTERVAL: Duration = Duration::from_secs(10);
/// Bucket maps smaller than this are not swept.
const SWEEP_MIN: usize = 256;

/// The keys a source is counted under, each with its limit multiplier.
type Levels = Vec<(Vec<u8>, u32)>;

/// An IPv4 source as itself; an IPv6 source at /64, /56 and /48. Keys of the
/// levels have different lengths (4, 8, 7 and 6 bytes), so they never
/// collide.
fn levels(src: &Source, v6: Ipv6Aggregation) -> Levels {
    match src.0.get(..8) {
        Some(p64) if src.0.len() == 16 => vec![(p64.to_vec(), 1), (src.0[..7].to_vec(), v6.per_56), (src.0[..6].to_vec(), v6.per_48)],
        _ => vec![(src.0.clone(), 1)],
    }
}

/// The key of a room's connection slots for `role`: the hash of the
/// `RoomRef` and the role (33 bytes, never a source key's length).
fn room_role_key(room_hash: &[u8; 32], role: Role) -> Vec<u8> {
    let mut k = room_hash.to_vec();
    k.push(role.as_u8());
    k
}

/// The per-source key of `src` (its IPv6 /64, or its IPv4 address).
fn base_key(src: &Source) -> Vec<u8> {
    match src.0.get(..8) {
        Some(p64) if src.0.len() == 16 => p64.to_vec(),
        _ => src.0.clone(),
    }
}

#[derive(Clone, Copy, Debug)]
struct Bucket {
    tokens: f64,
    at: Instant,
    factor: u32,
}

impl Bucket {
    fn refill(&mut self, rate: Rate, now: Instant) {
        let rate = rate.times(self.factor);
        let dt = now.saturating_duration_since(self.at).as_secs_f64();
        self.tokens = (self.tokens + dt * rate.per_sec).min(rate.burst);
        self.at = now;
    }
}

/// Token buckets keyed by source prefix or room hash.
#[derive(Debug)]
struct Buckets {
    rate: Rate,
    map: HashMap<Vec<u8>, Bucket>,
    swept: Instant,
}

impl Buckets {
    fn new(rate: Rate) -> Self {
        Buckets { rate, map: HashMap::new(), swept: Instant::now() }
    }

    /// Refills the buckets of `keys` (creating full ones) and reports whether
    /// each holds `cost` tokens.
    fn ready(&mut self, keys: &Levels, cost: f64, now: Instant) -> bool {
        self.sweep(now);
        let rate = self.rate;
        keys.iter().all(|(k, factor)| {
            let b = self.map.entry(k.clone()).or_insert(Bucket { tokens: rate.times(*factor).burst, at: now, factor: *factor });
            b.refill(rate, now);
            b.tokens >= cost
        })
    }

    /// Takes `cost` from each of `keys`, after [`ready`](Self::ready).
    fn charge(&mut self, keys: &Levels, cost: f64) {
        for (k, _) in keys {
            if let Some(b) = self.map.get_mut(k) {
                b.tokens -= cost;
            }
        }
    }

    fn take(&mut self, keys: &Levels, cost: f64, now: Instant) -> bool {
        let ok = self.ready(keys, cost, now);
        if ok {
            self.charge(keys, cost);
        }
        ok
    }

    /// Drops buckets that have refilled completely: they carry no state.
    fn sweep(&mut self, now: Instant) {
        if self.map.len() < SWEEP_MIN || now.saturating_duration_since(self.swept) < SWEEP_INTERVAL {
            return;
        }
        let rate = self.rate;
        self.map.retain(|_, b| {
            b.refill(rate, now);
            b.tokens < rate.times(b.factor).burst
        });
        self.swept = now;
    }
}

/// The rings each room and sender role sent in the last minute, so that no
/// 60 seconds hold more than `ring_rate` of them (specs/doorbell-relay.md
/// §9). A token bucket would let a full bucket and its refill through in one
/// minute: nearly twice the rate.
#[derive(Debug)]
struct RingWindows {
    per_minute: usize,
    map: HashMap<Vec<u8>, VecDeque<Instant>>,
    swept: Instant,
}

impl RingWindows {
    /// The length of a window.
    const MINUTE: Duration = Duration::from_secs(60);

    fn new(per_minute: u32) -> Self {
        RingWindows { per_minute: per_minute as usize, map: HashMap::new(), swept: Instant::now() }
    }

    /// Takes one ring of `key` at `now`, or refuses it when the last minute
    /// already holds `per_minute`.
    fn take(&mut self, key: &[u8], now: Instant) -> bool {
        self.sweep(now);
        let times = self.map.entry(key.to_vec()).or_default();
        while times.front().is_some_and(|t| now.saturating_duration_since(*t) >= Self::MINUTE) {
            times.pop_front();
        }
        if times.len() >= self.per_minute {
            return false;
        }
        times.push_back(now);
        true
    }

    /// Drops the keys whose rings have all left the window.
    fn sweep(&mut self, now: Instant) {
        if self.map.len() < SWEEP_MIN || now.saturating_duration_since(self.swept) < SWEEP_INTERVAL {
            return;
        }
        self.map.retain(|_, times| times.back().is_some_and(|t| now.saturating_duration_since(*t) < Self::MINUTE));
        self.swept = now;
    }
}

/// Exact counts keyed by source prefix, room hash, or the empty key for a
/// global count.
#[derive(Debug, Default)]
struct Counts {
    map: HashMap<Vec<u8>, u32>,
    /// Slots held, each counted once however many keys it holds.
    total: u64,
}

impl Counts {
    /// Takes one slot under every key, if every key is below its limit.
    fn acquire(&mut self, keys: &[(Vec<u8>, u32)]) -> bool {
        if keys.iter().any(|(k, limit)| self.of(k) >= *limit) {
            return false;
        }
        for (k, _) in keys {
            *self.map.entry(k.clone()).or_insert(0) += 1;
        }
        self.total += 1;
        true
    }

    fn release(&mut self, keys: &[Vec<u8>]) {
        for k in keys {
            if let Some(n) = self.map.get_mut(k) {
                *n = n.saturating_sub(1);
                if *n == 0 {
                    self.map.remove(k);
                }
            }
        }
        self.total = self.total.saturating_sub(1);
    }

    fn of(&self, key: &[u8]) -> u32 {
        self.map.get(key).copied().unwrap_or(0)
    }
}

/// Which count a [`Slot`] belongs to.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
enum Kind {
    Sessions,
    Sockets,
    Sends,
    Pending,
    PendingTotal,
    Connections,
    Rooms,
    Listeners,
    Listens,
}

#[derive(Debug)]
struct State {
    sessions: Counts,
    sockets: Counts,
    sends: Counts,
    pending: Counts,
    pending_total: Counts,
    connections: Counts,
    rooms: Counts,
    retries: u64,
    listeners: Counts,
    /// Listens in all (the empty key) and per source.
    listens: Counts,
    rings: RingWindows,
    /// (UTC day, requests counted that day).
    spent: (u64, u64),
    connect: Buckets,
    publish_source: Buckets,
    publish_room: Buckets,
    bytes_source: Buckets,
    bytes_room: Buckets,
}

impl State {
    fn counts(&mut self, kind: Kind) -> &mut Counts {
        match kind {
            Kind::Sessions => &mut self.sessions,
            Kind::Sockets => &mut self.sockets,
            Kind::Sends => &mut self.sends,
            Kind::Pending => &mut self.pending,
            Kind::PendingTotal => &mut self.pending_total,
            Kind::Connections => &mut self.connections,
            Kind::Rooms => &mut self.rooms,
            Kind::Listeners => &mut self.listeners,
            Kind::Listens => &mut self.listens,
        }
    }
}

#[derive(Debug)]
struct Inner {
    config: LimitsConfig,
    doorbell: DoorbellLimits,
    state: Mutex<State>,
    blocklist: RwLock<Arc<Blocklist>>,
}

impl Inner {
    fn lock(&self) -> MutexGuard<'_, State> {
        // A poisoned lock only means another thread panicked mid-update; the
        // counters stay usable.
        self.state.lock().unwrap_or_else(|e| e.into_inner())
    }

    fn blocklist(&self) -> Arc<Blocklist> {
        self.blocklist.read().unwrap_or_else(|e| e.into_inner()).clone()
    }

    fn levels(&self, src: &Source, limit: u32) -> Levels {
        levels(src, self.config.ipv6).into_iter().map(|(k, f)| (k, limit.saturating_mul(f))).collect()
    }
}

/// One slot of one count; released on drop.
///
/// A slot's `Drop` takes the state lock, so no slot may be dropped while the
/// lock is held: functions count under the lock with [`acquire`], roll back
/// by hand on failure, and build slots only once every count succeeded.
#[derive(Debug)]
struct Slot {
    inner: Arc<Inner>,
    kind: Kind,
    keys: Vec<Vec<u8>>,
}

/// Counts one slot under `keys` (with their limits) in `kind`; the keys to
/// release it with, or `None` if a limit is reached.
fn acquire(state: &mut State, kind: Kind, keys: Vec<(Vec<u8>, u32)>) -> Option<Vec<Vec<u8>>> {
    state.counts(kind).acquire(&keys).then(|| keys.into_iter().map(|(k, _)| k).collect())
}

impl Slot {
    /// The slot for keys [`acquire`] counted.
    fn new(inner: &Arc<Inner>, kind: Kind, keys: Vec<Vec<u8>>) -> Slot {
        Slot { inner: inner.clone(), kind, keys }
    }
}

impl Drop for Slot {
    fn drop(&mut self) {
        let mut s = self.inner.lock();
        s.counts(self.kind).release(&self.keys);
    }
}

/// What to do with an arriving QUIC connection (TM-F-04).
#[derive(Debug)]
pub enum Handshake {
    /// Run the handshake, holding this permit until it completes.
    Admit(HandshakePermit),
    /// Ask the client to validate its address first (QUIC Retry). Only
    /// returned for an unvalidated address.
    Retry,
    /// Refuse the connection.
    Refuse,
}

/// The host's [`Limiter`]: shared, cheap to clone.
#[derive(Clone, Debug)]
pub struct Limits {
    inner: Arc<Inner>,
}

impl Limits {
    /// Counters enforcing `config`, with an empty blocklist and the
    /// doorbell's default limits.
    pub fn new(config: LimitsConfig) -> Limits {
        Limits::with_doorbell(config, DoorbellLimits::default())
    }

    /// Counters enforcing `config` and the doorbell's `doorbell`, with an
    /// empty blocklist.
    pub fn with_doorbell(config: LimitsConfig, doorbell: DoorbellLimits) -> Limits {
        let state = State {
            listeners: Counts::default(),
            listens: Counts::default(),
            rings: RingWindows::new(doorbell.rings_per_minute),
            spent: (0, 0),
            sessions: Counts::default(),
            sockets: Counts::default(),
            sends: Counts::default(),
            pending: Counts::default(),
            pending_total: Counts::default(),
            connections: Counts::default(),
            rooms: Counts::default(),
            retries: 0,
            connect: Buckets::new(config.connect_rate_per_source),
            publish_source: Buckets::new(config.publish_rate_per_source),
            publish_room: Buckets::new(config.publish_rate_per_room),
            bytes_source: Buckets::new(config.publish_bytes_per_source),
            bytes_room: Buckets::new(config.publish_bytes_per_room),
        };
        let blocklist = RwLock::new(Arc::new(Blocklist::default()));
        Limits { inner: Arc::new(Inner { config, doorbell, state: Mutex::new(state), blocklist }) }
    }

    /// The configured limits.
    pub fn config(&self) -> &LimitsConfig {
        &self.inner.config
    }

    /// Replaces the blocklist (spec §17), for example on `SIGHUP`.
    pub fn set_blocklist(&self, list: Blocklist) {
        *self.inner.blocklist.write().unwrap_or_else(|e| e.into_inner()) = Arc::new(list);
    }

    /// Whether `src` is in a blocked prefix.
    pub fn blocked(&self, src: &Source) -> bool {
        self.inner.blocklist().blocks_source(src)
    }

    /// A place for a Listen from `src` under the Listen ceiling
    /// (host-standalone.md §7): at most `max_listens` in all and
    /// `listens_per_source` per source. Taken before the Listen is
    /// authenticated, held for its whole life, released when the permit
    /// drops.
    pub fn listen(&self, src: &Source) -> Result<ListenPermit, Limited> {
        let d = &self.inner.doorbell;
        let mut keys = vec![(Vec::new(), d.max_listens)];
        keys.extend(self.inner.levels(src, d.listens_per_source));
        let counted = acquire(&mut self.inner.lock(), Kind::Listens, keys).ok_or(Limited)?;
        Ok(ListenPermit { _slot: Slot::new(&self.inner, Kind::Listens, counted) })
    }

    /// Listens open now, under the ceiling.
    pub fn open_listens(&self) -> u64 {
        self.inner.lock().listens.total
    }

    /// Opens a connection slot for `src` (spec §16: connections per source).
    ///
    /// Taken once the connection's handshake is complete, before
    /// authentication, so unauthenticated sessions count
    /// (binding-webtransport.md §2). The slot is released when the permit
    /// drops.
    pub fn session(&self, src: &Source) -> Result<SessionPermit, Limited> {
        if self.blocked(src) {
            return Err(Limited);
        }
        let keys = self.inner.levels(src, self.inner.config.connections_per_source);
        let counted = acquire(&mut self.inner.lock(), Kind::Sessions, keys).ok_or(Limited)?;
        Ok(SessionPermit { _slot: Slot::new(&self.inner, Kind::Sessions, counted) })
    }

    /// Admits a newly accepted TCP or QUIC connection against the global
    /// ceiling, and, for a TCP connection from `peer` (a client, not the
    /// trusted proxy), against the sockets per source.
    pub fn connection(&self, peer: Option<&Source>) -> Result<ConnectionPermit, Limited> {
        let c = &self.inner.config;
        let socket_keys = peer.map(|p| self.inner.levels(p, c.sockets_per_source));
        let (global, socket) = {
            let mut s = self.inner.lock();
            let global = acquire(&mut s, Kind::Connections, vec![(Vec::new(), c.max_connections)]).ok_or(Limited)?;
            let socket = match socket_keys {
                Some(keys) => match acquire(&mut s, Kind::Sockets, keys) {
                    Some(k) => Some(k),
                    None => {
                        s.connections.release(&global);
                        return Err(Limited);
                    }
                },
                None => None,
            };
            (global, socket)
        };
        Ok(ConnectionPermit {
            _global: Slot::new(&self.inner, Kind::Connections, global),
            _socket: socket.map(|k| Slot::new(&self.inner, Kind::Sockets, k)),
        })
    }

    /// Decides how to proceed with an arriving QUIC connection from `src`,
    /// whose address is `validated` or not (TM-F-04):
    ///
    /// - above `max_pending_handshakes` in total: refuse;
    /// - unvalidated, with `retry_threshold` or more pending: Retry;
    /// - validated, with `connections_per_source` pending for the source:
    ///   refuse. Unvalidated handshakes are not counted per source, so
    ///   spoofed packets cannot use up a victim's slots.
    pub fn handshake(&self, src: &Source, validated: bool) -> Handshake {
        let c = &self.inner.config;
        let source_keys = self.inner.levels(src, c.connections_per_source);
        let (global, source) = {
            let mut s = self.inner.lock();
            let pending = s.pending_total.of(&[]);
            if pending >= c.max_pending_handshakes {
                return Handshake::Refuse;
            }
            if !validated && pending >= c.retry_threshold {
                s.retries += 1;
                return Handshake::Retry;
            }
            let Some(global) = acquire(&mut s, Kind::PendingTotal, vec![(Vec::new(), c.max_pending_handshakes)]) else {
                return Handshake::Refuse;
            };
            let source = if validated {
                match acquire(&mut s, Kind::Pending, source_keys) {
                    Some(k) => Some(k),
                    None => {
                        s.pending_total.release(&global);
                        return Handshake::Refuse;
                    }
                }
            } else {
                None
            };
            (global, source)
        };
        Handshake::Admit(HandshakePermit {
            _global: Slot::new(&self.inner, Kind::PendingTotal, global),
            _source: source.map(|k| Slot::new(&self.inner, Kind::Pending, k)),
        })
    }

    /// Charges one request to `src`'s connect-rate bucket. Used for `Info`,
    /// which hosts with counters limit like any other request (spec §12.3).
    pub fn request(&self, src: &Source) -> Result<(), Limited> {
        if self.blocked(src) {
            return Err(Limited);
        }
        let keys = levels(src, self.inner.config.ipv6);
        let mut s = self.inner.lock();
        if s.connect.take(&keys, 1.0, Instant::now()) { Ok(()) } else { Err(Limited) }
    }

    /// Open connections counted for `src` (at its /64 for IPv6).
    pub fn sessions_of(&self, src: &Source) -> u32 {
        self.inner.lock().sessions.of(&base_key(src))
    }

    /// Open connection slots across all sources.
    pub fn open_sessions(&self) -> u64 {
        self.inner.lock().sessions.total
    }

    /// Authenticated connections across all rooms.
    pub fn open_room_connections(&self) -> u64 {
        self.inner.lock().rooms.total
    }

    /// Authenticated connections of `role` in `room`.
    pub fn room_connections(&self, room: &RoomRef, role: Role) -> u32 {
        self.inner.lock().rooms.of(&room_role_key(&sha256(&room.encode()), role))
    }

    /// Live Listens, all doorbell channels.
    pub fn open_listeners(&self) -> u64 {
        self.inner.lock().listeners.total
    }

    /// Open TCP and QUIC connections, for the global ceiling.
    pub fn open_connections(&self) -> u64 {
        self.inner.lock().connections.total
    }

    /// QUIC handshakes in progress.
    pub fn pending_handshakes(&self) -> u64 {
        self.inner.lock().pending_total.total
    }

    /// QUIC Retries asked for so far.
    pub fn handshake_retries(&self) -> u64 {
        self.inner.lock().retries
    }

    /// Sends in flight across all sources.
    pub fn sends_in_flight(&self) -> u64 {
        self.inner.lock().sends.total
    }

    /// Takes one ring of the room and sender role keyed by `key` at `now`, or
    /// refuses it over `rings_per_minute` (specs/doorbell-relay.md §9).
    fn take_ring(&self, key: &[u8], now: Instant) -> bool {
        self.inner.doorbell.rings_per_minute == 0 || self.inner.lock().rings.take(key, now)
    }
}

impl Limiter for Limits {
    type Permit = Permit;

    /// Source gates check the blocklist and charge the source's buckets;
    /// [`Gate::SourcePublish`] also takes a send-in-flight slot held by the
    /// permit. Room gates check the room blocklist; [`Gate::RoomConnect`]
    /// takes a room slot, [`Gate::RoomPublish`] charges the room's message
    /// and byte buckets and the source's byte buckets, all or nothing. The
    /// wall-clock `now` is not used: buckets run on the monotonic clock.
    fn admit(&self, gate: Gate<'_>, _now: UnixTime) -> Result<Permit, Limited> {
        let now = Instant::now();
        let c = &self.inner.config;
        match gate {
            Gate::SourceConnect(src) => {
                if self.blocked(src) {
                    return Err(Limited);
                }
                let keys = levels(src, c.ipv6);
                if self.inner.lock().connect.take(&keys, 1.0, now) { Ok(Permit(None)) } else { Err(Limited) }
            }
            Gate::SourcePublish(src) => {
                if self.blocked(src) {
                    return Err(Limited);
                }
                let keys = levels(src, c.ipv6);
                let in_flight = self.inner.levels(src, c.sends_in_flight_per_source);
                let counted = {
                    let mut s = self.inner.lock();
                    if !s.publish_source.ready(&keys, 1.0, now) {
                        return Err(Limited);
                    }
                    let counted = acquire(&mut s, Kind::Sends, in_flight).ok_or(Limited)?;
                    s.publish_source.charge(&keys, 1.0);
                    counted
                };
                Ok(Permit(Some(Slot::new(&self.inner, Kind::Sends, counted))))
            }
            Gate::RoomPublish(src, room, bytes) => {
                let hash = sha256(&room.encode());
                if self.inner.blocklist().blocks_room_hash(&hash) {
                    return Err(Limited);
                }
                let room_key: Levels = vec![(hash.to_vec(), 1)];
                let source_keys = levels(src, c.ipv6);
                let cost = bytes as f64;
                let mut s = self.inner.lock();
                let ready = s.publish_room.ready(&room_key, 1.0, now)
                    && s.bytes_room.ready(&room_key, cost, now)
                    && s.bytes_source.ready(&source_keys, cost, now);
                if !ready {
                    return Err(Limited);
                }
                s.publish_room.charge(&room_key, 1.0);
                s.bytes_room.charge(&room_key, cost);
                s.bytes_source.charge(&source_keys, cost);
                Ok(Permit(None))
            }
            Gate::RoomConnect(_, room, role) => {
                let hash = sha256(&room.encode());
                if self.inner.blocklist().blocks_room_hash(&hash) {
                    return Err(Limited);
                }
                let slot = vec![(room_role_key(&hash, role), c.connections_per_room_role)];
                let counted = acquire(&mut self.inner.lock(), Kind::Rooms, slot).ok_or(Limited)?;
                Ok(Permit(Some(Slot::new(&self.inner, Kind::Rooms, counted))))
            }
        }
    }

    /// Doorbell gates check the room blocklist; [`DoorbellGate::RoomListen`]
    /// takes a listener slot of the doorbell channel, held by the permit, and
    /// [`DoorbellGate::RoomRing`] charges the ring bucket of the room and
    /// sender role.
    fn admit_doorbell(&self, gate: DoorbellGate<'_>, _now: UnixTime) -> Result<Option<Permit>, Limited> {
        let (room, role) = match gate {
            DoorbellGate::RoomListen(_, room, role) | DoorbellGate::RoomRing(_, room, role) => (room, role),
            _ => return Ok(None),
        };
        let hash = sha256(&room.encode());
        if self.inner.blocklist().blocks_room_hash(&hash) {
            return Err(Limited);
        }
        let key = room_role_key(&hash, role);
        match gate {
            DoorbellGate::RoomListen(..) => {
                let slot = vec![(key, self.inner.doorbell.listeners_per_channel)];
                let counted = acquire(&mut self.inner.lock(), Kind::Listeners, slot).ok_or(Limited)?;
                Ok(Some(Permit(Some(Slot::new(&self.inner, Kind::Listeners, counted)))))
            }
            _ => {
                if self.take_ring(&key, Instant::now()) {
                    Ok(None)
                } else {
                    Err(Limited)
                }
            }
        }
    }

    fn allowance(&self, now: UnixTime) -> Result<(), Limited> {
        let Some(allowance) = self.inner.doorbell.daily_allowance else {
            return Ok(());
        };
        let day = now / 86_400;
        let mut s = self.inner.lock();
        if s.spent.0 != day {
            s.spent = (day, 0);
        }
        if s.spent.1 >= allowance {
            return Err(Limited);
        }
        Ok(())
    }

    fn spend_allowance(&self, now: UnixTime) {
        if self.inner.doorbell.daily_allowance.is_none() {
            return;
        }
        let day = now / 86_400;
        let mut s = self.inner.lock();
        if s.spent.0 != day {
            s.spent = (day, 0);
        }
        s.spent.1 = s.spent.1.saturating_add(1);
    }
}

/// A place under the Listen ceiling ([`Limits::listen`]); released on drop.
#[derive(Debug)]
pub struct ListenPermit {
    _slot: Slot,
}

/// A connection slot of one source; released on drop.
#[derive(Debug)]
pub struct SessionPermit {
    _slot: Slot,
}

/// A newly accepted TCP or QUIC connection's place under the global ceiling
/// (and, for TCP, under its source's socket limit); released on drop.
#[derive(Debug)]
pub struct ConnectionPermit {
    _global: Slot,
    _socket: Option<Slot>,
}

/// A QUIC handshake in progress; released on drop.
#[derive(Debug)]
pub struct HandshakePermit {
    _global: Slot,
    _source: Option<Slot>,
}

/// The permit relay-core receives from [`Limits`]: a room slot for
/// [`Gate::RoomConnect`], a send-in-flight slot for [`Gate::SourcePublish`],
/// empty otherwise. Dropping it releases the slot.
#[derive(Debug)]
pub struct Permit(Option<Slot>);

impl Permit {
    /// Whether this permit holds a room connection slot.
    pub fn holds_room_slot(&self) -> bool {
        self.0.as_ref().is_some_and(|s| s.kind == Kind::Rooms)
    }

    /// Whether this permit holds a send-in-flight slot.
    pub fn holds_send_slot(&self) -> bool {
        self.0.as_ref().is_some_and(|s| s.kind == Kind::Sends)
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;

    fn src(n: u8) -> Source {
        Source(vec![192, 0, 2, n])
    }

    fn v6(s: &str) -> Source {
        crate::source::source_of(s.parse().unwrap())
    }

    fn cfg() -> LimitsConfig {
        LimitsConfig {
            connections_per_source: 2,
            sockets_per_source: 2,
            sends_in_flight_per_source: 2,
            connections_per_room_role: 2,
            connect_rate_per_source: Rate::new(0.001, 3.0),
            publish_rate_per_source: Rate::new(0.001, 2.0),
            publish_rate_per_room: Rate::new(0.001, 3.0),
            publish_bytes_per_source: Rate::new(0.001, 1000.0),
            publish_bytes_per_room: Rate::new(0.001, 600.0),
            ipv6: Ipv6Aggregation { per_56: 2, per_48: 3 },
            max_connections: 3,
            max_pending_handshakes: 3,
            retry_threshold: 1,
            replay_entries: 16,
        }
    }

    #[test]
    fn sessions_are_exact_and_released() {
        let l = Limits::new(cfg());
        let a = l.session(&src(1)).unwrap();
        let b = l.session(&src(1)).unwrap();
        assert!(l.session(&src(1)).is_err());
        assert!(l.session(&src(2)).is_ok(), "other sources are independent");
        assert_eq!(l.sessions_of(&src(1)), 2);
        drop(a);
        assert_eq!(l.sessions_of(&src(1)), 1);
        let _c = l.session(&src(1)).unwrap();
        drop(b);
        assert_eq!(l.sessions_of(&src(1)), 1);
    }

    #[test]
    fn empty_entries_are_removed() {
        let l = Limits::new(cfg());
        drop(l.session(&src(1)).unwrap());
        assert!(l.inner.lock().sessions.map.is_empty());
        assert_eq!(l.open_sessions(), 0);
        let zero = Limits::new(LimitsConfig { connections_per_source: 0, ..cfg() });
        assert!(zero.session(&src(1)).is_err());
        assert!(zero.inner.lock().sessions.map.is_empty());
    }

    #[test]
    fn ipv6_is_counted_at_64_56_and_48() {
        let l = Limits::new(cfg());
        // Two per /64.
        let _a = l.session(&v6("2001:db8:1:100::1")).unwrap();
        let _b = l.session(&v6("2001:db8:1:100::2")).unwrap();
        assert!(l.session(&v6("2001:db8:1:100:ffff::1")).is_err(), "same /64");
        assert_eq!(l.sessions_of(&v6("2001:db8:1:100::9")), 2);
        // Four per /56 (factor 2): two more from another /64 of the same /56.
        let _c = l.session(&v6("2001:db8:1:101::1")).unwrap();
        let _d = l.session(&v6("2001:db8:1:102::1")).unwrap();
        assert!(l.session(&v6("2001:db8:1:103::1")).is_err(), "the /56 is full");
        // Six per /48 (factor 3): another /56 of the same /48 adds two.
        let _e = l.session(&v6("2001:db8:1:200::1")).unwrap();
        let _f = l.session(&v6("2001:db8:1:300::1")).unwrap();
        assert!(l.session(&v6("2001:db8:1:400::1")).is_err(), "the /48 is full");
        // Another /48 is independent.
        let _g = l.session(&v6("2001:db8:2::1")).unwrap();
        assert_eq!(l.open_sessions(), 7, "each session counted once");
    }

    #[test]
    fn listens_are_counted_per_source_and_in_all() {
        let doorbell = DoorbellLimits { max_listens: 5, listens_per_source: 2, ..DoorbellLimits::default() };
        let l = Limits::with_doorbell(cfg(), doorbell);
        let a = v6("2001:db8:1:100::1");
        let first = l.listen(&a).unwrap();
        let _second = l.listen(&v6("2001:db8:1:100::2")).unwrap();
        assert!(l.listen(&a).is_err(), "two per /64");
        // The IPv6 factors of the configuration (2 and 3): four per /56.
        let _c = l.listen(&v6("2001:db8:1:101::1")).unwrap();
        let _d = l.listen(&v6("2001:db8:1:102::1")).unwrap();
        assert!(l.listen(&v6("2001:db8:1:103::1")).is_err(), "the /56 is full");
        let _e = l.listen(&v6("2001:db8:9::1")).unwrap();
        assert_eq!(l.open_listens(), 5);
        assert!(l.listen(&v6("2001:db8:8::1")).is_err(), "five in all");
        drop(first);
        assert_eq!(l.open_listens(), 4);
        assert!(l.listen(&v6("2001:db8:8::1")).is_ok(), "a place came back");
        // Sessions are counted apart: Listens take nothing from them.
        assert!(l.session(&a).is_ok());
    }

    #[test]
    fn ipv6_rates_aggregate_too() {
        let l = Limits::new(LimitsConfig { connect_rate_per_source: Rate::new(0.001, 1.0), ..cfg() });
        // One per /64, two per /56, three per /48.
        assert!(l.request(&v6("2001:db8:1:100::1")).is_ok());
        assert!(l.request(&v6("2001:db8:1:100::2")).is_err());
        assert!(l.request(&v6("2001:db8:1:101::1")).is_ok());
        assert!(l.request(&v6("2001:db8:1:102::1")).is_err(), "the /56 bucket is empty");
        assert!(l.request(&v6("2001:db8:1:200::1")).is_ok());
        assert!(l.request(&v6("2001:db8:1:300::1")).is_err(), "the /48 bucket is empty");
        // A refusal charges nothing: another /48 is unaffected, and so is IPv4.
        assert!(l.request(&v6("2001:db8:2::1")).is_ok());
        assert!(l.request(&src(1)).is_ok());
    }

    #[test]
    fn room_slots_per_role() {
        use Role::{Initiator, Responder};
        let l = Limits::new(cfg());
        let room = RoomRef::new("pk", vec![1; 32]);
        let other = RoomRef::new("pk", vec![2; 32]);
        let a = l.admit(Gate::RoomConnect(&src(1), &room, Initiator), 0).unwrap();
        assert!(a.holds_room_slot());
        assert!(!l.admit(Gate::SourceConnect(&src(1)), 0).unwrap().holds_room_slot());
        let _b = l.admit(Gate::RoomConnect(&src(2), &room, Initiator), 0).unwrap();
        assert!(l.admit(Gate::RoomConnect(&src(3), &room, Initiator), 0).is_err(), "the initiator's slots are full");
        // The responder's slots are its own: a second holder of the
        // initiator role cannot take them (spec §16).
        let _c = l.admit(Gate::RoomConnect(&src(3), &room, Responder), 0).unwrap();
        let _d = l.admit(Gate::RoomConnect(&src(4), &room, Responder), 0).unwrap();
        assert!(l.admit(Gate::RoomConnect(&src(5), &room, Responder), 0).is_err());
        assert!(l.admit(Gate::RoomConnect(&src(3), &other, Initiator), 0).is_ok());
        assert_eq!(l.open_room_connections(), 4);
        assert_eq!((l.room_connections(&room, Initiator), l.room_connections(&room, Responder)), (2, 2));
        drop(a);
        assert_eq!(l.room_connections(&room, Initiator), 1);
        assert!(l.admit(Gate::RoomConnect(&src(3), &room, Initiator), 0).is_ok());
    }

    #[test]
    fn default_room_slots_are_four_per_role() {
        let l = Limits::new(LimitsConfig::default());
        let room = RoomRef::new("pk", vec![1; 32]);
        let held: Vec<_> = [Role::Initiator, Role::Responder]
            .into_iter()
            .flat_map(|role| (0..4).map(move |i| (role, i)))
            .map(|(role, i)| l.admit(Gate::RoomConnect(&src(i), &room, role), 0).unwrap())
            .collect();
        assert_eq!(held.len(), 8);
        assert!(l.admit(Gate::RoomConnect(&src(9), &room, Role::Initiator), 0).is_err());
        assert!(l.admit(Gate::RoomConnect(&src(9), &room, Role::Responder), 0).is_err());
    }

    /// Finding #32 (docs/security/README.md): `ring_rate` is rings per
    /// minute per room and sender role (specs/doorbell-relay.md §9), in every
    /// 60 seconds. A token bucket of 6 refilling 6 a minute let 11 through in
    /// the first minute.
    #[test]
    fn rings_per_minute_hold_in_every_minute() {
        let limits = Limits::with_doorbell(cfg(), DoorbellLimits::default());
        let t0 = Instant::now();
        let accepted: Vec<u64> = (0..180u64).filter(|s| limits.take_ring(b"room", t0 + Duration::from_secs(*s))).collect();
        for start in 0..120u64 {
            let n = accepted.iter().filter(|s| (start..start + 60).contains(*s)).count();
            assert!(n <= 6, "{n} rings in the minute from {start} s: {accepted:?}");
        }
        assert_eq!(accepted.len(), 18, "six a minute, the whole time: {accepted:?}");
        assert!(limits.take_ring(b"another room", t0), "per room and sender role");
        let free = Limits::with_doorbell(cfg(), DoorbellLimits { rings_per_minute: 0, ..DoorbellLimits::default() });
        assert!((0..100).all(|_| free.take_ring(b"room", t0)), "0 is not counted");
    }

    #[test]
    fn rate_buckets() {
        let l = Limits::new(LimitsConfig { sends_in_flight_per_source: 10, ..cfg() });
        let room = RoomRef::new("pk", vec![1; 32]);
        for _ in 0..3 {
            l.admit(Gate::SourceConnect(&src(1)), 0).unwrap();
        }
        assert!(l.admit(Gate::SourceConnect(&src(1)), 0).is_err());
        assert!(l.request(&src(1)).is_err(), "Info shares the connect bucket");
        assert!(l.request(&src(2)).is_ok());

        for _ in 0..2 {
            l.admit(Gate::SourcePublish(&src(1)), 0).unwrap();
        }
        assert!(l.admit(Gate::SourcePublish(&src(1)), 0).is_err());

        for i in 0..3 {
            l.admit(Gate::RoomPublish(&src(10 + i), &room, 10), 0).unwrap();
        }
        assert!(l.admit(Gate::RoomPublish(&src(20), &room, 10), 0).is_err(), "room limit spans sources");
    }

    #[test]
    fn sends_in_flight_are_counted_until_the_permit_drops() {
        let l = Limits::new(LimitsConfig { publish_rate_per_source: Rate::new(1e9, 1e9), ..cfg() });
        let a = l.admit(Gate::SourcePublish(&src(1)), 0).unwrap();
        assert!(a.holds_send_slot());
        let _b = l.admit(Gate::SourcePublish(&src(1)), 0).unwrap();
        assert!(l.admit(Gate::SourcePublish(&src(1)), 0).is_err());
        assert!(l.admit(Gate::SourcePublish(&src(2)), 0).is_ok());
        assert_eq!(l.sends_in_flight(), 2);
        drop(a);
        assert!(l.admit(Gate::SourcePublish(&src(1)), 0).is_ok());
    }

    #[test]
    fn a_full_in_flight_count_charges_no_token() {
        let l = Limits::new(LimitsConfig { sends_in_flight_per_source: 1, publish_rate_per_source: Rate::new(0.001, 2.0), ..cfg() });
        let a = l.admit(Gate::SourcePublish(&src(1)), 0).unwrap();
        assert!(l.admit(Gate::SourcePublish(&src(1)), 0).is_err());
        drop(a);
        // The refused attempt did not use the second token.
        assert!(l.admit(Gate::SourcePublish(&src(1)), 0).is_ok());
    }

    #[test]
    fn byte_buckets_per_room_and_per_source() {
        let l = Limits::new(cfg());
        let room = RoomRef::new("pk", vec![1; 32]);
        let other = RoomRef::new("pk", vec![2; 32]);
        // The room holds 600 bytes: 400 pass, then 300 do not, whoever sends.
        l.admit(Gate::RoomPublish(&src(1), &room, 400), 0).unwrap();
        assert!(l.admit(Gate::RoomPublish(&src(2), &room, 300), 0).is_err());
        // Another room: the source's 1 000 bytes still have 600 left.
        l.admit(Gate::RoomPublish(&src(1), &other, 500), 0).unwrap();
        assert!(l.admit(Gate::RoomPublish(&src(1), &other, 101), 0).is_err(), "the source's bytes are spent");
        // All or nothing: the refused 101 bytes were not charged to the room.
        l.admit(Gate::RoomPublish(&src(3), &other, 100), 0).unwrap();
    }

    #[test]
    fn global_connection_ceiling_and_sockets_per_source() {
        let l = Limits::new(cfg());
        let a = l.connection(Some(&src(1))).unwrap();
        let _b = l.connection(Some(&src(1))).unwrap();
        assert!(l.connection(Some(&src(1))).is_err(), "two sockets per source");
        let _c = l.connection(None).unwrap();
        assert!(l.connection(None).is_err(), "three in total");
        assert!(l.connection(Some(&src(2))).is_err(), "the ceiling spans sources");
        assert_eq!(l.open_connections(), 3);
        drop(a);
        assert!(l.connection(Some(&src(2))).is_ok());
    }

    #[test]
    fn handshakes_retry_and_caps() {
        let l = Limits::new(LimitsConfig { retry_threshold: 1, max_pending_handshakes: 3, ..cfg() });
        // Below the threshold an unvalidated client may proceed.
        let first = match l.handshake(&src(1), false) {
            Handshake::Admit(p) => p,
            other => panic!("{other:?}"),
        };
        // At the threshold it must validate its address first.
        assert!(matches!(l.handshake(&src(1), false), Handshake::Retry));
        assert_eq!(l.handshake_retries(), 1);
        // Validated handshakes count per source (two here).
        let v1 = match l.handshake(&src(2), true) {
            Handshake::Admit(p) => p,
            other => panic!("{other:?}"),
        };
        assert!(matches!(l.handshake(&src(2), true), Handshake::Admit(_)));
        // The global cap of 3 is reached: even validated clients are refused.
        let _v2 = match l.handshake(&src(3), true) {
            Handshake::Admit(p) => p,
            other => panic!("{other:?}"),
        };
        assert_eq!(l.pending_handshakes(), 3);
        assert!(matches!(l.handshake(&src(4), true), Handshake::Refuse));
        drop((first, v1));
        assert_eq!(l.pending_handshakes(), 1);
        // Unvalidated handshakes never hold a source's slots.
        let l = Limits::new(LimitsConfig { retry_threshold: 100, max_pending_handshakes: 100, ..cfg() });
        let spoofed: Vec<_> = (0..5).map(|_| l.handshake(&src(9), false)).collect();
        assert!(spoofed.iter().all(|h| matches!(h, Handshake::Admit(_))));
        assert_eq!(l.sessions_of(&src(9)), 0);
        assert!(matches!(l.handshake(&src(9), true), Handshake::Admit(_)), "the real client still gets in");
    }

    #[test]
    fn blocklist_at_every_gate() {
        let l = Limits::new(LimitsConfig { sends_in_flight_per_source: 10, ..cfg() });
        let room = RoomRef::new("pk", vec![1; 32]);
        let text = format!("192.0.2.0/30\n{}", crate::blocklist::room_entry(&room));
        l.set_blocklist(Blocklist::parse(&text).unwrap());
        assert!(l.blocked(&src(1)));
        assert!(l.session(&src(1)).is_err());
        assert!(l.request(&src(1)).is_err());
        assert!(l.admit(Gate::SourceConnect(&src(1)), 0).is_err());
        assert!(l.admit(Gate::SourcePublish(&src(1)), 0).is_err());
        assert!(l.admit(Gate::SourceConnect(&src(9)), 0).is_ok(), "outside the prefix");
        assert!(l.admit(Gate::RoomConnect(&src(9), &room, Role::Initiator), 0).is_err());
        assert!(l.admit(Gate::RoomConnect(&src(9), &room, Role::Responder), 0).is_err());
        assert!(l.admit(Gate::RoomPublish(&src(9), &room, 1), 0).is_err());
        assert!(l.admit(Gate::RoomConnect(&src(9), &RoomRef::new("pk", vec![2; 32]), Role::Initiator), 0).is_ok());
        // A reload replaces the list.
        l.set_blocklist(Blocklist::default());
        assert!(l.session(&src(1)).is_ok());
    }

    #[test]
    fn config_validation() {
        assert_eq!(LimitsConfig::default().validate(49_184), Ok(()));
        let small = LimitsConfig { publish_bytes_per_room: Rate::new(1.0, 1000.0), ..LimitsConfig::default() };
        assert!(matches!(small.validate(49_184), Err(LimitsError::ByteBurstTooSmall("publish_bytes_per_room", 49_184))));
        let zero = LimitsConfig { ipv6: Ipv6Aggregation { per_56: 0, per_48: 1 }, ..LimitsConfig::default() };
        assert_eq!(zero.validate(1), Err(LimitsError::Aggregation));
    }

    #[test]
    fn buckets_refill() {
        let mut b = Buckets::new(Rate::new(10.0, 1.0));
        let t0 = Instant::now();
        let k: Levels = vec![(b"k".to_vec(), 1)];
        assert!(b.take(&k, 1.0, t0));
        assert!(!b.take(&k, 1.0, t0));
        assert!(b.take(&k, 1.0, t0 + Duration::from_millis(150)));
    }

    #[test]
    fn idle_buckets_swept() {
        let mut b = Buckets::new(Rate::new(1.0, 1.0));
        let t0 = Instant::now();
        for i in 0..SWEEP_MIN as u32 {
            b.take(&vec![(i.to_be_bytes().to_vec(), 1)], 1.0, t0);
        }
        assert_eq!(b.map.len(), SWEEP_MIN);
        b.take(&vec![(b"late".to_vec(), 1)], 1.0, t0 + SWEEP_INTERVAL + Duration::from_secs(5));
        assert_eq!(b.map.len(), 1, "only the freshly drained bucket remains");
    }
}

//! What the channel objects keep in memory, and how the front Worker talks
//! to them (host-cloudflare.md §3; specs/doorbell-relay.md §8.1).
//!
//! Nothing here is stored: the platform holds each object's sockets and
//! their attachments while it hibernates, and what is below is lost when it
//! does. Both are best effort by design (core §9; specs/doorbell-relay.md §9).

use std::collections::VecDeque;

/// The internal requests from the front Worker to a channel object. They
/// travel only through a Durable Object binding: no client can send one, and
/// the Worker never copies a client's headers into them.
pub mod internal {
    /// Subscribes a WebSocket (Connect or Listen): `GET`, with
    /// `Upgrade: websocket`, [`EXPIRES_AT`] and, when the client offered
    /// the `siggy.auth.` subprotocol, [`SUBPROTOCOL`].
    pub const SUBSCRIBE_URL: &str = "https://channel.internal/subscribe";
    /// Publishes one envelope or ring: `POST`, the bytes as the body, and
    /// [`MESSAGE_ID`].
    pub const PUBLISH_URL: &str = "https://channel.internal/publish";
    /// `expires_at` of the connection, in seconds since the Unix epoch.
    pub const EXPIRES_AT: &str = "x-siggy-expires-at";
    /// Present (value `siggy.v1`) when the 101 must answer that subprotocol
    /// (binding-https-ws.md §2).
    pub const SUBPROTOCOL: &str = "x-siggy-subprotocol";
    /// The publication's `message_id` (core §9), for duplicate suppression.
    pub const MESSAGE_ID: &str = "x-siggy-message-id";
    /// The subscribing request's `credential_hash ‖ request_nonce`, 96 hex
    /// digits (core §9), which the object remembers for the request horizon.
    pub const REPLAY_KEY: &str = "x-siggy-replay-key";
    /// How long the object remembers a request, `W + F` seconds (core §9).
    pub const REPLAY_HORIZON: &str = "x-siggy-replay-horizon";
    /// The object's answer to a subscribe or publish beyond its limit: the
    /// connections of the channel, or the ring rate. The Worker answers
    /// `rate_limited`.
    pub const STATUS_LIMITED: u16 = 429;
    /// The object's answer to a publish it took (or suppressed as a
    /// duplicate).
    pub const STATUS_PUBLISHED: u16 = 202;
    /// The object's answer to a subscribe that repeats a request it
    /// remembers. The Worker answers `unauthorized`, as core §9 says.
    pub const STATUS_REPEATED: u16 = 409;
}

/// How long a `message_id` is remembered for duplicate suppression, seconds
/// (core §9; specs/doorbell-relay.md §4.3: 60 s for rings).
pub const RECENT_SECS: u64 = 60;
/// At most this many `message_id`s are remembered per object.
pub const RECENT_CAPACITY: usize = 256;

/// The `message_id`s an object published recently, oldest first.
#[derive(Clone, Debug, Default)]
pub struct Recent {
    seen: VecDeque<(u64, String)>,
}

impl Recent {
    /// Whether `id` was not published in the last [`RECENT_SECS`]; records
    /// it if so.
    pub fn first_time(&mut self, id: &str, now: u64) -> bool {
        while self.seen.front().is_some_and(|(t, _)| now.saturating_sub(*t) >= RECENT_SECS) {
            self.seen.pop_front();
        }
        if self.seen.iter().any(|(_, s)| s == id) {
            return false;
        }
        if self.seen.len() >= RECENT_CAPACITY {
            self.seen.pop_front();
        }
        self.seen.push_back((now, id.to_owned()));
        true
    }
}

/// At most this many requests a channel object remembers at once (core §9).
pub const REQUESTS_CAPACITY: usize = 256;

/// Why a channel object refused a subscription's request (core §9).
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Repeat {
    /// The same `(credential_hash, request_nonce)` subscribed within the
    /// horizon: `unauthorized`.
    Repeated,
    /// The memory is full of requests still within their horizon:
    /// `rate_limited`, as the standalone host answers when its cache is full.
    Full,
}

/// The Connects or Listens a channel object accepted in the last `W + F`
/// seconds, by their `(credential_hash, request_nonce)` (core §9): a repeat
/// is refused. Lost when the object is evicted or hibernates, so the check is
/// best effort (host-cloudflare.md §3.2).
#[derive(Clone, Debug, Default)]
pub struct Requests {
    /// `(forget at, key)`, oldest first.
    seen: VecDeque<(u64, [u8; 48])>,
}

impl Requests {
    /// Records `key` until `now + horizon`, or refuses it as a repeat of one
    /// still remembered, or because the memory is full.
    pub fn record(&mut self, key: [u8; 48], now: u64, horizon: u64) -> Result<(), Repeat> {
        while self.seen.front().is_some_and(|(until, _)| *until <= now) {
            self.seen.pop_front();
        }
        if self.seen.iter().any(|(_, k)| *k == key) {
            return Err(Repeat::Repeated);
        }
        if self.seen.len() >= REQUESTS_CAPACITY {
            return Err(Repeat::Full);
        }
        self.seen.push_back((now.saturating_add(horizon), key));
        Ok(())
    }
}

/// Rings accepted in the last minute by a doorbell object, which receives
/// the rings of one room and sender role (specs/doorbell-relay.md §9).
#[derive(Clone, Debug, Default)]
pub struct RingWindow {
    times: VecDeque<u64>,
}

impl RingWindow {
    /// Admits one ring at `now` if fewer than `per_minute` were admitted in
    /// the last 60 seconds; 0 admits every ring.
    pub fn admit(&mut self, now: u64, per_minute: u32) -> bool {
        if per_minute == 0 {
            return true;
        }
        while self.times.front().is_some_and(|t| now.saturating_sub(*t) >= 60) {
            self.times.pop_front();
        }
        if self.times.len() >= per_minute as usize {
            return false;
        }
        self.times.push_back(now);
        true
    }
}

/// Pings a client may send on one socket in a burst, as on the standalone
/// host (host-standalone.md §4).
pub const PING_BURST: u64 = 4;
/// After the burst, one ping per this many milliseconds: the rate
/// binding-https-ws.md §5 and specs/doorbell-relay.md §9 allow.
pub const PING_INTERVAL_MS: u64 = 15_000;

/// What a socket's attachment holds: its `expires_at`, and its ping budget.
///
/// Every client frame that reaches an object wakes it and is billed as an
/// incoming WebSocket message (host-cloudflare.md §5), so a socket's pings
/// are bounded as on the standalone host. The budget lives in the
/// attachment, which the platform keeps across hibernation, so waking the
/// object does not refill it.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct Attachment {
    /// The connection's `expires_at`, seconds since the Unix epoch.
    pub expires_at: u64,
    /// When the ping budget is next full again, in milliseconds (a generic
    /// cell rate: one ping per [`PING_INTERVAL_MS`], [`PING_BURST`] at once).
    pub ping_due: u64,
}

impl Attachment {
    /// A new socket's attachment: a full ping budget.
    pub fn new(expires_at: u64) -> Self {
        Attachment { expires_at, ping_due: 0 }
    }

    /// The attachment as the pair the platform stores.
    pub fn to_pair(self) -> (u64, u64) {
        (self.expires_at, self.ping_due)
    }

    /// The attachment from the pair the platform stores.
    pub fn from_pair((expires_at, ping_due): (u64, u64)) -> Self {
        Attachment { expires_at, ping_due }
    }

    /// Takes one ping at `now_ms`, or refuses it over the budget.
    pub fn take_ping(&mut self, now_ms: u64) -> bool {
        let tolerance = (PING_BURST - 1).saturating_mul(PING_INTERVAL_MS);
        if self.ping_due.saturating_sub(tolerance) > now_ms {
            return false;
        }
        self.ping_due = self.ping_due.max(now_ms).saturating_add(PING_INTERVAL_MS);
        true
    }
}

/// The alarm time, in milliseconds, for the earliest of `expiries`
/// (seconds): the object closes each connection at its `expires_at`
/// (host-cloudflare.md §3.2).
pub fn alarm_at(expiries: impl IntoIterator<Item = u64>) -> Option<u64> {
    expiries.into_iter().min().map(|s| s.saturating_mul(1000))
}

/// Whether a connection expiring at `expires_at` (seconds) has expired at
/// `now_ms`.
pub fn expired(expires_at: u64, now_ms: u64) -> bool {
    now_ms >= expires_at.saturating_mul(1000)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_message_id_is_suppressed_for_a_minute() {
        let mut r = Recent::default();
        assert!(r.first_time("a", 100));
        assert!(!r.first_time("a", 100));
        assert!(!r.first_time("a", 159));
        assert!(r.first_time("b", 159));
        assert!(r.first_time("a", 160), "forgotten after 60 s");
    }

    #[test]
    fn recent_is_bounded() {
        let mut r = Recent::default();
        for i in 0..(RECENT_CAPACITY + 10) {
            assert!(r.first_time(&i.to_string(), 5));
        }
        assert_eq!(r.seen.len(), RECENT_CAPACITY);
        assert!(r.first_time("0", 5), "the oldest went first");
        assert!(!r.first_time(&(RECENT_CAPACITY + 9).to_string(), 5));
    }

    #[test]
    fn a_request_is_refused_again_within_its_horizon_and_forgotten_after() {
        let mut r = Requests::default();
        let (a, b) = ([1u8; 48], [2u8; 48]);
        assert_eq!(r.record(a, 100, 40), Ok(()));
        assert_eq!(r.record(a, 139, 40), Err(Repeat::Repeated));
        assert_eq!(r.record(b, 139, 40), Ok(()));
        assert_eq!(r.record(a, 140, 40), Ok(()), "forgotten after the horizon");
    }

    #[test]
    fn requests_are_bounded_and_refused_when_full() {
        let mut r = Requests::default();
        for i in 0..REQUESTS_CAPACITY {
            let mut k = [0u8; 48];
            k[..8].copy_from_slice(&(i as u64).to_le_bytes());
            assert_eq!(r.record(k, 5, 40), Ok(()));
        }
        assert_eq!(r.record([9u8; 48], 5, 40), Err(Repeat::Full));
        assert_eq!(r.record([9u8; 48], 45, 40), Ok(()), "room again once the old ones expire");
    }

    #[test]
    fn the_ring_window_admits_per_minute() {
        let mut w = RingWindow::default();
        assert!(w.admit(1000, 2));
        assert!(w.admit(1010, 2));
        assert!(!w.admit(1059, 2));
        assert!(w.admit(1060, 2), "the first ring left the window");
        assert!(!w.admit(1069, 2));
        assert!(w.admit(1070, 2));
        let mut free = RingWindow::default();
        assert!((0..1000).all(|_| free.admit(1, 0)), "0 is not enforced");
    }

    /// Finding #26 (docs/security/README.md): a socket's pings are
    /// bounded (a burst of 4, then one per 15 s), so one admitted socket
    /// cannot wake its object and be billed without end.
    #[test]
    fn pings_are_bounded_per_socket() {
        let mut a = Attachment::new(100);
        let t0 = 1_000_000;
        assert!((0..4).all(|_| a.take_ping(t0)), "a burst of 4");
        assert!(!a.take_ping(t0), "then no more at once");
        assert!(!a.take_ping(t0 + 6_000), "not one per 5 s");
        assert!(a.take_ping(t0 + 15_000), "one per 15 s");
        let mut steady = Attachment::new(100);
        assert!((0..1000u64).all(|i| steady.take_ping(t0 + i * 15_000)), "a client pinging every 15 s never runs out");
        let mut fast = Attachment::new(100);
        assert_eq!((0..1000u64).filter(|i| fast.take_ping(t0 + i * 100)).count(), 10, "100 s of pings every 0.1 s: 4 + 6");
        assert_eq!(Attachment::from_pair(a.to_pair()), a, "kept across hibernation as a pair");
    }

    #[test]
    fn the_alarm_is_at_the_earliest_expiry() {
        assert_eq!(alarm_at([30, 10, 20]), Some(10_000));
        assert_eq!(alarm_at(std::iter::empty()), None);
        assert!(!expired(10, 9_999));
        assert!(expired(10, 10_000));
        assert!(expired(u64::MAX, u64::MAX), "saturates");
    }
}

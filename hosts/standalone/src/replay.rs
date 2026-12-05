//! The nonce cache of spec §9 (host-standalone.md §5): relay-core's
//! [`ReplayCache`] port, in memory.
//!
//! - Each entry is 16 bytes of `SHA-256(credential_hash ‖ request_nonce)` and
//!   the time until which it must be kept. Nothing else about a request is
//!   stored.
//! - Insert-if-absent runs under one lock, so of two concurrent identical
//!   requests only one is recorded.
//! - Entries are swept as they expire: every insert first drops the entries
//!   whose `until` has passed, oldest first, in amortized constant time.
//! - Memory is bounded: at [`DEFAULT_REPLAY_ENTRIES`] (or the configured
//!   capacity) the cache refuses new requests, which relay-core answers with
//!   `rate_limited`, rather than forget a pair that could still be replayed.

use std::collections::{HashMap, VecDeque};
use std::sync::{Arc, Mutex, MutexGuard};

use siggy_proto::UnixTime;
use siggy_proto::hash::sha256;
use siggy_relay_core::{ReplayCache, ReplayKey, ReplayRefused};

/// Default capacity: about 14 MiB when full. At the default window of 30 s
/// back and 10 s ahead, it holds 6 500 accepted requests per second.
pub const DEFAULT_REPLAY_ENTRIES: usize = 1 << 18;

/// The stored form of a [`ReplayKey`]: 128 bits of its hash. A collision
/// with another request's pair needs a second preimage.
type Digest = [u8; 16];

fn digest(key: &ReplayKey) -> Digest {
    let h = sha256(&key.to_bytes());
    let mut d = [0u8; 16];
    d.copy_from_slice(&h[..16]);
    d
}

#[derive(Debug, Default)]
struct State {
    /// Remembered pairs and their `until`.
    entries: HashMap<Digest, UnixTime>,
    /// Insertion order, for sweeping. May hold pairs already removed; their
    /// `until` then no longer matches `entries`.
    order: VecDeque<(UnixTime, Digest)>,
}

impl State {
    /// Drops every entry whose `until` is before `now`, oldest first. With a
    /// clock that steps back, a newer entry that expires earlier waits behind
    /// an older one; memory stays bounded by the capacity.
    fn sweep(&mut self, now: UnixTime) {
        while let Some(&(until, d)) = self.order.front() {
            if until >= now {
                break;
            }
            self.order.pop_front();
            if self.entries.get(&d) == Some(&until) {
                self.entries.remove(&d);
            }
        }
    }
}

/// The standalone host's [`ReplayCache`]: shared, cheap to clone.
#[derive(Clone, Debug)]
pub struct NonceCache {
    capacity: usize,
    state: Arc<Mutex<State>>,
}

impl NonceCache {
    /// An empty cache holding at most `capacity` requests.
    pub fn new(capacity: usize) -> Self {
        NonceCache { capacity, state: Arc::new(Mutex::new(State::default())) }
    }

    fn lock(&self) -> MutexGuard<'_, State> {
        // A poisoned lock only means another thread panicked mid-update; the
        // entries stay usable.
        self.state.lock().unwrap_or_else(|e| e.into_inner())
    }

    /// Requests remembered now.
    pub fn len(&self) -> usize {
        self.lock().entries.len()
    }

    /// Whether no request is remembered.
    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }

    /// The most requests it remembers at once.
    pub fn capacity(&self) -> usize {
        self.capacity
    }
}

impl Default for NonceCache {
    fn default() -> Self {
        NonceCache::new(DEFAULT_REPLAY_ENTRIES)
    }
}

impl ReplayCache for NonceCache {
    fn insert(&self, key: &ReplayKey, until: UnixTime, now: UnixTime) -> Result<(), ReplayRefused> {
        let d = digest(key);
        let mut s = self.lock();
        s.sweep(now);
        if s.entries.contains_key(&d) {
            return Err(ReplayRefused::Repeated);
        }
        // `order` bounds memory: it holds every live entry, and at most as
        // many removed ones as sends whose publish failed.
        if s.order.len() >= self.capacity {
            return Err(ReplayRefused::Full);
        }
        s.entries.insert(d, until);
        s.order.push_back((until, d));
        Ok(())
    }

    fn remove(&self, key: &ReplayKey) {
        self.lock().entries.remove(&digest(key));
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;

    fn key(n: u8) -> ReplayKey {
        ReplayKey::new([n; 32], [n; 16])
    }

    #[test]
    fn repeats_are_refused_until_the_entry_expires() {
        let c = NonceCache::new(10);
        c.insert(&key(1), 140, 100).unwrap();
        assert_eq!(c.insert(&key(1), 141, 101), Err(ReplayRefused::Repeated));
        assert_eq!(c.insert(&key(1), 180, 140), Err(ReplayRefused::Repeated), "kept until `until`, inclusive");
        c.insert(&key(1), 181, 141).unwrap();
        // Same credential, other nonce; same nonce, other credential.
        c.insert(&ReplayKey::new([1; 32], [2; 16]), 181, 141).unwrap();
        c.insert(&ReplayKey::new([2; 32], [1; 16]), 181, 141).unwrap();
        assert_eq!(c.len(), 3);
    }

    #[test]
    fn expired_entries_are_swept() {
        let c = NonceCache::new(4);
        for n in 0..4 {
            c.insert(&key(n), 100 + u64::from(n), 60).unwrap();
        }
        assert_eq!(c.insert(&key(9), 200, 60), Err(ReplayRefused::Full));
        // At 102 the entries until 100 and 101 are gone.
        c.insert(&key(9), 142, 102).unwrap();
        assert_eq!(c.len(), 3);
        assert_eq!(c.lock().order.len(), 3);
        c.insert(&key(10), 500, 1000).unwrap();
        assert_eq!(c.len(), 1, "everything else expired");
    }

    #[test]
    fn a_full_cache_refuses_without_forgetting() {
        let c = NonceCache::new(2);
        c.insert(&key(1), 100, 0).unwrap();
        c.insert(&key(2), 100, 0).unwrap();
        assert_eq!(c.insert(&key(3), 100, 0), Err(ReplayRefused::Full));
        assert_eq!(c.insert(&key(1), 100, 0), Err(ReplayRefused::Repeated), "still remembered");
        assert!(c.insert(&key(3), 100, 0).is_err(), "and not recorded");
    }

    #[test]
    fn removed_entries_can_be_inserted_again() {
        let c = NonceCache::new(3);
        c.insert(&key(1), 100, 0).unwrap();
        c.remove(&key(1));
        assert!(c.is_empty());
        c.insert(&key(1), 110, 0).unwrap();
        assert_eq!(c.insert(&key(1), 110, 0), Err(ReplayRefused::Repeated));
        // The stale order entry (until 100) does not remove the new one.
        c.insert(&key(2), 150, 105).unwrap();
        assert_eq!(c.insert(&key(1), 150, 105), Err(ReplayRefused::Repeated));
        assert_eq!(c.lock().order.len(), 2);
    }

    #[test]
    fn concurrent_inserts_record_once() {
        let c = NonceCache::default();
        assert_eq!(c.capacity(), DEFAULT_REPLAY_ENTRIES);
        let ok = std::thread::scope(|s| {
            let threads: Vec<_> = (0..16).map(|_| s.spawn(|| c.insert(&key(7), 100, 0).is_ok())).collect();
            threads.into_iter().map(|t| t.join().unwrap()).filter(|ok| *ok).count()
        });
        assert_eq!(ok, 1);
    }

    #[test]
    fn a_clock_stepping_back_keeps_entries() {
        let c = NonceCache::new(10);
        c.insert(&key(1), 1040, 1000).unwrap();
        // The clock steps back 500 s: a new entry expires before the old.
        c.insert(&key(2), 540, 500).unwrap();
        assert_eq!(c.insert(&key(2), 541, 501), Err(ReplayRefused::Repeated));
        assert_eq!(c.insert(&key(1), 541, 501), Err(ReplayRefused::Repeated));
        c.insert(&key(3), 1100, 1041).unwrap();
        assert_eq!(c.len(), 1);
    }
}

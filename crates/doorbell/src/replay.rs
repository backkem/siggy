//! The replay memory (specs/doorbell.md §5.4).

use alloc::collections::BTreeMap;

use siggy_proto::UnixTime;

/// The `created_at` values of rings accepted from one sender role, each kept
/// at least `keep` milliseconds after it was inserted, at most `capacity` of
/// them, and a floor: when a full memory evicts its smallest value, the floor
/// rises to it, and rings at or below the floor count as seen.
#[derive(Clone, Debug)]
pub struct ReplayMemory {
    /// `created_at` → when it was inserted (milliseconds).
    seen: BTreeMap<UnixTime, u64>,
    floor: Option<UnixTime>,
    keep: u64,
    capacity: usize,
}

impl ReplayMemory {
    /// An empty memory keeping values `keep` milliseconds, at most `capacity`
    /// of them (at least 1).
    pub fn new(keep: u64, capacity: usize) -> Self {
        ReplayMemory { seen: BTreeMap::new(), floor: None, keep, capacity: capacity.max(1) }
    }

    /// Whether a ring at `created_at` counts as seen (check 5). Reads only.
    pub fn contains(&self, created_at: UnixTime) -> bool {
        self.floor.is_some_and(|f| created_at <= f) || self.seen.contains_key(&created_at)
    }

    /// Remembers `created_at` at `now` (check 7), dropping values older than
    /// `keep` first and the smallest value if still full.
    pub fn insert(&mut self, created_at: UnixTime, now: u64) {
        self.expire(now);
        if self.seen.len() >= self.capacity
            && let Some((&smallest, _)) = self.seen.iter().next()
        {
            self.seen.remove(&smallest);
            self.floor = Some(self.floor.map_or(smallest, |f| f.max(smallest)));
        }
        self.seen.insert(created_at, now);
    }

    /// Drops values inserted more than `keep` milliseconds before `now`.
    pub fn expire(&mut self, now: u64) {
        let keep = self.keep;
        self.seen.retain(|_, at| now.saturating_sub(*at) < keep);
    }

    /// How many values it holds.
    pub fn len(&self) -> usize {
        self.seen.len()
    }

    /// Whether it holds none.
    pub fn is_empty(&self) -> bool {
        self.seen.is_empty()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn remembers_for_its_length_then_forgets() {
        let mut m = ReplayMemory::new(120_000, 64);
        m.insert(100, 1_000);
        assert!(m.contains(100));
        assert!(!m.contains(101));
        m.insert(101, 121_000);
        assert!(!m.contains(100));
        assert!(m.contains(101));
    }

    #[test]
    fn a_full_memory_raises_its_floor() {
        let mut m = ReplayMemory::new(120_000, 8);
        for t in 10..18 {
            m.insert(t, 0);
        }
        assert_eq!(m.len(), 8);
        m.insert(30, 0);
        assert_eq!(m.len(), 8);
        // 10 was evicted and is now below the floor: still seen.
        assert!(m.contains(10));
        assert!(m.contains(5));
        assert!(!m.contains(25));
    }
}

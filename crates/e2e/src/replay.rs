//! Receiver-side sliding replay window (spec §9).

/// Number of sequence numbers the window tracks below the highest seen (spec §9).
pub const REPLAY_WINDOW: u64 = 64;

/// A sliding window over the 64 highest sequence numbers seen for one
/// `(sender_role, sender_ephemeral)` (spec §9).
///
/// [`ReplayWindow::check`] runs before decryption; [`ReplayWindow::commit`]
/// only once the envelope is accepted (spec §9, §10.5).
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct ReplayWindow {
    /// Highest sequence committed, if any.
    highest: Option<u64>,
    /// Bit `i` set: `highest − i` has been seen.
    seen: u64,
}

impl ReplayWindow {
    /// An empty window.
    pub fn new() -> Self {
        Self::default()
    }

    /// Highest committed sequence number.
    pub fn highest(&self) -> Option<u64> {
        self.highest
    }

    /// Whether `sequence` may be accepted: above the highest seen, or inside
    /// the window and not yet seen (spec §9).
    pub fn check(&self, sequence: u64) -> bool {
        let Some(h) = self.highest else { return true };
        if sequence > h {
            return true;
        }
        let d = h - sequence;
        d < REPLAY_WINDOW && self.seen & (1u64 << d) == 0
    }

    /// Marks `sequence` as seen. Call only once the envelope is accepted
    /// (spec §10.5), and only for a sequence that passed
    /// [`ReplayWindow::check`].
    pub fn commit(&mut self, sequence: u64) {
        match self.highest {
            None => {
                self.highest = Some(sequence);
                self.seen = 1;
            }
            Some(h) if sequence > h => {
                let shift = sequence - h;
                self.seen = if shift >= REPLAY_WINDOW { 0 } else { self.seen << shift };
                self.seen |= 1;
                self.highest = Some(sequence);
            }
            Some(h) => {
                let d = h - sequence;
                if d < REPLAY_WINDOW {
                    self.seen |= 1u64 << d;
                }
            }
        }
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;

    #[test]
    fn in_order_and_duplicates() {
        let mut w = ReplayWindow::new();
        for s in 0..200 {
            assert!(w.check(s));
            w.commit(s);
            assert!(!w.check(s), "duplicate {s}");
        }
        assert_eq!(w.highest(), Some(199));
    }

    #[test]
    fn reordering_within_window() {
        let mut w = ReplayWindow::new();
        w.commit(100);
        for s in [99, 50, 37] {
            assert!(w.check(s));
            w.commit(s);
            assert!(!w.check(s));
        }
        assert!(!w.check(36), "exactly 64 below the highest is outside the window");
        assert!(w.check(38));
        assert!(!w.check(100));
    }

    #[test]
    fn too_old_after_jump() {
        let mut w = ReplayWindow::new();
        w.commit(5);
        w.commit(1000);
        assert!(!w.check(5));
        assert!(!w.check(936));
        assert!(w.check(937));
        // Shift by less than the window keeps earlier marks.
        w.commit(1010);
        assert!(!w.check(1000));
        assert!(w.check(1001));
    }

    #[test]
    fn first_sequence_can_be_anything() {
        let mut w = ReplayWindow::new();
        assert!(w.check(u64::MAX));
        w.commit(u64::MAX);
        assert!(!w.check(u64::MAX));
        assert!(w.check(u64::MAX - 63));
        assert!(!w.check(u64::MAX - 64));
        assert!(!w.check(0));
    }

    proptest::proptest! {
        /// Model check against a naive set-based implementation.
        #[test]
        fn matches_naive_model(seqs in proptest::collection::vec(0u64..300, 1..200)) {
            let mut w = ReplayWindow::new();
            let mut seen = std::collections::BTreeSet::new();
            for s in seqs {
                let hi = seen.iter().next_back().copied();
                let expect = match hi {
                    None => true,
                    Some(h) => s > h || (h - s < REPLAY_WINDOW && !seen.contains(&s)),
                };
                proptest::prop_assert_eq!(w.check(s), expect);
                if expect {
                    w.commit(s);
                    seen.insert(s);
                }
            }
        }
    }
}

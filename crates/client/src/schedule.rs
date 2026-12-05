//! The presence schedule convention (specs/presence-schedule.md).
//!
//! A waiting peer connects in 30-second **presence windows** around slots on
//! lattices shared by both peers of a room:
//!
//! ```text
//! phase    = u64be(HKDF-Expand(master, "rendezvous phase", 8)) mod 1920   ; §2
//! slots(L) = { phase + n · 30 · 2^L }                                      ; L = 0 … 6
//! window   = [slot − 5 s, slot + 25 s)                                     ; §3
//! ```
//!
//! The peer starts at level 0, moves up one level after two slots at its
//! current level, and stops at its maximum level (default 5, at most 6).
//! Each period divides the next, so two waiting peers are both present at
//! every slot of the higher of their levels (§4).
//!
//! Counting starts with the first window that has not ended when the peer
//! begins waiting, so a peer that arrives inside a window joins it at once.

use core::fmt;

use siggy_e2e::KeySchedule;
use siggy_proto::UnixTime;

/// Base slot period: 30 seconds at level 0 (presence-schedule.md §2).
pub const BASE_PERIOD: u64 = 30;
/// A window opens this many seconds before its slot (presence-schedule.md §3).
pub const WINDOW_BEFORE: u64 = 5;
/// A window closes this many seconds after its slot (presence-schedule.md §3).
pub const WINDOW_AFTER: u64 = 25;
/// Slots attended at each level below the maximum (presence-schedule.md §3).
pub const SLOTS_PER_LEVEL: u32 = 2;
/// The default maximum level: every 16 minutes (presence-schedule.md §3).
pub const DEFAULT_MAX_LEVEL: u8 = 5;
/// The highest allowed level: every 32 minutes (presence-schedule.md §2, §3).
pub const MAX_LEVEL: u8 = 6;

/// The slot period at `level`: `30 · 2^level` seconds (presence-schedule.md §2).
pub fn period(level: u8) -> u64 {
    BASE_PERIOD << level.min(MAX_LEVEL)
}

/// The first slot of `slots(level)` at or after `t` (presence-schedule.md §2).
pub fn slot_at_or_after(phase: u64, level: u8, t: UnixTime) -> UnixTime {
    let p = period(level);
    let offset = phase % p;
    let base = t - (t % p) + offset;
    if base >= t { base } else { base + p }
}

/// Whether `t` is a slot of `slots(level)`.
pub fn is_slot(phase: u64, level: u8, t: UnixTime) -> bool {
    t % period(level) == phase % period(level)
}

/// A presence window (presence-schedule.md §3).
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct Window {
    /// The slot this window surrounds.
    pub slot: UnixTime,
    /// The level the peer is at for this slot.
    pub level: u8,
    /// Connect and be subscribed from here: `slot − 5 s`.
    pub start: UnixTime,
    /// Disconnect here unless in contact: `slot + 25 s`.
    pub end: UnixTime,
}

impl Window {
    fn at(slot: UnixTime, level: u8) -> Window {
        Window { slot, level, start: slot.saturating_sub(WINDOW_BEFORE), end: slot + WINDOW_AFTER }
    }

    /// Whether `t` lies inside `[start, end)`.
    pub fn contains(&self, t: UnixTime) -> bool {
        self.start <= t && t < self.end
    }
}

/// Invalid schedule parameters.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
#[non_exhaustive]
pub enum ScheduleError {
    /// The maximum level exceeds 6 (presence-schedule.md §3).
    MaxLevel,
}

impl fmt::Display for ScheduleError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            ScheduleError::MaxLevel => f.write_str("maximum presence level is 6"),
        }
    }
}

impl std::error::Error for ScheduleError {}

/// One waiting peer's schedule: its room phase, its maximum level and the
/// time it began waiting (presence-schedule.md §3).
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct PresenceSchedule {
    phase: u64,
    max_level: u8,
    since: UnixTime,
    first_level: u8,
}

impl PresenceSchedule {
    /// A schedule for `phase` (`< 1920`) that began waiting at `since`.
    pub fn new(phase: u64, max_level: u8, since: UnixTime) -> Result<Self, ScheduleError> {
        if max_level > MAX_LEVEL {
            return Err(ScheduleError::MaxLevel);
        }
        Ok(PresenceSchedule { phase: phase % siggy_e2e::PRESENCE_PHASE_PERIOD, max_level, since, first_level: 0 })
    }

    /// A schedule with the room's phase from its key schedule
    /// (`KeySchedule::presence_phase`, presence-schedule.md §2).
    pub fn from_keys(keys: &KeySchedule, max_level: u8, since: UnixTime) -> Result<Self, ScheduleError> {
        Self::new(keys.presence_phase(), max_level, since)
    }

    /// The same schedule, starting at its maximum level instead of level 0:
    /// for a listener that returns to the schedule because its doorbell has
    /// been down (specs/doorbell.md §8), whose slowest level is all it needs.
    /// A [`restart`](Self::restart) starts at level 0 again.
    pub fn starting_at_max_level(mut self) -> Self {
        self.first_level = self.max_level;
        self
    }

    /// The room's phase.
    pub fn phase(&self) -> u64 {
        self.phase
    }

    /// The maximum level.
    pub fn max_level(&self) -> u8 {
        self.max_level
    }

    /// When the peer began waiting.
    pub fn since(&self) -> UnixTime {
        self.since
    }

    /// Changes the maximum level from now on, keeping when the peer began
    /// waiting: the doorbell raises it to its fallback level while it is
    /// healthy and lowers it again when not (specs/doorbell.md §8).
    pub fn set_max_level(&mut self, max_level: u8) -> Result<(), ScheduleError> {
        if max_level > MAX_LEVEL {
            return Err(ScheduleError::MaxLevel);
        }
        self.max_level = max_level;
        Ok(())
    }

    /// Starts waiting again at level 0, for example after an abandoned
    /// negotiation (presence-schedule.md §3).
    pub fn restart(&mut self, now: UnixTime) {
        self.since = now;
        self.first_level = 0;
    }

    /// Every window from the start of waiting, in order. The iterator never
    /// ends.
    pub fn windows(&self) -> Windows {
        Windows {
            phase: self.phase,
            max_level: self.max_level,
            level: self.first_level.min(self.max_level),
            count: 0,
            // The first window counted is the first one not yet ended.
            next_min: self.since.saturating_sub(WINDOW_AFTER - 1),
        }
    }

    /// The first window that has not ended at `now`: the current window if
    /// `now` is inside one, otherwise the next.
    pub fn next_window(&self, now: UnixTime) -> Window {
        let floor = now.saturating_sub(WINDOW_AFTER - 1);
        let mut it = self.windows();
        loop {
            if it.level == it.max_level {
                // At the maximum level windows repeat every period: jump.
                it.next_min = it.next_min.max(floor);
            }
            // `windows()` never ends.
            let Some(w) = it.next() else {
                return Window::at(slot_at_or_after(self.phase, self.max_level, floor), self.max_level);
            };
            if w.end > now {
                return w;
            }
        }
    }

    /// The end of the run of back-to-back windows starting with
    /// `next_window(now)`: at level 0 windows touch, and a peer stays
    /// connected across them. With a maximum level of 0 windows touch forever;
    /// the run is then reported as at least 64 windows long.
    pub fn presence_until(&self, now: UnixTime) -> Window {
        let mut w = self.next_window(now);
        let mut end = w.end;
        for _ in 0..64 {
            let n = self.next_window(end);
            if n.start > end {
                break;
            }
            end = n.end;
            w.level = n.level;
        }
        w.end = end;
        w
    }

    /// The level of `next_window(now)`.
    pub fn level_at(&self, now: UnixTime) -> u8 {
        self.next_window(now).level
    }
}

/// Iterator over a schedule's windows (see [`PresenceSchedule::windows`]).
#[derive(Clone, Debug)]
pub struct Windows {
    phase: u64,
    max_level: u8,
    level: u8,
    count: u32,
    next_min: UnixTime,
}

impl Iterator for Windows {
    type Item = Window;

    fn next(&mut self) -> Option<Window> {
        let slot = slot_at_or_after(self.phase, self.level, self.next_min);
        let w = Window::at(slot, self.level);
        self.next_min = slot + 1;
        if self.level < self.max_level {
            self.count += 1;
            if self.count == SLOTS_PER_LEVEL {
                self.level += 1;
                self.count = 0;
            }
        }
        Some(w)
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;
    use proptest::prelude::*;

    #[test]
    fn a_schedule_can_start_at_its_slowest_level() {
        let s = PresenceSchedule::new(100, 6, 1_800_000_000).unwrap().starting_at_max_level();
        let mut t = 1_800_000_000;
        for _ in 0..5 {
            let w = s.next_window(t);
            assert_eq!(w.level, 6);
            assert!(is_slot(100, 6, w.slot));
            t = w.end;
        }
        let mut r = s;
        r.restart(1_800_000_000);
        assert_eq!(r.next_window(1_800_000_000).level, 0, "a restart climbs from level 0 again");
    }

    #[test]
    fn periods_and_slots() {
        assert_eq!(period(0), 30);
        assert_eq!(period(5), 960);
        assert_eq!(period(6), 1920);
        assert_eq!(slot_at_or_after(7, 0, 1000), 1027);
        assert_eq!(slot_at_or_after(7, 0, 1027), 1027);
        assert_eq!(slot_at_or_after(7, 0, 1028), 1057);
        assert_eq!(slot_at_or_after(1900, 6, 0), 1900);
        assert!(is_slot(1900, 6, 1900 + 1920));
        assert!(PresenceSchedule::new(0, 7, 0).is_err());
        assert_eq!(PresenceSchedule::new(0, 7, 0).unwrap_err().to_string(), "maximum presence level is 6");
    }

    /// The default progression: 2 slots at each level, then the cap
    /// (presence-schedule.md §5: level 0 for 1 minute, level 1 for 2, …).
    #[test]
    fn progression() {
        let s = PresenceSchedule::new(0, DEFAULT_MAX_LEVEL, 1_000_000_020).unwrap();
        let w: Vec<Window> = s.windows().take(14).collect();
        let levels: Vec<u8> = w.iter().map(|w| w.level).collect();
        assert_eq!(levels, [0, 0, 1, 1, 2, 2, 3, 3, 4, 4, 5, 5, 5, 5]);
        for pair in w.windows(2) {
            assert!(pair[1].slot > pair[0].slot);
            assert!(pair[1].slot - pair[0].slot <= period(pair[1].level));
        }
        for x in &w {
            assert!(is_slot(0, x.level, x.slot));
            assert_eq!(x.end - x.start, 30);
        }
        // 1_000_000_020 is inside the window of slot 1_000_000_020 (≡ 0 mod 30).
        assert_eq!(w[0].slot, 1_000_000_020);
        assert_eq!(s.next_window(1_000_000_020), w[0]);
        assert_eq!(s.next_window(1_000_000_045), w[1]);
        // Level 0 windows touch, so presence runs across both, and here into
        // the first level-1 window (slot 1_000_000_080 = 1_000_000_050 + 30).
        assert_eq!(w[2].start, w[1].end);
        assert_eq!(s.presence_until(1_000_000_020).end, w[2].end);
        assert!(w[3].start > w[2].end);
        assert_eq!(s.level_at(w[5].end - 1), 2);
        // Far in the future the schedule is at the cap.
        let far = 1_000_000_020 + 3 * 86_400;
        let n = s.next_window(far);
        assert_eq!(n.level, 5);
        assert!(n.end > far && n.slot - far <= period(5));
        assert!(is_slot(0, 5, n.slot));
    }

    #[test]
    fn arrival_inside_a_window_joins_it() {
        // Slots ≡ 10 (mod 30): …, 970, 1000, 1030, …
        let at = |since| PresenceSchedule::new(10, 3, since).unwrap().windows().next().unwrap();
        assert_eq!(at(1_000).slot, 1_000);
        // Inside the window [995, 1025): join it.
        assert_eq!(at(1_015).slot, 1_000);
        assert!(at(1_015).contains(1_015));
        assert_eq!(at(1_024).slot, 1_000);
        // Its window ended: the next one.
        assert_eq!(at(1_025).slot, 1_030);
    }

    #[test]
    fn level_zero_forever_is_bounded() {
        let s = PresenceSchedule::new(0, 0, 1_000).unwrap();
        let run = s.presence_until(1_000);
        assert!(run.end >= run.start + 64 * 30);
    }

    #[test]
    fn restart_resets_the_level() {
        let mut s = PresenceSchedule::new(0, 5, 0).unwrap();
        assert_eq!(s.level_at(10_000), 5);
        s.restart(10_000);
        assert_eq!(s.level_at(10_000), 0);
        assert_eq!(s.since(), 10_000);
        assert_eq!(s.max_level(), 5);
        assert_eq!(s.phase(), 0);
    }

    #[test]
    fn phase_comes_from_the_key_schedule() {
        let room = siggy_proto::RoomRef::new("pk", vec![1; 32]);
        let ks = KeySchedule::new(&room, &siggy_e2e::SignalingSecret::from_bytes([2; 32]));
        let s = PresenceSchedule::from_keys(&ks, 5, 0).unwrap();
        assert_eq!(s.phase(), ks.presence_phase());
    }

    /// The vectors in `vectors/v1/schedule.json`: first slot per level.
    #[test]
    fn matches_schedule_vectors() {
        let path = concat!(env!("CARGO_MANIFEST_DIR"), "/../../vectors/v1/schedule.json");
        let text = std::fs::read_to_string(path).expect("vectors/v1/schedule.json");
        // Minimal extraction without a JSON dependency: "phase", "reference_time", then (level, slot) pairs.
        let nums = |key: &str| -> Vec<u64> {
            text.match_indices(&format!("\"{key}\": "))
                .map(|(i, m)| text[i + m.len()..].chars().take_while(char::is_ascii_digit).collect::<String>().parse().unwrap())
                .collect()
        };
        let phases = nums("phase");
        let refs = nums("reference_time");
        let levels = nums("level");
        let slots = nums("slot");
        assert!(!phases.is_empty());
        assert_eq!(levels.len(), phases.len() * 7);
        for (c, (&phase, &t)) in phases.iter().zip(&refs).enumerate() {
            for l in 0..7usize {
                assert_eq!(levels[c * 7 + l], l as u64);
                assert_eq!(slot_at_or_after(phase, l as u8, t), slots[c * 7 + l]);
            }
        }
    }

    /// The simulated relationship between two peers (presence-schedule.md §4):
    /// A waits since `t_a`; B arrives `gap` seconds later with a clock `skew`
    /// seconds off. Returns (A's next slot after B's arrival, whether B
    /// attends it, the overlap of their windows in true time, A's level there).
    fn meet(phase: u64, t_a: u64, gap: u64, skew: i64, max_a: u8, max_b: u8) -> (u64, bool, i64, u8) {
        let a = PresenceSchedule::new(phase, max_a, t_a).unwrap();
        let t_b = t_a + gap;
        let b_local_since = t_b.checked_add_signed(skew).unwrap();
        let b = PresenceSchedule::new(phase, max_b, b_local_since).unwrap();
        // A's next slot at or after B's arrival.
        let wa = a.windows().find(|w| w.slot >= t_b).unwrap();
        // B attends the same lattice value at its local time.
        let wb = b.windows().take_while(|w| w.slot <= wa.slot).find(|w| w.slot == wa.slot);
        let overlap = match wb {
            None => 0,
            Some(wb) => {
                // B's window in true time, and B is only present from its arrival.
                let b_start = (wb.start as i64 - skew).max(t_b as i64);
                let b_end = wb.end as i64 - skew;
                wa.end.min(b_end as u64) as i64 - (wa.start as i64).max(b_start)
            }
        };
        (wa.slot, wb.is_some(), overlap, wa.level)
    }

    proptest! {
        #![proptest_config(ProptestConfig::with_cases(2000))]

        /// Each period divides the next: slots(L+1) ⊂ slots(L) (§2).
        #[test]
        fn lattices_nest(phase in 0u64..1920, level in 0u8..6, t in 1_600_000_000u64..1_900_000_000) {
            let s = slot_at_or_after(phase, level + 1, t);
            prop_assert!(s >= t && s - t < period(level + 1));
            prop_assert!(is_slot(phase, level + 1, s));
            prop_assert!(is_slot(phase, level, s));
            for below in 0..=level {
                prop_assert!(is_slot(phase, below, s));
            }
        }

        /// Windows are ordered, 30 s long, on their level's lattice, with two
        /// slots per level below the cap and consecutive slots at most one
        /// period apart (§3).
        #[test]
        fn windows_follow_the_levels(phase in 0u64..1920, since in 1_600_000_000u64..1_900_000_000, max in 0u8..=6) {
            let s = PresenceSchedule::new(phase, max, since).unwrap();
            let w: Vec<Window> = s.windows().take(2 * max as usize + 4).collect();
            prop_assert!(w[0].end > since && w[0].start <= since + period(0));
            for (i, x) in w.iter().enumerate() {
                prop_assert!(is_slot(phase, x.level, x.slot));
                prop_assert_eq!(x.level as usize, (i / 2).min(max as usize));
            }
            for p in w.windows(2) {
                prop_assert!(p[1].slot > p[0].slot);
                prop_assert!(p[1].slot - p[0].slot <= period(p[1].level));
            }
            // next_window agrees with the iterator.
            for x in &w {
                prop_assert_eq!(s.next_window(x.start), *x);
                prop_assert_eq!(s.next_window(x.end - 1), *x);
            }
        }

        /// The meeting guarantee (§4): B, arriving while A waits, attends A's
        /// next slot, at most one of A's periods later, and with clocks less
        /// than 10 s apart their windows overlap by at least 20 s unless B
        /// arrived inside that window.
        #[test]
        fn peers_meet_within_the_waiting_peers_period(
            phase in 0u64..1920,
            t_a in 1_600_000_000u64..1_900_000_000,
            gap in 10u64..(3 * 86_400),
            skew in -9i64..=9,
            max_a in 3u8..=6,
            max_b in 3u8..=6,
        ) {
            let t_b = t_a + gap;
            let (slot, attends, overlap, level) = meet(phase, t_a, gap, skew, max_a, max_b);
            prop_assert!(attends, "B misses A's slot {slot}");
            prop_assert!(slot - t_b <= period(level));
            if slot >= t_b + WINDOW_BEFORE + 10 {
                prop_assert!(overlap >= 20, "overlap {overlap}");
            } else {
                prop_assert!(overlap > 0, "overlap {overlap}");
            }
        }
    }
}

//! The presence schedule (specs/presence-schedule.md) in milliseconds, with
//! levels above 6 allowed for the doorbell's fallback, and interval helpers.

/// A half-open interval `[start, end)` of true time, in milliseconds.
pub type Iv = (u64, u64);

/// The level-0 period.
pub const BASE_PERIOD_MS: u64 = 30_000;
/// A window opens this long before its slot.
pub const BEFORE_MS: u64 = 5_000;
/// A window closes this long after its slot.
pub const AFTER_MS: u64 = 25_000;
/// Slots attended at each level below the cap.
pub const SLOTS_PER_LEVEL: u32 = 2;

/// `30 s · 2^level`.
pub fn period_ms(level: u8) -> u64 {
    BASE_PERIOD_MS << level
}

/// The first slot of `slots(level)` at or after `t`. `phase_ms` is below
/// 1 920 s, so for levels above 6 the slots are still a subset of level 6's.
pub fn slot_at_or_after(phase_ms: u64, level: u8, t: u64) -> u64 {
    let p = period_ms(level);
    let base = t - (t % p) + (phase_ms % p);
    if base >= t { base } else { base + p }
}

/// One presence window, in the peer's own clock.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Window {
    /// The slot.
    pub slot: u64,
    /// The peer's level at this slot.
    pub level: u8,
    /// `slot − 5 s`.
    pub start: u64,
    /// `slot + 25 s`.
    pub end: u64,
}

/// A peer's windows from `since` until the first that starts after `until`
/// (its own clock): the first window not yet ended, two slots per level, up
/// to `max_level`.
pub fn windows(phase_ms: u64, max_level: u8, since: u64, until: u64) -> Vec<Window> {
    let mut out = Vec::new();
    let mut level = 0u8;
    let mut count = 0u32;
    let mut next_min = since.saturating_sub(AFTER_MS - 1);
    loop {
        let slot = slot_at_or_after(phase_ms, level, next_min);
        let w = Window { slot, level, start: slot - BEFORE_MS, end: slot + AFTER_MS };
        if w.start > until {
            break;
        }
        out.push(w);
        next_min = slot + 1;
        if level < max_level {
            count += 1;
            if count == SLOTS_PER_LEVEL {
                level += 1;
                count = 0;
            }
        }
    }
    out
}

/// A peer's own clock reading at true time `t`, its clock being `skew` ahead.
pub fn to_local(t: u64, skew: i64) -> u64 {
    t.saturating_add_signed(skew)
}

/// True time at a peer's clock reading `local`.
pub fn to_true(local: u64, skew: i64) -> u64 {
    local.saturating_add_signed(-skew)
}

/// Sorts and merges intervals that overlap or touch.
pub fn merge(mut ivs: Vec<Iv>) -> Vec<Iv> {
    ivs.sort_unstable();
    let mut out: Vec<Iv> = Vec::with_capacity(ivs.len());
    for (s, e) in ivs {
        match out.last_mut() {
            Some(last) if s <= last.1 => last.1 = last.1.max(e),
            _ => out.push((s, e)),
        }
    }
    out
}

/// When a peer is subscribed, in true time: its windows (its clock `skew`
/// ahead) merged where they touch, from its arrival, each run of windows
/// subscribed `latency` after it starts.
pub fn presence(ws: &[Window], skew: i64, arrival: u64, latency: u64) -> Vec<Iv> {
    let runs = merge(ws.iter().map(|w| (to_true(w.start, skew), to_true(w.end, skew))).collect());
    runs.into_iter()
        .filter(|&(_, e)| e > arrival)
        .filter_map(|(s, e)| {
            let on = s.max(arrival) + latency;
            (on < e).then_some((on, e))
        })
        .collect()
}

/// The first instant at or after `from` inside both `a` and `b` (each sorted
/// and disjoint).
pub fn first_overlap(a: &[Iv], b: &[Iv], from: u64) -> Option<u64> {
    let (mut i, mut j) = (0, 0);
    while i < a.len() && j < b.len() {
        let s = a[i].0.max(b[j].0).max(from);
        let e = a[i].1.min(b[j].1);
        if s < e {
            return Some(s);
        }
        if a[i].1 <= b[j].1 { i += 1 } else { j += 1 }
    }
    None
}

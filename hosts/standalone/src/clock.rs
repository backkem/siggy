//! The relay clock (spec §9, §15): wall-clock seconds for relay-core, and
//! the monotonic deadline at which a connection reaches `expires_at`.

use std::time::{Duration, SystemTime, UNIX_EPOCH};

use siggy_proto::UnixTime;
use siggy_relay_core::Clock;

/// [`Clock`] backed by the operating system's wall clock (spec §9: the relay
/// provides no clock synchronization of its own).
#[derive(Clone, Copy, Debug, Default)]
pub struct SystemClock;

impl Clock for SystemClock {
    fn now(&self) -> UnixTime {
        unix_now()
    }
}

/// Seconds since the Unix epoch. A clock set before 1970 reads as 0.
pub fn unix_now() -> UnixTime {
    SystemTime::now().duration_since(UNIX_EPOCH).map(|d| d.as_secs()).unwrap_or(0)
}

/// Time left until the wall clock reaches `expires_at` (spec §15), zero if it
/// already has.
///
/// The remainder is measured against the exact wall-clock time, not whole
/// seconds, so a connection closes at the start of second `expires_at`. It is
/// at most [`MAX_UNTIL`], so that a far `expires_at` (an operator's very long
/// age, a capability that never expires) cannot overflow a deadline.
pub fn until(expires_at: UnixTime) -> Duration {
    let Some(target) = UNIX_EPOCH.checked_add(Duration::from_secs(expires_at)) else {
        return MAX_UNTIL;
    };
    target.duration_since(SystemTime::now()).unwrap_or(Duration::ZERO).min(MAX_UNTIL)
}

/// The longest [`until`] returns: a year, far beyond any connection age.
pub const MAX_UNTIL: Duration = Duration::from_secs(366 * 24 * 3600);

/// The monotonic instant at which a connection expiring at `expires_at` must
/// be closed with `session_expired` (spec §15, host-standalone.md §3).
pub fn deadline(expires_at: UnixTime) -> tokio::time::Instant {
    tokio::time::Instant::now() + until(expires_at)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn now_is_sane() {
        let now = SystemClock.now();
        assert!(now > 1_700_000_000);
        assert!(now.abs_diff(unix_now()) <= 1);
    }

    #[test]
    fn until_past_and_future() {
        assert_eq!(until(0), Duration::ZERO);
        assert_eq!(until(unix_now().saturating_sub(5)), Duration::ZERO);
        let d = until(unix_now() + 10);
        assert!(d > Duration::from_secs(8) && d <= Duration::from_secs(10), "{d:?}");
        assert_eq!(until(u64::MAX), MAX_UNTIL);
        assert_eq!(until(unix_now() + 400 * 24 * 3600), MAX_UNTIL);
        let _ = deadline(u64::MAX);
    }
}

//! Time sources for the client (spec §9).
//!
//! Clients use the operating system's clock; the protocol provides no clock
//! synchronization of its own (spec §9). The sans-IO [`Session`](crate::Session)
//! never reads a clock itself: time is passed in, so tests are deterministic.

use core::fmt;
use std::time::{SystemTime, UNIX_EPOCH};

use siggy_proto::UnixTime;

/// Milliseconds since the Unix epoch. The session and the driver work in
/// milliseconds because rendezvous timers go below one second (spec §13.2,
/// candidate coalescing within about 50 ms).
pub type Millis = u64;

/// Converts milliseconds to whole seconds (`UnixTime`, spec Conventions).
pub fn to_secs(ms: Millis) -> UnixTime {
    ms / 1000
}

/// Converts seconds to milliseconds, saturating.
pub fn to_millis(secs: UnixTime) -> Millis {
    secs.saturating_mul(1000)
}

/// A source of wall-clock time.
pub trait Clock: Send + Sync + fmt::Debug {
    /// The current time in milliseconds since the Unix epoch.
    fn now_ms(&self) -> Millis;

    /// The current time in whole seconds, as carried in `RequestAuth.timestamp`
    /// (spec §6.1).
    fn now(&self) -> UnixTime {
        to_secs(self.now_ms())
    }
}

/// The operating system's clock (spec §9), through `std::time::SystemTime`.
///
/// On `wasm32-unknown-unknown` the standard library has no clock; browser
/// builds implement [`Clock`] over `Date.now()` instead.
#[derive(Clone, Copy, Debug, Default)]
pub struct SystemClock;

impl Clock for SystemClock {
    fn now_ms(&self) -> Millis {
        // A clock before 1970 is reported as the epoch; the relay then answers
        // `clock_skew`, which the application surfaces (spec §9).
        SystemTime::now().duration_since(UNIX_EPOCH).map_or(0, |d| u64::try_from(d.as_millis()).unwrap_or(u64::MAX))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn conversions() {
        assert_eq!(to_secs(1_999), 1);
        assert_eq!(to_millis(2), 2_000);
        assert_eq!(to_millis(u64::MAX), u64::MAX);
        let now = SystemClock.now_ms();
        assert!(now > 1_700_000_000_000);
        assert!(SystemClock.now() >= to_secs(now));
    }
}

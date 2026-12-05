//! Stateless relay limits (spec §9, §11.6, §15, §16; docs/implementation.md §7).

use core::fmt;

use siggy_admission::MIN_CONNECTION_AGE;
use siggy_proto::{MAX_CIPHERTEXT, MIN_CIPHERTEXT, UnixTime};

/// Largest accepted `canonical(RequestAuth)`, in bytes (spec §16; the
/// binding's `Siggy-Auth` limit, binding-https-ws.md).
pub const MAX_REQUEST_AUTH: usize = 12 * 1024;

/// Upper bound on the envelope bytes around the ciphertext: array head,
/// version, role, the two 32-byte ephemeral keys, a 64-bit sequence and the
/// ciphertext's byte string head (spec §11.1).
pub const ENVELOPE_OVERHEAD: usize = siggy_proto::envelope::ENVELOPE_OVERHEAD;

/// Largest timestamp window a relay may use, in seconds (spec §9).
pub const MAX_TIMESTAMP_WINDOW: u64 = 300;

/// Default future skew `F`, in seconds (spec §9: RECOMMENDED 10).
pub const DEFAULT_FUTURE_SKEW: u64 = 10;

/// What the relay does with a ciphertext that fails the conformance test
/// (spec §11.6, docs/implementation.md §9).
#[derive(Clone, Copy, PartialEq, Eq, Hash, Debug, Default)]
#[non_exhaustive]
pub enum GuardMode {
    /// Reject with `plaintext_suspected`; nothing is published.
    #[default]
    Enforce,
    /// Publish anyway, and report the finding in the [`Receipt`](crate::Receipt).
    Observe,
    /// Do not run the test.
    Off,
}

/// Relay configuration: the stateless limits of spec §16.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct Config {
    /// `Info.max_connection_age`: the default connection age in seconds
    /// (spec §12.3, §15). At least 30. Default 60.
    pub max_connection_age: u64,
    /// Timestamp window `W` in seconds (spec §9): how old a request may be.
    /// At most 300. Default 30.
    pub timestamp_window: u64,
    /// Future skew `F` in seconds (spec §9): how far ahead of the relay's
    /// clock a request timestamp may be. At most `timestamp_window`.
    /// Default 10. Requests are accepted for `now − W ≤ timestamp ≤ now + F`.
    pub future_skew: u64,
    /// Largest accepted ciphertext in bytes (spec §11.6, §16). Between 144
    /// and 49 152. Default 49 152.
    pub max_ciphertext: usize,
    /// Ciphertext conformance test mode (spec §11.6). Default `Enforce`.
    pub guard: GuardMode,
}

impl Default for Config {
    fn default() -> Self {
        Config {
            max_connection_age: 60,
            timestamp_window: 30,
            future_skew: DEFAULT_FUTURE_SKEW,
            max_ciphertext: MAX_CIPHERTEXT,
            guard: GuardMode::Enforce,
        }
    }
}

/// Why a [`Config`] is outside the limits of the spec.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
#[non_exhaustive]
pub enum ConfigError {
    /// `max_connection_age` below 30 seconds (spec §15).
    ConnectionAgeTooShort(u64),
    /// `timestamp_window` above 300 seconds (spec §9).
    TimestampWindowTooLong(u64),
    /// `future_skew` above `timestamp_window` (spec §9):
    /// `(future_skew, timestamp_window)`.
    FutureSkewTooLong(u64, u64),
    /// `max_ciphertext` outside `144..=49152` (spec §11.1, §12.3).
    CiphertextLimitOutOfRange(usize),
}

impl fmt::Display for ConfigError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            ConfigError::ConnectionAgeTooShort(a) => write!(f, "max_connection_age {a} s is below {MIN_CONNECTION_AGE} s"),
            ConfigError::TimestampWindowTooLong(w) => write!(f, "timestamp_window {w} s exceeds {MAX_TIMESTAMP_WINDOW} s"),
            ConfigError::FutureSkewTooLong(s, w) => write!(f, "future_skew {s} s exceeds the timestamp window of {w} s (spec §9)"),
            ConfigError::CiphertextLimitOutOfRange(c) => {
                write!(f, "max_ciphertext {c} is outside {MIN_CIPHERTEXT}..={MAX_CIPHERTEXT}")
            }
        }
    }
}

impl core::error::Error for ConfigError {}

impl Config {
    /// Checks the configuration against spec §9, §11.6 and §15.
    pub fn validate(&self) -> Result<(), ConfigError> {
        if self.max_connection_age < MIN_CONNECTION_AGE {
            return Err(ConfigError::ConnectionAgeTooShort(self.max_connection_age));
        }
        if self.timestamp_window > MAX_TIMESTAMP_WINDOW {
            return Err(ConfigError::TimestampWindowTooLong(self.timestamp_window));
        }
        if self.future_skew > self.timestamp_window {
            return Err(ConfigError::FutureSkewTooLong(self.future_skew, self.timestamp_window));
        }
        if !(MIN_CIPHERTEXT..=MAX_CIPHERTEXT).contains(&self.max_ciphertext) {
            return Err(ConfigError::CiphertextLimitOutOfRange(self.max_ciphertext));
        }
        Ok(())
    }

    /// The nearest valid configuration: every limit clamped into its allowed
    /// range. [`Relay::new`](crate::Relay::new) applies this;
    /// [`Relay::try_new`](crate::Relay::try_new) rejects instead.
    pub fn normalized(self) -> Config {
        let timestamp_window = self.timestamp_window.min(MAX_TIMESTAMP_WINDOW);
        Config {
            max_connection_age: self.max_connection_age.max(MIN_CONNECTION_AGE),
            timestamp_window,
            future_skew: self.future_skew.min(timestamp_window),
            max_ciphertext: self.max_ciphertext.clamp(MIN_CIPHERTEXT, MAX_CIPHERTEXT),
            guard: self.guard,
        }
    }

    /// How long a request stays acceptable, `W + F` seconds (spec §9): how
    /// long a [`ReplayCache`](crate::ReplayCache) remembers it.
    pub fn replay_horizon(&self) -> u64 {
        self.timestamp_window.saturating_add(self.future_skew)
    }

    /// Whether `timestamp` is inside the window at `now`:
    /// `now − W ≤ timestamp ≤ now + F` (spec §9).
    pub fn in_window(&self, timestamp: UnixTime, now: UnixTime) -> bool {
        now.saturating_sub(self.timestamp_window) <= timestamp && timestamp <= now.saturating_add(self.future_skew)
    }

    /// Largest accepted Send body: the largest envelope at `max_ciphertext`
    /// (docs/implementation.md §7).
    pub fn max_body(&self) -> usize {
        self.max_ciphertext.saturating_add(ENVELOPE_OVERHEAD)
    }
}

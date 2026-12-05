//! The host's configuration: Workers variables and the `K_CHANNEL` secret
//! (host-cloudflare.md §2).
//!
//! Every value has a default, so a deployment needs only `K_CHANNEL`. A
//! variable that is set but malformed is an error: the Worker then answers
//! `internal` to every request rather than run with a policy its operator
//! did not choose.

use std::fmt;
use std::sync::Arc;

use siggy_admission::{Policy, PolicyEntry};
use siggy_admission_pow::PowScheme;
use siggy_relay_core::{Config, DoorbellConfig, DoorbellPolicy, GuardMode, MIN_CONNECTION_AGE, MIN_LISTEN_AGE};

/// The secret holding `K_channel` (spec §8): 32 bytes as 64 hex digits.
pub const K_CHANNEL: &str = "K_CHANNEL";

/// A diagnostic variable: `on` makes each channel object log its events
/// (started, holding n sockets: first use or waking from hibernation; a
/// socket subscribed or refused; a publication; an alarm; a client frame
/// that reached it; a client's close). Counts only: never a room, a
/// channel, a credential or bytes. Off by default; the local checks turn it
/// on to see hibernation and count what the objects do.
pub const LOG_OBJECT_EVENTS: &str = "LOG_OBJECT_EVENTS";

/// `POW_BITS` when it is not set: the host requires proof of work as it
/// ships, as spec §21 asks of a host without counters
/// (host-cloudflare.md §2).
pub const DEFAULT_POW_BITS: u8 = 16;

/// `SEND_POW_BITS` when it is not set.
pub const DEFAULT_SEND_POW_BITS: u8 = 10;

/// The variables the host reads, with their defaults:
///
/// | Variable | Default | Meaning |
/// |---|---|---|
/// | `MAX_CONNECTION_AGE` | 60 | `Info.max_connection_age`, seconds (at least 30) |
/// | `TIMESTAMP_WINDOW` | 30 | the request timestamp window `W`: how old a request may be, seconds (at most 300) |
/// | `FUTURE_SKEW` | 10 | the future skew `F`: how far ahead a request may be, seconds (at most `TIMESTAMP_WINDOW`) |
/// | `MAX_CIPHERTEXT` | 49152 | the largest ciphertext, bytes |
/// | `GUARD` | `enforce` | the conformance test: `enforce`, `observe` or `off` |
/// | `POW_BITS` | 16 | `pow` difficulty on Connect and Listen; 0 for none |
/// | `SEND_POW_BITS` | 10 | `pow` difficulty on Send and Ring; 0 for none |
/// | `POW_CONNECTION_AGE` | 30 | the `pow` Connect offer's connection age, seconds |
/// | `INFO` | `on` | whether `GET /v1/info` is served |
/// | `CONNECTIONS_PER_CHANNEL` | 4 | simultaneous Connects per signaling channel (exact) |
/// | `DOORBELL` | `on` | whether the doorbell is offered |
/// | `MAX_LISTEN_AGE` | 14400 | `DoorbellInfo.max_listen_age`, seconds (at least 300) |
/// | `LISTENERS_PER_CHANNEL` | 4 | simultaneous Listens per doorbell channel (exact) |
/// | `RINGS_PER_MINUTE` | 6 | rings per minute per room and sender role (best effort) |
pub const VARIABLES: [&str; 14] = [
    "MAX_CONNECTION_AGE",
    "TIMESTAMP_WINDOW",
    "FUTURE_SKEW",
    "MAX_CIPHERTEXT",
    "GUARD",
    "POW_BITS",
    "SEND_POW_BITS",
    "POW_CONNECTION_AGE",
    "INFO",
    "CONNECTIONS_PER_CHANNEL",
    "DOORBELL",
    "MAX_LISTEN_AGE",
    "LISTENERS_PER_CHANNEL",
    "RINGS_PER_MINUTE",
];

/// The doorbell's options (specs/doorbell-relay.md §5, §9).
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct DoorbellOptions {
    /// `DoorbellInfo.max_listen_age`, seconds.
    pub max_listen_age: u64,
    /// Simultaneous Listens per doorbell channel; exact, counted by the
    /// doorbell object.
    pub listeners_per_channel: u32,
    /// Rings per minute per room and sender role, counted by the destination's
    /// doorbell object while it is in memory; 0 for none.
    pub rings_per_minute: u32,
}

impl Default for DoorbellOptions {
    fn default() -> Self {
        DoorbellOptions { max_listen_age: 14_400, listeners_per_channel: 4, rings_per_minute: 6 }
    }
}

/// The host's configuration, from Workers variables.
#[derive(Clone, Copy, PartialEq, Debug)]
pub struct HostConfig {
    /// relay-core's stateless limits.
    pub relay: Config,
    /// `pow` difficulty required on Connect and Listen; 0 for none.
    pub pow_bits: u8,
    /// `pow` difficulty required on Send and Ring; 0 for none.
    pub send_pow_bits: u8,
    /// `max_connection_age` of the `pow` Connect offer.
    pub pow_connection_age: u64,
    /// Whether `GET /v1/info` is served.
    pub info: bool,
    /// Simultaneous Connects per signaling channel; exact, counted by the
    /// channel object (host-cloudflare.md §3.2).
    pub connections_per_channel: u32,
    /// The doorbell, when offered.
    pub doorbell: Option<DoorbellOptions>,
}

impl Default for HostConfig {
    fn default() -> Self {
        HostConfig {
            relay: Config::default(),
            pow_bits: DEFAULT_POW_BITS,
            send_pow_bits: DEFAULT_SEND_POW_BITS,
            pow_connection_age: 30,
            info: true,
            connections_per_channel: 4,
            doorbell: Some(DoorbellOptions::default()),
        }
    }
}

/// A variable or secret that is malformed. Names the variable, never its
/// value.
#[derive(Clone, PartialEq, Eq, Debug)]
pub struct ConfigError {
    /// The variable.
    pub name: &'static str,
    /// What is wrong with it.
    pub reason: &'static str,
}

impl fmt::Display for ConfigError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}: {}", self.name, self.reason)
    }
}

impl std::error::Error for ConfigError {}

fn bad(name: &'static str, reason: &'static str) -> ConfigError {
    ConfigError { name, reason }
}

impl HostConfig {
    /// Reads the configuration through `var`, which returns a variable's
    /// value when it is set.
    pub fn from_vars(var: impl Fn(&str) -> Option<String>) -> Result<HostConfig, ConfigError> {
        let d = HostConfig::default();
        let num = |name: &'static str, default: u64| -> Result<u64, ConfigError> {
            match var(name) {
                None => Ok(default),
                Some(v) => v.trim().parse::<u64>().map_err(|_| bad(name, "not an unsigned integer")),
            }
        };
        let switch = |name: &'static str, default: bool| -> Result<bool, ConfigError> {
            match var(name).as_deref().map(str::trim) {
                None => Ok(default),
                Some("on") => Ok(true),
                Some("off") => Ok(false),
                Some(_) => Err(bad(name, "neither on nor off")),
            }
        };
        let small = |name: &'static str, v: u64| u32::try_from(v).map_err(|_| bad(name, "too large"));

        let guard = match var("GUARD").as_deref().map(str::trim) {
            None | Some("enforce") => GuardMode::Enforce,
            Some("observe") => GuardMode::Observe,
            Some("off") => GuardMode::Off,
            Some(_) => return Err(bad("GUARD", "not enforce, observe or off")),
        };
        let max_ciphertext =
            usize::try_from(num("MAX_CIPHERTEXT", d.relay.max_ciphertext as u64)?).map_err(|_| bad("MAX_CIPHERTEXT", "too large"))?;
        let relay = Config {
            max_connection_age: num("MAX_CONNECTION_AGE", d.relay.max_connection_age)?,
            timestamp_window: num("TIMESTAMP_WINDOW", d.relay.timestamp_window)?,
            future_skew: num("FUTURE_SKEW", d.relay.future_skew)?,
            max_ciphertext,
            guard,
        };
        relay.validate().map_err(|e| {
            use siggy_relay_core::ConfigError as E;
            match e {
                E::ConnectionAgeTooShort(_) => bad("MAX_CONNECTION_AGE", "below 30 seconds"),
                E::TimestampWindowTooLong(_) => bad("TIMESTAMP_WINDOW", "above 300 seconds"),
                E::FutureSkewTooLong(..) => bad("FUTURE_SKEW", "above TIMESTAMP_WINDOW"),
                E::CiphertextLimitOutOfRange(_) => bad("MAX_CIPHERTEXT", "outside 144..=49152"),
                _ => bad("configuration", "rejected by relay-core"),
            }
        })?;

        let pow_bits = u8::try_from(num("POW_BITS", u64::from(d.pow_bits))?).map_err(|_| bad("POW_BITS", "outside 0..=32"))?;
        if pow_bits > siggy_admission_pow::MAX_BITS {
            return Err(bad("POW_BITS", "outside 0..=32"));
        }
        let send_pow_bits =
            u8::try_from(num("SEND_POW_BITS", u64::from(d.send_pow_bits))?).map_err(|_| bad("SEND_POW_BITS", "outside 0..=32"))?;
        if send_pow_bits > siggy_admission_pow::MAX_BITS {
            return Err(bad("SEND_POW_BITS", "outside 0..=32"));
        }
        let pow_connection_age = num("POW_CONNECTION_AGE", d.pow_connection_age)?;
        if pow_connection_age < MIN_CONNECTION_AGE {
            return Err(bad("POW_CONNECTION_AGE", "below 30 seconds"));
        }
        let connections_per_channel = small("CONNECTIONS_PER_CHANNEL", num("CONNECTIONS_PER_CHANNEL", 4)?)?;
        if connections_per_channel == 0 {
            return Err(bad("CONNECTIONS_PER_CHANNEL", "zero"));
        }

        let doorbell = if switch("DOORBELL", true)? {
            let o = DoorbellOptions::default();
            let max_listen_age = num("MAX_LISTEN_AGE", o.max_listen_age)?;
            if max_listen_age < MIN_LISTEN_AGE {
                return Err(bad("MAX_LISTEN_AGE", "below 300 seconds"));
            }
            let listeners_per_channel = small("LISTENERS_PER_CHANNEL", num("LISTENERS_PER_CHANNEL", u64::from(o.listeners_per_channel))?)?;
            if listeners_per_channel == 0 {
                return Err(bad("LISTENERS_PER_CHANNEL", "zero"));
            }
            let rings_per_minute = small("RINGS_PER_MINUTE", num("RINGS_PER_MINUTE", u64::from(o.rings_per_minute))?)?;
            Some(DoorbellOptions { max_listen_age, listeners_per_channel, rings_per_minute })
        } else {
            None
        };

        Ok(HostConfig {
            relay,
            pow_bits,
            send_pow_bits,
            pow_connection_age,
            info: switch("INFO", true)?,
            connections_per_channel,
            doorbell,
        })
    }

    /// The admission policy (spec §7.2): `pow` on Connect with
    /// [`pow_connection_age`](Self::pow_connection_age), the public-good
    /// recipe for Workers Free (docs/implementation.md §8), and `pow` on Send, each when its
    /// difficulty is set, as on the standalone host.
    pub fn policy(&self) -> Policy {
        let mut policy = Policy::default();
        if self.pow_bits > 0 {
            policy
                .connect
                .push(PolicyEntry::new(Arc::new(PowScheme { bits: self.pow_bits })).with_max_connection_age(self.pow_connection_age));
        }
        if self.send_pow_bits > 0 {
            policy.send.push(PolicyEntry::new(Arc::new(PowScheme { bits: self.send_pow_bits })));
        }
        policy
    }

    /// The doorbell as relay-core takes it, each list after its core
    /// counterpart, as on the standalone host: Listen as Connect (`POW_BITS`,
    /// conferring the Listen age), Ring as Send (`SEND_POW_BITS`).
    pub fn doorbell_config(&self) -> Option<DoorbellConfig> {
        let d = self.doorbell?;
        let mut policy = DoorbellPolicy::default();
        if self.pow_bits > 0 {
            policy.listen.push(PolicyEntry::new(Arc::new(PowScheme { bits: self.pow_bits })).with_max_connection_age(d.max_listen_age));
        }
        if self.send_pow_bits > 0 {
            policy.ring.push(PolicyEntry::new(Arc::new(PowScheme { bits: self.send_pow_bits })));
        }
        Some(DoorbellConfig { policy, max_listen_age: d.max_listen_age, ring_rate: u64::from(d.rings_per_minute), signaller: true })
    }
}

/// Parses `K_CHANNEL`: exactly 64 hex digits.
pub fn channel_key(value: &str) -> Result<[u8; 32], ConfigError> {
    let mut key = [0u8; 32];
    hex::decode_to_slice(value.trim(), &mut key).map_err(|_| bad(K_CHANNEL, "not 64 hex digits"))?;
    Ok(key)
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use std::collections::BTreeMap;

    use super::*;

    fn from(pairs: &[(&str, &str)]) -> Result<HostConfig, ConfigError> {
        let map: BTreeMap<String, String> = pairs.iter().map(|(k, v)| ((*k).to_owned(), (*v).to_owned())).collect();
        HostConfig::from_vars(|name| map.get(name).cloned())
    }

    #[test]
    fn nothing_set_gives_the_defaults() {
        let c = from(&[]).unwrap();
        assert_eq!(c, HostConfig::default());
        assert_eq!(c.relay, Config::default());
        // Proof of work by default: 16 bits on Connect and Listen, 10 on Send
        // and Ring (host-cloudflare.md §2, spec §21).
        assert_eq!((c.pow_bits, c.send_pow_bits), (16, 10));
        let p = c.policy();
        assert_eq!((p.connect.len(), p.send.len()), (1, 1));
        let d = c.doorbell_config().unwrap();
        assert_eq!((d.max_listen_age, d.ring_rate, d.signaller), (14_400, 6, true));
        assert_eq!((d.policy.listen.len(), d.policy.ring.len()), (1, 1));
        // A private deployment turns it off by hand.
        let off = from(&[("POW_BITS", "0"), ("SEND_POW_BITS", "0")]).unwrap();
        assert!(off.policy().connect.is_empty() && off.policy().send.is_empty());
    }

    /// The configuration as `wrangler.toml` ships it requires proof of work
    /// (host-cloudflare.md §2): its `[vars]`, read as the platform hands them
    /// to the Worker.
    #[test]
    fn the_shipped_configuration_requires_pow() {
        let toml = std::fs::read_to_string(concat!(env!("CARGO_MANIFEST_DIR"), "/wrangler.toml")).unwrap();
        let vars: BTreeMap<String, String> = toml
            .lines()
            .skip_while(|l| l.trim() != "[vars]")
            .skip(1)
            .take_while(|l| !l.trim_start().starts_with('['))
            .filter_map(|l| l.split_once('='))
            .map(|(k, v)| (k.trim().to_owned(), v.trim().trim_matches('"').to_owned()))
            .collect();
        assert_eq!(vars.get("POW_BITS").map(String::as_str), Some("16"));
        assert_eq!(vars.get("SEND_POW_BITS").map(String::as_str), Some("10"));
        let c = HostConfig::from_vars(|name| vars.get(name).cloned()).unwrap();
        assert_eq!((c.pow_bits, c.send_pow_bits), (16, 10));
    }

    #[test]
    fn every_variable_is_read() {
        let c = from(&[
            ("MAX_CONNECTION_AGE", "90"),
            ("TIMESTAMP_WINDOW", "60"),
            ("FUTURE_SKEW", "5"),
            ("MAX_CIPHERTEXT", "1024"),
            ("GUARD", "observe"),
            ("POW_BITS", "12"),
            ("SEND_POW_BITS", "4"),
            ("POW_CONNECTION_AGE", "45"),
            ("INFO", "off"),
            ("CONNECTIONS_PER_CHANNEL", "2"),
            ("DOORBELL", "on"),
            ("MAX_LISTEN_AGE", "3600"),
            ("LISTENERS_PER_CHANNEL", "3"),
            ("RINGS_PER_MINUTE", "0"),
        ])
        .unwrap();
        assert_eq!(
            c.relay,
            Config { max_connection_age: 90, timestamp_window: 60, future_skew: 5, max_ciphertext: 1024, guard: GuardMode::Observe }
        );
        assert_eq!((c.pow_bits, c.send_pow_bits, c.pow_connection_age, c.info, c.connections_per_channel), (12, 4, 45, false, 2));
        assert_eq!(c.doorbell, Some(DoorbellOptions { max_listen_age: 3600, listeners_per_channel: 3, rings_per_minute: 0 }));
        assert_eq!((c.policy().connect.len(), c.policy().send.len()), (1, 1));
        let d = c.doorbell_config().unwrap();
        assert_eq!((d.policy.listen.len(), d.policy.ring.len(), d.ring_rate), (1, 1, 0));
        assert_eq!(from(&[("DOORBELL", "off")]).unwrap().doorbell, None);
    }

    #[test]
    fn malformed_values_name_their_variable() {
        for (name, value) in [
            ("MAX_CONNECTION_AGE", "29"),
            ("MAX_CONNECTION_AGE", "-1"),
            ("TIMESTAMP_WINDOW", "301"),
            ("FUTURE_SKEW", "31"),
            ("SEND_POW_BITS", "33"),
            ("MAX_CIPHERTEXT", "100"),
            ("GUARD", "strict"),
            ("POW_BITS", "33"),
            ("POW_BITS", "300"),
            ("POW_CONNECTION_AGE", "10"),
            ("INFO", "yes"),
            ("CONNECTIONS_PER_CHANNEL", "0"),
            ("DOORBELL", "1"),
            ("MAX_LISTEN_AGE", "299"),
            ("LISTENERS_PER_CHANNEL", "0"),
            ("RINGS_PER_MINUTE", "99999999999"),
        ] {
            let e = from(&[(name, value)]).unwrap_err();
            assert_eq!(e.name, name, "{name}={value}");
        }
        assert!(VARIABLES.iter().all(|v| from(&[(v, "x")]).is_err()), "every listed variable is checked");
    }

    #[test]
    fn the_channel_key_is_64_hex_digits() {
        let k = "00112233445566778899aabbccddeeff00112233445566778899aabbccddeeff";
        assert_eq!(channel_key(k).unwrap()[..2], [0x00, 0x11]);
        assert_eq!(channel_key(&format!(" {k}\n")).unwrap(), channel_key(k).unwrap());
        for bad in ["", "00", &k[..63], &format!("{k}00"), &k.replace('0', "g")] {
            let e = channel_key(bad).unwrap_err();
            assert_eq!(e.name, K_CHANNEL);
            assert_eq!(e.to_string(), "K_CHANNEL: not 64 hex digits", "never the value");
        }
    }
}

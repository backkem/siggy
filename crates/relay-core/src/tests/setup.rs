//! Configuration, setup validation and `Info` (spec §9, §12.3, §15).

use super::*;
use crate::{ConfigError, GuardMode, NoLimits, SetupError};
use siggy_admission::{PolicyEntry, PolicyError};
use siggy_admission_pow::PowScheme;
use siggy_proto::{AdmissionPolicy, Info, Offer};

type Plain = Relay<StaticChannelKey, TestClock, RecPublisher, NoLimits>;

fn clock() -> TestClock {
    TestClock(Arc::new(AtomicU64::new(NOW)))
}

fn try_build(config: Config, rooms: Vec<Box<dyn RoomScheme>>, policy: Policy) -> Result<Plain, SetupError> {
    Relay::try_new(config, rooms, policy, StaticChannelKey::new(KEY), clock(), RecPublisher::default(), NoLimits)
}

fn both() -> Vec<Box<dyn RoomScheme>> {
    vec![Box::new(PkScheme), Box::new(XTestScheme)]
}

#[test]
fn config_defaults() {
    let c = Config::default();
    assert_eq!(c.max_connection_age, 60);
    assert_eq!(c.timestamp_window, 30);
    assert_eq!(c.future_skew, 10);
    assert_eq!(c.replay_horizon(), 40);
    assert_eq!(c.max_ciphertext, 49_152);
    assert_eq!(c.guard, GuardMode::Enforce);
    assert_eq!(c.max_body(), 49_235);
    assert_eq!(c.validate(), Ok(()));
    // The largest envelope fits the body limit exactly or with room to spare.
    let biggest = Envelope {
        sender_role: Role::Initiator,
        sender_ephemeral: [0; 32],
        receiver_ephemeral: Some([0; 32]),
        sequence: u64::MAX,
        ciphertext: vec![0; 49_152],
    }
    .encode();
    assert!(biggest.len() <= c.max_body());
}

#[test]
fn config_validation() {
    let ok = |c: Config| c.validate();
    assert_eq!(ok(Config { max_connection_age: 30, ..Config::default() }), Ok(()));
    assert_eq!(ok(Config { max_connection_age: 29, ..Config::default() }), Err(ConfigError::ConnectionAgeTooShort(29)));
    assert_eq!(ok(Config { timestamp_window: 300, ..Config::default() }), Ok(()));
    assert_eq!(ok(Config { timestamp_window: 301, ..Config::default() }), Err(ConfigError::TimestampWindowTooLong(301)));
    assert_eq!(ok(Config { future_skew: 30, ..Config::default() }), Ok(()), "F may equal W");
    assert_eq!(ok(Config { future_skew: 0, ..Config::default() }), Ok(()));
    assert_eq!(ok(Config { future_skew: 31, ..Config::default() }), Err(ConfigError::FutureSkewTooLong(31, 30)));
    assert_eq!(ok(Config { timestamp_window: 5, ..Config::default() }), Err(ConfigError::FutureSkewTooLong(10, 5)));
    assert_eq!(ok(Config { max_ciphertext: 144, ..Config::default() }), Ok(()));
    assert_eq!(ok(Config { max_ciphertext: 143, ..Config::default() }), Err(ConfigError::CiphertextLimitOutOfRange(143)));
    assert_eq!(ok(Config { max_ciphertext: 49_153, ..Config::default() }), Err(ConfigError::CiphertextLimitOutOfRange(49_153)));
}

#[test]
fn config_normalization() {
    let n = Config { max_connection_age: 1, timestamp_window: 10_000, future_skew: 20_000, max_ciphertext: 1, guard: GuardMode::Off }
        .normalized();
    assert_eq!(n, Config { max_connection_age: 30, timestamp_window: 300, future_skew: 300, max_ciphertext: 144, guard: GuardMode::Off });
    let n = Config { timestamp_window: 5, future_skew: 10, ..Config::default() }.normalized();
    assert_eq!((n.timestamp_window, n.future_skew), (5, 5), "F never exceeds W");
    assert_eq!(n.validate(), Ok(()));
    assert_eq!(Config { max_ciphertext: usize::MAX, ..Config::default() }.normalized().max_ciphertext, 49_152);
    assert_eq!(Config::default().normalized(), Config::default());
}

#[test]
fn try_new_rejects_invalid_setups() {
    assert!(try_build(Config::default(), both(), Policy::default()).is_ok());
    assert_eq!(
        try_build(Config { timestamp_window: 301, ..Config::default() }, both(), Policy::default()).unwrap_err(),
        SetupError::Config(ConfigError::TimestampWindowTooLong(301))
    );
    let bad_policy =
        Policy { connect: vec![PolicyEntry::new(Arc::new(PowScheme { bits: 8 })).with_max_connection_age(10)], ..Default::default() };
    assert_eq!(try_build(Config::default(), both(), bad_policy).unwrap_err(), SetupError::Policy(PolicyError::AgeTooShort { age: 10 }));
    assert_eq!(try_build(Config::default(), vec![Box::new(XTestScheme)], Policy::default()).unwrap_err(), SetupError::MissingPk);
    assert_eq!(try_build(Config::default(), Vec::new(), Policy::default()).unwrap_err(), SetupError::MissingPk);
    assert_eq!(
        try_build(Config::default(), vec![Box::new(PkScheme), Box::new(PkScheme)], Policy::default()).unwrap_err(),
        SetupError::DuplicateRoomScheme("pk")
    );
    let bad_id: Box<dyn RoomScheme> = Box::new(Counting { id: "Bad/Id", inner: Box::new(PkScheme), counts: Default::default() });
    assert_eq!(
        try_build(Config::default(), vec![Box::new(PkScheme), bad_id], Policy::default()).unwrap_err(),
        SetupError::InvalidRoomScheme("Bad/Id")
    );
}

#[test]
fn new_normalizes_instead_of_failing() {
    let rooms: Vec<Box<dyn RoomScheme>> = vec![Box::new(PkScheme), Box::new(PkScheme), Box::new(XTestScheme)];
    // A policy age below the minimum is raised to 30 when used.
    let policy =
        Policy { connect: vec![PolicyEntry::new(Arc::new(PowScheme { bits: 1 })).with_max_connection_age(5)], ..Default::default() };
    let relay: Plain = Relay::new(
        Config { max_connection_age: 5, timestamp_window: 1000, ..Config::default() },
        rooms,
        policy,
        StaticChannelKey::new(KEY),
        clock(),
        RecPublisher::default(),
        NoLimits,
    );
    assert_eq!(relay.config().max_connection_age, 30);
    assert_eq!(relay.config().timestamp_window, 300);
    assert_eq!(relay.info().room_schemes, ["pk", "x-test"]);
    let (a, _) = pk_pair("room-normalize");
    let sub = relay.connect(&with_pow(req(&a, Op::Connect, b""), 1), &src()).unwrap();
    assert_eq!(sub.expires_at, NOW + 30);
}

#[test]
fn info_contents() {
    let policy = super::admission::pow_policy(18, 10);
    let expected_policy = AdmissionPolicy {
        connect: vec![Offer { scheme: "pow".into(), params: vec![0x81, 0x12], max_connection_age: Some(super::admission::POW_AGE) }],
        send: vec![Offer { scheme: "pow".into(), params: vec![0x81, 0x0a], max_connection_age: None }],
        admit: Vec::new(),
        grants: Vec::new(),
        ticket_ttl: 600,
    };
    let h = harness_with(Config { max_connection_age: 75, max_ciphertext: 32_768, ..Config::default() }, policy, KEY);
    let info = h.relay.info();
    assert_eq!(
        info,
        Info {
            room_schemes: vec!["pk".into(), "x-test".into()],
            max_ciphertext: 32_768,
            max_connection_age: 75,
            admission: expected_policy
        }
    );
    assert_eq!(Info::decode(&info.encode()).unwrap(), info);
    // Info needs no authentication, no admission and no limiter.
    assert!(h.gates().is_empty());
    assert_eq!((h.pk.claims(), h.pk.verifies()), (0, 0));
}

#[test]
fn info_without_policy() {
    let h = harness();
    let info = h.relay.info();
    assert_eq!(info.room_schemes, ["pk", "x-test"]);
    assert_eq!(info.max_ciphertext, 49_152);
    assert_eq!(info.max_connection_age, 60);
    assert_eq!(info.admission, AdmissionPolicy::default());
}

#[test]
fn relay_debug_names_schemes_only() {
    let h = harness();
    let d = std::format!("{:?}", h.relay);
    assert!(d.contains("\"pk\""));
    assert!(d.contains("\"x-test\""));
    assert!(!d.contains("42"));
}

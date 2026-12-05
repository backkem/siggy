//! The doorbell on the relay (specs/doorbell-relay.md): Listen and Ring on a
//! fake clock, with a limiter that counts listeners and rings and has an
//! allowance.

use std::collections::HashMap;

use siggy_admission::{DoorbellPolicy, MIN_LISTEN_AGE, PolicyEntry, PolicyError};
use siggy_admission_pow::PowScheme;
use siggy_proto::{ErrorCode, Ring};

use super::*;
use crate::{DoorbellConfig, DoorbellGate, Listening, NoLimits, SetupError};

const DAY: UnixTime = 86_400;

/// Listeners per doorbell channel and rings per minute, as the standalone
/// host counts them (specs/doorbell-relay.md §9), and an allowance of
/// requests.
/// Live listeners per doorbell channel: (room, receiving role).
type Listeners = Arc<Mutex<HashMap<(RoomRef, u8), usize>>>;

#[derive(Clone, Default)]
struct BellLimiter {
    listeners: Listeners,
    rings: Arc<Mutex<Vec<(RoomRef, u8, UnixTime)>>>,
    allowance: Arc<Mutex<Option<u64>>>,
}

#[derive(Debug)]
struct Slot(Option<(Listeners, (RoomRef, u8))>);

impl Drop for Slot {
    fn drop(&mut self) {
        if let Some((map, key)) = self.0.take()
            && let Some(n) = map.lock().unwrap().get_mut(&key)
        {
            *n -= 1;
        }
    }
}

const LISTENERS: usize = 4;
const RINGS_PER_MINUTE: usize = 6;

impl Limiter for BellLimiter {
    type Permit = Slot;
    fn admit(&self, _gate: Gate<'_>, _now: UnixTime) -> Result<Slot, Limited> {
        Ok(Slot(None))
    }
    fn admit_doorbell(&self, gate: DoorbellGate<'_>, now: UnixTime) -> Result<Option<Slot>, Limited> {
        match gate {
            DoorbellGate::RoomListen(_, room, role) => {
                let key = (room.clone(), role.as_u8());
                let mut l = self.listeners.lock().unwrap();
                let n = l.entry(key.clone()).or_insert(0);
                if *n >= LISTENERS {
                    return Err(Limited);
                }
                *n += 1;
                Ok(Some(Slot(Some((self.listeners.clone(), key)))))
            }
            DoorbellGate::RoomRing(_, room, role) => {
                let mut r = self.rings.lock().unwrap();
                r.retain(|(_, _, at)| now < at + 60);
                if r.iter().filter(|(rr, ro, _)| rr == room && *ro == role.as_u8()).count() >= RINGS_PER_MINUTE {
                    return Err(Limited);
                }
                r.push((room.clone(), role.as_u8(), now));
                Ok(None)
            }
        }
    }
    fn allowance(&self, _now: UnixTime) -> Result<(), Limited> {
        let mut a = self.allowance.lock().unwrap();
        match a.as_mut() {
            None => Ok(()),
            Some(0) => Err(Limited),
            Some(n) => {
                *n -= 1;
                Ok(())
            }
        }
    }
}

type BellRelay = Relay<StaticChannelKey, TestClock, RecPublisher, BellLimiter>;

struct Bell {
    relay: BellRelay,
    clock: TestClock,
    publisher: RecPublisher,
    limiter: BellLimiter,
}

fn bell_with(doorbell: DoorbellConfig) -> Bell {
    let clock = TestClock(Arc::new(AtomicU64::new(NOW)));
    let publisher = RecPublisher::default();
    let limiter = BellLimiter::default();
    let rooms: Vec<Box<dyn RoomScheme>> = vec![Box::new(PkScheme), Box::new(XTestScheme)];
    let relay = Relay::try_new(
        Config::default(),
        rooms,
        Policy::default(),
        StaticChannelKey::new(KEY),
        clock.clone(),
        publisher.clone(),
        limiter.clone(),
    )
    .unwrap()
    .with_doorbell(doorbell)
    .unwrap();
    Bell { relay, clock, publisher, limiter }
}

fn bell() -> Bell {
    bell_with(DoorbellConfig::default())
}

/// Both peers of a room whose capabilities last two days.
fn pair() -> (PkPeer, PkPeer) {
    (
        pk_peer("doorbell room", "doorbell initiator", Role::Initiator, Permissions::ALL, NOW + 2 * DAY),
        pk_peer("doorbell room", "doorbell responder", Role::Responder, Permissions::ALL, NOW + 2 * DAY),
    )
}

impl Bell {
    fn now(&self) -> UnixTime {
        self.clock.now()
    }

    fn listen(&self, peer: &dyn Peer) -> Result<Listening<Slot>, ErrorCode> {
        self.relay.listen(&req_at(peer, Op::Listen, &[], self.now(), None), &src())
    }

    /// A ring by `peer` now: `created_at` is the request's timestamp. The tag
    /// is arbitrary: the relay cannot check it.
    fn ring_bytes(&self, peer: &dyn Peer) -> Vec<u8> {
        Ring { sender_role: peer.role(), created_at: self.now(), tag: [7; 16] }.encode()
    }

    fn ring(&self, peer: &dyn Peer) -> Result<String, ErrorCode> {
        self.ring_with(peer, &self.ring_bytes(peer))
    }

    fn ring_with(&self, peer: &dyn Peer, body: &[u8]) -> Result<String, ErrorCode> {
        self.relay.ring(&req_at(peer, Op::Ring, body, self.now(), None), &src())
    }

    fn published(&self) -> Vec<Published> {
        self.publisher.log.lock().unwrap().clone()
    }
}

#[test]
fn a_peer_listens_for_hours_on_one_connection_and_hears_a_ring() {
    let b = bell();
    let (i, r) = pair();
    let listening = b.listen(&r).unwrap();
    // Four hours by default (§5.2): no further request while it waits.
    assert_eq!(listening.expires_at, NOW + 14_400);
    assert_eq!(listening.role, Role::Responder);
    b.clock.set(NOW + 3 * 3600 + 17);
    let ring = b.ring_bytes(&i);
    b.ring_with(&i, &ring).unwrap();
    let p = b.published();
    assert_eq!(p.len(), 1);
    assert_eq!(p[0].channel, listening.channel, "the initiator's ring reaches the responder's doorbell channel");
    assert_eq!(p[0].envelope, ring, "forwarded byte for byte");
}

#[test]
fn doorbell_channels_are_not_signaling_channels() {
    let b = bell();
    let (i, r) = pair();
    let listen_r = b.listen(&r).unwrap();
    let listen_i = b.listen(&i).unwrap();
    let connect_r = b.relay.connect(&req(&r, Op::Connect, &[]), &src()).unwrap();
    assert_ne!(listen_r.channel, connect_r.channel);
    assert_ne!(listen_r.channel, listen_i.channel);
    // A ring by the responder reaches the initiator's doorbell, never its own.
    b.ring(&r).unwrap();
    assert_eq!(b.published()[0].channel, listen_i.channel);
}

#[test]
fn rings_that_are_not_rings_or_lie_about_role_or_time_are_refused() {
    let b = bell();
    let (i, r) = pair();
    let good = b.ring_bytes(&i);
    let mut trailing = good.clone();
    trailing.push(0);
    let mut v2 = good.clone();
    v2[1] = 2;
    assert_eq!(b.ring_with(&i, &trailing), Err(ErrorCode::BadRequest));
    assert_eq!(b.ring_with(&i, &v2), Err(ErrorCode::BadRequest));
    assert_eq!(b.ring_with(&i, &[0x80]), Err(ErrorCode::BadRequest));
    assert_eq!(b.ring_with(&i, &[]), Err(ErrorCode::BadRequest));
    assert_eq!(b.ring_with(&i, &[0; 33]), Err(ErrorCode::TooLarge), "over 32 bytes before parsing");
    // The responder sends a ring that says it is the initiator's.
    assert_eq!(b.ring_with(&r, &good), Err(ErrorCode::Forbidden));
    // created_at must be the request's own timestamp.
    let late = Ring { sender_role: Role::Initiator, created_at: NOW + 1, tag: [7; 16] }.encode();
    assert_eq!(b.ring_with(&i, &late), Err(ErrorCode::BadRequest));
    assert!(b.published().is_empty(), "nothing refused was published");
    assert!(b.ring_with(&i, &good).is_ok());
}

#[test]
fn listen_needs_connect_and_ring_needs_send() {
    let b = bell();
    let listen_only = pk_peer("perm room", "perm peer", Role::Initiator, Permissions::CONNECT, NOW + DAY);
    let ring_only = pk_peer("perm room", "perm peer 2", Role::Initiator, Permissions::SEND, NOW + DAY);
    assert!(b.listen(&listen_only).is_ok());
    assert_eq!(b.ring(&listen_only), Err(ErrorCode::Forbidden));
    assert_eq!(b.listen(&ring_only).err(), Some(ErrorCode::Forbidden));
    assert!(b.ring(&ring_only).is_ok());
}

#[test]
fn a_listen_carries_no_body_and_a_proof_is_bound_to_its_operation() {
    let b = bell();
    let (i, _) = pair();
    let with_body = req_at(&i, Op::Listen, b"x", NOW, None);
    assert_eq!(b.relay.listen(&with_body, &src()).err(), Some(ErrorCode::BadRequest));
    // A Connect's proof does not authorize a Listen.
    let mut relabelled = req(&i, Op::Connect, &[]);
    relabelled.op = Op::Listen;
    assert_eq!(b.relay.listen(&relabelled, &src()).err(), Some(ErrorCode::Unauthorized));
}

#[test]
fn listen_ages_offers_and_the_credential_bound_it() {
    // An offer's age (a pow listen offer of one hour).
    let policy =
        DoorbellPolicy { listen: vec![PolicyEntry::new(Arc::new(PowScheme { bits: 4 })).with_max_connection_age(3600)], ring: vec![] };
    let b = bell_with(DoorbellConfig { policy, ..DoorbellConfig::default() });
    let (i, _) = pair();
    let plain = req_at(&i, Op::Listen, &[], NOW, None);
    assert_eq!(b.relay.listen(&plain, &src()).err(), Some(ErrorCode::AdmissionRequired));
    assert_eq!(b.relay.offers(Op::Listen).len(), 1);
    let admitted = with_pow(req_at(&i, Op::Listen, &[], NOW, None), 4);
    assert_eq!(b.relay.listen(&admitted, &src()).unwrap().expires_at, NOW + 3600);
    // The credential's expiry caps it.
    let b = bell();
    let short = pk_peer("short room", "short peer", Role::Initiator, Permissions::ALL, NOW + 1000);
    assert_eq!(b.listen(&short).unwrap().expires_at, NOW + 1000);
    // Setups below 300 s are refused (§5.2).
    let rooms: Vec<Box<dyn RoomScheme>> = vec![Box::new(PkScheme)];
    let r = Relay::try_new(
        Config::default(),
        rooms,
        Policy::default(),
        StaticChannelKey::new(KEY),
        TestClock(Arc::new(AtomicU64::new(NOW))),
        RecPublisher::default(),
        NoLimits,
    )
    .unwrap()
    .with_doorbell(DoorbellConfig { max_listen_age: MIN_LISTEN_AGE - 1, ..DoorbellConfig::default() });
    assert!(matches!(r, Err(SetupError::ListenAgeTooShort(299))));
    let too_short =
        DoorbellPolicy { listen: vec![PolicyEntry::new(Arc::new(PowScheme { bits: 4 })).with_max_connection_age(299)], ring: vec![] };
    assert_eq!(too_short.validate(), Err(PolicyError::AgeTooShort { age: 299 }));
    let age_in_ring =
        DoorbellPolicy { listen: vec![], ring: vec![PolicyEntry::new(Arc::new(PowScheme { bits: 4 })).with_max_connection_age(600)] };
    assert!(age_in_ring.validate().is_err());
}

#[test]
fn renewal_overlaps_and_the_listener_limit_holds() {
    let b = bell();
    let (_, r) = pair();
    let first = b.listen(&r).unwrap();
    // Renewal 30 s before the end: a second Listen while the first lives.
    b.clock.set(first.expires_at - 30);
    let second = b.listen(&r).unwrap();
    assert_eq!(second.channel, first.channel);
    assert!(second.expires_at > first.expires_at);
    let third = b.listen(&r).unwrap();
    let fourth = b.listen(&r).unwrap();
    assert_eq!(b.listen(&r).err(), Some(ErrorCode::RateLimited), "four listeners per channel (§9)");
    drop(first);
    assert!(b.listen(&r).is_ok(), "a closed listener frees its slot");
    drop((second, third, fourth));
    // The other role's channel is counted apart.
    let (i, _) = pair();
    assert!(b.listen(&i).is_ok());
}

#[test]
fn rings_per_minute_hold() {
    let b = bell();
    let (i, r) = pair();
    for k in 0..RINGS_PER_MINUTE as u64 {
        b.clock.set(NOW + k);
        b.ring(&i).unwrap();
    }
    b.clock.set(NOW + 10);
    assert_eq!(b.ring(&i), Err(ErrorCode::RateLimited));
    assert!(b.ring(&r).is_ok(), "per sender role");
    b.clock.set(NOW + 61);
    assert!(b.ring(&i).is_ok(), "a minute later");
    assert!(b.limiter.rings.lock().unwrap().len() <= RINGS_PER_MINUTE + 1);
}

#[test]
fn over_its_allowance_the_relay_is_unavailable_to_every_operation() {
    let b = bell();
    let (i, r) = pair();
    *b.limiter.allowance.lock().unwrap() = Some(1);
    assert!(b.listen(&r).is_ok());
    assert_eq!(b.listen(&r).err(), Some(ErrorCode::Unavailable));
    assert_eq!(b.ring(&i), Err(ErrorCode::Unavailable));
    assert_eq!(b.relay.connect(&req(&i, Op::Connect, &[]), &src()).err(), Some(ErrorCode::Unavailable));
    assert_eq!(b.relay.send(&req(&i, Op::Send, &envelope(Role::Initiator, 200)), &src()).err(), Some(ErrorCode::Unavailable));
}

#[test]
fn without_the_doorbell_listen_and_ring_are_not_found() {
    let h = harness();
    let (i, r) = pk_pair("plain room");
    assert_eq!(h.relay.listen(&req(&r, Op::Listen, &[]), &src()).err(), Some(ErrorCode::NotFound));
    let ring = Ring { sender_role: Role::Initiator, created_at: NOW, tag: [7; 16] }.encode();
    assert_eq!(h.relay.ring(&req(&i, Op::Ring, &ring), &src()), Err(ErrorCode::NotFound));
    assert!(h.relay.doorbell_info().is_none());
    assert!(h.relay.offers(Op::Listen).is_empty());
    assert!(h.published().is_empty());
}

#[test]
fn doorbell_info_says_what_the_deployment_serves() {
    let b = bell();
    let info = b.relay.doorbell_info().unwrap();
    assert_eq!(info.protocols, vec![String::from("signaller"), String::from("doorbell")]);
    assert_eq!((info.max_listen_age, info.ring_rate), (14_400, 6));
    assert_eq!(siggy_proto::DoorbellInfo::decode(&info.encode()).unwrap(), info);
    // A doorbell-only deployment: no signaller, and Connect and Send are not_found.
    let only = bell_with(DoorbellConfig { signaller: false, ..DoorbellConfig::default() });
    assert_eq!(only.relay.doorbell_info().unwrap().protocols, vec![String::from("doorbell")]);
    let (i, r) = pair();
    assert_eq!(only.relay.connect(&req(&i, Op::Connect, &[]), &src()).err(), Some(ErrorCode::NotFound));
    assert_eq!(only.relay.send(&req(&i, Op::Send, &envelope(Role::Initiator, 200)), &src()).err(), Some(ErrorCode::NotFound));
    assert!(only.listen(&r).is_ok());
}

#[test]
fn the_relay_forwards_a_ring_it_cannot_verify() {
    // The tag is the peers' business (doorbell.md §5.3): any 16 bytes pass
    // the relay, which never holds the ring key.
    let b = bell();
    let (i, _) = pair();
    for tag in [[0u8; 16], [0xff; 16]] {
        b.clock.set(b.now() + 1);
        let ring = Ring { sender_role: Role::Initiator, created_at: b.now(), tag }.encode();
        assert!(b.ring_with(&i, &ring).is_ok());
    }
    assert_eq!(b.published().len(), 2);
}

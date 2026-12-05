//! Relay-core tests: real `pk` credentials, and a second scheme made from
//! them (`x-test`), a recording
//! publisher and limiter, and a settable clock.
//!
//! Keys are derived deterministically from labels, so every test run sees the
//! same bytes and probabilistic checks (PoW, guard) cannot flake.

use std::boxed::Box;
use std::collections::HashMap;
use std::string::String;
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::vec;
use std::vec::Vec;

use ed25519_dalek::{Signer as _, SigningKey};
use siggy_admission::Policy;
use siggy_proto::hash::sha256;
use siggy_proto::{Admission, Envelope, LogicalRequest, Op, Permissions, RequestAuth, Role, RoomRef, UnixTime, b64};
use siggy_room::{RoomAuth, RoomError, RoomScheme};
use siggy_room_pk::{PkScheme, RoomCapability, SignedCapability};

use crate::{
    ChannelId, Clock, Config, Gate, Limited, Limiter, Publication, Publisher, Relay, ReplayCache, ReplayKey, ReplayRefused, Source,
    StaticChannelKey,
};

mod admission;
mod channels;
mod connect;
mod doorbell;
mod envelope;
mod guard;
mod limits;
mod order;
mod replay;
mod session;
mod setup;

pub const NOW: UnixTime = 1_800_000_000;
pub const EXPIRY: UnixTime = NOW + 3600;
pub const KEY: [u8; 32] = [42; 32];

// ---------------------------------------------------------------------------
// Deterministic key material.

pub fn ed_key(label: &str) -> SigningKey {
    SigningKey::from_bytes(&sha256(label.as_bytes()))
}

/// Pseudo-random bytes (SHA-256 in counter mode): a stand-in for ciphertext.
pub fn random_bytes(seed: &str, n: usize) -> Vec<u8> {
    let mut out = Vec::with_capacity(n + 32);
    let mut i = 0u64;
    while out.len() < n {
        let mut input = seed.as_bytes().to_vec();
        input.extend_from_slice(&i.to_be_bytes());
        out.extend_from_slice(&sha256(&input));
        i += 1;
    }
    out.truncate(n);
    out
}

// ---------------------------------------------------------------------------
// Peers.

/// A client holding a room credential and the key that signs its requests.
pub trait Peer {
    fn scheme(&self) -> &'static str;
    fn credential(&self) -> &[u8];
    fn prove(&self, request_proof: &[u8]) -> Vec<u8>;
    fn role(&self) -> Role;
    fn room(&self) -> RoomRef;
}

pub struct PkPeer {
    pub key: SigningKey,
    pub credential: Vec<u8>,
    pub role: Role,
    pub room_pk: [u8; 32],
}

impl Peer for PkPeer {
    fn scheme(&self) -> &'static str {
        "pk"
    }
    fn credential(&self) -> &[u8] {
        &self.credential
    }
    fn prove(&self, request_proof: &[u8]) -> Vec<u8> {
        self.key.sign(request_proof).to_bytes().to_vec()
    }
    fn role(&self) -> Role {
        self.role
    }
    fn room(&self) -> RoomRef {
        RoomRef::new("pk", self.room_pk.to_vec())
    }
}

/// A `pk` `SignedCapability` naming `room_pk`, signed by `signer`.
pub fn pk_capability(
    signer: &SigningKey,
    room_pk: [u8; 32],
    peer_pk: [u8; 32],
    role: Role,
    permissions: Permissions,
    expiry: UnixTime,
) -> Vec<u8> {
    let cap = RoomCapability { room_pk, peer_pk, role, permissions, expiry, capability_nonce: [5; 16] };
    let capability = cap.encode();
    let signature = signer.sign(&capability).to_bytes();
    SignedCapability { capability, signature }.encode()
}

/// A `pk` peer of room `room` (a label), with its own label-derived key.
pub fn pk_peer(room: &str, peer: &str, role: Role, permissions: Permissions, expiry: UnixTime) -> PkPeer {
    let room_key = ed_key(room);
    let key = ed_key(peer);
    let room_pk = room_key.verifying_key().to_bytes();
    let credential = pk_capability(&room_key, room_pk, key.verifying_key().to_bytes(), role, permissions, expiry);
    PkPeer { key, credential, role, room_pk }
}

/// Initiator and responder of `pk` room `room`, with all permissions.
pub fn pk_pair(room: &str) -> (PkPeer, PkPeer) {
    (
        pk_peer(room, &std::format!("{room}/initiator"), Role::Initiator, Permissions::ALL, EXPIRY),
        pk_peer(room, &std::format!("{room}/responder"), Role::Responder, Permissions::ALL, EXPIRY),
    )
}

/// The second room security scheme of these tests, `x-test`: a `pk`
/// credential behind the prefix [`X_PREFIX`], checked as `pk` checks it.
/// Relay-core is neutral to schemes (spec §3); with two of them the tests
/// show that it dispatches by the path's scheme and keeps their rooms apart.
/// The prefix keeps a credential of one scheme from passing for the other.
#[derive(Debug)]
pub struct XTestScheme;

/// The prefix of an `x-test` credential.
pub const X_PREFIX: &[u8] = b"x-test:";

fn x_inner(credential: &[u8]) -> Result<&[u8], RoomError> {
    credential.strip_prefix(X_PREFIX).ok_or(RoomError::Malformed("x-test prefix"))
}

impl RoomScheme for XTestScheme {
    fn id(&self) -> &'static str {
        "x-test"
    }
    fn claim(&self, credential: &[u8]) -> Result<RoomAuth, RoomError> {
        PkScheme.claim(x_inner(credential)?)
    }
    fn verify_credential(&self, claim: &RoomAuth, credential: &[u8]) -> Result<(), RoomError> {
        PkScheme.verify_credential(claim, x_inner(credential)?)
    }
    fn verify_proof(&self, claim: &RoomAuth, credential: &[u8], proof: &[u8], request_proof: &[u8]) -> Result<(), RoomError> {
        PkScheme.verify_proof(claim, x_inner(credential)?, proof, request_proof)
    }
}

pub struct XPeer {
    pub key: SigningKey,
    pub credential: Vec<u8>,
    pub role: Role,
    pub room_pk: [u8; 32],
}

impl Peer for XPeer {
    fn scheme(&self) -> &'static str {
        "x-test"
    }
    fn credential(&self) -> &[u8] {
        &self.credential
    }
    fn prove(&self, request_proof: &[u8]) -> Vec<u8> {
        self.key.sign(request_proof).to_bytes().to_vec()
    }
    fn role(&self) -> Role {
        self.role
    }
    fn room(&self) -> RoomRef {
        RoomRef::new("x-test", self.room_pk.to_vec())
    }
}

/// Initiator and responder of `x-test` room `room` (a label), with
/// `permissions` until `expiry`.
pub fn x_pair(room: &str, permissions: Permissions, expiry: UnixTime) -> (XPeer, XPeer) {
    let x = |role: Role, name: &str| {
        let p = pk_peer(room, &std::format!("{room}/{name}"), role, permissions, expiry);
        XPeer { key: p.key, credential: [X_PREFIX, &p.credential].concat(), role, room_pk: p.room_pk }
    };
    (x(Role::Initiator, "initiator"), x(Role::Responder, "responder"))
}

// ---------------------------------------------------------------------------
// Requests and envelopes.

static NONCE: AtomicU64 = AtomicU64::new(1);

pub fn fresh_nonce() -> [u8; 16] {
    let mut n = [0u8; 16];
    n[8..].copy_from_slice(&NONCE.fetch_add(1, Ordering::Relaxed).to_be_bytes());
    n
}

/// A signed request at `NOW` without admission.
pub fn req(peer: &dyn Peer, op: Op, body: &[u8]) -> LogicalRequest {
    req_at(peer, op, body, NOW, None)
}

/// A signed request at `timestamp`.
pub fn req_at(peer: &dyn Peer, op: Op, body: &[u8], timestamp: UnixTime, admission: Option<Admission>) -> LogicalRequest {
    let mut r = LogicalRequest {
        op,
        scheme: peer.scheme().into(),
        auth: RequestAuth { credential: peer.credential().to_vec(), timestamp, request_nonce: fresh_nonce(), proof: Vec::new(), admission },
        body: body.to_vec(),
    };
    resign(peer, &mut r);
    r
}

/// Re-signs `r` after its fields were changed.
pub fn resign(peer: &dyn Peer, r: &mut LogicalRequest) {
    r.auth.proof = peer.prove(&r.proof().encode());
}

/// Attaches a `pow` solution for `r`'s own request proof.
pub fn with_pow(mut r: LogicalRequest, bits: u8) -> LogicalRequest {
    let credential = siggy_admission_pow::solve(&r.proof().encode(), bits);
    r.auth.admission = Some(Admission { scheme: "pow".into(), credential: credential.to_vec() });
    r
}

pub fn envelope_with(role: Role, ciphertext: Vec<u8>) -> Vec<u8> {
    Envelope { sender_role: role, sender_ephemeral: [9; 32], receiver_ephemeral: Some([8; 32]), sequence: 7, ciphertext }.encode()
}

/// An envelope with `n` bytes of random-looking ciphertext.
pub fn envelope(role: Role, n: usize) -> Vec<u8> {
    envelope_with(role, random_bytes(&std::format!("ct{n}"), n))
}

// ---------------------------------------------------------------------------
// Host ports.

#[derive(Clone)]
pub struct TestClock(pub Arc<AtomicU64>);

impl TestClock {
    pub fn set(&self, t: UnixTime) {
        self.0.store(t, Ordering::SeqCst);
    }
}

impl Clock for TestClock {
    fn now(&self) -> UnixTime {
        self.0.load(Ordering::SeqCst)
    }
}

#[derive(Clone, Debug)]
pub struct Published {
    pub channel: ChannelId,
    pub message_id: String,
    pub envelope: Vec<u8>,
}

#[derive(Clone, Default)]
pub struct RecPublisher {
    pub log: Arc<Mutex<Vec<Published>>>,
    pub fail: Arc<AtomicBool>,
}

impl Publisher for RecPublisher {
    type Error = &'static str;
    fn publish(&self, p: &Publication<'_>) -> Result<(), Self::Error> {
        if self.fail.load(Ordering::SeqCst) {
            return Err("broker down");
        }
        self.log.lock().unwrap().push(Published {
            channel: p.channel.clone(),
            message_id: p.message_id.into(),
            envelope: p.envelope.to_vec(),
        });
        Ok(())
    }
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum GateKind {
    SourceConnect,
    SourcePublish,
    RoomConnect,
    RoomPublish,
}

pub const ALL_GATES: [GateKind; 4] = [GateKind::SourceConnect, GateKind::SourcePublish, GateKind::RoomConnect, GateKind::RoomPublish];

/// One limiter call: the gate, its source, its room for room gates, the byte
/// count of a publish, and the role of a room connect.
pub type GateRecord = (GateKind, Source, Option<RoomRef>, usize, Option<Role>);

/// Records every gate, refuses the configured kinds, and counts live permits.
#[derive(Clone, Default)]
pub struct RecLimiter {
    pub log: Arc<Mutex<Vec<GateRecord>>>,
    pub refuse: Arc<Mutex<Vec<GateKind>>>,
    pub live: Arc<AtomicUsize>,
}

#[derive(Debug)]
pub struct LivePermit(Arc<AtomicUsize>);

impl Drop for LivePermit {
    fn drop(&mut self) {
        self.0.fetch_sub(1, Ordering::SeqCst);
    }
}

impl Limiter for RecLimiter {
    type Permit = LivePermit;
    fn admit(&self, gate: Gate<'_>, _now: UnixTime) -> Result<LivePermit, Limited> {
        let (kind, src, room, bytes, role) = match gate {
            Gate::SourceConnect(s) => (GateKind::SourceConnect, s, None, 0, None),
            Gate::SourcePublish(s) => (GateKind::SourcePublish, s, None, 0, None),
            Gate::RoomConnect(s, r, role) => (GateKind::RoomConnect, s, Some(r.clone()), 0, Some(role)),
            Gate::RoomPublish(s, r, n) => (GateKind::RoomPublish, s, Some(r.clone()), n, None),
        };
        self.log.lock().unwrap().push((kind, src.clone(), room, bytes, role));
        if self.refuse.lock().unwrap().contains(&kind) {
            return Err(Limited);
        }
        self.live.fetch_add(1, Ordering::SeqCst);
        Ok(LivePermit(self.live.clone()))
    }
}

/// How often a wrapped room scheme was asked to claim and verify.
#[derive(Debug, Default)]
pub struct Counters {
    pub claims: AtomicUsize,
    /// Full verifications (`verify`: credential and proof).
    pub verifies: AtomicUsize,
    /// Credential checks, as part of `verify` or alone.
    pub credentials: AtomicUsize,
    /// Proof checks, as part of `verify` or alone.
    pub proofs: AtomicUsize,
}

impl Counters {
    pub fn claims(&self) -> usize {
        self.claims.load(Ordering::SeqCst)
    }
    pub fn verifies(&self) -> usize {
        self.verifies.load(Ordering::SeqCst)
    }
    pub fn credentials(&self) -> usize {
        self.credentials.load(Ordering::SeqCst)
    }
    pub fn proofs(&self) -> usize {
        self.proofs.load(Ordering::SeqCst)
    }
}

/// Wraps a room scheme, optionally under another identifier, and counts calls.
#[derive(Debug)]
pub struct Counting {
    pub id: &'static str,
    pub inner: Box<dyn RoomScheme>,
    pub counts: Arc<Counters>,
}

impl RoomScheme for Counting {
    fn id(&self) -> &'static str {
        self.id
    }
    fn claim(&self, credential: &[u8]) -> Result<RoomAuth, RoomError> {
        self.counts.claims.fetch_add(1, Ordering::SeqCst);
        self.inner.claim(credential)
    }
    fn verify_credential(&self, claim: &RoomAuth, credential: &[u8]) -> Result<(), RoomError> {
        self.counts.credentials.fetch_add(1, Ordering::SeqCst);
        self.inner.verify_credential(claim, credential)
    }
    fn verify_proof(&self, claim: &RoomAuth, credential: &[u8], proof: &[u8], request_proof: &[u8]) -> Result<(), RoomError> {
        self.counts.proofs.fetch_add(1, Ordering::SeqCst);
        self.inner.verify_proof(claim, credential, proof, request_proof)
    }
    fn verify(&self, claim: &RoomAuth, credential: &[u8], proof: &[u8], request_proof: &[u8]) -> Result<(), RoomError> {
        self.counts.verifies.fetch_add(1, Ordering::SeqCst);
        self.verify_credential(claim, credential)?;
        self.verify_proof(claim, credential, proof, request_proof)
    }
}

/// One call to the replay cache.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum ReplayCall {
    /// `insert(key, until, now)` and its outcome.
    Insert { until: UnixTime, now: UnixTime, ok: bool },
    /// `remove(key)`.
    Remove,
}

/// An in-memory [`ReplayCache`]: one mutex makes insert-if-absent atomic.
/// Logs every call; `full` makes it refuse new keys.
#[derive(Clone, Default)]
pub struct MemReplay {
    pub seen: Arc<Mutex<HashMap<ReplayKey, UnixTime>>>,
    pub calls: Arc<Mutex<Vec<(ReplayKey, ReplayCall)>>>,
    pub full: Arc<AtomicBool>,
}

impl MemReplay {
    pub fn len(&self) -> usize {
        self.seen.lock().unwrap().len()
    }

    pub fn contains(&self, r: &LogicalRequest) -> bool {
        self.seen.lock().unwrap().contains_key(&replay_key(r))
    }

    pub fn calls(&self) -> Vec<ReplayCall> {
        self.calls.lock().unwrap().iter().map(|(_, c)| *c).collect()
    }
}

impl ReplayCache for MemReplay {
    fn insert(&self, key: &ReplayKey, until: UnixTime, now: UnixTime) -> Result<(), ReplayRefused> {
        let mut seen = self.seen.lock().unwrap();
        seen.retain(|_, u| *u >= now);
        let result = if seen.contains_key(key) {
            Err(ReplayRefused::Repeated)
        } else if self.full.load(Ordering::SeqCst) {
            Err(ReplayRefused::Full)
        } else {
            seen.insert(*key, until);
            Ok(())
        };
        self.calls.lock().unwrap().push((*key, ReplayCall::Insert { until, now, ok: result.is_ok() }));
        result
    }

    fn remove(&self, key: &ReplayKey) {
        self.seen.lock().unwrap().remove(key);
        self.calls.lock().unwrap().push((*key, ReplayCall::Remove));
    }
}

/// The replay key of `r`: `(SHA-256(credential), request_nonce)`.
pub fn replay_key(r: &LogicalRequest) -> ReplayKey {
    ReplayKey::new(sha256(&r.auth.credential), r.auth.request_nonce)
}

pub type TestRelay = Relay<StaticChannelKey, TestClock, RecPublisher, RecLimiter, MemReplay>;

pub struct Harness {
    pub relay: TestRelay,
    pub clock: TestClock,
    pub publisher: RecPublisher,
    pub limiter: RecLimiter,
    pub replay: MemReplay,
    pub pk: Arc<Counters>,
    pub xtest: Arc<Counters>,
}

pub fn harness() -> Harness {
    harness_with(Config::default(), Policy::default(), KEY)
}

pub fn harness_with(config: Config, policy: Policy, key: [u8; 32]) -> Harness {
    let pk = Arc::new(Counters::default());
    let xtest = Arc::new(Counters::default());
    let rooms: Vec<Box<dyn RoomScheme>> = vec![
        Box::new(Counting { id: "pk", inner: Box::new(PkScheme), counts: pk.clone() }),
        Box::new(Counting { id: "x-test", inner: Box::new(XTestScheme), counts: xtest.clone() }),
    ];
    let clock = TestClock(Arc::new(AtomicU64::new(NOW)));
    let publisher = RecPublisher::default();
    let limiter = RecLimiter::default();
    let replay = MemReplay::default();
    let relay = Relay::try_new(config, rooms, policy, StaticChannelKey::new(key), clock.clone(), publisher.clone(), limiter.clone())
        .unwrap()
        .with_replay_cache(replay.clone());
    Harness { relay, clock, publisher, limiter, replay, pk, xtest }
}

pub fn src() -> Source {
    Source(b"192.0.2.1".to_vec())
}

impl Harness {
    pub fn published(&self) -> Vec<Published> {
        self.publisher.log.lock().unwrap().clone()
    }

    pub fn gates(&self) -> Vec<GateKind> {
        self.limiter.log.lock().unwrap().iter().map(|(k, ..)| *k).collect()
    }

    pub fn refuse(&self, kind: GateKind) {
        self.limiter.refuse.lock().unwrap().push(kind);
    }

    pub fn live_permits(&self) -> usize {
        self.limiter.live.load(Ordering::SeqCst)
    }

    pub fn connect(&self, r: &LogicalRequest) -> Result<crate::Subscription<LivePermit>, siggy_proto::ErrorCode> {
        self.relay.connect(r, &src())
    }

    pub fn send(&self, r: &LogicalRequest) -> Result<crate::Receipt, siggy_proto::ErrorCode> {
        self.relay.send(r, &src())
    }
}

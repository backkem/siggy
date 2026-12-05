//! Test fixtures: room credentials, and `Net`, a deterministic in-memory
//! network of two sessions, a real relay-core relay and a fake peer pair.

use std::cmp::Reverse;
use std::collections::BinaryHeap;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};

use siggy_admission::Policy;
use siggy_e2e::{SignalMessage, SignalingSecret};
use siggy_proto::{Role, RoomRef, UnixTime};
use siggy_relay_core::{ChannelId, Clock as RelayClock, Config, NoLimits, Publication, Publisher, Relay, Source, StaticChannelKey};
use siggy_room_client::Ed25519Client;
use siggy_room_pk::PkScheme;

use crate::admission::{AdmissionProvider, NoAdmission};
use crate::clock::{Millis, to_secs};
use crate::peer::{FakePeer, FakePeerPair, PeerEvent};
use crate::session::{FailReason, Input, Output, Session, SessionConfig};

/// Authorization expiry used by every fixture.
pub const EXPIRY: UnixTime = 2_000_000_000;
/// A start time: a round number of seconds, as milliseconds.
pub const T0: Millis = 1_800_000_000_000;

/// Both peers of a fresh `pk` room, with the room and its secret.
pub struct TestRoom {
    pub initiator: Ed25519Client,
    pub responder: Ed25519Client,
    pub room: RoomRef,
    pub secret: [u8; 32],
}

impl TestRoom {
    pub fn secret(&self) -> SignalingSecret {
        SignalingSecret::from_bytes(self.secret)
    }
}

pub fn pk_room() -> TestRoom {
    let (ib, rb) = siggy_room_client::pk::create_room(EXPIRY, vec![]);
    let initiator = Ed25519Client::from_bundle(&ib).unwrap();
    let responder = Ed25519Client::from_bundle(&rb).unwrap();
    use siggy_room::ClientRoomScheme;
    let room = initiator.room();
    TestRoom { initiator, responder, room, secret: *ib.signaling_secret.as_bytes() }
}

pub fn pk_pair() -> (Ed25519Client, Ed25519Client) {
    let r = pk_room();
    (r.initiator, r.responder)
}

// ---------------------------------------------------------------------------
// Relay-core host ports

#[derive(Clone, Debug, Default)]
pub struct NetClock(pub Arc<AtomicU64>);

impl RelayClock for NetClock {
    fn now(&self) -> UnixTime {
        self.0.load(Ordering::SeqCst)
    }
}

#[derive(Clone, Debug, Default)]
pub struct NetPublisher(pub Arc<Mutex<Vec<(ChannelId, Vec<u8>)>>>);

impl Publisher for NetPublisher {
    type Error = ();
    fn publish(&self, p: &Publication<'_>) -> Result<(), ()> {
        self.0.lock().unwrap().push((p.channel.clone(), p.envelope.to_vec()));
        Ok(())
    }
}

pub type TestRelay = Relay<StaticChannelKey, NetClock, NetPublisher, NoLimits>;

pub fn test_relay(clock: NetClock, publisher: NetPublisher, config: Config, policy: Policy) -> TestRelay {
    Relay::new(config, vec![Box::new(PkScheme)], policy, StaticChannelKey::new([7; 32]), clock, publisher, NoLimits)
}

// ---------------------------------------------------------------------------
// The network

/// The message type inside an envelope the sending session just sealed
/// (decrypted with the sender's own keys; the relay never can).
pub fn classify(sender: &Session, env: &[u8]) -> Option<SignalMessage> {
    sender.endpoint().inspect_sealed(env)
}

/// A short name for a message type.
pub fn kind(msg: &SignalMessage) -> &'static str {
    match msg {
        SignalMessage::Hello { .. } => "hello",
        SignalMessage::Offer(_) => "offer",
        SignalMessage::Answer(_) => "answer",
        SignalMessage::Candidates(_) => "candidates",
        SignalMessage::Application(_) => "application",
        SignalMessage::Handover => "handover",
        SignalMessage::Close { .. } => "close",
        SignalMessage::Fragment { .. } => "fragment",
        SignalMessage::Sas { .. } => "sas",
    }
}

/// One relay publication on its way to a peer.
#[derive(Clone, Debug)]
pub struct Delivery {
    pub from: Role,
    pub kind: &'static str,
    /// How many envelopes of this kind this sender published before this one.
    pub nth: usize,
}

#[derive(Debug)]
struct Sub {
    id: u64,
    channel: ChannelId,
    expires_at: UnixTime,
}

#[derive(Clone, Debug)]
enum Ev {
    Input(Input),
    /// A connection's `Subscribed`, dropped if the connection is gone.
    Subscribed {
        sub: u64,
        expires_at: UnixTime,
        rollover: bool,
    },
    Arrive,
    Leave,
}

pub struct NetPeer {
    pub role: Role,
    pub session: Option<Session>,
    pub config: SessionConfig,
    pub pc: FakePeer,
    subs: Vec<Sub>,
    /// Every output with its time.
    pub outputs: Vec<(Millis, Output)>,
    /// Relay sends with time and message type.
    pub relay_sends: Vec<(Millis, &'static str)>,
    pub app: Vec<Vec<u8>>,
    pub done_at: Option<Millis>,
    pub failed: Option<FailReason>,
    pub handover_at: Option<Millis>,
    pub connects: usize,
    pub rollovers: usize,
    pub envelopes_received: usize,
    /// The short authentication string the session reported (spec §10.6).
    pub sas: Option<siggy_e2e::SasCode>,
    /// A failure of the short authentication string.
    pub sas_failed: Option<siggy_e2e::SasFailure>,
    /// Role-contention reports (spec §13.2).
    pub contentions: usize,
    /// Every envelope this peer published via the relay, in order.
    pub published: Vec<Vec<u8>>,
    next_candidate_at: Millis,
    pub admission: Box<dyn AdmissionProvider>,
}

impl NetPeer {
    pub fn session(&self) -> &Session {
        self.session.as_ref().unwrap()
    }

    pub fn count(&self, pred: impl Fn(&Output) -> bool) -> usize {
        self.outputs.iter().filter(|(_, o)| pred(o)).count()
    }

    pub fn sends_of(&self, kind: &str) -> Vec<Millis> {
        self.relay_sends.iter().filter(|(_, k)| *k == kind).map(|(t, _)| *t).collect()
    }

    pub fn subscribed(&self) -> bool {
        !self.subs.is_empty()
    }
}

pub struct Net {
    pub now: Millis,
    pub relay: TestRelay,
    clock: NetClock,
    published: NetPublisher,
    pub peers: [NetPeer; 2],
    queue: BinaryHeap<Reverse<(Millis, u64, usize)>>,
    events: Vec<Option<Ev>>,
    seq: u64,
    next_sub: u64,
    pub room: RoomRef,
    pub secret: [u8; 32],
    clients: [Ed25519Client; 2],
    /// Relay delivery latency.
    pub latency: Millis,
    /// Extra per-delivery jitter (deterministic), for reordering.
    pub jitter: Millis,
    /// Deliver every relay envelope twice.
    pub duplicate: bool,
    /// Drops a relay delivery when it returns true.
    pub drop: Box<dyn FnMut(&Delivery) -> bool>,
    pub dropped: Vec<Delivery>,
    published_counts: Vec<(Role, &'static str, usize)>,
    /// Envelopes each sender published, with their type.
    pub log: Vec<(Millis, Role, &'static str)>,
    iterations: u64,
}

impl Net {
    /// Two peers with the given session configurations; neither has arrived.
    pub fn new(ci: SessionConfig, cr: SessionConfig) -> Net {
        Self::with_relay(ci, cr, Config::default(), Policy::default())
    }

    pub fn with_relay(ci: SessionConfig, cr: SessionConfig, config: Config, policy: Policy) -> Net {
        let room = pk_room();
        let clock = NetClock::default();
        clock.0.store(to_secs(T0), Ordering::SeqCst);
        let published = NetPublisher::default();
        let relay = test_relay(clock.clone(), published.clone(), config, policy);
        let (pa, pb) = FakePeerPair::new();
        let peer = |role, config, pc| NetPeer {
            role,
            session: None,
            config,
            pc,
            subs: Vec::new(),
            outputs: Vec::new(),
            relay_sends: Vec::new(),
            app: Vec::new(),
            done_at: None,
            failed: None,
            handover_at: None,
            connects: 0,
            rollovers: 0,
            envelopes_received: 0,
            sas: None,
            sas_failed: None,
            contentions: 0,
            published: Vec::new(),
            next_candidate_at: 0,
            admission: Box::new(NoAdmission),
        };
        let secret = room.secret;
        Net {
            now: T0,
            relay,
            clock,
            published,
            peers: [peer(Role::Initiator, ci, pa), peer(Role::Responder, cr, pb)],
            queue: BinaryHeap::new(),
            events: Vec::new(),
            seq: 0,
            next_sub: 1,
            room: room.room.clone(),
            secret,
            clients: [room.initiator, room.responder],
            latency: 20,
            jitter: 0,
            duplicate: false,
            drop: Box::new(|_| false),
            dropped: Vec::new(),
            published_counts: Vec::new(),
            log: Vec::new(),
            iterations: 0,
        }
    }

    pub fn idx(role: Role) -> usize {
        match role {
            Role::Initiator => 0,
            Role::Responder => 1,
        }
    }

    pub fn peer(&self, role: Role) -> &NetPeer {
        &self.peers[Self::idx(role)]
    }

    fn schedule(&mut self, at: Millis, peer: usize, ev: Ev) {
        self.seq += 1;
        self.events.push(Some(ev));
        self.queue.push(Reverse((at, self.events.len() as u64 - 1, peer)));
    }

    /// The peer arrives (creates its session) at `at`.
    pub fn arrive(&mut self, role: Role, at: Millis) {
        self.schedule(at, Self::idx(role), Ev::Arrive);
    }

    /// The peer's process ends at `at`: its session and connections vanish.
    pub fn leave(&mut self, role: Role, at: Millis) {
        self.schedule(at, Self::idx(role), Ev::Leave);
    }

    /// Feeds an input to a peer at `at`.
    /// Delivers `envelope` to the peer at `at`, as a relay replaying or
    /// injecting it would.
    pub fn inject(&mut self, role: Role, at: Millis, envelope: Vec<u8>) {
        self.input(role, at, Input::RelayEnvelope(envelope));
    }

    pub fn input(&mut self, role: Role, at: Millis, input: Input) {
        self.schedule(at, Self::idx(role), Ev::Input(input));
    }

    fn next_time(&self) -> Option<Millis> {
        let mut t = self.queue.peek().map(|Reverse((at, _, _))| *at);
        let mut consider = |x: Millis| t = Some(t.map_or(x, |t| t.min(x)));
        for p in &self.peers {
            if let Some(x) = p.session.as_ref().and_then(Session::poll_timeout) {
                consider(x.max(self.now));
            }
            for sub in &p.subs {
                consider((sub.expires_at * 1000).max(self.now));
            }
        }
        t
    }

    /// Runs until `until` or until `stop` holds.
    pub fn run_until(&mut self, until: Millis, mut stop: impl FnMut(&Net) -> bool) {
        loop {
            if stop(self) {
                return;
            }
            // Peer-connection events caused from outside (tests poking the fakes).
            self.drain_pc();
            let Some(next) = self.next_time() else {
                self.now = self.now.max(until);
                return;
            };
            if next > until {
                self.now = until;
                return;
            }
            self.now = self.now.max(next);
            self.iterations += 1;
            assert!(self.iterations < 2_000_000, "simulation does not progress at {}", self.now);
            self.clock.0.store(to_secs(self.now), Ordering::SeqCst);
            self.expire();
            while let Some(Reverse((at, _, _))) = self.queue.peek() {
                if *at > self.now {
                    break;
                }
                let Some(Reverse((_, idx, peer))) = self.queue.pop() else {
                    break;
                };
                if let Some(ev) = self.events[idx as usize].take() {
                    self.process(peer, ev);
                }
            }
            for p in 0..2 {
                let due = self.peers[p].session.as_ref().and_then(|s| s.poll_timeout()).is_some_and(|t| t <= self.now);
                if due {
                    self.feed(p, Input::Tick);
                }
            }
        }
    }

    /// Runs until both peers are done (or `until`).
    pub fn run_until_done(&mut self, until: Millis) {
        self.run_until(until, |n| n.peers.iter().all(|p| p.done_at.is_some()));
    }

    fn expire(&mut self) {
        let now_s = to_secs(self.now);
        for p in 0..2 {
            let before = self.peers[p].subs.len();
            self.peers[p].subs.retain(|s| s.expires_at > now_s);
            if before > 0 && self.peers[p].subs.is_empty() {
                self.feed(p, Input::RelayClosed(Some(siggy_proto::ErrorCode::SessionExpired)));
            }
        }
    }

    fn process(&mut self, p: usize, ev: Ev) {
        match ev {
            Ev::Arrive => {
                let role = self.peers[p].role;
                let s = Session::new(self.room.clone(), role, &SignalingSecret::from_bytes(self.secret), self.peers[p].config, self.now)
                    .unwrap();
                self.peers[p].session = Some(s);
                self.peers[p].pc.reset_now();
                while self.peers[p].pc.try_event().is_some() {}
                self.feed(p, Input::Tick);
            }
            Ev::Leave => {
                self.peers[p].session = None;
                self.peers[p].subs.clear();
                self.peers[p].pc.reset_now();
            }
            Ev::Input(input) => self.feed(p, input),
            Ev::Subscribed { sub, expires_at, rollover } => {
                if !self.peers[p].subs.iter().any(|s| s.id == sub) {
                    return;
                }
                if rollover {
                    // The driver closes the old connection once the new one is subscribed.
                    self.peers[p].subs.retain(|s| s.id == sub);
                }
                self.feed(p, Input::Subscribed { expires_at });
            }
        }
    }

    /// Feeds an input and executes the outputs.
    pub fn feed(&mut self, p: usize, input: Input) {
        let now = self.now;
        let Some(s) = self.peers[p].session.as_mut() else {
            return;
        };
        if matches!(input, Input::RelayEnvelope(_)) {
            self.peers[p].envelopes_received += 1;
        }
        let outputs = s.handle(now, input);
        for o in outputs {
            self.peers[p].outputs.push((now, o.clone()));
            self.execute(p, o);
        }
        self.drain_pc();
    }

    fn connect(&mut self, p: usize, rollover: bool) {
        let now_s = to_secs(self.now);
        let req = crate::request::connect(&self.clients[p], self.peers[p].admission.as_ref(), None, now_s).unwrap();
        match self.relay.connect(&req, &Source(vec![p as u8])) {
            Ok(sub) => {
                let id = self.next_sub;
                self.next_sub += 1;
                self.peers[p].subs.push(Sub { id, channel: sub.channel, expires_at: sub.expires_at });
                let at = self.now + self.latency;
                self.schedule(at, p, Ev::Subscribed { sub: id, expires_at: sub.expires_at, rollover });
            }
            Err(code) => {
                if !rollover {
                    let at = self.now + self.latency;
                    self.schedule(at, p, Ev::Input(Input::RelayClosed(Some(code))));
                }
            }
        }
    }

    fn execute(&mut self, p: usize, o: Output) {
        let role = self.peers[p].role;
        let pc = self.peers[p].pc.clone();
        match o {
            Output::Connect => {
                self.peers[p].connects += 1;
                self.connect(p, false);
            }
            Output::Rollover => {
                self.peers[p].rollovers += 1;
                self.connect(p, true);
            }
            Output::CloseRelay => self.peers[p].subs.clear(),
            Output::RelaySend(env) => {
                let kind = self.peers[p].session.as_ref().and_then(|s| classify(s, &env)).map_or("?", |m| kind(&m));
                assert!(self.peers[p].subscribed(), "{role:?} sent {kind} before Subscribed");
                assert!(self.peers[p].handover_at.is_none(), "{role:?} sent {kind} via the relay after handover");
                self.peers[p].relay_sends.push((self.now, kind));
                self.peers[p].published.push(env.clone());
                let now_s = to_secs(self.now);
                let req = crate::request::send(&self.clients[p], self.peers[p].admission.as_ref(), None, env, now_s).unwrap();
                self.relay.send(&req, &Source(vec![p as u8])).unwrap();
                let pubs: Vec<(ChannelId, Vec<u8>)> = std::mem::take(&mut *self.published.0.lock().unwrap());
                for (channel, env) in pubs {
                    self.log.push((self.now, role, kind));
                    let nth = self.bump(role, kind);
                    let d = Delivery { from: role, kind, nth };
                    if (self.drop)(&d) {
                        self.dropped.push(d);
                        continue;
                    }
                    let q = 1 - p;
                    let copies = self.peers[q].subs.iter().filter(|s| s.channel == channel).count();
                    let jitter = if self.jitter > 0 { (self.seq * 7919) % self.jitter } else { 0 };
                    for _ in 0..copies {
                        let at = self.now + self.latency + jitter;
                        self.schedule(at, q, Ev::Input(Input::RelayEnvelope(env.clone())));
                        if self.duplicate {
                            let at2 = at + self.latency;
                            self.schedule(at2, q, Ev::Input(Input::RelayEnvelope(env.clone())));
                        }
                    }
                }
            }
            Output::ResetPeer => pc.reset_now(),
            Output::CreateOffer => {
                let sdp = pc.create_offer_now().unwrap();
                self.peers[p].next_candidate_at = self.now + 2;
                let at = self.now + 1;
                self.schedule(at, p, Ev::Input(Input::LocalOffer(sdp)));
            }
            Output::CreateAnswer => {
                let at = self.now + 1;
                self.peers[p].next_candidate_at = self.now + 2;
                match pc.create_answer_now() {
                    Ok(sdp) => self.schedule(at, p, Ev::Input(Input::LocalAnswer(sdp))),
                    Err(_) => self.schedule(at, p, Ev::Input(Input::PeerFailed)),
                }
            }
            Output::SetRemote { sdp, is_offer } => {
                let _ = pc.set_remote_now(sdp, is_offer);
            }
            Output::AddCandidates(c) => {
                let _ = pc.add_candidates_now(c);
            }
            Output::SignalingSend(env) => {
                let msg = self.peers[p].session.as_ref().and_then(|s| classify(s, &env));
                if msg == Some(SignalMessage::Handover) {
                    self.peers[p].handover_at.get_or_insert(self.now);
                }
                let _ = pc.send_signaling_now(env);
            }
            Output::App(data) => self.peers[p].app.push(data),
            Output::PeerClosed { .. } => {}
            Output::Done => {
                self.peers[p].done_at.get_or_insert(self.now);
            }
            Output::Failed(r) => self.peers[p].failed = Some(r),
            Output::SasCode(c) => self.peers[p].sas = Some(c),
            Output::SasFailed(f) => self.peers[p].sas_failed = Some(f),
            Output::RoleContention => self.peers[p].contentions += 1,
        }
    }

    fn bump(&mut self, role: Role, kind: &'static str) -> usize {
        if let Some(e) = self.published_counts.iter_mut().find(|(r, k, _)| *r == role && *k == kind) {
            e.2 += 1;
            e.2 - 1
        } else {
            self.published_counts.push((role, kind, 1));
            0
        }
    }

    /// Moves fake peer-connection events into the queue: candidates 10 ms
    /// apart, data-channel events after the latency.
    fn drain_pc(&mut self) {
        for p in 0..2 {
            while let Some(ev) = self.peers[p].pc.try_event() {
                if self.peers[p].session.is_none() {
                    continue;
                }
                match ev {
                    PeerEvent::LocalCandidate(c) => {
                        let at = self.peers[p].next_candidate_at.max(self.now);
                        self.peers[p].next_candidate_at = at + 10;
                        self.schedule(at, p, Ev::Input(Input::LocalCandidate(c)));
                    }
                    PeerEvent::SignalingOpen => {
                        let at = self.now + 5;
                        self.schedule(at, p, Ev::Input(Input::SignalingOpen));
                    }
                    PeerEvent::SignalingMessage(m) => {
                        let at = self.now + 5;
                        self.schedule(at, p, Ev::Input(Input::SignalingMessage(m)));
                    }
                    PeerEvent::NegotiationNeeded => {
                        let sdp = self.peers[p].pc.create_offer_now().unwrap();
                        let at = self.now + 1;
                        self.schedule(at, p, Ev::Input(Input::LocalOffer(sdp)));
                    }
                    PeerEvent::Failed => {
                        let at = self.now;
                        self.schedule(at, p, Ev::Input(Input::PeerFailed));
                    }
                }
            }
        }
    }
}

/// An in-memory doorbell transport (specs/doorbell.md, specs/transports.md):
/// one room's two doorbell channels. Each peer gets a [`MemDoorbell`] for its
/// role; a ring it publishes reaches the other role's listeners that are
/// subscribed at that moment, and nothing is kept.
pub mod doorbell {
    use std::fmt;
    use std::sync::atomic::{AtomicU64, Ordering};
    use std::sync::{Arc, Mutex};

    use futures::StreamExt;
    use futures::channel::mpsc;
    use futures::future::BoxFuture;
    use siggy_proto::Role;

    use crate::clock::Clock;
    use crate::transport::TransportError;
    use crate::transport::seam::{
        Capabilities, DoorbellRequest, Event, Hold, HoldRequest, Keepalive, Protocols, Receipt, Request, Subscription, Transport, WaitCost,
    };

    type Listeners = Vec<(u64, Role, mpsc::UnboundedSender<Event>)>;

    /// The room's doorbell channels, and what passed through them.
    pub struct DoorbellHub {
        listeners: Mutex<Listeners>,
        clock: Arc<dyn Clock>,
        next: AtomicU64,
        /// Rings published, per sender role (initiator, responder).
        pub rings: [AtomicU64; 2],
        /// Listen subscriptions made.
        pub listens: AtomicU64,
    }

    impl DoorbellHub {
        /// An empty hub on `clock`.
        pub fn new(clock: Arc<dyn Clock>) -> Arc<DoorbellHub> {
            Arc::new(DoorbellHub {
                listeners: Mutex::new(Vec::new()),
                clock,
                next: AtomicU64::new(0),
                rings: [AtomicU64::new(0), AtomicU64::new(0)],
                listens: AtomicU64::new(0),
            })
        }

        /// The transport for the peer of `role`.
        pub fn transport(self: &Arc<Self>, role: Role) -> Arc<dyn Transport> {
            Arc::new(MemDoorbell { hub: self.clone(), role })
        }

        fn remove(&self, id: u64) {
            if let Ok(mut l) = self.listeners.lock() {
                l.retain(|(i, _, _)| *i != id);
            }
        }
    }

    /// One peer's view of the hub.
    pub struct MemDoorbell {
        hub: Arc<DoorbellHub>,
        role: Role,
    }

    impl fmt::Debug for MemDoorbell {
        fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
            f.debug_struct("MemDoorbell").field("role", &self.role).finish()
        }
    }

    fn ring(hub: &DoorbellHub, from: Role, request: Request) -> Result<Receipt, TransportError> {
        let Request::Doorbell(DoorbellRequest::Ring(bytes)) = request else {
            return Err(TransportError::Protocol("not a ring".into()));
        };
        hub.rings[from.as_u8() as usize].fetch_add(1, Ordering::SeqCst);
        if let Ok(l) = hub.listeners.lock() {
            for (_, role, tx) in l.iter() {
                if *role == from.peer() {
                    let _ = tx.unbounded_send(Event::Delivered(bytes.clone()));
                }
            }
        }
        Ok(Receipt::default())
    }

    impl Transport for MemDoorbell {
        fn capabilities(&self) -> Capabilities {
            Capabilities {
                protocols: Protocols { signaller: false, doorbell: true },
                hold: Hold::Granted { min: 300 },
                confirms_subscription: true,
                publish_needs_subscription: false,
                max_payload: siggy_proto::ring::MAX_RING_BODY as u32,
                keepalive: Keepalive::AnsweredMessage { min_interval: 15 },
                wait_cost: WaitCost { per_subscription: true, per_hour_held: false, per_keepalive: false },
            }
        }

        fn subscribe(&self, request: Request, _hold: HoldRequest) -> BoxFuture<'_, Result<Box<dyn Subscription>, TransportError>> {
            Box::pin(async move {
                if request != Request::Doorbell(DoorbellRequest::Listen) {
                    return Err(TransportError::Protocol("not a listen".into()));
                }
                let id = self.hub.next.fetch_add(1, Ordering::SeqCst);
                self.hub.listens.fetch_add(1, Ordering::SeqCst);
                let (tx, rx) = mpsc::unbounded();
                // A four-hour hold (doorbell-relay.md §5.2).
                let _ = tx.unbounded_send(Event::Subscribed { expires_at: self.hub.clock.now_ms() / 1000 + 4 * 3600 });
                if let Ok(mut l) = self.hub.listeners.lock() {
                    l.push((id, self.role, tx.clone()));
                }
                Ok(Box::new(MemListen { hub: self.hub.clone(), id, role: self.role, tx, rx }) as Box<dyn Subscription>)
            })
        }

        fn publish(&self, request: Request) -> BoxFuture<'static, Result<Receipt, TransportError>> {
            let r = ring(&self.hub, self.role, request);
            Box::pin(async move { r })
        }
    }

    struct MemListen {
        hub: Arc<DoorbellHub>,
        id: u64,
        role: Role,
        tx: mpsc::UnboundedSender<Event>,
        rx: mpsc::UnboundedReceiver<Event>,
    }

    impl fmt::Debug for MemListen {
        fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
            f.debug_struct("MemListen").field("id", &self.id).finish()
        }
    }

    impl Subscription for MemListen {
        fn next_event(&mut self) -> BoxFuture<'_, Option<Event>> {
            Box::pin(self.rx.next())
        }

        fn publish(&self, request: Request) -> BoxFuture<'static, Result<Receipt, TransportError>> {
            let r = ring(&self.hub, self.role, request);
            Box::pin(async move { r })
        }

        fn keepalive(&mut self) -> BoxFuture<'_, Result<(), TransportError>> {
            let _ = self.tx.unbounded_send(Event::KeepaliveAnswered);
            Box::pin(async { Ok(()) })
        }

        fn close(&mut self) -> BoxFuture<'_, ()> {
            self.hub.remove(self.id);
            self.rx.close();
            Box::pin(async {})
        }
    }
}

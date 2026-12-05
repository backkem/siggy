//! The async runner: [`Driver`] ties a [`Session`] to the relay transports of
//! one deployment, a [`PeerConnection`] and a [`Clock`] (docs/implementation.md §10
//! `driver::run`), and [`Client`] builds one from a credential bundle
//! (spec §4.1).
//!
//! The driver executes the session's outputs:
//!
//! - `Connect`: reads `Info` for fresh offers when the admission provider
//!   wants them (spec §7.2, §12.3), builds a Connect request (spec §6) with
//!   admission (spec §7.3) and connects. After the first successful Connect
//!   it reads `Info.max_ciphertext` once, where the relay offers `Info`, and
//!   lowers the session's ciphertext limit to it (spec §11.5). After a connection failure, without
//!   an error code, it tries the next hint of the same deployment
//!   (spec §13 "Hint fallback"), and keeps using the hint that worked.
//! - `Rollover`: opens a second connection and closes the first once the new
//!   one is subscribed (spec §13.4).
//! - `RelaySend`: a Send request with fresh authentication on the newest
//!   connection (spec §12.1). Sends go one after the other, in order, so the
//!   relay delivers envelopes in the order they were sealed (spec §13.3).
//! - Peer-connection outputs: calls into the [`PeerConnection`].
//! - The short authentication string, role contention and the clock
//!   diagnostic become [`Event`]s.
//!
//! Relay events and peer events go back into the session; its timers run on
//! tokio. Proof-of-work runs on tokio's blocking pool.
//!
//! Both protocols run through one seam (specs/transports.md §6,
//! [`crate::transport::seam`]): the signaller's Connect is a subscription on a
//! [`SignallerTransport`] with an attempt's hold, and, when the client has a
//! doorbell ([`ClientBuilder::doorbell`]), the doorbell machine's commands run
//! on its transports with a long hold. The driver ties the two machines
//! together: the doorbell's attempts and maximum level go to the session, and
//! the session's connection, contact, windows and handover go to the doorbell
//! (specs/doorbell.md §6, §8).

use std::collections::VecDeque;
use std::fmt;
use std::sync::Arc;
use std::time::Duration;

use futures::FutureExt;
use futures::future::BoxFuture;
use futures::stream::{FuturesUnordered, StreamExt};
use siggy_doorbell::{Command as Bell, Doorbell, Health, Input as BellInput, SubId, TransportConfig, TransportEvent as BellEvent};
use siggy_e2e::{CredentialBundle, RelayHint, SasCode, SasFailure, SignalingSecret};
use siggy_proto::{AdmissionPolicy, ErrorCode};
use siggy_room::ClientRoomScheme;
use siggy_room_client::{ClientCredentialError, Ed25519Client};

use crate::admission::{AdmissionProvider, NoAdmission};
use crate::clock::{Clock, SystemClock};
use crate::peer::{PeerConnection, PeerEvent};
use crate::request;
use crate::session::{FailReason, Input, Output, Presence, Session, SessionConfig, State};
use crate::transport::seam::{
    self, DoorbellRequest, Event as SeamEvent, HoldRequest, Request, SignallerTransport, Subscription, Transport,
};
use crate::transport::{RelayTransport, TransportError};
// The driver tests reach these through `use super::*`.
#[cfg(test)]
use crate::transport::RelayConnection;
#[cfg(test)]
use siggy_proto::RelayEvent;

/// How long a normal close may take before the connection is dropped.
const CLOSE_TIMEOUT: Duration = Duration::from_secs(2);
/// The longest the driver sleeps without a session timer.
const IDLE_WAKE: Duration = Duration::from_secs(3600);
/// How long reading the relay's clock may take (spec §9 diagnostic).
const CLOCK_TIMEOUT: Duration = Duration::from_secs(5);
/// How long reading `Info` for the ciphertext limit may take (spec §11.5,
/// §12.3). The first `Subscribed` waits for it, so the session seals nothing
/// before the limit is known; the TS SDK's `INFO_WAIT` is the same.
const INFO_TIMEOUT: Duration = Duration::from_secs(2);

/// Which binding to reach the relay with (spec §12.4).
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
#[non_exhaustive]
pub enum Binding {
    /// HTTPS + WebSocket (specs/binding-https-ws.md, binding id 0).
    Ws,
    /// WebTransport (specs/binding-webtransport.md, binding id 1).
    Wt,
}

impl Binding {
    /// The `RelayHint.binding` id (spec §4.1).
    pub fn id(self) -> u64 {
        match self {
            Binding::Ws => siggy_e2e::BINDING_WSPOST,
            Binding::Wt => siggy_e2e::BINDING_WEBTRANSPORT,
        }
    }

    /// The binding for a `RelayHint.binding` id.
    pub fn from_id(id: u64) -> Option<Binding> {
        match id {
            siggy_e2e::BINDING_WSPOST => Some(Binding::Ws),
            siggy_e2e::BINDING_WEBTRANSPORT => Some(Binding::Wt),
            _ => None,
        }
    }

    /// Whether this build includes the binding's transport.
    pub fn supported(self) -> bool {
        match self {
            Binding::Ws => cfg!(feature = "ws"),
            Binding::Wt => cfg!(feature = "webtransport"),
        }
    }
}

/// Something the application should know about, besides the rendezvous
/// itself (spec §9, §10.6, §13.2).
#[derive(Clone, PartialEq, Eq, Debug)]
#[non_exhaustive]
pub enum Event {
    /// The short authentication string of this session (spec §10.6). Show
    /// it, so users can compare it over another channel.
    Sas(SasCode),
    /// The short authentication string failed: show no code (spec §10.6).
    SasFailed(SasFailure),
    /// Another party holds the peer's role, for example through a forwarded
    /// invitation (spec §13.2). The session backs off and keeps trying.
    RoleContention,
    /// The relay refused a request with `clock_skew` (spec §9). `offset` is
    /// the device clock minus the relay's, in seconds, where the binding
    /// exposes the relay's `Date`: positive when the device is ahead. A
    /// diagnostic only: nothing adjusts timestamps from it.
    ClockSkew {
        /// Seconds the device clock is ahead of the relay's (negative: behind).
        offset: Option<i64>,
    },
}

/// Receives [`Event`]s as they happen.
pub type EventHandler = Arc<dyn Fn(&Event) + Send + Sync>;

/// Why a client stopped.
#[derive(Clone, PartialEq, Eq, Debug)]
#[non_exhaustive]
pub enum ClientError {
    /// The session failed (spec §12.2 codes, expiry, sealing).
    Failed(FailReason),
    /// The relay refused requests with `clock_skew`: the device clock is
    /// wrong (spec §9). Returned instead of
    /// `Failed(FailReason::Relay(ErrorCode::ClockSkew))`. `offset` is the
    /// device clock minus the relay's, in seconds, when the binding exposes
    /// the relay's `Date` (the HTTPS + WebSocket binding does): positive when
    /// the device is ahead.
    ClockSkew {
        /// Seconds the device clock is ahead of the relay's (negative: behind).
        offset: Option<i64>,
    },
    /// The peer closed the session (spec §11.3 `close`).
    PeerClosed {
        /// Close code; 0 = normal.
        code: u64,
        /// Reason text.
        reason: String,
    },
    /// The session was closed locally.
    Closed,
    /// The bundle's client credential is unusable (spec §4.1).
    Credential(ClientCredentialError),
    /// No relay: none configured, and no bundle hint with a binding this build
    /// supports and an acceptable `base_url` (spec §4.1, §13).
    NoRelay,
    /// The binding's transport is not compiled in (features `ws`,
    /// `webtransport`).
    Unsupported(Binding),
    /// The builder is missing a bundle.
    MissingBundle,
    /// The session configuration is invalid.
    Config(&'static str),
    /// Setting up the transport failed.
    Transport(TransportError),
}

impl fmt::Display for ClientError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            ClientError::Failed(r) => write!(f, "session failed: {r}"),
            ClientError::ClockSkew { offset: None } => f.write_str("the device clock is wrong (clock_skew)"),
            ClientError::ClockSkew { offset: Some(o) } if *o >= 0 => {
                write!(f, "the device clock is wrong (clock_skew): {o} s ahead of the relay's")
            }
            ClientError::ClockSkew { offset: Some(o) } => {
                write!(f, "the device clock is wrong (clock_skew): {} s behind the relay's", o.unsigned_abs())
            }
            ClientError::PeerClosed { code, reason } => {
                write!(f, "peer closed the session ({code}): {reason}")
            }
            ClientError::Closed => f.write_str("session closed"),
            ClientError::Credential(e) => write!(f, "credential: {e}"),
            ClientError::NoRelay => f.write_str("no relay with a supported binding"),
            ClientError::Unsupported(b) => write!(f, "binding {b:?} is not compiled in"),
            ClientError::MissingBundle => f.write_str("no credential bundle"),
            ClientError::Config(m) => write!(f, "configuration: {m}"),
            ClientError::Transport(e) => write!(f, "transport: {e}"),
        }
    }
}

impl std::error::Error for ClientError {}

struct Conn {
    id: u64,
    conn: Box<dyn Subscription>,
    subscribed: bool,
}

/// What a Connect attempt learned and produced.
struct ConnectResult {
    generation: u64,
    rollover: bool,
    hint: usize,
    /// The admission policy from `Info`, when the admission provider wants it.
    policy: Option<AdmissionPolicy>,
    /// `Info.max_ciphertext`: `Some(None)` when `Info` was asked for the
    /// limit but is not offered (spec §12.3).
    limit: Option<Option<u64>>,
    result: Result<Box<dyn Subscription>, TransportError>,
}
type ListenResult = (SubId, usize, Result<Box<dyn Subscription>, TransportError>);
/// The doorbell's three sources of wake-ups in one `step`.
type BellWakes<'a> = (BoxFuture<'a, (SubId, Option<SeamEvent>)>, BoxFuture<'a, Option<ListenResult>>, BoxFuture<'a, Option<()>>);

/// The doorbell beside the session: the machine, its transports, its
/// subscriptions, and what the driver last told it about the session.
struct Bellhop {
    machine: Doorbell,
    transports: Vec<Arc<dyn Transport>>,
    subs: Vec<(SubId, usize, Box<dyn Subscription>)>,
    listening: FuturesUnordered<BoxFuture<'static, ListenResult>>,
    publishes: FuturesUnordered<BoxFuture<'static, ()>>,
    pending: VecDeque<Bell>,
    /// Per transport: refused a Listen with `not_found`, so the deployment
    /// does not serve the doorbell (specs/doorbell-relay.md §4.5).
    not_offered: Vec<bool>,
    started: bool,
    signaller: bool,
    contact: bool,
    done: bool,
    window: Option<u64>,
}
type SendResult = (Vec<u8>, bool, Result<String, TransportError>);

/// Runs one [`Session`] against the relay transports of one deployment and
/// a peer connection.
///
/// After [`Driver::run_until_done`] returns, the relay is closed and the
/// driver keeps serving the data channel: [`Driver::send_app`],
/// [`Driver::next_app`], [`Driver::wait_sas`], renegotiation.
pub struct Driver<P: PeerConnection> {
    session: Session,
    /// The hints of one deployment, in bundle order (spec §13).
    transports: Vec<Arc<dyn RelayTransport>>,
    /// The same hints as the seam's signaller transports
    /// (specs/transports.md §6).
    signallers: Vec<SignallerTransport>,
    /// The hint that worked last.
    preferred: usize,
    /// The hint of the Connect in progress, and how many hints it has tried.
    trying: usize,
    tried: usize,
    room: Arc<dyn ClientRoomScheme>,
    admission: Arc<dyn AdmissionProvider>,
    clock: Arc<dyn Clock>,
    pc: P,
    conns: Vec<Conn>,
    bell: Option<Bellhop>,
    next_id: u64,
    generation: u64,
    rollover_pending: bool,
    connecting: FuturesUnordered<BoxFuture<'static, ConnectResult>>,
    /// The Send in flight: at most one (spec §13.3).
    sends: FuturesUnordered<BoxFuture<'static, SendResult>>,
    /// Envelopes waiting for the Send in flight, and whether each is a retry.
    send_queue: VecDeque<(Vec<u8>, bool)>,
    policy: Option<AdmissionPolicy>,
    pending: VecDeque<Output>,
    app_in: VecDeque<Vec<u8>>,
    events: VecDeque<Event>,
    on_event: Option<EventHandler>,
    /// The clock diagnostic, once measured.
    clock_offset: Option<Option<i64>>,
    /// Whether `Info.max_ciphertext` was read (spec §11.5, §12.3).
    limit_known: bool,
    pc_gone: bool,
    end: Option<ClientError>,
}

impl<P: PeerConnection> fmt::Debug for Driver<P> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Driver").field("session", &self.session).field("connections", &self.conns.len()).finish_non_exhaustive()
    }
}

/// A rendezvous that completed handover: the driver, now serving the data
/// channel only.
pub type Connection<P> = Driver<P>;

enum Wake {
    Relay(u64, Option<SeamEvent>),
    Bell(SubId, Option<SeamEvent>),
    Listening(ListenResult),
    Published,
    Peer(Option<PeerEvent>),
    Connected(ConnectResult),
    Sent(SendResult),
    Timer,
}

impl<P: PeerConnection> Driver<P> {
    /// A driver for `session` over one transport, authenticating as `room`
    /// with `admission`.
    pub fn new(
        session: Session,
        transport: Arc<dyn RelayTransport>,
        room: Arc<dyn ClientRoomScheme>,
        admission: Arc<dyn AdmissionProvider>,
        clock: Arc<dyn Clock>,
        pc: P,
    ) -> Self {
        Self::with_transports(session, vec![transport], room, admission, clock, pc)
    }

    /// A driver over the hints of one deployment, in order: after a
    /// connection failure it tries the next (spec §13). `transports` must not
    /// be empty.
    pub fn with_transports(
        session: Session,
        transports: Vec<Arc<dyn RelayTransport>>,
        room: Arc<dyn ClientRoomScheme>,
        admission: Arc<dyn AdmissionProvider>,
        clock: Arc<dyn Clock>,
        pc: P,
    ) -> Self {
        Driver {
            session,
            signallers: transports.iter().cloned().map(SignallerTransport::new).collect(),
            transports,
            preferred: 0,
            trying: 0,
            tried: 0,
            bell: None,
            room,
            admission,
            clock,
            pc,
            conns: Vec::new(),
            next_id: 1,
            generation: 0,
            rollover_pending: false,
            connecting: FuturesUnordered::new(),
            sends: FuturesUnordered::new(),
            send_queue: VecDeque::new(),
            policy: None,
            pending: VecDeque::new(),
            app_in: VecDeque::new(),
            events: VecDeque::new(),
            on_event: None,
            clock_offset: None,
            limit_known: false,
            pc_gone: false,
            end: None,
        }
    }

    /// Runs `machine` beside the session, on `transports` (specs/doorbell.md).
    /// Each transport is added to the machine with what it declares.
    pub fn with_doorbell(mut self, mut machine: Doorbell, transports: Vec<Arc<dyn Transport>>) -> Self {
        for t in &transports {
            let caps = t.capabilities();
            let keepalive = matches!(caps.keepalive, seam::Keepalive::ProtocolPing | seam::Keepalive::AnsweredMessage { .. });
            machine.add_transport(TransportConfig { publish_needs_subscription: caps.publish_needs_subscription, keepalive });
        }
        let not_offered = vec![false; transports.len()];
        self.bell = Some(Bellhop {
            machine,
            transports,
            subs: Vec::new(),
            listening: FuturesUnordered::new(),
            publishes: FuturesUnordered::new(),
            pending: VecDeque::new(),
            not_offered,
            started: false,
            signaller: false,
            contact: false,
            done: false,
            window: None,
        });
        self
    }

    /// The doorbell machine, when the driver runs one.
    pub fn doorbell(&self) -> Option<&Doorbell> {
        self.bell.as_ref().map(|b| &b.machine)
    }

    /// Calls `handler` with every [`Event`], as it happens.
    pub fn set_event_handler(&mut self, handler: EventHandler) {
        self.on_event = Some(handler);
    }

    /// The session.
    pub fn session(&self) -> &Session {
        &self.session
    }

    /// The peer connection.
    pub fn peer(&mut self) -> &mut P {
        &mut self.pc
    }

    /// The peer connection, consuming the driver.
    pub fn into_peer(self) -> P {
        self.pc
    }

    /// Which of the deployment's hints the last successful Connect used.
    pub fn hint(&self) -> usize {
        self.preferred
    }

    /// Events not taken yet, oldest first.
    pub fn take_events(&mut self) -> Vec<Event> {
        self.events.drain(..).collect()
    }

    /// The short authentication string: `None` while it runs, then the code
    /// or the failure (spec §10.6).
    pub fn sas(&self) -> Option<Result<SasCode, SasFailure>> {
        match (self.session.sas_code(), self.session.sas_failure()) {
            (Some(c), _) => Some(Ok(c)),
            (None, Some(f)) => Some(Err(f)),
            (None, None) => None,
        }
    }

    /// Runs the session until the short authentication string completes or
    /// fails (spec §10.6), after handover. Application data received
    /// meanwhile stays queued for [`Driver::next_app`].
    pub async fn wait_sas(&mut self) -> Result<Result<SasCode, SasFailure>, ClientError> {
        loop {
            if let Some(r) = self.sas() {
                return Ok(r);
            }
            if let Some(e) = &self.end {
                return Err(e.clone());
            }
            self.step().await;
        }
    }

    /// Runs the rendezvous until handover completed in both directions and
    /// the relay is closed (spec §14).
    pub async fn run_until_done(&mut self) -> Result<(), ClientError> {
        self.feed(Input::Tick).await;
        while !self.session.is_done() {
            if let Some(e) = &self.end {
                return Err(e.clone());
            }
            self.step().await;
        }
        Ok(())
    }

    /// Sends application signaling to the peer (spec §11.3 `application`):
    /// on the data channel after handover, queued before.
    pub async fn send_app(&mut self, data: Vec<u8>) -> Result<(), ClientError> {
        if let Some(e) = &self.end {
            return Err(e.clone());
        }
        self.feed(Input::App(data)).await;
        Ok(())
    }

    /// Waits for application signaling from the peer, running the session
    /// meanwhile.
    pub async fn next_app(&mut self) -> Result<Vec<u8>, ClientError> {
        loop {
            if let Some(data) = self.app_in.pop_front() {
                return Ok(data);
            }
            if let Some(e) = &self.end {
                return Err(e.clone());
            }
            self.step().await;
        }
    }

    /// Closes the session, telling the peer (spec §11.3 `close`).
    pub async fn close(&mut self, code: u64, reason: &str) {
        self.feed(Input::Close { code, reason: reason.into() }).await;
        self.close_all().await;
    }

    /// Waits for one event and processes it.
    async fn step(&mut self) {
        let now = self.clock.now_ms();
        let bell_timer = self.bell.as_ref().and_then(|b| b.machine.poll_timeout());
        let timer = match (self.session.poll_timeout(), bell_timer) {
            (Some(a), Some(b)) => Some(a.min(b)),
            (a, b) => a.or(b),
        };
        let sleep = match timer {
            Some(t) => Duration::from_millis(t.saturating_sub(now)),
            None => IDLE_WAKE,
        };
        let wake = {
            let relay: BoxFuture<'_, (u64, Option<SeamEvent>)> = if self.conns.is_empty() {
                futures::future::pending().boxed()
            } else {
                let futs: Vec<BoxFuture<'_, (u64, Option<SeamEvent>)>> = self
                    .conns
                    .iter_mut()
                    .map(|c| {
                        let id = c.id;
                        c.conn.next_event().map(move |e| (id, e)).boxed()
                    })
                    .collect();
                futures::future::select_all(futs).map(|(r, _, _)| r).boxed()
            };
            let (bell, listening, publishes): BellWakes<'_> = match self.bell.as_mut() {
                None => (futures::future::pending().boxed(), futures::future::pending().boxed(), futures::future::pending().boxed()),
                Some(b) => {
                    let subs: BoxFuture<'_, (SubId, Option<SeamEvent>)> = if b.subs.is_empty() {
                        futures::future::pending().boxed()
                    } else {
                        let futs: Vec<BoxFuture<'_, (SubId, Option<SeamEvent>)>> = b
                            .subs
                            .iter_mut()
                            .map(|(id, _, s)| {
                                let id = *id;
                                s.next_event().map(move |e| (id, e)).boxed()
                            })
                            .collect();
                        futures::future::select_all(futs).map(|(r, _, _)| r).boxed()
                    };
                    let listening = if b.listening.is_empty() { futures::future::pending().boxed() } else { b.listening.next().boxed() };
                    let publishes = if b.publishes.is_empty() { futures::future::pending().boxed() } else { b.publishes.next().boxed() };
                    (subs, listening, publishes)
                }
            };
            let pc_gone = self.pc_gone;
            let has_connecting = !self.connecting.is_empty();
            let has_sends = !self.sends.is_empty();
            let connecting = self.connecting.next();
            let sends = self.sends.next();
            tokio::select! {
                (id, ev) = relay => Wake::Relay(id, ev),
                (id, ev) = bell => Wake::Bell(id, ev),
                Some(r) = listening => Wake::Listening(r),
                Some(()) = publishes => Wake::Published,
                ev = self.pc.next_event(), if !pc_gone => Wake::Peer(ev),
                Some(r) = connecting, if has_connecting => Wake::Connected(r),
                Some(r) = sends, if has_sends => Wake::Sent(r),
                () = tokio::time::sleep(sleep) => Wake::Timer,
            }
        };
        match wake {
            Wake::Timer => {
                self.feed_bell(BellInput::Tick);
                self.feed(Input::Tick).await;
            }
            Wake::Relay(id, ev) => self.on_relay(id, ev).await,
            Wake::Bell(id, ev) => self.on_bell(id, ev).await,
            Wake::Listening(r) => self.on_listening(r).await,
            Wake::Published => {}
            Wake::Peer(ev) => self.on_peer(ev).await,
            Wake::Connected(r) => self.on_connected(r).await,
            Wake::Sent(r) => self.on_sent(r).await,
        }
    }

    /// Feeds an input and executes every resulting output, of the session and
    /// of the doorbell, until both are quiet.
    async fn feed(&mut self, input: Input) {
        let outs = self.session.handle(self.clock.now_ms(), input);
        self.pending.extend(outs);
        self.drain().await;
    }

    async fn drain(&mut self) {
        loop {
            if let Some(out) = self.pending.pop_front() {
                self.execute(out).await;
                continue;
            }
            self.sync_bell();
            if let Some(cmd) = self.bell.as_mut().and_then(|b| b.pending.pop_front()) {
                self.execute_bell(cmd).await;
                continue;
            }
            break;
        }
    }

    /// Feeds the doorbell machine; its commands wait in its queue.
    fn feed_bell(&mut self, input: BellInput) {
        let now = self.clock.now_ms();
        if let Some(b) = self.bell.as_mut() {
            let cmds = b.machine.handle(now, input);
            b.pending.extend(cmds);
        }
    }

    /// Tells the doorbell what changed in the session (specs/doorbell.md §6):
    /// the start, whether it is on the signaller, contact, a window that
    /// started, handover.
    fn sync_bell(&mut self) {
        let Some(b) = self.bell.as_ref() else {
            return;
        };
        let now = self.clock.now_ms();
        let signaller = self.session.relay_state() != crate::session::RelayState::Idle;
        let contact = self.session.in_contact();
        let done = self.session.is_done();
        let window = match self.session.schedule() {
            Some(s) if !contact && !done => {
                let w = s.next_window(now / 1000);
                w.contains(now / 1000).then_some((w.slot, w.level))
            }
            _ => None,
        };
        let mut inputs = Vec::new();
        if !b.started {
            inputs.push(BellInput::Start);
        }
        if signaller != b.signaller {
            inputs.push(BellInput::Signaller(signaller));
        }
        if contact != b.contact {
            inputs.push(BellInput::Contact(contact));
        }
        if let Some((slot, level)) = window
            && b.window != Some(slot)
        {
            inputs.push(BellInput::WindowStarted { level });
        }
        if done && !b.done {
            inputs.push(BellInput::Handover);
        }
        if let Some(b) = self.bell.as_mut() {
            b.started = true;
            b.signaller = signaller;
            b.contact = contact;
            b.done = done;
            if let Some((slot, _)) = window {
                b.window = Some(slot);
            }
        }
        for i in inputs {
            self.feed_bell(i);
        }
    }

    /// Executes one doorbell command through the seam (specs/transports.md §6).
    async fn execute_bell(&mut self, cmd: Bell) {
        let now = self.clock.now_ms();
        let Some(b) = self.bell.as_mut() else {
            return;
        };
        match cmd {
            Bell::Subscribe { transport, sub } => {
                let ti = transport.0 as usize;
                let Some(t) = b.transports.get(ti).cloned() else {
                    return;
                };
                if b.not_offered.get(ti).copied().unwrap_or(false) {
                    // Nothing to ask that relay: closed at once, as the
                    // machine expects of a failed subscription.
                    let cmds = b.machine.handle(now, BellInput::Transport(BellEvent::Closed { sub }));
                    b.pending.extend(cmds);
                    return;
                }
                let fut = async move { (sub, ti, t.subscribe(Request::Doorbell(DoorbellRequest::Listen), HoldRequest::Long).await) };
                b.listening.push(fut.boxed());
            }
            Bell::Keepalive { sub } => {
                if let Some((_, _, s)) = b.subs.iter_mut().find(|(id, _, _)| *id == sub)
                    && let Err(e) = s.keepalive().await
                {
                    tracing::debug!("doorbell keepalive failed: {e}");
                }
            }
            Bell::Close { sub } => {
                let pos = b.subs.iter().position(|(id, _, _)| *id == sub);
                if let Some(pos) = pos {
                    let (_, _, mut s) = b.subs.remove(pos);
                    let _ = tokio::time::timeout(CLOSE_TIMEOUT, s.close()).await;
                }
            }
            Bell::Publish { transport, ring } => {
                let ti = transport.0 as usize;
                let Some(t) = b.transports.get(ti) else {
                    return;
                };
                if b.not_offered.get(ti).copied().unwrap_or(false) {
                    return;
                }
                let request = Request::Doorbell(DoorbellRequest::Ring(ring));
                let publish = if t.capabilities().publish_needs_subscription {
                    match b.subs.iter().find(|(_, i, _)| *i == ti) {
                        Some((_, _, s)) => s.publish(request),
                        None => return,
                    }
                } else {
                    t.publish(request)
                };
                b.publishes.push(
                    async move {
                        if let Err(e) = publish.await {
                            tracing::debug!("ring not published: {e}");
                        }
                    }
                    .boxed(),
                );
            }
            Bell::AttemptNow { until, .. } => {
                let outs = self.session.handle(now, Input::AttemptUntil(until));
                self.pending.extend(outs);
            }
            Bell::MaxLevel(level) => {
                let outs = self.session.handle(now, Input::MaxLevel(level));
                self.pending.extend(outs);
            }
            Bell::FallbackSchedule(level) => {
                if level.is_some() {
                    tracing::info!("no healthy doorbell for a while: back to the presence schedule (specs/doorbell.md §8)");
                }
                let outs = self.session.handle(now, Input::FallbackSchedule(level));
                self.pending.extend(outs);
            }
            _ => {}
        }
    }

    async fn on_listening(&mut self, (sub, ti, result): ListenResult) {
        match result {
            Ok(s) => {
                if let Some(b) = self.bell.as_mut() {
                    b.subs.push((sub, ti, s));
                }
            }
            Err(e) => {
                tracing::debug!("doorbell subscription failed: {e}");
                if e.code() == Some(ErrorCode::NotFound) {
                    self.not_offered(ti);
                }
                self.feed_bell(BellInput::Transport(BellEvent::Closed { sub }));
                self.drain().await;
            }
        }
    }

    /// Transport `ti` answered a Listen with `not_found`: its deployment does
    /// not serve the doorbell (specs/doorbell-relay.md §4.5). A native client
    /// reads the status, so it needs no `GET /v1/doorbell` to tell. Nothing
    /// more is asked of that transport; when no transport is left the
    /// doorbell is given up, and a session waiting on demand returns to the
    /// presence schedule at the machine's normal level.
    fn not_offered(&mut self, ti: usize) {
        let now = self.clock.now_ms();
        let Some(b) = self.bell.as_mut() else {
            return;
        };
        match b.not_offered.get_mut(ti) {
            Some(flag) if !*flag => *flag = true,
            _ => return,
        }
        tracing::info!("the relay does not offer the doorbell on transport {ti}");
        if !b.not_offered.iter().all(|n| *n) {
            return;
        }
        let normal = b.machine.config().normal_level;
        let cmds = b.machine.handle(now, BellInput::GiveUp);
        b.pending.extend(cmds);
        let outs = self.session.handle(now, Input::DoorbellNotOffered { max_level: normal });
        self.pending.extend(outs);
    }

    async fn on_bell(&mut self, sub: SubId, ev: Option<SeamEvent>) {
        let ev = match ev {
            Some(SeamEvent::Subscribed { expires_at }) => BellEvent::Subscribed { sub, expires_at },
            Some(SeamEvent::Delivered(bytes)) => BellEvent::Delivered { sub, bytes },
            Some(SeamEvent::KeepaliveAnswered) => BellEvent::KeepaliveAnswered { sub },
            Some(SeamEvent::Closed(_)) | None => {
                if let Some(b) = self.bell.as_mut() {
                    b.subs.retain(|(id, _, _)| *id != sub);
                }
                BellEvent::Closed { sub }
            }
        };
        self.feed_bell(BellInput::Transport(ev));
        self.drain().await;
    }

    fn feed_later(&mut self, input: Input) {
        let outs = self.session.handle(self.clock.now_ms(), input);
        self.pending.extend(outs);
    }

    fn emit(&mut self, event: Event) {
        if let Some(h) = &self.on_event {
            h(&event);
        }
        self.events.push_back(event);
    }

    async fn execute(&mut self, out: Output) {
        match out {
            Output::Connect => {
                // A fresh connection replaces whatever is left. Start at the
                // hint that worked last (spec §13).
                self.generation += 1;
                self.rollover_pending = false;
                self.trying = self.preferred;
                self.tried = 0;
                self.start_connect(false, self.trying);
            }
            Output::Rollover => {
                if !self.rollover_pending && self.conns.len() < 2 {
                    self.rollover_pending = true;
                    self.start_connect(true, self.preferred);
                }
            }
            Output::CloseRelay => {
                self.generation += 1;
                self.rollover_pending = false;
                // Queued envelopes belong to the closed connections.
                self.send_queue.clear();
                self.close_all().await;
            }
            Output::RelaySend(env) => self.start_send(env, false),
            Output::ResetPeer => {
                if let Err(e) = self.pc.reset().await {
                    tracing::debug!("peer reset failed: {e}");
                }
            }
            Output::CreateOffer => match self.pc.create_offer().await {
                Ok(sdp) => self.feed_later(Input::LocalOffer(sdp)),
                Err(e) => {
                    tracing::debug!("create_offer failed: {e}");
                    self.feed_later(Input::PeerFailed);
                }
            },
            Output::CreateAnswer => match self.pc.create_answer().await {
                Ok(sdp) => self.feed_later(Input::LocalAnswer(sdp)),
                Err(e) => {
                    tracing::debug!("create_answer failed: {e}");
                    self.feed_later(Input::PeerFailed);
                }
            },
            Output::SetRemote { sdp, is_offer } => {
                if let Err(e) = self.pc.set_remote(sdp, is_offer).await {
                    tracing::debug!("set_remote failed: {e}");
                    self.feed_later(Input::PeerFailed);
                }
            }
            Output::AddCandidates(c) => {
                if let Err(e) = self.pc.add_candidates(c).await {
                    tracing::debug!("add_candidates failed: {e}");
                }
            }
            Output::SignalingSend(env) => {
                if let Err(e) = self.pc.send_signaling(env).await {
                    tracing::debug!("signaling send failed: {e}");
                }
            }
            Output::App(data) => self.app_in.push_back(data),
            Output::PeerClosed { code, reason } => {
                self.end = Some(ClientError::PeerClosed { code, reason });
            }
            Output::Done => tracing::debug!("handover complete"),
            Output::SasCode(code) => self.emit(Event::Sas(code)),
            Output::SasFailed(f) => {
                tracing::debug!("short authentication string failed: {f}");
                self.emit(Event::SasFailed(f));
            }
            Output::RoleContention => {
                tracing::debug!("role contention: another party holds the peer's role");
                self.emit(Event::RoleContention);
            }
            Output::Failed(FailReason::Relay(ErrorCode::ClockSkew)) => {
                let offset = self.measure_clock().await;
                tracing::debug!("session failed: the device clock is wrong");
                self.end = Some(ClientError::ClockSkew { offset });
            }
            Output::Failed(r) => {
                tracing::debug!("session failed: {r}");
                self.end = Some(ClientError::Failed(r));
            }
        }
        if self.end.is_none() && self.session.state() == State::Closed {
            self.end = Some(ClientError::Closed);
        }
    }

    /// The clock diagnostic (spec §9): the device clock minus the relay's,
    /// positive when the device is ahead, read once from the first hint that
    /// exposes it. Emits [`Event::ClockSkew`] the first time.
    async fn measure_clock(&mut self) -> Option<i64> {
        if let Some(offset) = self.clock_offset {
            return offset;
        }
        let mut offset = None;
        for t in self.transports.clone() {
            if let Ok(Some(relay)) = tokio::time::timeout(CLOCK_TIMEOUT, t.relay_time()).await {
                let device = self.clock.now();
                offset = Some(i64::try_from(device).unwrap_or(i64::MAX).saturating_sub(i64::try_from(relay).unwrap_or(i64::MAX)));
                break;
            }
        }
        self.clock_offset = Some(offset);
        self.emit(Event::ClockSkew { offset });
        offset
    }

    fn start_connect(&mut self, rollover: bool, hint: usize) {
        let Some(transport) = self.transports.get(hint).cloned() else {
            return;
        };
        let Some(signaller) = self.signallers.get(hint).cloned() else {
            return;
        };
        let room = self.room.clone();
        let admission = self.admission.clone();
        let clock = self.clock.clone();
        let generation = self.generation;
        let want_limit = !self.limit_known;
        let fut = async move {
            let info = if admission.wants_info() { transport.info().await.ok() } else { None };
            let policy = info.as_ref().map(|i| i.admission.clone());
            let offers = policy.as_ref().map(|p| p.connect.clone());
            let wants_info = admission.wants_info();
            let built = tokio::task::spawn_blocking(move || request::connect(&*room, &*admission, offers.as_deref(), clock.now())).await;
            let result = match built {
                Ok(Ok(req)) => signaller.subscribe(Request::Relay(req), HoldRequest::Attempt).await,
                Ok(Err(e)) => Err(TransportError::Io(e.to_string())),
                Err(e) => Err(TransportError::Io(e.to_string())),
            };
            // The deployment's ciphertext limit (spec §11.5), read once the
            // relay is known to be reachable, so a slow or missing Info never
            // delays hint fallback. The connection is handed over, and its
            // Subscribed delivered, only after this, within INFO_TIMEOUT.
            let mut limit = info.map(|i| Some(i.max_ciphertext));
            if limit.is_none() && want_limit && result.is_ok() {
                let read = tokio::time::timeout(INFO_TIMEOUT, transport.info()).await;
                limit = Some(read.ok().and_then(Result::ok).map(|i| i.max_ciphertext));
            }
            let policy = if wants_info { policy } else { None };
            ConnectResult { generation, rollover, hint, policy, limit, result }
        };
        self.connecting.push(fut.boxed());
    }

    /// Queues a Send; sends run one at a time, in order (spec §13.3).
    fn start_send(&mut self, env: Vec<u8>, retried: bool) {
        self.send_queue.push_back((env, retried));
        self.next_send();
    }

    /// Starts the next queued Send unless one is in flight.
    fn next_send(&mut self) {
        while self.sends.is_empty() {
            let Some((env, retried)) = self.send_queue.pop_front() else {
                return;
            };
            self.send_now(env, retried);
        }
    }

    fn send_now(&mut self, env: Vec<u8>, retried: bool) {
        // The newest subscribed connection carries sends (WebTransport sends
        // ride on their Connect session, binding-webtransport.md §6).
        let Some(conn) = self.conns.iter().rev().find(|c| c.subscribed).or_else(|| self.conns.last()) else {
            tracing::debug!("send dropped: no relay connection");
            return;
        };
        let offers = self.policy.as_ref().map(|p| p.send.clone());
        // Built inline: Send difficulties are small (admission-pow.md §5:
        // about 1 ms at 10 bits); Connect requests go to the blocking pool.
        let req = match request::send(&*self.room, &*self.admission, offers.as_deref(), env.clone(), self.clock.now()) {
            Ok(req) => req,
            Err(e) => {
                tracing::debug!("send dropped: {e}");
                return;
            }
        };
        let send = conn.conn.publish(Request::Relay(req));
        let fut = async move { (env, retried, send.await.map(|r| r.message_id.unwrap_or_default())) };
        self.sends.push(fut.boxed());
    }

    async fn on_sent(&mut self, (env, retried, result): SendResult) {
        self.on_send_result(env, retried, result).await;
        self.next_send();
    }

    async fn on_send_result(&mut self, env: Vec<u8>, retried: bool, result: Result<String, TransportError>) {
        match result {
            Ok(_) => {}
            Err(TransportError::Relay { code: code @ (ErrorCode::AdmissionRequired | ErrorCode::AdmissionRejected), offers }) => {
                tracing::debug!("send refused: {}", code.name());
                if !offers.is_empty() && !retried {
                    let policy = self.policy.get_or_insert_with(|| AdmissionPolicy {
                        connect: Vec::new(),
                        send: Vec::new(),
                        admit: Vec::new(),
                        grants: Vec::new(),
                        ticket_ttl: 0,
                    });
                    policy.send = offers;
                    // Retried at once, ahead of the envelopes sealed after it.
                    self.send_queue.push_front((env, true));
                }
            }
            Err(TransportError::Relay { code: ErrorCode::ClockSkew, .. }) => {
                tracing::debug!("send refused: clock_skew");
                self.measure_clock().await;
            }
            Err(e) => tracing::debug!("send failed: {e}"),
        }
    }

    async fn on_connected(&mut self, ConnectResult { generation, rollover, hint, policy, limit, result }: ConnectResult) {
        if rollover {
            self.rollover_pending = false;
        }
        if let (Some(limit), true) = (limit, result.is_ok()) {
            self.limit_known = true;
            if let Some(max) = limit {
                // Spec §11.5: pad and fragment against the deployment's limit.
                self.session.set_max_ciphertext(usize::try_from(max).unwrap_or(usize::MAX));
            }
        }
        match result {
            Ok(mut conn) => {
                if generation != self.generation {
                    let _ = tokio::time::timeout(CLOSE_TIMEOUT, conn.close()).await;
                    return;
                }
                if policy.is_some() {
                    self.policy = policy;
                }
                if !rollover {
                    self.close_all().await;
                    // Keep using the hint that worked (spec §13).
                    self.preferred = hint;
                }
                let id = self.next_id;
                self.next_id += 1;
                self.conns.push(Conn { id, conn, subscribed: false });
            }
            Err(e) => {
                if generation != self.generation {
                    return;
                }
                tracing::debug!("connect failed: {e}");
                // Spec §13: after a connection failure, without an error
                // code, try the next hint of the same deployment. An error
                // code would be the same on every hint.
                if !rollover && e.is_connection_failure() && self.tried + 1 < self.transports.len() {
                    self.tried += 1;
                    self.trying = (self.trying + 1) % self.transports.len();
                    self.start_connect(false, self.trying);
                    return;
                }
                if e.code() == Some(ErrorCode::ClockSkew) {
                    self.measure_clock().await;
                }
                if !rollover || !self.conns.iter().any(|c| c.subscribed) {
                    self.feed(Input::RelayClosed(e.code())).await;
                }
            }
        }
    }

    async fn on_relay(&mut self, id: u64, ev: Option<SeamEvent>) {
        match ev {
            Some(SeamEvent::Subscribed { expires_at }) => {
                let Some(pos) = self.conns.iter().position(|c| c.id == id) else {
                    return;
                };
                self.conns[pos].subscribed = true;
                // A rollover: close the older connections (spec §13.4).
                let old: Vec<Conn> = {
                    let (keep, old): (Vec<Conn>, Vec<Conn>) = std::mem::take(&mut self.conns).into_iter().partition(|c| c.id >= id);
                    self.conns = keep;
                    old
                };
                for mut c in old {
                    let _ = tokio::time::timeout(CLOSE_TIMEOUT, c.conn.close()).await;
                }
                self.feed(Input::Subscribed { expires_at }).await;
            }
            Some(SeamEvent::Delivered(env)) => self.feed(Input::RelayEnvelope(env)).await,
            Some(SeamEvent::Closed(code)) => self.on_conn_end(id, Some(code)).await,
            Some(_) => {}
            None => self.on_conn_end(id, None).await,
        }
    }

    async fn on_conn_end(&mut self, id: u64, code: Option<ErrorCode>) {
        let Some(pos) = self.conns.iter().position(|c| c.id == id) else {
            return;
        };
        let mut c = self.conns.remove(pos);
        let _ = tokio::time::timeout(CLOSE_TIMEOUT, c.conn.close()).await;
        if !self.conns.iter().any(|c| c.subscribed) && matches!(self.session.relay_state(), crate::session::RelayState::Up { .. }) {
            self.feed(Input::RelayClosed(code)).await;
        }
    }

    async fn on_peer(&mut self, ev: Option<PeerEvent>) {
        match ev {
            Some(PeerEvent::LocalCandidate(c)) => self.feed(Input::LocalCandidate(c)).await,
            Some(PeerEvent::SignalingOpen) => self.feed(Input::SignalingOpen).await,
            Some(PeerEvent::SignalingMessage(m)) => self.feed(Input::SignalingMessage(m)).await,
            Some(PeerEvent::NegotiationNeeded) => {
                if self.session.is_done() {
                    match self.pc.create_offer().await {
                        Ok(sdp) => self.feed(Input::LocalOffer(sdp)).await,
                        Err(e) => tracing::debug!("renegotiation offer failed: {e}"),
                    }
                }
            }
            Some(PeerEvent::Failed) => {
                // The doorbell listens and rings again (specs/doorbell.md §6.7).
                self.feed_bell(BellInput::PeerConnection(Health::Failed));
                self.feed(Input::PeerFailed).await;
            }
            None => {
                // The peer connection is gone for good: stop polling it.
                self.pc_gone = true;
                self.feed_bell(BellInput::PeerConnection(Health::Failed));
                self.feed(Input::PeerFailed).await;
            }
        }
    }

    async fn close_all(&mut self) {
        for mut c in std::mem::take(&mut self.conns) {
            let _ = tokio::time::timeout(CLOSE_TIMEOUT, c.conn.close()).await;
        }
    }
}

// ---------------------------------------------------------------------------
// Client

/// A configured client: credentials, the relay deployment, admission,
/// session settings (spec §4.1, §7, §13).
pub struct Client {
    room: Arc<Ed25519Client>,
    secret: SignalingSecret,
    transports: Vec<Arc<dyn RelayTransport>>,
    admission: Arc<dyn AdmissionProvider>,
    clock: Arc<dyn Clock>,
    config: SessionConfig,
    on_event: Option<EventHandler>,
    bell: Option<(siggy_doorbell::Config, Vec<Arc<dyn Transport>>)>,
}

impl fmt::Debug for Client {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Client").field("room", &self.room).field("transports", &self.transports).finish_non_exhaustive()
    }
}

impl Client {
    /// A builder.
    pub fn builder() -> ClientBuilder {
        ClientBuilder::default()
    }

    /// This client's role.
    pub fn role(&self) -> siggy_proto::Role {
        self.room.role()
    }

    /// Runs the rendezvous with `pc` until handover (spec §13, §14) and
    /// returns the connection, which keeps serving the data channel.
    pub async fn run<P: PeerConnection>(self, pc: P) -> Result<Connection<P>, ClientError> {
        let mut driver = self.driver(pc)?;
        driver.run_until_done().await?;
        Ok(driver)
    }

    /// The driver without running it.
    pub fn driver<P: PeerConnection>(self, pc: P) -> Result<Driver<P>, ClientError> {
        let session = Session::new(self.room.room(), self.room.role(), &self.secret, self.config, self.clock.now_ms())
            .map_err(|_| ClientError::Config("presence level above 6"))?;
        let bell = match self.bell {
            None => None,
            Some((config, transports)) => {
                let keys = siggy_e2e::KeySchedule::new(&self.room.room(), &self.secret);
                let mut seed = [0u8; 8];
                getrandom::getrandom(&mut seed).map_err(|_| ClientError::Config("no randomness for the doorbell"))?;
                let machine = Doorbell::new(keys.master(), self.room.role(), config, u64::from_le_bytes(seed))
                    .map_err(|_| ClientError::Config("doorbell configuration outside specs/doorbell.md §9"))?;
                Some((machine, transports))
            }
        };
        let room: Arc<dyn ClientRoomScheme> = self.room;
        let mut driver = Driver::with_transports(session, self.transports, room, self.admission, self.clock, pc);
        if let Some(h) = self.on_event {
            driver.set_event_handler(h);
        }
        Ok(match bell {
            Some((machine, transports)) => driver.with_doorbell(machine, transports),
            None => driver,
        })
    }
}

/// The hints a client uses, in order (spec §13): the first hint that `make`
/// accepts (a binding this build supports, an acceptable `base_url`), then
/// every later hint with the same `base_url` (the same deployment) that it
/// accepts. Hints of other deployments never follow: the other peer would not
/// be there.
pub fn deployment_hints<T>(relays: &[RelayHint], mut make: impl FnMut(&RelayHint) -> Option<T>) -> Vec<T> {
    // Trailing slashes don't make another deployment (spec §13).
    let deployment = |h: &RelayHint| h.base_url.strip_suffix('/').unwrap_or(&h.base_url).to_owned();
    let mut base: Option<String> = None;
    let mut out = Vec::new();
    for h in relays {
        if base.as_ref().is_some_and(|b| *b != deployment(h)) {
            continue;
        }
        if let Some(t) = make(h) {
            base.get_or_insert_with(|| deployment(h));
            out.push(t);
        }
    }
    out
}

/// Builds a [`Client`].
///
/// ```no_run
/// # #[cfg(feature = "ws")]
/// # async fn demo(bundle: siggy_e2e::CredentialBundle, pc: siggy_client::FakePeer) -> Result<(), siggy_client::ClientError> {
/// use siggy_client::{Binding, Client, PowProvider};
/// let conn = Client::builder()
///     .bundle(bundle)
///     .relay("https://relay.example", Binding::Ws)
///     .admission(PowProvider::from_offers())
///     .build()?
///     .run(pc)
///     .await?;
/// # Ok(()) }
/// ```
pub struct ClientBuilder {
    bundle: Option<CredentialBundle>,
    relay: Option<(String, Binding)>,
    transports: Vec<Arc<dyn RelayTransport>>,
    admission: Arc<dyn AdmissionProvider>,
    clock: Arc<dyn Clock>,
    config: SessionConfig,
    on_event: Option<EventHandler>,
    bell: Vec<Arc<dyn Transport>>,
    bell_config: siggy_doorbell::Config,
    bell_on_relay: bool,
    #[cfg(feature = "ws")]
    ws: crate::transport::ws::WsOptions,
    #[cfg(feature = "webtransport")]
    wt: crate::transport::wt::WtOptions,
}

impl Default for ClientBuilder {
    fn default() -> Self {
        ClientBuilder {
            bundle: None,
            relay: None,
            transports: Vec::new(),
            admission: Arc::new(NoAdmission),
            clock: Arc::new(SystemClock),
            config: SessionConfig::default(),
            on_event: None,
            bell: Vec::new(),
            bell_config: siggy_doorbell::Config::DEFAULT,
            bell_on_relay: false,
            #[cfg(feature = "ws")]
            ws: Default::default(),
            #[cfg(feature = "webtransport")]
            wt: Default::default(),
        }
    }
}

impl fmt::Debug for ClientBuilder {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ClientBuilder").field("relay", &self.relay).field("config", &self.config).finish_non_exhaustive()
    }
}

impl ClientBuilder {
    /// The peer's credential bundle (spec §4.1).
    pub fn bundle(mut self, bundle: CredentialBundle) -> Self {
        self.bundle = Some(bundle);
        self
    }

    /// The relay's base URL (for example `https://relay.example`) and
    /// binding. Without it, the bundle's hints are used (spec §13).
    pub fn relay(mut self, base_url: impl Into<String>, binding: Binding) -> Self {
        self.relay = Some((base_url.into(), binding));
        self
    }

    /// A custom transport, overriding [`ClientBuilder::relay`] and the
    /// bundle's hints.
    pub fn transport(mut self, transport: Arc<dyn RelayTransport>) -> Self {
        self.transports = vec![transport];
        self
    }

    /// Custom transports for the hints of one deployment, in order: after a
    /// connection failure the client tries the next (spec §13).
    pub fn transports(mut self, transports: Vec<Arc<dyn RelayTransport>>) -> Self {
        self.transports = transports;
        self
    }

    /// The admission strategy (spec §7.2). Default: [`NoAdmission`].
    pub fn admission(mut self, admission: impl AdmissionProvider + 'static) -> Self {
        self.admission = Arc::new(admission);
        self
    }

    /// The session timers and presence (default: the spec's values and the
    /// presence schedule with maximum level 5).
    pub fn session_config(mut self, config: SessionConfig) -> Self {
        self.config = config;
        self
    }

    /// Only the presence policy. [`Presence::OnDemand`] needs a doorbell
    /// ([`ClientBuilder::doorbell`] or [`ClientBuilder::doorbell_on_relay`]):
    /// without one, [`ClientBuilder::build`] fails.
    pub fn presence(mut self, presence: Presence) -> Self {
        self.config.presence = presence;
        self
    }

    /// The deployment's ciphertext limit, where the relay does not offer
    /// `Info` or to go lower (spec §11.5, §11.6). Default: 49 152 bytes,
    /// lowered to `Info.max_ciphertext` when the relay offers it.
    pub fn max_ciphertext(mut self, max_ciphertext: usize) -> Self {
        self.config.max_ciphertext = max_ciphertext;
        self
    }

    /// A doorbell transport (specs/doorbell.md). With at least one, the
    /// client runs the doorbell beside the session: it listens while it
    /// waits, rings when it arrives, and attempts when it hears a ring.
    pub fn doorbell(mut self, transport: Arc<dyn Transport>) -> Self {
        self.bell.push(transport);
        self
    }

    /// Uses the relay itself as a doorbell transport (specs/doorbell-relay.md),
    /// over HTTPS + WebSocket, signing Listen and Ring with the bundle's
    /// credential and the configured admission. Needs feature `ws` and a
    /// WebSocket relay; [`ClientBuilder::build`] fails otherwise.
    pub fn doorbell_on_relay(mut self) -> Self {
        self.bell_on_relay = true;
        self
    }

    /// The doorbell's timers and its knowledge of the peer
    /// (`peer_rings`, specs/doorbell.md §8). Default: the specification's.
    pub fn doorbell_config(mut self, config: siggy_doorbell::Config) -> Self {
        self.bell_config = config;
        self
    }

    /// The clock (default: the system clock, spec §9).
    pub fn clock(mut self, clock: Arc<dyn Clock>) -> Self {
        self.clock = clock;
        self
    }

    /// Calls `handler` with every [`Event`]: the short authentication
    /// string, role contention, the clock diagnostic.
    pub fn on_event(mut self, handler: impl Fn(&Event) + Send + Sync + 'static) -> Self {
        self.on_event = Some(Arc::new(handler));
        self
    }

    /// Options for the HTTPS + WebSocket transport.
    #[cfg(feature = "ws")]
    pub fn ws_options(mut self, options: crate::transport::ws::WsOptions) -> Self {
        self.ws = options;
        self
    }

    /// Options for the WebTransport transport.
    #[cfg(feature = "webtransport")]
    pub fn wt_options(mut self, options: crate::transport::wt::WtOptions) -> Self {
        self.wt = options;
        self
    }

    /// Validates the bundle and builds the transports.
    ///
    /// Without a custom transport or relay, the client uses the bundle's
    /// first hint whose binding this build supports and whose `base_url` it
    /// accepts (`https:`, or `http:` on loopback with
    /// `WsOptions::allow_plain`; spec §4.1), followed by the later hints of
    /// the same deployment (spec §13).
    pub fn build(self) -> Result<Client, ClientError> {
        let bundle = self.bundle.ok_or(ClientError::MissingBundle)?;
        let room = Ed25519Client::from_bundle(&bundle).map_err(ClientError::Credential)?;
        let mut config = self.config;
        if config.authorization_expiry.is_none() {
            config.authorization_expiry = Some(room.expiry());
        }
        #[cfg(feature = "ws")]
        let ws = self.ws;
        #[cfg(feature = "webtransport")]
        let wt = self.wt;
        let make = |url: &str, binding: Binding| {
            make_transport(
                url,
                binding,
                #[cfg(feature = "ws")]
                ws.clone(),
                #[cfg(feature = "webtransport")]
                wt.clone(),
            )
        };
        // The relay's own doorbell runs on the deployment's HTTPS + WebSocket
        // hint (specs/doorbell-relay.md §7.5): the configured relay, or the
        // first such hint of the deployment the client uses.
        let bell_relay = match &self.relay {
            Some(r) => Some(r.clone()),
            None => {
                deployment_hints(&bundle.relays, |h| Binding::from_id(h.binding).filter(|b| b.supported()).map(|b| (h.base_url.clone(), b)))
                    .into_iter()
                    .find(|(_, b)| *b == Binding::Ws)
            }
        };
        let transports = if !self.transports.is_empty() {
            self.transports
        } else if let Some((url, binding)) = self.relay {
            vec![make(&url, binding)?]
        } else {
            deployment_hints(&bundle.relays, |h| {
                Binding::from_id(h.binding).filter(|b| b.supported()).and_then(|b| make(&h.base_url, b).ok())
            })
        };
        if transports.is_empty() {
            return Err(ClientError::NoRelay);
        }
        let secret = SignalingSecret::from_bytes(*bundle.signaling_secret.as_bytes());
        let room = Arc::new(room);
        let mut bells = self.bell;
        if self.bell_on_relay {
            bells.push(relay_doorbell(
                bell_relay,
                room.clone(),
                self.admission.clone(),
                self.clock.clone(),
                #[cfg(feature = "ws")]
                ws.clone(),
            )?);
        }
        let bell = if bells.is_empty() { None } else { Some((self.bell_config, bells)) };
        if bell.is_none() && config.presence == Presence::OnDemand {
            // Nothing would ever connect it (specs/doorbell.md §8).
            return Err(ClientError::Config("on-demand presence needs a doorbell"));
        }
        Ok(Client { room, secret, transports, admission: self.admission, clock: self.clock, config, on_event: self.on_event, bell })
    }
}

/// The relay's own doorbell, over HTTPS + WebSocket (specs/doorbell-relay.md §7).
#[allow(unused_variables)]
fn relay_doorbell(
    relay: Option<(String, Binding)>,
    room: Arc<Ed25519Client>,
    admission: Arc<dyn AdmissionProvider>,
    clock: Arc<dyn Clock>,
    #[cfg(feature = "ws")] ws: crate::transport::ws::WsOptions,
) -> Result<Arc<dyn Transport>, ClientError> {
    let (url, binding) = relay.ok_or(ClientError::NoRelay)?;
    if binding != Binding::Ws {
        return Err(ClientError::Unsupported(binding));
    }
    #[cfg(feature = "ws")]
    {
        let bell = crate::transport::ws::WsDoorbell::new(&url, ws, room, admission, clock).map_err(ClientError::Transport)?;
        Ok(Arc::new(bell))
    }
    #[cfg(not(feature = "ws"))]
    Err(ClientError::Unsupported(Binding::Ws))
}

fn make_transport(
    url: &str,
    binding: Binding,
    #[cfg(feature = "ws")] ws: crate::transport::ws::WsOptions,
    #[cfg(feature = "webtransport")] wt: crate::transport::wt::WtOptions,
) -> Result<Arc<dyn RelayTransport>, ClientError> {
    match binding {
        #[cfg(feature = "ws")]
        Binding::Ws => Ok(Arc::new(crate::transport::ws::WsTransport::new(url, ws).map_err(ClientError::Transport)?)),
        #[cfg(feature = "webtransport")]
        Binding::Wt => Ok(Arc::new(crate::transport::wt::WtTransport::new(url, wt).map_err(ClientError::Transport)?)),
        #[allow(unreachable_patterns)]
        b => {
            let _ = url;
            Err(ClientError::Unsupported(b))
        }
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests;

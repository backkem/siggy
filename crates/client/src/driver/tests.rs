//! Driver tests: two `Client`s against an in-memory transport backed by a
//! real relay-core relay, with fake peer connections, on tokio's paused
//! clock.

use std::collections::HashMap;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};

use futures::channel::mpsc;
use siggy_admission::{Policy, PolicyEntry};
use siggy_proto::{Info, LogicalRequest, Op, UnixTime};
use siggy_relay_core::{ChannelId, Clock as RelayClock, Config, NoLimits, Publication, Publisher, Relay, Source, StaticChannelKey};
use siggy_room_pk::PkScheme;

use super::*;
use crate::admission::PowProvider;
use crate::clock::Millis;
use crate::peer::FakePeerPair;
use crate::testkit::{EXPIRY, T0};

/// Wall time on tokio's (paused) clock.
#[derive(Clone, Debug)]
struct TokioClock {
    start: tokio::time::Instant,
}

impl TokioClock {
    fn new() -> TokioClock {
        TokioClock { start: tokio::time::Instant::now() }
    }
}

impl Clock for TokioClock {
    fn now_ms(&self) -> Millis {
        T0 + self.start.elapsed().as_millis() as u64
    }
}

impl RelayClock for TokioClock {
    fn now(&self) -> UnixTime {
        self.now_ms() / 1000
    }
}

type Subscribers = Arc<Mutex<HashMap<ChannelId, Vec<(u64, mpsc::UnboundedSender<RelayEvent>)>>>>;

#[derive(Clone, Default)]
struct HubPublisher(Subscribers);

impl Publisher for HubPublisher {
    type Error = ();
    fn publish(&self, p: &Publication<'_>) -> Result<(), ()> {
        if let Some(subs) = self.0.lock().unwrap().get(p.channel) {
            for (_, tx) in subs {
                let _ = tx.unbounded_send(RelayEvent::Deliver(p.envelope.to_vec()));
            }
        }
        Ok(())
    }
}

/// A relay deployment in memory.
struct Hub {
    relay: Relay<StaticChannelKey, TokioClock, HubPublisher, NoLimits>,
    subs: Subscribers,
    clock: TokioClock,
    info: bool,
    next: AtomicUsize,
    connects: AtomicUsize,
    sends: AtomicUsize,
}

impl Hub {
    fn new(config: Config, policy: Policy, info: bool, clock: TokioClock) -> Arc<Hub> {
        let subs = Subscribers::default();
        let relay = Relay::new(
            config,
            vec![Box::new(PkScheme)],
            policy,
            StaticChannelKey::new([3; 32]),
            clock.clone(),
            HubPublisher(subs.clone()),
            NoLimits,
        );
        Arc::new(Hub { relay, subs, clock, info, next: AtomicUsize::new(1), connects: AtomicUsize::new(0), sends: AtomicUsize::new(0) })
    }

    fn live(&self) -> usize {
        self.subs.lock().unwrap().values().map(Vec::len).sum()
    }

    fn remove(&self, channel: &ChannelId, id: u64) {
        if let Some(v) = self.subs.lock().unwrap().get_mut(channel) {
            v.retain(|(i, _)| *i != id);
        }
    }
}

#[derive(Clone)]
struct MemTransport(Arc<Hub>);

impl fmt::Debug for MemTransport {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("MemTransport")
    }
}

fn refused(hub: &Hub, op: Op, code: ErrorCode) -> TransportError {
    let offers = match code {
        ErrorCode::AdmissionRequired | ErrorCode::AdmissionRejected => hub.relay.offers(op),
        _ => Vec::new(),
    };
    TransportError::Relay { code, offers }
}

impl RelayTransport for MemTransport {
    fn info(&self) -> BoxFuture<'_, Result<Info, TransportError>> {
        let r = if self.0.info { Ok(self.0.relay.info()) } else { Err(TransportError::relay(ErrorCode::NotFound)) };
        Box::pin(async move { r })
    }

    fn connect(&self, request: LogicalRequest) -> BoxFuture<'_, Result<Box<dyn RelayConnection>, TransportError>> {
        let hub = self.0.clone();
        Box::pin(async move {
            hub.connects.fetch_add(1, Ordering::SeqCst);
            let sub = hub.relay.connect(&request, &Source(vec![1])).map_err(|c| refused(&hub, Op::Connect, c))?;
            let id = hub.next.fetch_add(1, Ordering::SeqCst) as u64;
            let (tx, rx) = mpsc::unbounded();
            hub.subs.lock().unwrap().entry(sub.channel.clone()).or_default().push((id, tx.clone()));
            let _ = tx.unbounded_send(RelayEvent::Subscribed { expires_at: sub.expires_at });
            // The relay closes the connection at expires_at (spec §15).
            let wait = (sub.expires_at * 1000).saturating_sub(hub.clock.now_ms());
            let (h, channel) = (hub.clone(), sub.channel.clone());
            tokio::spawn(async move {
                tokio::time::sleep(Duration::from_millis(wait)).await;
                h.remove(&channel, id);
                let _ = tx.unbounded_send(RelayEvent::Closing(ErrorCode::SessionExpired));
                tx.close_channel();
            });
            Ok(Box::new(MemConn { rx, hub, id, channel: sub.channel }) as Box<dyn RelayConnection>)
        })
    }

    /// The hub's clock, as the HTTPS binding's `Date` exposes it.
    fn relay_time(&self) -> BoxFuture<'_, Option<UnixTime>> {
        let t = self.0.clock.now_ms() / 1000;
        Box::pin(async move { Some(t) })
    }
}

/// A hint that cannot be reached: every Connect is a connection failure
/// (spec §13), or a refusal with an error code.
#[derive(Debug)]
struct Broken {
    code: Option<ErrorCode>,
    attempts: AtomicUsize,
}

impl Broken {
    fn unreachable() -> Arc<Broken> {
        Arc::new(Broken { code: None, attempts: AtomicUsize::new(0) })
    }

    fn refusing(code: ErrorCode) -> Arc<Broken> {
        Arc::new(Broken { code: Some(code), attempts: AtomicUsize::new(0) })
    }
}

impl RelayTransport for Broken {
    fn info(&self) -> BoxFuture<'_, Result<Info, TransportError>> {
        Box::pin(async { Err(TransportError::Io("unreachable".into())) })
    }

    fn connect(&self, _request: LogicalRequest) -> BoxFuture<'_, Result<Box<dyn RelayConnection>, TransportError>> {
        self.attempts.fetch_add(1, Ordering::SeqCst);
        let e = match self.code {
            Some(code) => TransportError::relay(code),
            None => TransportError::Io("network unreachable (UDP blocked)".into()),
        };
        Box::pin(async move { Err(e) })
    }
}

struct MemConn {
    rx: mpsc::UnboundedReceiver<RelayEvent>,
    hub: Arc<Hub>,
    id: u64,
    channel: ChannelId,
}

impl fmt::Debug for MemConn {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("MemConn").field("id", &self.id).finish()
    }
}

impl RelayConnection for MemConn {
    fn next_event(&mut self) -> BoxFuture<'_, Option<RelayEvent>> {
        Box::pin(self.rx.next())
    }

    fn send(&self, request: LogicalRequest) -> BoxFuture<'static, Result<String, TransportError>> {
        self.hub.sends.fetch_add(1, Ordering::SeqCst);
        let r = self.hub.relay.send(&request, &Source(vec![1])).map(|r| r.message_id).map_err(|c| refused(&self.hub, Op::Send, c));
        Box::pin(async move { r })
    }

    fn close(&mut self) -> BoxFuture<'_, ()> {
        self.hub.remove(&self.channel, self.id);
        self.rx.close();
        Box::pin(async {})
    }
}

fn cont() -> SessionConfig {
    SessionConfig { presence: Presence::Continuous, ..SessionConfig::default() }
}

fn client(bundle: CredentialBundle, hub: &Arc<Hub>, config: SessionConfig, admission: impl AdmissionProvider + 'static) -> Client {
    Client::builder()
        .bundle(bundle)
        .transport(Arc::new(MemTransport(hub.clone())))
        .session_config(config)
        .admission(admission)
        .clock(Arc::new(hub.clock.clone()))
        .build()
        .unwrap()
}

#[tokio::test(start_paused = true)]
async fn two_clients_rendezvous_then_talk_on_the_data_channel() {
    let hub = Hub::new(Config::default(), Policy::default(), true, TokioClock::new());
    let (ib, rb) = siggy_room_client::pk::create_room(EXPIRY, vec![]);
    let (pa, pb) = FakePeerPair::new();
    let ci = client(ib, &hub, cont(), NoAdmission);
    let cr = client(rb, &hub, cont(), NoAdmission);
    assert_eq!(ci.role(), siggy_proto::Role::Initiator);
    let (a, b) = tokio::join!(ci.run(pa), async {
        tokio::time::sleep(Duration::from_secs(3)).await;
        cr.run(pb).await
    });
    let (mut a, mut b) = (a.unwrap(), b.unwrap());
    assert!(a.session().is_done() && b.session().is_done());
    // Both relay connections are closed after handover (spec §14).
    assert_eq!(hub.live(), 0);
    assert_eq!(hub.connects.load(Ordering::SeqCst), 2);
    let sends = hub.sends.load(Ordering::SeqCst);
    // Application signaling on the data channel, not via the relay.
    a.send_app(b"ping".to_vec()).await.unwrap();
    assert_eq!(b.next_app().await.unwrap(), b"ping");
    b.send_app(b"pong".to_vec()).await.unwrap();
    assert_eq!(a.next_app().await.unwrap(), b"pong");
    assert_eq!(hub.sends.load(Ordering::SeqCst), sends);
    assert!(a.peer().is_open());
    // Closing tells the peer.
    a.close(0, "bye").await;
    assert_eq!(b.next_app().await.unwrap_err(), ClientError::PeerClosed { code: 0, reason: "bye".into() });
    assert_eq!(a.send_app(vec![1]).await.unwrap_err(), ClientError::Closed);
    let _ = format!("{a:?}");
    let _pc = b.into_peer();
}

/// Spec §11.5: the driver reads `Info.max_ciphertext` once, after the first
/// successful Connect, and the session pads and fragments against it.
#[tokio::test(start_paused = true)]
async fn the_deployments_ciphertext_limit_comes_from_info() {
    let hub = Hub::new(Config { max_ciphertext: 4_000, ..Config::default() }, Policy::default(), true, TokioClock::new());
    let (ib, rb) = siggy_room_client::pk::create_room(EXPIRY, vec![]);
    let (pa, pb) = FakePeerPair::new();
    let ci = client(ib, &hub, cont(), NoAdmission);
    let cr = client(rb, &hub, SessionConfig { max_ciphertext: 3_000, ..cont() }, NoAdmission);
    let (a, b) = tokio::join!(ci.run(pa), cr.run(pb));
    let (a, b) = (a.unwrap(), b.unwrap());
    assert_eq!(a.session().max_ciphertext(), 4_000, "from Info");
    assert_eq!(b.session().max_ciphertext(), 3_000, "the configured limit is lower");
    // Without Info, the configured limit stays.
    let hub = Hub::new(Config::default(), Policy::default(), false, TokioClock::new());
    let (ib, rb) = siggy_room_client::pk::create_room(EXPIRY, vec![]);
    let (pa, pb) = FakePeerPair::new();
    let ci = client(ib, &hub, cont(), NoAdmission);
    let cr = client(rb, &hub, cont(), NoAdmission);
    let (a, _) = tokio::join!(ci.run(pa), cr.run(pb));
    assert_eq!(a.unwrap().session().max_ciphertext(), siggy_proto::MAX_CIPHERTEXT);
}

/// A transport whose `Info` answers after `delay`, or never.
#[derive(Debug)]
struct SlowInfo {
    inner: MemTransport,
    delay: Option<Duration>,
}

impl RelayTransport for SlowInfo {
    fn info(&self) -> BoxFuture<'_, Result<Info, TransportError>> {
        Box::pin(async move {
            match self.delay {
                Some(d) => tokio::time::sleep(d).await,
                None => futures::future::pending::<()>().await,
            }
            self.inner.info().await
        })
    }

    fn connect(&self, request: LogicalRequest) -> BoxFuture<'_, Result<Box<dyn RelayConnection>, TransportError>> {
        self.inner.connect(request)
    }
}

/// Spec §11.5, §12.3: the session learns the deployment's limit before it
/// seals anything, because the driver reads `Info` before it reports
/// `Subscribed`, for at most `INFO_TIMEOUT`. A relay that refuses every
/// envelope above 200 bytes still sees the rendezvous complete, with a slow
/// `Info`, and with none at all when the configured limit is right.
#[tokio::test(start_paused = true)]
async fn the_ciphertext_limit_is_known_before_the_first_seal() {
    for (delay, configured) in [(Some(Duration::from_millis(1_500)), siggy_proto::MAX_CIPHERTEXT), (None, 200)] {
        let hub = Hub::new(Config { max_ciphertext: 200, ..Config::default() }, Policy::default(), true, TokioClock::new());
        let (ib, rb) = siggy_room_client::pk::create_room(EXPIRY, vec![]);
        let (pa, pb) = FakePeerPair::new();
        let build = |bundle| {
            Client::builder()
                .bundle(bundle)
                .transport(Arc::new(SlowInfo { inner: MemTransport(hub.clone()), delay }))
                .session_config(SessionConfig { max_ciphertext: configured, ..cont() })
                .clock(Arc::new(hub.clock.clone()))
                .build()
                .unwrap()
        };
        let start = tokio::time::Instant::now();
        let (a, b) = tokio::join!(build(ib).run(pa), build(rb).run(pb));
        let (a, b) = (a.unwrap(), b.unwrap());
        assert_eq!((a.session().max_ciphertext(), b.session().max_ciphertext()), (200, 200), "{delay:?}");
        // Subscribed waited for Info, at most INFO_TIMEOUT.
        let waited = start.elapsed();
        assert!(waited >= delay.unwrap_or(INFO_TIMEOUT), "{waited:?}");
        assert!(waited < INFO_TIMEOUT + Duration::from_secs(1), "{waited:?}");
    }
}

#[tokio::test(start_paused = true)]
async fn rollover_keeps_a_long_negotiation_alive() {
    let config = Config { max_connection_age: 30, ..Config::default() };
    let hub = Hub::new(config, Policy::default(), false, TokioClock::new());
    let (ib, rb) = siggy_room_client::pk::create_room(EXPIRY, vec![]);
    let (pa, pb) = FakePeerPair::new();
    pa.set_reachable(false);
    let net = pa.clone();
    tokio::spawn(async move {
        tokio::time::sleep(Duration::from_secs(50)).await;
        net.set_reachable(true);
    });
    let ci = client(ib, &hub, cont(), NoAdmission);
    let cr = client(rb, &hub, cont(), NoAdmission);
    let (a, b) = tokio::join!(ci.run(pa), cr.run(pb));
    let (a, b) = (a.unwrap(), b.unwrap());
    assert!(a.session().is_done() && b.session().is_done());
    // 30 s connections over ~50 s of contact: each peer rolled over.
    assert!(hub.connects.load(Ordering::SeqCst) >= 6, "{}", hub.connects.load(Ordering::SeqCst));
    assert_eq!(hub.live(), 0);
}

fn pow_policy() -> Policy {
    Policy {
        connect: vec![PolicyEntry::new(Arc::new(siggy_admission_pow::PowScheme { bits: 8 }))],
        send: vec![PolicyEntry::new(Arc::new(siggy_admission_pow::PowScheme { bits: 3 }))],
        ..Policy::default()
    }
}

#[tokio::test(start_paused = true)]
async fn pow_parameters_from_info() {
    let hub = Hub::new(Config::default(), pow_policy(), true, TokioClock::new());
    let (ib, rb) = siggy_room_client::pk::create_room(EXPIRY, vec![]);
    let (pa, pb) = FakePeerPair::new();
    let ci = client(ib, &hub, cont(), PowProvider::from_offers());
    let cr = client(rb, &hub, cont(), PowProvider::from_offers());
    let (a, b) = tokio::join!(ci.run(pa), cr.run(pb));
    assert!(a.unwrap().session().is_done());
    assert!(b.unwrap().session().is_done());
}

#[tokio::test(start_paused = true)]
async fn pow_without_info_uses_the_configured_fallback() {
    let hub = Hub::new(Config::default(), pow_policy(), false, TokioClock::new());
    let (ib, rb) = siggy_room_client::pk::create_room(EXPIRY, vec![]);
    let (pa, pb) = FakePeerPair::new();
    let ci = client(ib, &hub, cont(), PowProvider::with_fallback(Some(8), Some(3)));
    let cr = client(rb, &hub, cont(), PowProvider::with_fallback(Some(8), Some(3)));
    let (a, b) = tokio::join!(ci.run(pa), cr.run(pb));
    assert!(a.unwrap().session().is_done());
    assert!(b.unwrap().session().is_done());
}

#[tokio::test(start_paused = true)]
async fn a_mismatched_admission_strategy_fails_clearly() {
    let hub = Hub::new(Config::default(), pow_policy(), false, TokioClock::new());
    let (ib, _) = siggy_room_client::pk::create_room(EXPIRY, vec![]);
    let (pa, _pb) = FakePeerPair::new();
    let err = client(ib, &hub, cont(), PowProvider::from_offers()).run(pa).await.unwrap_err();
    assert_eq!(err, ClientError::Failed(FailReason::Relay(ErrorCode::AdmissionRequired)));
    assert!(err.to_string().contains("admission_required"));
    // Retried once (binding-https-ws.md §5), then failed.
    assert_eq!(hub.connects.load(Ordering::SeqCst), 2);
}

#[tokio::test(start_paused = true)]
async fn expired_authorization_fails() {
    let clock = TokioClock::new();
    let hub = Hub::new(Config::default(), Policy::default(), false, clock);
    let (ib, _) = siggy_room_client::pk::create_room(T0 / 1000 + 20, vec![]);
    let (pa, _pb) = FakePeerPair::new();
    let err = client(ib, &hub, cont(), NoAdmission).run(pa).await.unwrap_err();
    assert_eq!(err, ClientError::Failed(FailReason::AuthorizationExpired));
}

#[tokio::test(start_paused = true)]
async fn presence_schedule_through_the_driver() {
    let hub = Hub::new(Config::default(), Policy::default(), false, TokioClock::new());
    let (ib, rb) = siggy_room_client::pk::create_room(EXPIRY, vec![]);
    let (pa, pb) = FakePeerPair::new();
    let sched = SessionConfig::default();
    let ci = client(ib, &hub, sched, NoAdmission);
    let cr = client(rb, &hub, sched, NoAdmission);
    let started = hub.clock.now_ms();
    let (a, b) = tokio::join!(ci.run(pa), async {
        tokio::time::sleep(Duration::from_secs(7 * 60)).await;
        cr.run(pb).await
    });
    let a = a.unwrap();
    assert!(b.unwrap().session().is_done());
    // The initiator waited at levels 0..3 and met the responder within its
    // period (at most 4 minutes here) after the responder arrived.
    let waited = hub.clock.now_ms() - started - 7 * 60_000;
    assert!(waited <= (crate::schedule::period(3) + 30) * 1000, "{waited}");
    assert!(a.session().is_done());
    // Connections only during windows: far fewer than continuous presence.
    assert!(hub.connects.load(Ordering::SeqCst) < 16, "{}", hub.connects.load(Ordering::SeqCst));
}

#[tokio::test(start_paused = true)]
async fn falls_back_to_the_next_hint_after_a_connection_failure() {
    let hub = Hub::new(Config::default(), Policy::default(), true, TokioClock::new());
    let (ib, rb) = siggy_room_client::pk::create_room(EXPIRY, vec![]);
    let (pa, pb) = FakePeerPair::new();
    let wt = Broken::unreachable();
    let build = |bundle, broken: &Arc<Broken>| {
        Client::builder()
            .bundle(bundle)
            .transports(vec![broken.clone(), Arc::new(MemTransport(hub.clone()))])
            .session_config(cont())
            .clock(Arc::new(hub.clock.clone()))
            .build()
            .unwrap()
    };
    let (ci, cr) = (build(ib, &wt), build(rb, &wt));
    let (a, b) = tokio::join!(ci.run(pa), cr.run(pb));
    let (a, b) = (a.unwrap(), b.unwrap());
    assert!(a.session().is_done() && b.session().is_done());
    // Each peer tried the unreachable hint once, then the next hint of the
    // same deployment, and kept using it.
    assert_eq!(wt.attempts.load(Ordering::SeqCst), 2);
    assert_eq!(hub.connects.load(Ordering::SeqCst), 2);
    assert_eq!(a.hint(), 1);
}

#[tokio::test(start_paused = true)]
async fn no_fallback_after_an_error_code() {
    // unauthorized, clock_skew or an admission error would be the same on
    // every hint of the deployment (spec §13).
    let hub = Hub::new(Config::default(), Policy::default(), true, TokioClock::new());
    let (ib, _) = siggy_room_client::pk::create_room(EXPIRY, vec![]);
    let (pa, _pb) = FakePeerPair::new();
    let first = Broken::refusing(ErrorCode::Unauthorized);
    let err = Client::builder()
        .bundle(ib)
        .transports(vec![first.clone(), Arc::new(MemTransport(hub.clone()))])
        .session_config(cont())
        .clock(Arc::new(hub.clock.clone()))
        .build()
        .unwrap()
        .run(pa)
        .await
        .unwrap_err();
    assert_eq!(err, ClientError::Failed(FailReason::Relay(ErrorCode::Unauthorized)));
    assert_eq!(first.attempts.load(Ordering::SeqCst), 2, "retried once, on the same hint");
    assert_eq!(hub.connects.load(Ordering::SeqCst), 0, "the next hint was never tried");
}

#[tokio::test(start_paused = true)]
async fn every_hint_unreachable_backs_off_and_retries() {
    let (ib, _) = siggy_room_client::pk::create_room(T0 / 1000 + 20, vec![]);
    let (pa, _pb) = FakePeerPair::new();
    let (a, b) = (Broken::unreachable(), Broken::unreachable());
    let clock = TokioClock::new();
    let err = Client::builder()
        .bundle(ib)
        .transports(vec![a.clone(), b.clone()])
        .session_config(cont())
        .clock(Arc::new(clock))
        .build()
        .unwrap()
        .run(pa)
        .await
        .unwrap_err();
    // The capability expired while the relay stayed unreachable: a terminal
    // expired event, not an endless retry (W3C-F8 parity).
    assert_eq!(err, ClientError::Failed(FailReason::AuthorizationExpired));
    let (na, nb) = (a.attempts.load(Ordering::SeqCst), b.attempts.load(Ordering::SeqCst));
    assert!(na >= 3 && nb >= 3 && na.abs_diff(nb) <= 1, "{na} {nb}");
    assert!(na < 20, "reconnects back off: {na}");
}

#[tokio::test(start_paused = true)]
async fn clock_skew_reports_the_relays_offset() {
    /// A device clock `.1` ms off the relay's.
    #[derive(Debug)]
    struct Skewed(TokioClock, i64);
    impl Clock for Skewed {
        fn now_ms(&self) -> Millis {
            self.0.now_ms().checked_add_signed(self.1).unwrap()
        }
    }
    // The offset is the device clock minus the relay's, as in the TS SDK
    // (spec §9): negative when the device is behind, positive when ahead.
    for (skew_ms, offset, text) in [(-300_000, -300, "300 s behind"), (300_000, 300, "300 s ahead")] {
        let hub = Hub::new(Config::default(), Policy::default(), true, TokioClock::new());
        let (ib, _) = siggy_room_client::pk::create_room(EXPIRY, vec![]);
        let (pa, _pb) = FakePeerPair::new();
        let events = Arc::new(Mutex::new(Vec::new()));
        let seen = events.clone();
        let err = Client::builder()
            .bundle(ib)
            .transport(Arc::new(MemTransport(hub.clone())))
            .session_config(cont())
            .clock(Arc::new(Skewed(hub.clock.clone(), skew_ms)))
            .on_event(move |e| seen.lock().unwrap().push(e.clone()))
            .build()
            .unwrap()
            .run(pa)
            .await
            .unwrap_err();
        assert_eq!(err, ClientError::ClockSkew { offset: Some(offset) });
        assert!(err.to_string().contains(text), "{err}");
        assert_eq!(*events.lock().unwrap(), [Event::ClockSkew { offset: Some(offset) }]);
        // A diagnostic only: every request carried the device's own time,
        // and was refused.
        assert_eq!(hub.connects.load(Ordering::SeqCst), 2);
    }
    assert!(ClientError::ClockSkew { offset: None }.to_string().contains("clock"));
}

#[tokio::test(start_paused = true)]
async fn the_short_authentication_string_after_handover() {
    let hub = Hub::new(Config::default(), Policy::default(), true, TokioClock::new());
    let (ib, rb) = siggy_room_client::pk::create_room(EXPIRY, vec![]);
    let (pa, pb) = FakePeerPair::new();
    let events = Arc::new(Mutex::new(Vec::new()));
    let seen = events.clone();
    let ci = Client::builder()
        .bundle(ib)
        .transport(Arc::new(MemTransport(hub.clone())))
        .session_config(cont())
        .clock(Arc::new(hub.clock.clone()))
        .on_event(move |e| seen.lock().unwrap().push(e.clone()))
        .build()
        .unwrap();
    let cr = client(rb, &hub, cont(), NoAdmission);
    let (a, b) = tokio::join!(ci.run(pa), cr.run(pb));
    let (mut a, mut b) = (a.unwrap(), b.unwrap());
    let (sa, sb) = tokio::join!(a.wait_sas(), b.wait_sas());
    let (ca, cb) = (sa.unwrap().unwrap(), sb.unwrap().unwrap());
    assert_eq!(ca, cb, "both peers show the same code");
    assert_eq!(ca.to_string().len(), 9);
    assert_eq!(a.sas(), Some(Ok(ca)));
    assert_eq!(*events.lock().unwrap(), [Event::Sas(ca)]);
    assert_eq!(b.take_events(), [Event::Sas(cb)]);
    assert!(b.take_events().is_empty());
    // The data channel keeps working.
    a.send_app(b"after".to_vec()).await.unwrap();
    assert_eq!(b.next_app().await.unwrap(), b"after");
}

#[test]
fn deployment_hints_follow_the_first_usable_one() {
    use siggy_e2e::RelayHint;
    let h = |binding: u64, url: &str| RelayHint { binding, base_url: url.into(), ticket: None };
    let hints = [
        h(9, "https://a.example"),
        h(1, "https://b.example"),
        h(0, "https://a.example"),
        h(0, "https://b.example"),
        h(1, "https://b.example"),
        h(1, "https://a.example"),
    ];
    let supported = |r: &RelayHint| (r.binding < 2).then(|| (r.binding, r.base_url.clone()));
    assert_eq!(
        deployment_hints(&hints, supported),
        [(1, "https://b.example".to_owned()), (0, "https://b.example".to_owned()), (1, "https://b.example".to_owned())]
    );
    // A refused first hint (plain http off loopback) is skipped entirely.
    let hints = [h(0, "http://relay.example"), h(0, "https://c.example"), h(1, "https://c.example")];
    let https_only = |r: &RelayHint| r.base_url.starts_with("https://").then_some(r.binding);
    assert_eq!(deployment_hints(&hints, https_only), [0, 1]);
    assert!(deployment_hints(&[], https_only).is_empty());
    // A trailing slash doesn't make another deployment.
    let hints = [h(1, "https://c.example/"), h(0, "https://c.example"), h(0, "https://d.example")];
    assert_eq!(deployment_hints(&hints, https_only), [1, 0]);
}

#[test]
fn builder_errors_and_bindings() {
    assert_eq!(Client::builder().build().unwrap_err(), ClientError::MissingBundle);
    let (ib, _) = siggy_room_client::pk::create_room(EXPIRY, vec![]);
    assert_eq!(Client::builder().bundle(ib).build().unwrap_err(), ClientError::NoRelay);
    let (mut ib, _) = siggy_room_client::pk::create_room(EXPIRY, vec![]);
    ib.client_credential[3] ^= 1;
    assert!(matches!(Client::builder().bundle(ib).relay("https://x", Binding::Ws).build(), Err(ClientError::Credential(_))));
    // A hint with an unknown binding only is no relay.
    let hint = siggy_e2e::RelayHint { binding: 9, base_url: "https://x".into(), ticket: None };
    let (ib, _) = siggy_room_client::pk::create_room(EXPIRY, vec![hint]);
    assert_eq!(Client::builder().bundle(ib).build().unwrap_err(), ClientError::NoRelay);
    for b in [Binding::Ws, Binding::Wt] {
        assert_eq!(Binding::from_id(b.id()), Some(b));
    }
    assert_eq!(Binding::from_id(7), None);
    assert!(!ClientError::NoRelay.to_string().is_empty());
    assert!(format!("{:?}", Client::builder().presence(Presence::Continuous)).contains("Continuous"));
    // Waiting on demand with no doorbell would never connect.
    let (ib, _) = siggy_room_client::pk::create_room(EXPIRY, vec![]);
    let on_demand = Client::builder()
        .bundle(ib)
        .transport(Arc::new(MemTransport(Hub::new(Config::default(), Policy::default(), false, TokioClock::new()))))
        .presence(Presence::OnDemand);
    assert_eq!(on_demand.build().unwrap_err(), ClientError::Config("on-demand presence needs a doorbell"));
}

#[test]
fn builder_picks_the_first_supported_hint() {
    let hints = vec![
        siggy_e2e::RelayHint { binding: 9, base_url: "https://unknown.example".into(), ticket: None },
        siggy_e2e::RelayHint { binding: siggy_e2e::BINDING_WSPOST, base_url: "https://relay.example".into(), ticket: None },
    ];
    let (ib, _) = siggy_room_client::pk::create_room(EXPIRY, hints);
    let result = Client::builder().bundle(ib).build();
    if Binding::Ws.supported() {
        let c = result.unwrap();
        assert!(format!("{c:?}").contains("relay.example"));
    } else {
        assert_eq!(result.unwrap_err(), ClientError::NoRelay);
    }
}

/// The doorbell machine and the session through one seam. The
/// initiator waits on the presence schedule with a doorbell; the responder
/// arrives two hours later and rings; the initiator, at level 6 by then,
/// attempts at once, and both reach handover within seconds of the
/// responder's start, not at the initiator's next slot (up to 32 minutes).
#[tokio::test(start_paused = true)]
async fn a_ring_brings_the_waiting_peer_and_both_reach_handover() {
    use crate::testkit::doorbell::DoorbellHub;
    let hub = Hub::new(Config::default(), Policy::default(), false, TokioClock::new());
    let bells = DoorbellHub::new(Arc::new(hub.clock.clone()));
    let (ib, rb) = siggy_room_client::pk::create_room(EXPIRY, vec![]);
    let (pa, pb) = FakePeerPair::new();
    let with_bell = |bundle: CredentialBundle, role| {
        Client::builder()
            .bundle(bundle)
            .transport(Arc::new(MemTransport(hub.clone())))
            .doorbell(bells.transport(role))
            .doorbell_config(siggy_doorbell::Config { peer_rings: true, ..siggy_doorbell::Config::DEFAULT })
            .clock(Arc::new(hub.clock.clone()))
            .build()
            .unwrap()
    };
    let ci = with_bell(ib, siggy_proto::Role::Initiator);
    let cr = with_bell(rb, siggy_proto::Role::Responder);
    let arrival = Arc::new(std::sync::atomic::AtomicU64::new(0));
    let (a, b) = tokio::join!(
        async {
            let mut d = ci.driver(pa).unwrap();
            d.run_until_done().await.map(|()| d)
        },
        async {
            tokio::time::sleep(Duration::from_secs(2 * 3600)).await;
            arrival.store(hub.clock.now_ms(), Ordering::SeqCst);
            cr.run(pb).await
        }
    );
    let (a, b) = (a.unwrap(), b.unwrap());
    assert!(a.session().is_done() && b.session().is_done());
    let took = hub.clock.now_ms() - arrival.load(Ordering::SeqCst);
    assert!(took < 10_000, "handover {took} ms after the second arrival");
    // The responder rang; the initiator listened and never needed to ring
    // for this (it rang only when it started waiting, two hours earlier).
    assert!(bells.rings[1].load(Ordering::SeqCst) >= 1);
    assert!(bells.listens.load(Ordering::SeqCst) >= 1);
    // While healthy it waited at level 6: about 4 windows an hour after the
    // first half hour, not the 7 or so of level 5 (specs/doorbell.md §8).
    let connects = hub.connects.load(Ordering::SeqCst);
    assert!(connects < 20, "{connects} connections");
    assert_eq!(a.doorbell().map(|d| d.max_level()), Some(6));
}

// ---------------------------------------------------------------------------
// The relay's doorbell, in memory: relay-core's Listen and Ring
// behind a seam transport, on tokio's paused clock.

impl Hub {
    /// A relay that also offers the doorbell (specs/doorbell-relay.md).
    fn with_doorbell(clock: TokioClock) -> Arc<Hub> {
        let subs = Subscribers::default();
        let relay = Relay::new(
            Config::default(),
            vec![Box::new(PkScheme)],
            Policy::default(),
            StaticChannelKey::new([3; 32]),
            clock.clone(),
            HubPublisher(subs.clone()),
            NoLimits,
        )
        .with_doorbell(siggy_relay_core::DoorbellConfig::default())
        .unwrap();
        Arc::new(Hub {
            relay,
            subs,
            clock,
            info: false,
            next: AtomicUsize::new(1),
            connects: AtomicUsize::new(0),
            sends: AtomicUsize::new(0),
        })
    }
}

/// The relay's doorbell for one peer: Listen and Ring as signed requests to
/// relay-core, as the WebSocket client builds them.
struct MemRelayDoorbell {
    hub: Arc<Hub>,
    room: Arc<dyn ClientRoomScheme>,
    attempts: Arc<AtomicUsize>,
    listens: Arc<AtomicUsize>,
    rings: Arc<AtomicUsize>,
}

impl fmt::Debug for MemRelayDoorbell {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("MemRelayDoorbell")
    }
}

impl seam::Transport for MemRelayDoorbell {
    fn capabilities(&self) -> seam::Capabilities {
        seam::Capabilities {
            protocols: seam::Protocols { signaller: false, doorbell: true },
            hold: seam::Hold::Granted { min: 300 },
            confirms_subscription: true,
            publish_needs_subscription: false,
            max_payload: 32,
            keepalive: seam::Keepalive::ProtocolPing,
            wait_cost: seam::WaitCost { per_subscription: true, per_hour_held: false, per_keepalive: false },
        }
    }

    fn subscribe(&self, request: Request, _hold: HoldRequest) -> BoxFuture<'_, Result<Box<dyn Subscription>, TransportError>> {
        Box::pin(async move {
            assert_eq!(request, Request::Doorbell(DoorbellRequest::Listen));
            self.attempts.fetch_add(1, Ordering::SeqCst);
            let req = request::listen(&*self.room, &NoAdmission, None, self.hub.clock.now_ms() / 1000).unwrap();
            let listening = self.hub.relay.listen(&req, &Source(vec![1])).map_err(TransportError::relay)?;
            self.listens.fetch_add(1, Ordering::SeqCst);
            let id = self.hub.next.fetch_add(1, Ordering::SeqCst) as u64;
            let (tx, rx) = mpsc::unbounded();
            self.hub.subs.lock().unwrap().entry(listening.channel.clone()).or_default().push((id, tx.clone()));
            let _ = tx.unbounded_send(RelayEvent::Subscribed { expires_at: listening.expires_at });
            let wait = (listening.expires_at * 1000).saturating_sub(self.hub.clock.now_ms());
            let (h, channel) = (self.hub.clone(), listening.channel.clone());
            tokio::spawn(async move {
                tokio::time::sleep(Duration::from_millis(wait)).await;
                h.remove(&channel, id);
                let _ = tx.unbounded_send(RelayEvent::Closing(ErrorCode::SessionExpired));
                tx.close_channel();
            });
            Ok(Box::new(MemListen { rx, hub: self.hub.clone(), id, channel: listening.channel, pongs: 0 }) as Box<dyn Subscription>)
        })
    }

    fn publish(&self, request: Request) -> BoxFuture<'static, Result<seam::Receipt, TransportError>> {
        let Request::Doorbell(DoorbellRequest::Ring(bytes)) = request else { panic!("not a ring") };
        let req = request::ring(&*self.room, &NoAdmission, None, bytes).unwrap().unwrap();
        self.rings.fetch_add(1, Ordering::SeqCst);
        let r = self.hub.relay.ring(&req, &Source(vec![1])).map(|_| seam::Receipt::default()).map_err(TransportError::relay);
        Box::pin(async move { r })
    }
}

struct MemListen {
    rx: mpsc::UnboundedReceiver<RelayEvent>,
    hub: Arc<Hub>,
    id: u64,
    channel: ChannelId,
    pongs: usize,
}

impl fmt::Debug for MemListen {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("MemListen").field("id", &self.id).finish()
    }
}

impl Subscription for MemListen {
    fn next_event(&mut self) -> BoxFuture<'_, Option<seam::Event>> {
        Box::pin(async move {
            if self.pongs > 0 {
                self.pongs -= 1;
                return Some(seam::Event::KeepaliveAnswered);
            }
            match self.rx.next().await? {
                RelayEvent::Subscribed { expires_at } => Some(seam::Event::Subscribed { expires_at }),
                RelayEvent::Deliver(ring) => Some(seam::Event::Delivered(ring)),
                RelayEvent::Closing(code) => Some(seam::Event::Closed(code)),
            }
        })
    }

    fn publish(&self, _request: Request) -> BoxFuture<'static, Result<seam::Receipt, TransportError>> {
        Box::pin(async { Err(TransportError::Closed) })
    }

    fn keepalive(&mut self) -> BoxFuture<'_, Result<(), TransportError>> {
        self.pongs += 1;
        Box::pin(async { Ok(()) })
    }

    fn close(&mut self) -> BoxFuture<'_, ()> {
        self.hub.remove(&self.channel, self.id);
        self.rx.close();
        Box::pin(async {})
    }
}

/// On a fake clock: a peer listens on the relay's doorbell for six
/// hours with nothing but one renewal at four, holding no signaller connection
/// after its first attempt; the other arrives, rings, and both reach handover
/// at once.
#[tokio::test(start_paused = true)]
async fn a_peer_listens_on_the_relay_for_hours_and_hears_the_ring() {
    let hub = Hub::with_doorbell(TokioClock::new());
    let (ib, rb) = siggy_room_client::pk::create_room(EXPIRY, vec![]);
    let (pa, pb) = FakePeerPair::new();
    let counters: Vec<(Arc<AtomicUsize>, Arc<AtomicUsize>)> = (0..2).map(|_| Default::default()).collect();
    let build = |bundle: CredentialBundle, presence: Presence, k: usize| {
        let room: Arc<dyn ClientRoomScheme> = Arc::new(Ed25519Client::from_bundle(&bundle).unwrap());
        let bell = MemRelayDoorbell {
            hub: hub.clone(),
            room,
            attempts: Default::default(),
            listens: counters[k].0.clone(),
            rings: counters[k].1.clone(),
        };
        Client::builder()
            .bundle(bundle)
            .transport(Arc::new(MemTransport(hub.clone())))
            .presence(presence)
            .doorbell(Arc::new(bell))
            .doorbell_config(siggy_doorbell::Config { peer_rings: true, ..siggy_doorbell::Config::DEFAULT })
            .clock(Arc::new(hub.clock.clone()))
            .build()
            .unwrap()
    };
    let waiter = build(rb, Presence::OnDemand, 0);
    let arriving = build(ib, Presence::default(), 1);
    let arrival = Arc::new(std::sync::atomic::AtomicU64::new(0));
    let connects_before = Arc::new(AtomicUsize::new(usize::MAX));
    let (a, b) = tokio::join!(waiter.run(pa), async {
        tokio::time::sleep(Duration::from_secs(6 * 3600)).await;
        arrival.store(hub.clock.now_ms(), Ordering::SeqCst);
        connects_before.store(hub.connects.load(Ordering::SeqCst), Ordering::SeqCst);
        arriving.run(pb).await
    });
    let (a, b) = (a.unwrap(), b.unwrap());
    assert!(a.session().is_done() && b.session().is_done());
    let took = hub.clock.now_ms() - arrival.load(Ordering::SeqCst);
    assert!(took < 2_000, "handover {took} ms after the second arrival");
    // Six hours of waiting: one Listen and one renewal (four-hour age), and
    // no signaller connection but the attempt it made when it started.
    assert_eq!(counters[0].0.load(Ordering::SeqCst), 2, "listens of the waiter");
    assert_eq!(connects_before.load(Ordering::SeqCst), 1, "the waiter's signaller connections in six hours");
    assert!(counters[1].1.load(Ordering::SeqCst) >= 1, "the arriving peer rang");
}

/// A relay that does not offer the doorbell answers a Listen with
/// `not_found` (specs/doorbell-relay.md §4.5): the waiter asks once and never
/// again, rings no more, and having waited on the doorbell alone returns
/// to the presence schedule, where the other peer finds it.
#[tokio::test(start_paused = true)]
async fn a_relay_without_the_doorbell_sends_the_waiter_back_to_the_schedule() {
    let hub = Hub::new(Config::default(), Policy::default(), false, TokioClock::new());
    let (ib, rb) = siggy_room_client::pk::create_room(EXPIRY, vec![]);
    let (pa, pb) = FakePeerPair::new();
    let attempts = Arc::new(AtomicUsize::new(0));
    let rings = Arc::new(AtomicUsize::new(0));
    let room: Arc<dyn ClientRoomScheme> = Arc::new(Ed25519Client::from_bundle(&rb).unwrap());
    let bell = MemRelayDoorbell { hub: hub.clone(), room, attempts: attempts.clone(), listens: Default::default(), rings: rings.clone() };
    let waiter = Client::builder()
        .bundle(rb)
        .transport(Arc::new(MemTransport(hub.clone())))
        .presence(Presence::OnDemand)
        .doorbell(Arc::new(bell))
        .clock(Arc::new(hub.clock.clone()))
        .build()
        .unwrap();
    let arriving =
        Client::builder().bundle(ib).transport(Arc::new(MemTransport(hub.clone()))).clock(Arc::new(hub.clock.clone())).build().unwrap();
    let arrival = Arc::new(std::sync::atomic::AtomicU64::new(0));
    // Without the fallback the waiter would never connect: bounded, so that
    // such a failure ends.
    let meeting = async {
        tokio::join!(waiter.run(pa), async {
            tokio::time::sleep(Duration::from_secs(2 * 3600)).await;
            arrival.store(hub.clock.now_ms(), Ordering::SeqCst);
            arriving.run(pb).await
        })
    };
    let (a, b) = tokio::time::timeout(Duration::from_secs(4 * 3600), meeting).await.expect("the peers meet");
    let (a, b) = (a.unwrap(), b.unwrap());
    assert!(a.session().is_done() && b.session().is_done());
    assert_eq!(attempts.load(Ordering::SeqCst), 1, "Listens asked of a relay without the doorbell");
    // The first ring goes out with the first Listen, before its answer.
    assert!(rings.load(Ordering::SeqCst) <= 1, "rings sent after the not_found");
    let doorbell = a.doorbell().unwrap();
    assert!(!doorbell.wanting(), "the doorbell is given up");
    let level = doorbell.config().normal_level;
    assert_eq!(a.session().schedule().map(|s| s.max_level()), Some(level), "back on the schedule at the normal level");
    let took = hub.clock.now_ms() - arrival.load(Ordering::SeqCst);
    assert!(took <= (crate::schedule::period(level) + 60) * 1000, "handover {took} ms after the second arrival");
}

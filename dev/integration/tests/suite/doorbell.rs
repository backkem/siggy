//! The doorbell through a local standalone relay on loopback
//! (specs/doorbell-relay.md): one peer waits on the relay's
//! doorbell alone, holding no signaller connection; the other starts, rings,
//! and both reach handover. Measured from the second peer's start.
//!
//! The same against another host at `SIGGY_DOORBELL_RELAY` (the
//! Workers host under its local runtime, `hosts/cloudflare/test-local.sh`),
//! ignored unless asked for.

use std::time::{Duration, Instant};

use siggy_client::transport::ws::WsOptions;
use siggy_client::{AdmissionProvider, Binding, Client, FakePeerPair, NoAdmission, PowProvider, Presence, SessionConfig};
use siggy_host_standalone::{DoorbellOptions, RunningServer};
use siggy_proto::Role;

use crate::common::*;

fn with_doorbell(server: &RunningServer, room: &Room, role: Role, presence: Presence) -> Client {
    with_doorbell_at(&server.ws_url().expect("ws"), ws_options(server), NoAdmission, room, role, presence)
}

/// A client of the host at `url`, as an application would make one: it reads
/// the relay's offers and solves the `pow` they ask (none under the local
/// runtime by default; a public deployment asks for it).
fn of_another_host(url: &str, room: &Room, role: Role, presence: Presence) -> Client {
    with_doorbell_at(url, plain(), PowProvider::from_offers(), room, role, presence)
}

fn with_doorbell_at(
    url: &str,
    options: WsOptions,
    admission: impl AdmissionProvider + 'static,
    room: &Room,
    role: Role,
    presence: Presence,
) -> Client {
    Client::builder()
        .bundle(room.bundle(role))
        .relay(url, Binding::Ws)
        .ws_options(options)
        .session_config(SessionConfig { presence, ..SessionConfig::default() })
        .admission(admission)
        .doorbell_on_relay()
        .doorbell_config(siggy_doorbell::Config { peer_rings: true, ..siggy_doorbell::Config::DEFAULT })
        .build()
        .expect("client")
}

/// Waits until `f` holds of the relay's counters.
async fn until(server: &RunningServer, what: &str, f: impl Fn(&siggy_host_standalone::Stats) -> bool) {
    let deadline = Instant::now() + Duration::from_secs(45);
    while !f(&server.stats()) {
        assert!(Instant::now() < deadline, "{what}: {:?}", server.stats());
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
}

#[tokio::test]
async fn a_peer_waiting_on_the_doorbell_alone_is_reached_in_under_two_seconds() {
    let server = start(|c| c.doorbell = Some(DoorbellOptions::default())).await;
    // Three waiting machines on the doorbell alone (doorbell.md §8). Each makes
    // its own 30-second attempt when it starts (§6.3), then holds nothing on
    // the signaller.
    let rooms: Vec<Room> = (0..3).map(|_| pk_room()).collect();
    let roles = |k: usize| if k.is_multiple_of(2) { (Role::Responder, Role::Initiator) } else { (Role::Initiator, Role::Responder) };
    let mut waiting = Vec::new();
    let mut arriving_peers = Vec::new();
    for (k, room) in rooms.iter().enumerate() {
        let (pa, pb) = FakePeerPair::new();
        let mut a = with_doorbell(&server, room, roles(k).0, Presence::OnDemand).driver(pa).expect("driver");
        waiting.push(tokio::spawn(async move {
            let r = a.run_until_done().await;
            (a, r)
        }));
        arriving_peers.push(pb);
    }
    until(&server, "the waiters listen, their first attempts over", |s| {
        s.listeners >= 3 && s.subscriptions == 0 && s.room_connections == 0
    })
    .await;
    tokio::time::sleep(Duration::from_millis(500)).await;
    let s = server.stats();
    assert_eq!(s.subscriptions, 0, "no signaller connection before the ring: {s:?}");

    let mut took = Vec::new();
    for ((k, room), (waiter, pb)) in rooms.iter().enumerate().zip(waiting.into_iter().zip(arriving_peers)) {
        let start = Instant::now();
        let mut b = tokio::time::timeout(Duration::from_secs(10), with_doorbell(&server, room, roles(k).1, Presence::default()).run(pb))
            .await
            .expect("in time")
            .expect("arriving peer");
        let (mut a, done) = tokio::time::timeout(Duration::from_secs(10), waiter).await.expect("in time").expect("task");
        let elapsed = start.elapsed();
        done.expect("waiter");
        took.push(elapsed);
        assert!(a.session().is_done() && b.session().is_done());
        talk(&mut a, &mut b).await;
        assert!(elapsed < Duration::from_secs(2), "room {k}: {elapsed:?}");
    }
    eprintln!("doorbell rendezvous, second start to handover: {took:?}");
}

/// A relay that requires proof of work on Connect and Listen (`--pow-bits`) and
/// on Send and Ring (`--send-pow-bits`, host-standalone.md §7): both peers read
/// the doorbell's offers from `DoorbellInfo` (specs/doorbell-relay.md §5.1,
/// §6), so the waiter's Listen and the arriving peer's ring are admitted, and
/// they meet as fast as without admission.
#[tokio::test]
async fn a_relay_that_requires_pow_on_listen_and_ring_still_brings_the_peers_together() {
    let server = start(|c| {
        c.doorbell = Some(DoorbellOptions::default());
        c.pow_bits = 8;
        c.send_pow_bits = 4;
    })
    .await;
    let url = format!("{}/v1/doorbell", server.ws_url().expect("ws"));
    let body = http(&server).get(url).send().await.expect("DoorbellInfo").bytes().await.expect("body");
    let bell = siggy_proto::DoorbellInfo::decode(&body).expect("canonical DoorbellInfo");
    assert_eq!((bell.policy.listen.len(), bell.policy.ring.len()), (1, 1), "pow offered on Listen and on Ring");
    let room = pk_room();
    let pow = |role: Role, presence: Presence| {
        Client::builder()
            .bundle(room.bundle(role))
            .relay(server.ws_url().expect("ws"), Binding::Ws)
            .ws_options(ws_options(&server))
            .session_config(SessionConfig { presence, ..SessionConfig::default() })
            .admission(PowProvider::from_offers())
            .doorbell_on_relay()
            .doorbell_config(siggy_doorbell::Config { peer_rings: true, ..siggy_doorbell::Config::DEFAULT })
            .build()
            .expect("client")
    };
    let (pa, pb) = FakePeerPair::new();
    let mut a = pow(Role::Responder, Presence::OnDemand).driver(pa).expect("driver");
    let waiter = tokio::spawn(async move {
        let r = a.run_until_done().await;
        (a, r)
    });
    until(&server, "the waiter listens, its first attempt over", |s| s.listeners >= 1 && s.subscriptions == 0 && s.room_connections == 0)
        .await;

    let start = Instant::now();
    let mut b = tokio::time::timeout(Duration::from_secs(10), pow(Role::Initiator, Presence::default()).run(pb))
        .await
        .expect("in time")
        .expect("arriving peer");
    let (mut a, done) = tokio::time::timeout(Duration::from_secs(10), waiter).await.expect("in time").expect("task");
    let elapsed = start.elapsed();
    done.expect("waiter");
    talk(&mut a, &mut b).await;
    eprintln!("doorbell rendezvous under pow, second start to handover: {elapsed:?}");
    assert!(elapsed < Duration::from_secs(2), "{elapsed:?}");
}

#[tokio::test]
async fn a_waiting_listener_is_refused_cleanly_when_the_relay_has_no_doorbell() {
    let server = start(|_| {}).await;
    let room = pk_room();
    let waiter = with_doorbell(&server, &room, Role::Responder, Presence::default());
    let (pa, pb) = FakePeerPair::new();
    let arriving = with_doorbell(&server, &room, Role::Initiator, Presence::default());
    // Without the relay's doorbell the schedule still brings them together
    // (doorbell.md §8): both at level 0, within seconds.
    let (a, b) = tokio::time::timeout(Duration::from_secs(60), async { tokio::join!(waiter.run(pa), arriving.run(pb)) })
        .await
        .expect("rendezvous in time");
    assert!(a.expect("waiter").session().is_done() && b.expect("arriving").session().is_done());
    assert_eq!(server.stats().listeners, 0);
}

/// One peer waits on the doorbell of the host at `SIGGY_DOORBELL_RELAY`
/// alone, past its first attempt and for `SIGGY_DOORBELL_HOLD_SECS`
/// (default 45) in all, long enough for the host to hibernate its socket;
/// the other starts, rings, and both reach handover. Both read the relay's
/// offers and solve the `pow` they ask, as an application would. Prints the
/// time from the second peer's start; fails over two seconds.
#[tokio::test]
#[ignore = "needs another host at SIGGY_DOORBELL_RELAY"]
async fn a_peer_waiting_on_another_hosts_doorbell_is_reached_in_under_two_seconds() {
    let url = std::env::var("SIGGY_DOORBELL_RELAY").expect("set SIGGY_DOORBELL_RELAY to the relay's base URL");
    let hold = std::env::var("SIGGY_DOORBELL_HOLD_SECS").ok().and_then(|s| s.parse().ok()).unwrap_or(45);
    let room = pk_room();
    let (pa, pb) = FakePeerPair::new();
    let mut a = of_another_host(&url, &room, Role::Responder, Presence::OnDemand).driver(pa).expect("driver");
    let waiter = tokio::spawn(async move {
        let r = a.run_until_done().await;
        (a, r)
    });
    // Its own 30-second attempt first (doorbell.md §6.3), then the Listen alone.
    tokio::time::sleep(Duration::from_secs(hold)).await;
    assert!(!waiter.is_finished(), "the waiter is still waiting");

    let start = Instant::now();
    let mut b = tokio::time::timeout(Duration::from_secs(10), of_another_host(&url, &room, Role::Initiator, Presence::default()).run(pb))
        .await
        .expect("in time")
        .expect("arriving peer");
    let (mut a, done) = tokio::time::timeout(Duration::from_secs(10), waiter).await.expect("in time").expect("task");
    let elapsed = start.elapsed();
    done.expect("waiter");
    assert!(a.session().is_done() && b.session().is_done());
    talk(&mut a, &mut b).await;
    eprintln!("doorbell rendezvous through {url}, after {hold} s of waiting, second start to handover: {elapsed:?}");
    assert!(elapsed < Duration::from_secs(2), "{elapsed:?}");
}

/// Plain `ws://` allowed on loopback, as the other host's local runtime
/// serves it; a deployment's `https://` is unaffected.
fn plain() -> WsOptions {
    WsOptions { allow_plain: true, ..WsOptions::default() }
}

/// A peer connection that only waits for the remote offer and reports its
/// SDP: the Rust SDK has no WebRTC of its own (crates/client `peer`), so a
/// test against a browser stops at the offer, which shows the ring was heard,
/// the attempt made and the greeting and offer opened across implementations.
struct OfferProbe {
    offer: Option<tokio::sync::oneshot::Sender<String>>,
}

impl siggy_client::PeerConnection for OfferProbe {
    fn reset(&mut self) -> futures::future::BoxFuture<'_, Result<(), siggy_client::PeerError>> {
        Box::pin(async { Ok(()) })
    }
    fn create_offer(&mut self) -> futures::future::BoxFuture<'_, Result<String, siggy_client::PeerError>> {
        Box::pin(async { Err(siggy_client::PeerError("the waiter answers; it never offers".into())) })
    }
    fn create_answer(&mut self) -> futures::future::BoxFuture<'_, Result<String, siggy_client::PeerError>> {
        // No answer: the test ends at the offer.
        Box::pin(futures::future::pending())
    }
    fn set_remote(&mut self, sdp: String, is_offer: bool) -> futures::future::BoxFuture<'_, Result<(), siggy_client::PeerError>> {
        if is_offer && let Some(tx) = self.offer.take() {
            let _ = tx.send(sdp);
        }
        Box::pin(async { Ok(()) })
    }
    fn add_candidates(
        &mut self,
        _candidates: Vec<siggy_client::Candidate>,
    ) -> futures::future::BoxFuture<'_, Result<(), siggy_client::PeerError>> {
        Box::pin(async { Ok(()) })
    }
    fn send_signaling(&mut self, _envelope: Vec<u8>) -> futures::future::BoxFuture<'_, Result<(), siggy_client::PeerError>> {
        Box::pin(async { Ok(()) })
    }
    fn next_event(&mut self) -> futures::future::BoxFuture<'_, Option<siggy_client::PeerEvent>> {
        Box::pin(futures::future::pending())
    }
}

/// The Rust client waits on the doorbell of the relay at
/// `SIGGY_DOORBELL_RELAY` alone, as the responder of the bundle in
/// `SIGGY_INTEROP_BUNDLE` (its text form, spec §4.1), past its own first
/// attempt; prints `INTEROP waiting`; and passes when the initiator's offer
/// arrives, printing `INTEROP offer`. The other peer is a browser page
/// running the TypeScript SDK, rung up by the example's end-to-end test
/// (ts/apps/example/e2e), which starts this test and opens the page
/// on the line it prints. The ring the page sends is checked by the Rust
/// machine; the greeting and the offer are sealed by the TypeScript session and
/// opened by the Rust one.
#[tokio::test]
#[ignore = "started by the example's end-to-end test, which provides the relay and the bundle"]
async fn a_rust_waiter_is_rung_by_a_typescript_page() {
    use std::io::Write as _;
    let url = std::env::var("SIGGY_DOORBELL_RELAY").expect("set SIGGY_DOORBELL_RELAY to the relay's base URL");
    let text = std::env::var("SIGGY_INTEROP_BUNDLE").expect("set SIGGY_INTEROP_BUNDLE to the waiter's credential bundle");
    let hold = std::env::var("SIGGY_DOORBELL_HOLD_SECS").ok().and_then(|s| s.parse().ok()).unwrap_or(32);
    let bundle = siggy_client::CredentialBundle::from_text(&text).expect("a credential bundle");
    let (tx, rx) = tokio::sync::oneshot::channel();
    let mut waiter = Client::builder()
        .bundle(bundle)
        .relay(&url, Binding::Ws)
        .ws_options(plain())
        .session_config(SessionConfig { presence: Presence::OnDemand, ..SessionConfig::default() })
        .admission(PowProvider::from_offers())
        .doorbell_on_relay()
        .doorbell_config(siggy_doorbell::Config { peer_rings: true, ..siggy_doorbell::Config::DEFAULT })
        .build()
        .expect("client")
        .driver(OfferProbe { offer: Some(tx) })
        .expect("driver");
    assert_eq!(waiter.session().role(), Role::Responder, "the waiter answers");
    let task = tokio::spawn(async move {
        let r = waiter.run_until_done().await;
        (waiter, r)
    });
    // Its own 30-second attempt first (doorbell.md §6.3), then the Listen alone.
    tokio::time::sleep(Duration::from_secs(hold)).await;
    assert!(!task.is_finished(), "the waiter is still waiting");
    println!("INTEROP waiting");
    std::io::stdout().flush().expect("stdout");
    let start = Instant::now();
    let offer = tokio::time::timeout(Duration::from_secs(30), rx).await.expect("an offer in time").expect("the probe");
    let elapsed = start.elapsed();
    println!("INTEROP offer {} ms after waiting was announced", elapsed.as_millis());
    std::io::stdout().flush().expect("stdout");
    assert!(offer.starts_with("v=0"), "a browser's SDP offer");
    task.abort();
}

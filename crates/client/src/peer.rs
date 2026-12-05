//! The WebRTC port (spec §13.2, §14; docs/implementation.md §5 `PeerConnection`).
//!
//! The SDK does not implement WebRTC. An application adapts its
//! `RTCPeerConnection` (webrtc-rs, libwebrtc bindings, a browser via wasm)
//! to [`PeerConnection`]. The adapter owns the signaling data channel, which
//! it creates before negotiating with exactly these parameters (spec §14):
//!
//! ```text
//! label "siggy-signaling", negotiated: true, id: 0, ordered: true (reliable)
//! ```
//!
//! [`FakePeerPair`] is an in-memory stand-in for tests: two fakes that
//! "connect" once their descriptions match and deliver data-channel messages
//! to each other.

use std::collections::VecDeque;
use std::fmt;
use std::sync::{Arc, Mutex, MutexGuard};
use std::task::{Poll, Waker};

use futures::future::BoxFuture;
use siggy_e2e::Candidate;

/// The signaling data channel label (spec §14).
pub const SIGNALING_LABEL: &str = "siggy-signaling";
/// The signaling data channel id; the channel is negotiated (spec §14).
pub const SIGNALING_CHANNEL_ID: u16 = 0;

/// Something the peer connection reports.
#[derive(Clone, PartialEq, Eq, Debug)]
#[non_exhaustive]
pub enum PeerEvent {
    /// A gathered local ICE candidate (spec §13.2 trickle ICE).
    LocalCandidate(Candidate),
    /// The signaling data channel opened (spec §14).
    SignalingOpen,
    /// A binary message arrived on the signaling data channel (spec §14).
    SignalingMessage(Vec<u8>),
    /// The application wants to renegotiate (after handover, spec §14): the
    /// driver asks for an offer and sends it on the data channel.
    NegotiationNeeded,
    /// The connection failed (ICE failure, closed data channel).
    Failed,
}

/// A peer-connection operation failed.
#[derive(Clone, PartialEq, Eq, Debug)]
pub struct PeerError(pub String);

impl fmt::Display for PeerError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "peer connection: {}", self.0)
    }
}

impl std::error::Error for PeerError {}

/// An `RTCPeerConnection` with its signaling data channel, as the driver
/// uses it. Each method corresponds to a session [`Output`](crate::Output).
///
/// [`PeerConnection::next_event`] must be cancel-safe: the driver polls it
/// alongside other events and drops the future when another event wins.
pub trait PeerConnection: Send {
    /// Discards the current connection; the next offer or remote offer starts
    /// a fresh one ([`Output::ResetPeer`](crate::Output::ResetPeer)).
    fn reset(&mut self) -> BoxFuture<'_, Result<(), PeerError>>;

    /// Creates the connection and signaling data channel if needed, creates an
    /// offer, sets it as the local description and returns its SDP.
    fn create_offer(&mut self) -> BoxFuture<'_, Result<String, PeerError>>;

    /// Creates an answer to the current remote offer, sets it as the local
    /// description and returns its SDP.
    fn create_answer(&mut self) -> BoxFuture<'_, Result<String, PeerError>>;

    /// Sets the remote description. For an offer, creates the connection and
    /// signaling data channel first if needed, and rolls back a pending local
    /// offer (perfect negotiation, spec §14).
    fn set_remote(&mut self, sdp: String, is_offer: bool) -> BoxFuture<'_, Result<(), PeerError>>;

    /// Adds remote ICE candidates.
    fn add_candidates(&mut self, candidates: Vec<Candidate>) -> BoxFuture<'_, Result<(), PeerError>>;

    /// Sends one envelope as a binary message on the signaling data channel.
    fn send_signaling(&mut self, envelope: Vec<u8>) -> BoxFuture<'_, Result<(), PeerError>>;

    /// The next event; `None` once the connection is gone for good.
    fn next_event(&mut self) -> BoxFuture<'_, Option<PeerEvent>>;
}

// ---------------------------------------------------------------------------
// In-memory fake

#[derive(Debug, Default)]
struct Side {
    local: Option<String>,
    local_is_offer: bool,
    remote: Option<String>,
    remote_candidates: usize,
    open: bool,
    events: VecDeque<PeerEvent>,
    waker: Option<Waker>,
    sent: Vec<Vec<u8>>,
    resets: usize,
}

#[derive(Debug)]
struct Shared {
    sides: [Side; 2],
    counter: u64,
    candidates: usize,
    require_candidates: bool,
    reachable: bool,
}

impl Shared {
    fn push(&mut self, idx: usize, ev: PeerEvent) {
        let side = &mut self.sides[idx];
        side.events.push_back(ev);
        if let Some(w) = side.waker.take() {
            w.wake();
        }
    }

    fn check_connected(&mut self) {
        let [a, b] = &self.sides;
        let matched = a.local.is_some() && a.local == b.remote && b.local.is_some() && b.local == a.remote;
        let candidates = !self.require_candidates || (a.remote_candidates > 0 && b.remote_candidates > 0);
        if self.reachable && matched && candidates && !(a.open && b.open) {
            self.sides[0].open = true;
            self.sides[1].open = true;
            self.push(0, PeerEvent::SignalingOpen);
            self.push(1, PeerEvent::SignalingOpen);
        }
    }
}

/// Builds two connected [`FakePeer`]s.
#[derive(Debug)]
pub struct FakePeerPair;

impl FakePeerPair {
    /// Two fakes that open their signaling channels once both descriptions
    /// match and each side has received at least one remote candidate. Each
    /// local description gathers two candidates plus end-of-candidates.
    #[allow(clippy::new_ret_no_self)]
    pub fn new() -> (FakePeer, FakePeer) {
        Self::with_options(2, true)
    }

    /// Like [`FakePeerPair::new`], gathering `candidates` host candidates per
    /// description, and requiring remote candidates before connecting when
    /// `require_candidates` is set.
    pub fn with_options(candidates: usize, require_candidates: bool) -> (FakePeer, FakePeer) {
        let shared = Arc::new(Mutex::new(Shared {
            sides: [Side::default(), Side::default()],
            counter: 0,
            candidates,
            require_candidates,
            reachable: true,
        }));
        (FakePeer { shared: shared.clone(), idx: 0 }, FakePeer { shared, idx: 1 })
    }
}

/// One side of a [`FakePeerPair`].
///
/// Besides the async [`PeerConnection`] methods it offers synchronous
/// equivalents (`*_now`, [`FakePeer::try_event`]) for sans-IO tests.
#[derive(Clone)]
pub struct FakePeer {
    shared: Arc<Mutex<Shared>>,
    idx: usize,
}

impl fmt::Debug for FakePeer {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("FakePeer").field("side", &self.idx).finish_non_exhaustive()
    }
}

impl FakePeer {
    fn lock(&self) -> MutexGuard<'_, Shared> {
        // A poisoned lock only means another test thread panicked; the data
        // is still usable for a fake.
        self.shared.lock().unwrap_or_else(|e| e.into_inner())
    }

    fn gather(&self, s: &mut Shared, kind: &str) -> String {
        s.counter += 1;
        let sdp = format!("v=0\r\ns=fake-{kind}-{}-{}\r\n", self.idx, s.counter);
        for k in 0..s.candidates {
            let c = Candidate {
                candidate: format!("candidate:{} 1 udp 1 10.0.0.{} {} typ host", s.counter, self.idx + 1, 5000 + k),
                sdp_mid: Some("0".into()),
                sdp_mline_index: Some(0),
                username_fragment: Some(format!("u{}", self.idx)),
            };
            s.push(self.idx, PeerEvent::LocalCandidate(c));
        }
        if s.candidates > 0 {
            let end = Candidate { candidate: String::new(), sdp_mid: Some("0".into()), sdp_mline_index: Some(0), username_fragment: None };
            s.push(self.idx, PeerEvent::LocalCandidate(end));
        }
        sdp
    }

    /// [`PeerConnection::reset`], synchronously.
    pub fn reset_now(&self) {
        let mut s = self.lock();
        let other = 1 - self.idx;
        if s.sides[self.idx].open {
            s.sides[other].open = false;
        }
        let side = &mut s.sides[self.idx];
        side.local = None;
        side.local_is_offer = false;
        side.remote = None;
        side.remote_candidates = 0;
        side.open = false;
        side.resets += 1;
        // Candidates of the old connection are gone.
        side.events.retain(|e| !matches!(e, PeerEvent::LocalCandidate(_)));
    }

    /// [`PeerConnection::create_offer`], synchronously.
    pub fn create_offer_now(&self) -> Result<String, PeerError> {
        let mut s = self.lock();
        let renegotiation = s.sides[self.idx].open;
        let sdp = if renegotiation {
            s.counter += 1;
            format!("v=0\r\ns=fake-reoffer-{}-{}\r\n", self.idx, s.counter)
        } else {
            self.gather(&mut s, "offer")
        };
        let side = &mut s.sides[self.idx];
        side.local = Some(sdp.clone());
        side.local_is_offer = true;
        Ok(sdp)
    }

    /// [`PeerConnection::create_answer`], synchronously.
    pub fn create_answer_now(&self) -> Result<String, PeerError> {
        let mut s = self.lock();
        if s.sides[self.idx].remote.is_none() {
            return Err(PeerError("no remote offer".into()));
        }
        let renegotiation = s.sides[self.idx].open;
        let sdp = if renegotiation {
            s.counter += 1;
            format!("v=0\r\ns=fake-reanswer-{}-{}\r\n", self.idx, s.counter)
        } else {
            self.gather(&mut s, "answer")
        };
        let side = &mut s.sides[self.idx];
        side.local = Some(sdp.clone());
        side.local_is_offer = false;
        if !renegotiation {
            s.check_connected();
        }
        Ok(sdp)
    }

    /// [`PeerConnection::set_remote`], synchronously.
    pub fn set_remote_now(&self, sdp: String, is_offer: bool) -> Result<(), PeerError> {
        let mut s = self.lock();
        let side = &mut s.sides[self.idx];
        if is_offer && side.local_is_offer && !side.open {
            // Rollback of a pending local offer.
            side.local = None;
        }
        if !is_offer && !side.local_is_offer {
            return Err(PeerError("answer without a local offer".into()));
        }
        let renegotiation = side.open;
        side.remote = Some(sdp);
        if !renegotiation {
            s.check_connected();
        }
        Ok(())
    }

    /// [`PeerConnection::add_candidates`], synchronously.
    pub fn add_candidates_now(&self, candidates: Vec<Candidate>) -> Result<(), PeerError> {
        let mut s = self.lock();
        if s.sides[self.idx].remote.is_none() {
            return Err(PeerError("candidates before the remote description".into()));
        }
        s.sides[self.idx].remote_candidates += candidates.iter().filter(|c| !c.candidate.is_empty()).count();
        s.check_connected();
        Ok(())
    }

    /// [`PeerConnection::send_signaling`], synchronously.
    pub fn send_signaling_now(&self, envelope: Vec<u8>) -> Result<(), PeerError> {
        let mut s = self.lock();
        if !s.sides[self.idx].open {
            return Err(PeerError("signaling channel not open".into()));
        }
        s.sides[self.idx].sent.push(envelope.clone());
        s.push(1 - self.idx, PeerEvent::SignalingMessage(envelope));
        Ok(())
    }

    /// Pops the next pending event without waiting.
    pub fn try_event(&self) -> Option<PeerEvent> {
        self.lock().sides[self.idx].events.pop_front()
    }

    /// Queues an event on this side, for tests (for example
    /// [`PeerEvent::NegotiationNeeded`] or [`PeerEvent::Failed`]).
    pub fn inject(&self, event: PeerEvent) {
        self.lock().push(self.idx, event);
    }

    /// Whether the signaling channel is open.
    pub fn is_open(&self) -> bool {
        self.lock().sides[self.idx].open
    }

    /// Every envelope this side sent on the signaling channel.
    pub fn sent(&self) -> Vec<Vec<u8>> {
        self.lock().sides[self.idx].sent.clone()
    }

    /// How often this side was reset.
    pub fn resets(&self) -> usize {
        self.lock().sides[self.idx].resets
    }

    /// The current local and remote descriptions.
    pub fn descriptions(&self) -> (Option<String>, Option<String>) {
        let s = self.lock();
        (s.sides[self.idx].local.clone(), s.sides[self.idx].remote.clone())
    }

    /// Makes the pair unable (`false`) or able to connect, like an ICE failure.
    pub fn set_reachable(&self, reachable: bool) {
        let mut s = self.lock();
        s.reachable = reachable;
        if reachable {
            s.check_connected();
        }
    }
}

impl PeerConnection for FakePeer {
    fn reset(&mut self) -> BoxFuture<'_, Result<(), PeerError>> {
        self.reset_now();
        Box::pin(async { Ok(()) })
    }

    fn create_offer(&mut self) -> BoxFuture<'_, Result<String, PeerError>> {
        let r = self.create_offer_now();
        Box::pin(async move { r })
    }

    fn create_answer(&mut self) -> BoxFuture<'_, Result<String, PeerError>> {
        let r = self.create_answer_now();
        Box::pin(async move { r })
    }

    fn set_remote(&mut self, sdp: String, is_offer: bool) -> BoxFuture<'_, Result<(), PeerError>> {
        let r = self.set_remote_now(sdp, is_offer);
        Box::pin(async move { r })
    }

    fn add_candidates(&mut self, candidates: Vec<Candidate>) -> BoxFuture<'_, Result<(), PeerError>> {
        let r = self.add_candidates_now(candidates);
        Box::pin(async move { r })
    }

    fn send_signaling(&mut self, envelope: Vec<u8>) -> BoxFuture<'_, Result<(), PeerError>> {
        let r = self.send_signaling_now(envelope);
        Box::pin(async move { r })
    }

    fn next_event(&mut self) -> BoxFuture<'_, Option<PeerEvent>> {
        Box::pin(futures::future::poll_fn(move |cx| {
            let mut s = self.lock();
            let side = &mut s.sides[self.idx];
            match side.events.pop_front() {
                Some(ev) => Poll::Ready(Some(ev)),
                None => {
                    side.waker = Some(cx.waker().clone());
                    Poll::Pending
                }
            }
        }))
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;

    fn drain(p: &FakePeer) -> Vec<PeerEvent> {
        std::iter::from_fn(|| p.try_event()).collect()
    }

    fn candidates(evs: &[PeerEvent]) -> Vec<Candidate> {
        evs.iter()
            .filter_map(|e| match e {
                PeerEvent::LocalCandidate(c) => Some(c.clone()),
                _ => None,
            })
            .collect()
    }

    #[test]
    fn connects_after_descriptions_and_candidates() {
        let (a, b) = FakePeerPair::new();
        let offer = a.create_offer_now().unwrap();
        let ca = candidates(&drain(&a));
        assert_eq!(ca.len(), 3);
        assert!(ca[2].candidate.is_empty());
        b.set_remote_now(offer, true).unwrap();
        let answer = b.create_answer_now().unwrap();
        let cb = candidates(&drain(&b));
        a.set_remote_now(answer, false).unwrap();
        assert!(!a.is_open());
        b.add_candidates_now(ca).unwrap();
        assert!(!a.is_open());
        a.add_candidates_now(cb).unwrap();
        assert!(a.is_open() && b.is_open());
        assert_eq!(drain(&a), [PeerEvent::SignalingOpen]);
        assert_eq!(drain(&b), [PeerEvent::SignalingOpen]);
        a.send_signaling_now(vec![1, 2]).unwrap();
        assert_eq!(drain(&b), [PeerEvent::SignalingMessage(vec![1, 2])]);
        assert_eq!(a.sent(), [vec![1, 2]]);
        // Renegotiation keeps the connection open.
        let re = b.create_offer_now().unwrap();
        a.set_remote_now(re, true).unwrap();
        let ra = a.create_answer_now().unwrap();
        b.set_remote_now(ra, false).unwrap();
        assert!(a.is_open() && b.is_open());
    }

    #[test]
    fn mismatched_or_unreachable_does_not_connect() {
        let (a, b) = FakePeerPair::with_options(1, false);
        let offer = a.create_offer_now().unwrap();
        b.set_remote_now(offer, true).unwrap();
        let _ = b.create_answer_now().unwrap();
        // A never learns the answer: no connection.
        assert!(!a.is_open());
        assert!(a.send_signaling_now(vec![1]).is_err());
        assert!(b.create_answer_now().is_ok());
        let (c, d) = FakePeerPair::with_options(0, false);
        c.set_reachable(false);
        let o = c.create_offer_now().unwrap();
        d.set_remote_now(o, true).unwrap();
        let ans = d.create_answer_now().unwrap();
        c.set_remote_now(ans, false).unwrap();
        assert!(!c.is_open());
        c.set_reachable(true);
        assert!(c.is_open() && d.is_open());
        c.reset_now();
        assert!(!c.is_open() && !d.is_open());
        assert_eq!(c.resets(), 1);
        assert_eq!(c.descriptions(), (None, None));
    }

    #[test]
    fn errors() {
        let (a, _b) = FakePeerPair::new();
        assert!(a.create_answer_now().is_err());
        assert!(a.set_remote_now("x".into(), false).is_err());
        assert!(a.add_candidates_now(vec![]).is_err());
        assert_eq!(PeerError("x".into()).to_string(), "peer connection: x");
    }

    #[test]
    fn async_events() {
        let (mut a, b) = FakePeerPair::with_options(0, false);
        b.inject(PeerEvent::NegotiationNeeded);
        a.inject(PeerEvent::Failed);
        let ev = futures::executor::block_on(a.next_event());
        assert_eq!(ev, Some(PeerEvent::Failed));
        let mut b2 = b.clone();
        assert_eq!(futures::executor::block_on(b2.next_event()), Some(PeerEvent::NegotiationNeeded));
        let offer = futures::executor::block_on(a.create_offer()).unwrap();
        futures::executor::block_on(b2.set_remote(offer, true)).unwrap();
        let answer = futures::executor::block_on(b2.create_answer()).unwrap();
        futures::executor::block_on(a.set_remote(answer, false)).unwrap();
        assert_eq!(futures::executor::block_on(a.next_event()), Some(PeerEvent::SignalingOpen));
        futures::executor::block_on(a.send_signaling(vec![9])).unwrap();
        assert_eq!(futures::executor::block_on(b2.next_event()), Some(PeerEvent::SignalingOpen));
        assert_eq!(futures::executor::block_on(b2.next_event()), Some(PeerEvent::SignalingMessage(vec![9])));
        futures::executor::block_on(a.add_candidates(vec![])).unwrap();
        futures::executor::block_on(a.reset()).unwrap();
    }
}

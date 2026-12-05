//! The sans-IO rendezvous state machine (spec §10, §13, §14, §15;
//! docs/implementation.md §10).
//!
//! A [`Session`] owns one peer's E2E state (an [`Endpoint`]: its ephemeral
//! key pair, sequence counter and receiving state) and decides what to send
//! and when. It performs no I/O and reads no clock: every call passes the
//! current time in milliseconds, and [`Session::poll_timeout`] says when to
//! call again. The caller executes the returned [`Output`]s: relay
//! connections and sends, `RTCPeerConnection` operations, and data-channel
//! sends.
//!
//! # Time
//!
//! - The time passed in is the operating system's clock (spec §9), used as
//!   given: for `hello.sent_at` and hello freshness (spec §10.1), and for
//!   every deadline, as the TS SDK does. A clock that steps back delays the
//!   deadlines set before the step by as much, and nothing else.
//! - Every time-based transition already due is applied before an input is
//!   processed: the authorization's expiry, the rendezvous timeout, the age
//!   of a waiting key pair, and the short authentication string's deadline.
//!   An input after a long suspend therefore meets the state the spec
//!   requires (spec §13.2, §18), and envelopes sealed to a key pair that is
//!   already due for replacement are never opened with it.
//!
//! # Protocol summary
//!
//! - **Greeting** (spec §13.1): on every `Subscribed` while not negotiating,
//!   and whenever a new own session starts while subscribed, send `hello`
//!   and resend the identical envelope once 2 s later if still in the same
//!   session and not negotiating. The initiator starts negotiating on any
//!   accepted responder `hello` while not negotiating. The responder replies
//!   with a new `hello` to every initiator `hello` while not negotiating,
//!   duplicates included (recognised by their bytes), at most once per
//!   second.
//! - **Negotiation** (spec §13.2): the initiator offers to the responder's
//!   pinned key; the responder answers, pinning the initiator's key from the
//!   offer's header if its `hello` was lost; both trickle candidates,
//!   coalesced within 50 ms.
//! - **Retransmission** (spec §13.3): the offer is resent (identical bytes)
//!   after 1, 2, 4, 8, 8, … s until the answer arrives; a responder `hello`
//!   while awaiting the answer resends the offer, a duplicate offer after the
//!   answer resends the answer, each at most once per second.
//! - **Abandonment** (spec §10.1, §13.2): `rendezvous_timeout` (60 s) after
//!   first contact without handover, the peer starts a new session with a
//!   new key pair and greets at once. A peer whose pinned key is replaced
//!   (the other restarted) abandons the attempt, keeps its own key pair, and
//!   handles the revealing envelope in greeting.
//! - **Waiting** (spec §13.2): without contact, the peer starts a new session
//!   once its key pair is 600 s old, and greets under the new key at once if
//!   subscribed.
//! - **New keys** (spec §10.5): only a `hello`, or an `offer` while the
//!   responder is not negotiating, pins a new peer key; the session tells
//!   the endpoint which applies ([`Pinning`]).
//! - **Role contention** (spec §13.2): a pinned key replaced three times
//!   within one `rendezvous_timeout`, counting only replacements by a `hello`
//!   sealed within 60 s of this clock or by an `offer`, is reported as
//!   [`Output::RoleContention`], and the session leaves the relay for one
//!   `rendezvous_timeout` before it greets again.
//! - **Staying connected** (spec §13.4): from first contact until handover or
//!   abandonment the peer stays connected, rolling over 15 s before
//!   `expires_at`.
//! - **Handover** (spec §14): once the signaling data channel opens, send
//!   `handover` over it; nothing goes via the relay afterwards; close the
//!   relay once `handover` was both sent and received, and erase the
//!   ephemeral secret (spec §10.1). Later signaling uses the data channel
//!   with the same session keys and sequence counter, and accepts only the
//!   pinned key.
//! - **Short authentication string** (spec §10.6): after handover the
//!   initiator starts the commit-reveal by default ([`SessionConfig::sas`]);
//!   the responder always answers, and with the exchange enabled reports
//!   [`SasFailure::NotStarted`] when step 0 does not come within
//!   `sas_timeout`. The session reports [`Output::SasCode`] or
//!   [`Output::SasFailed`].
//! - **Presence** (specs/presence-schedule.md): with
//!   [`Presence::Schedule`] the session connects only during presence windows
//!   while it has no contact.
//! - **The doorbell** (specs/doorbell.md §6.5, §8): with [`Presence::OnDemand`]
//!   the session connects only for the attempts the doorbell asks for
//!   ([`Input::AttemptUntil`]) and while in contact; with the schedule, an
//!   attempt extends presence beyond the windows. Each attempt is a
//!   signaling session as above: a peer that abandoned or completed its last
//!   negotiation already has a new key pair, and a waiting key pair still
//!   expires after 600 s whether or not the peer is connected. A
//!   role-contention back-off outranks an attempt: no connection before it
//!   ends. When the doorbell has been down for five minutes, an on-demand
//!   session waits on the schedule at its slowest level until it is healthy
//!   again ([`Input::FallbackSchedule`]), and for good if the relay does not
//!   offer the doorbell ([`Input::DoorbellNotOffered`]).

use std::collections::VecDeque;
use std::fmt;

use siggy_e2e::{Candidate, SignalMessage, SignalingSecret};
use siggy_e2e::{
    Endpoint, KeySchedule, OpenError, Opened, Padding, Path, PinChange, Pinning, Sas, SasCode, SasFailure, SasOutcome, SealError,
};
use siggy_proto::{ErrorCode, Role, RoomRef, UnixTime};

use crate::clock::{Millis, to_millis, to_secs};
use crate::schedule::{DEFAULT_MAX_LEVEL, PresenceSchedule, ScheduleError};

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::manual_range_contains)]
mod scenarios;
#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::cloned_ref_to_slice_refs)]
mod tests;

/// Pinned-key replacements within one `rendezvous_timeout` that signal role
/// contention (spec §13.2).
pub const ROLE_CONTENTION_REPLACEMENTS: usize = 3;
/// A replacement by a `hello` counts toward role contention only when the
/// `hello`'s `sent_at` is within this many seconds of the receiver's clock
/// (spec §13.2): older ones may be the relay replaying past sessions.
pub const ROLE_CONTENTION_FRESHNESS: u64 = 60;
/// A peer without contact starts a new session once its key pair is this
/// old (spec §13.2 "Waiting"), in milliseconds: 600 s.
pub const WAITING_KEY_LIFETIME: Millis = 600_000;

/// When the session wants to be connected to the relay while it has no
/// contact (spec §13, specs/presence-schedule.md).
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
#[non_exhaustive]
pub enum Presence {
    /// Always connected, rolling over at each `expires_at`. Always compatible
    /// with the presence schedule (presence-schedule.md §3), but costs one
    /// connection per connection age (presence-schedule.md §5).
    Continuous,
    /// Connected during presence windows only (presence-schedule.md §3), up
    /// to `max_level` (at most 6, default 5).
    Schedule {
        /// The maximum level.
        max_level: u8,
    },
    /// Connected only for the attempts the doorbell asks for
    /// ([`Input::AttemptUntil`]) and while in contact: the doorbell alone,
    /// without the schedule (specs/doorbell.md §8). Waiting then costs the
    /// signaller nothing while the doorbell is healthy, and a ring lost for
    /// good is a meeting lost; use it only with a doorbell and a peer known
    /// to ring. After five minutes without a healthy doorbell the session
    /// waits on the schedule at its slowest level until the doorbell is back
    /// (specs/doorbell.md §8).
    OnDemand,
}

impl Default for Presence {
    /// The presence schedule with the default maximum level 5.
    fn default() -> Self {
        Presence::Schedule { max_level: DEFAULT_MAX_LEVEL }
    }
}

/// Timers and policy of a [`Session`]. The defaults are the spec's values.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct SessionConfig {
    /// Abandon an attempt that has not completed handover this long after
    /// first contact (spec §13.2, RECOMMENDED 60 s). Also the window and the
    /// back-off of role contention.
    pub rendezvous_timeout: Millis,
    /// Resend the greeting `hello` once after this delay (spec §13.1: 2 s).
    pub hello_resend: Millis,
    /// Minimum spacing of the responder's reply `hello`s and of responsive
    /// resends (spec §13.1, §13.3: once per second).
    pub responsive_interval: Millis,
    /// First offer retransmission delay (spec §13.3: 1 s).
    pub offer_backoff_initial: Millis,
    /// Offer retransmission delay cap (spec §13.3: 8 s).
    pub offer_backoff_max: Millis,
    /// Coalesce local candidates gathered within this window (spec §13.2: ~50 ms).
    pub candidate_coalesce: Millis,
    /// Roll over this long before `expires_at` (spec §13.4: about 15 s).
    pub rollover_lead: Millis,
    /// Ask again for a rollover that has not produced `Subscribed` after this long.
    pub rollover_retry: Millis,
    /// First delay before reconnecting after a failed connection attempt.
    pub reconnect_initial: Millis,
    /// Reconnection delay cap.
    pub reconnect_max: Millis,
    /// How often a request refused for a non-transient reason (for example
    /// `unauthorized`, `clock_skew`, `admission_required`) is retried before
    /// the session fails (binding-https-ws.md §5: retry once).
    pub fatal_retries: u32,
    /// When to be connected without contact.
    pub presence: Presence,
    /// The room authorization's expiry: the session stops waiting and fails
    /// once it passes (spec §6.3, presence-schedule.md §3).
    pub authorization_expiry: Option<UnixTime>,
    /// Padding of every encoded `SignalMessage` (spec §11.4). Default: the
    /// size buckets.
    pub padding: Padding,
    /// Whether the initiator starts the short authentication string after
    /// handover (spec §10.6: SDKs SHOULD by default). A responder answers a
    /// valid step 0 either way.
    pub sas: bool,
    /// Fail the short authentication string if it has not completed this
    /// long after it started (spec §10.6: a time of the SDK's choosing). With
    /// [`SessionConfig::sas`], a responder whose step 0 has not come this
    /// long after both handovers reports [`SasFailure::NotStarted`].
    pub sas_timeout: Millis,
    /// The deployment's ciphertext limit on the relay path (spec §11.5,
    /// §11.6), at most 49 152: messages are padded and fragmented against
    /// it. The driver lowers it further from `Info.max_ciphertext`
    /// ([`Session::set_max_ciphertext`]).
    pub max_ciphertext: usize,
}

impl Default for SessionConfig {
    fn default() -> Self {
        SessionConfig {
            rendezvous_timeout: 60_000,
            hello_resend: 2_000,
            responsive_interval: 1_000,
            offer_backoff_initial: 1_000,
            offer_backoff_max: 8_000,
            candidate_coalesce: 50,
            rollover_lead: 15_000,
            rollover_retry: 5_000,
            reconnect_initial: 1_000,
            reconnect_max: 30_000,
            fatal_retries: 1,
            presence: Presence::default(),
            authorization_expiry: None,
            padding: Padding::default(),
            sas: true,
            sas_timeout: 30_000,
            max_ciphertext: siggy_proto::MAX_CIPHERTEXT,
        }
    }
}

/// An event fed into the session with [`Session::handle`].
#[derive(Clone, PartialEq, Eq, Debug)]
#[non_exhaustive]
pub enum Input {
    /// Time passed; process timers. Every call processes timers, so this is
    /// the input to use when [`Session::poll_timeout`] expires.
    Tick,
    /// The relay connection is subscribed (spec §12.1). Also delivered for
    /// the new connection of a rollover.
    Subscribed {
        /// When the relay closes this connection (spec §15).
        expires_at: UnixTime,
    },
    /// An envelope delivered by the relay, byte for byte (spec §12.1).
    RelayEnvelope(Vec<u8>),
    /// The relay connection ended, or a connection attempt failed, with this
    /// code (spec §12.2); `None` for a close without a code (network loss).
    RelayClosed(Option<ErrorCode>),
    /// The result of [`Output::CreateOffer`] (or an offer the app started for
    /// renegotiation after handover): the local description's SDP.
    LocalOffer(String),
    /// The result of [`Output::CreateAnswer`].
    LocalAnswer(String),
    /// A gathered local ICE candidate (`""` candidate = end-of-candidates).
    LocalCandidate(Candidate),
    /// The signaling data channel opened (spec §14).
    SignalingOpen,
    /// A binary message received on the signaling data channel (spec §14).
    SignalingMessage(Vec<u8>),
    /// Application signaling to send to the peer (spec §11.3 `application`).
    /// Queued until handover, then sent on the data channel.
    App(Vec<u8>),
    /// The peer connection failed. Before handover the attempt is abandoned
    /// like a timeout; after handover the session fails.
    PeerFailed,
    /// Be connected until at least this time, contact or not: an attempt the
    /// doorbell asked for (specs/doorbell.md §6.5). A later time extends it.
    AttemptUntil(Millis),
    /// The presence schedule's maximum level from now on (specs/doorbell.md
    /// §8). Ignored without a schedule, or above 6.
    MaxLevel(u8),
    /// The doorbell's fallback (specs/doorbell.md §8 "Back to the schedule"):
    /// `Some(level)` after `doorbell_down` without a healthy subscription,
    /// `None` once one is healthy again. A session that waits on demand runs
    /// the presence schedule at `level`, starting at that level, until
    /// `None`; any other session ignores it.
    FallbackSchedule(Option<u8>),
    /// The doorbell is not offered on any of its transports: a session that
    /// waits on demand returns to the presence schedule at this maximum
    /// level, since nothing else would bring the peers together
    /// (specs/doorbell-relay.md §4.5). Ignored by a session that does not
    /// wait on demand, or above 6.
    DoorbellNotOffered {
        /// The maximum level of the schedule to return to.
        max_level: u8,
    },
    /// Close the session, telling the peer (spec §11.3 `close`).
    Close {
        /// Close code; 0 = normal.
        code: u64,
        /// Human-readable reason.
        reason: String,
    },
}

/// Why a session failed.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
#[non_exhaustive]
pub enum FailReason {
    /// The relay refused connections with this code, and retrying did not
    /// help (spec §12.2). `ClockSkew` means the device clock is wrong
    /// (spec §9); admission codes mean the configured strategy does not match
    /// the relay's policy (spec §7.2).
    Relay(ErrorCode),
    /// The room authorization expired (spec §6.3).
    AuthorizationExpired,
    /// A message could not be sealed (spec §11.5 limits, or a broken
    /// encryption path detected by the guard self-check).
    Seal(SealError),
    /// The peer connection failed after handover.
    PeerConnection,
}

impl fmt::Display for FailReason {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            FailReason::Relay(ErrorCode::ClockSkew) => f.write_str("relay refused the request: the device clock is wrong (clock_skew)"),
            FailReason::Relay(code) => write!(f, "relay refused the request: {}", code.name()),
            FailReason::AuthorizationExpired => f.write_str("the room authorization expired"),
            FailReason::Seal(e) => write!(f, "sealing failed: {e}"),
            FailReason::PeerConnection => f.write_str("the peer connection failed"),
        }
    }
}

/// An action for the caller to execute, returned by [`Session::handle`].
#[derive(Clone, PartialEq, Eq, Debug)]
#[non_exhaustive]
pub enum Output {
    /// Open a relay connection: fresh request authentication and admission,
    /// then Connect (spec §12.1, §13 "Before each connection …"). Report
    /// `Subscribed` or `RelayClosed`.
    Connect,
    /// Open an additional connection now and close the current one once the
    /// new one reports `Subscribed` (spec §13.4). Deliver that `Subscribed`
    /// to the session. If the attempt fails, keep the current connection and
    /// do not report it; the session asks again.
    Rollover,
    /// Close every relay connection (window end, handover, back-off,
    /// failure). Do not report the resulting close.
    CloseRelay,
    /// Send this envelope via the relay (spec §12.1 Send), with fresh request
    /// authentication.
    RelaySend(Vec<u8>),
    /// Discard the current `RTCPeerConnection`; the next negotiation uses a
    /// fresh one (spec §13.2: an abandoned attempt starts over).
    ResetPeer,
    /// Create an `RTCPeerConnection` with the signaling data channel
    /// (spec §14: `"siggy-signaling"`, negotiated, id 0, ordered) unless one
    /// exists since the last [`Output::ResetPeer`], create an offer, set it as
    /// the local description and report [`Input::LocalOffer`].
    CreateOffer,
    /// Create an answer to the remote offer just set, set it as the local
    /// description and report [`Input::LocalAnswer`].
    CreateAnswer,
    /// Set the remote description. For a remote offer, create the
    /// `RTCPeerConnection` and signaling data channel first if none exists.
    SetRemote {
        /// The SDP.
        sdp: String,
        /// Whether it is an offer (otherwise an answer).
        is_offer: bool,
    },
    /// Add remote ICE candidates.
    AddCandidates(Vec<Candidate>),
    /// Send this envelope as one binary message on the signaling data channel
    /// (spec §14).
    SignalingSend(Vec<u8>),
    /// Application signaling received from the peer.
    App(Vec<u8>),
    /// The peer closed the session (spec §11.3 `close`). Terminal.
    PeerClosed {
        /// Close code; 0 = normal.
        code: u64,
        /// Reason text.
        reason: String,
    },
    /// Handover completed in both directions and the relay is closed
    /// (spec §14). Signaling continues on the data channel.
    Done,
    /// The short authentication string of this session (spec §10.6): show it
    /// to the user, to compare with the other peer's over another channel.
    SasCode(SasCode),
    /// The short authentication string failed for this session: show no
    /// code (spec §10.6).
    SasFailed(SasFailure),
    /// The pinned peer key was replaced three times within one
    /// `rendezvous_timeout`: another party holds the peer's role, for example
    /// through a forwarded invitation (spec §13.2). Not a failure: the
    /// session backs off for one `rendezvous_timeout` and greets again.
    RoleContention,
    /// The session failed. Terminal.
    Failed(FailReason),
}

/// The session's position in the rendezvous (for diagnostics and tests).
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
#[non_exhaustive]
pub enum State {
    /// Not negotiating (spec §13.1).
    Greeting,
    /// Initiator: waiting for the local offer.
    Offering,
    /// Initiator: offer sent, waiting for the answer.
    AwaitingAnswer,
    /// Responder: remote offer set, waiting for the local answer.
    Answering,
    /// Descriptions exchanged; trickling candidates until handover.
    Negotiated,
    /// Handover completed (spec §14).
    Done,
    /// Closed by either side.
    Closed,
    /// Failed.
    Failed,
}

/// The relay connection as the session sees it.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
#[non_exhaustive]
pub enum RelayState {
    /// No connection.
    Idle,
    /// [`Output::Connect`] was emitted; waiting for `Subscribed` or a close.
    Connecting,
    /// Subscribed until `expires_at`.
    Up {
        /// When the relay closes the connection (spec §15).
        expires_at: UnixTime,
    },
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
enum Phase {
    Greeting,
    Offering,
    AwaitAnswer,
    Answering,
    Negotiated,
}

/// What an already opened envelope carried, to recognise retransmissions,
/// which the replay window rejects before decryption (spec §9, §13.3).
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
enum Kind {
    Hello,
    Offer,
    Other,
}

#[derive(Clone, Debug)]
struct Seen {
    hash: [u8; 32],
    key: [u8; 32],
    /// The set of a fragment.
    fragment: Option<u64>,
    /// `None` for a fragment whose message is not complete yet.
    kind: Option<Kind>,
}

/// Envelopes remembered for duplicate detection.
const SEEN_CAPACITY: usize = 64;
/// Application messages queued before handover.
const APP_QUEUE_CAPACITY: usize = 256;

#[derive(Clone, Copy, Debug)]
enum Terminal {
    Closed,
    Failed,
}

/// One peer's rendezvous (spec §13, §14). See the [module docs](self).
///
/// `Debug` is redacted: it shows only the role and state.
pub struct Session {
    room: RoomRef,
    role: Role,
    e2e: Endpoint,
    config: SessionConfig,
    schedule: Option<PresenceSchedule>,

    relay: RelayState,
    connect_failures: u32,
    fatal_failures: u32,
    reconnect_at: Millis,
    rollover: Option<(UnixTime, Millis)>,
    attempt_until: Millis,
    on_demand: bool,
    /// Whether `schedule` is the doorbell's fallback (§8), which the
    /// doorbell's `MaxLevel` leaves alone.
    fallback: bool,

    phase: Phase,
    contact_since: Option<Millis>,
    /// When the own key pair was created (spec §13.2 "Waiting").
    key_since: Millis,
    /// The greeting `hello`, its resend time and the own key it was sealed under.
    hello_resend: Option<(Millis, [u8; 32], Vec<u8>)>,
    last_hello_reply: Option<Millis>,
    pending_hello_reply: Option<Millis>,
    last_responsive: Option<Millis>,

    /// When the pinned key was replaced recently (spec §13.2 role contention).
    replacements: VecDeque<Millis>,
    backoff_until: Option<Millis>,

    offer: Option<Vec<Vec<u8>>>,
    /// Candidate envelopes sent via the relay since the offer, resent with
    /// it (spec §13.3).
    offer_candidates: Vec<Vec<u8>>,
    offer_retx_at: Millis,
    offer_backoff: Millis,
    answer: Option<Vec<Vec<u8>>>,
    remote_set: bool,
    pending_remote: Vec<Candidate>,
    local_desc_sent: bool,
    pending_local: Vec<Candidate>,
    flush_at: Option<Millis>,

    signaling_open: bool,
    handover_sent: bool,
    handover_received: bool,
    done: bool,
    making_offer: bool,
    renegotiation_answer: bool,
    app_queue: VecDeque<Vec<u8>>,

    /// The short authentication string (spec §10.6), from handover on, or a
    /// failed exchange after an early `sas` message.
    sas: Option<Sas>,
    sas_deadline: Option<Millis>,

    seen: VecDeque<Seen>,
    terminal: Option<Terminal>,
    now: Millis,
    out: Vec<Output>,
}

impl fmt::Debug for Session {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Session").field("role", &self.role).field("state", &self.state()).finish_non_exhaustive()
    }
}

impl Session {
    /// A session for `role` in `room`, with a fresh ephemeral key pair from
    /// the OS RNG (spec §10.1), created at `now`.
    ///
    /// Panics only if the OS RNG is unavailable. Fails if the presence
    /// schedule's maximum level exceeds 6.
    pub fn new(room: RoomRef, role: Role, secret: &SignalingSecret, config: SessionConfig, now: Millis) -> Result<Self, ScheduleError> {
        let mut e2e = Endpoint::new(&room, secret, role);
        e2e.set_padding(config.padding);
        e2e.set_max_ciphertext(config.max_ciphertext);
        let schedule = match config.presence {
            Presence::Continuous | Presence::OnDemand => None,
            Presence::Schedule { max_level } => Some(PresenceSchedule::from_keys(e2e.schedule(), max_level, to_secs(now))?),
        };
        Ok(Session {
            room,
            role,
            e2e,
            config,
            schedule,
            relay: RelayState::Idle,
            connect_failures: 0,
            fatal_failures: 0,
            reconnect_at: 0,
            rollover: None,
            attempt_until: 0,
            on_demand: config.presence == Presence::OnDemand,
            fallback: false,
            phase: Phase::Greeting,
            contact_since: None,
            key_since: now,
            hello_resend: None,
            last_hello_reply: None,
            pending_hello_reply: None,
            last_responsive: None,
            replacements: VecDeque::new(),
            backoff_until: None,
            offer: None,
            offer_candidates: Vec::new(),
            offer_retx_at: 0,
            offer_backoff: 0,
            answer: None,
            remote_set: false,
            pending_remote: Vec::new(),
            local_desc_sent: false,
            pending_local: Vec::new(),
            flush_at: None,
            signaling_open: false,
            handover_sent: false,
            handover_received: false,
            done: false,
            making_offer: false,
            renegotiation_answer: false,
            app_queue: VecDeque::new(),
            sas: None,
            sas_deadline: None,
            seen: VecDeque::with_capacity(SEEN_CAPACITY),
            terminal: None,
            now,
            out: Vec::new(),
        })
    }

    /// This peer's role.
    pub fn role(&self) -> Role {
        self.role
    }

    /// The room.
    pub fn room(&self) -> &RoomRef {
        &self.room
    }

    /// The own current ephemeral public key (spec §10.1). Changes when a new
    /// own session starts, after a timeout.
    pub fn own_key(&self) -> [u8; 32] {
        self.e2e.own_key()
    }

    /// The pinned peer key (spec §10.1), once the peer made contact.
    pub fn peer_key(&self) -> Option<[u8; 32]> {
        self.e2e.pinned()
    }

    /// The room's key schedule.
    pub fn keys(&self) -> &KeySchedule {
        self.e2e.schedule()
    }

    /// The configuration.
    pub fn config(&self) -> &SessionConfig {
        &self.config
    }

    /// The presence schedule, when configured.
    pub fn schedule(&self) -> Option<&PresenceSchedule> {
        self.schedule.as_ref()
    }

    /// The relay connection state.
    pub fn relay_state(&self) -> RelayState {
        self.relay
    }

    /// Whether the peer made contact in the current attempt, so the session
    /// must stay connected (spec §13.4).
    pub fn in_contact(&self) -> bool {
        self.contact_since.is_some()
    }

    /// Whether the session is backing off after role contention (spec §13.2).
    pub fn backing_off(&self) -> bool {
        self.backoff_until.is_some_and(|t| t > self.now)
    }

    /// Whether handover completed in both directions (spec §14).
    pub fn is_done(&self) -> bool {
        self.done
    }

    /// Whether the session ended (closed or failed).
    pub fn is_terminal(&self) -> bool {
        self.terminal.is_some()
    }

    /// Whether this peer sent `handover` (nothing goes via the relay after it).
    pub fn handover_sent(&self) -> bool {
        self.handover_sent
    }

    /// The short authentication string, once it completed (spec §10.6).
    pub fn sas_code(&self) -> Option<SasCode> {
        self.sas.as_ref().and_then(Sas::code)
    }

    /// Why the short authentication string failed, if it did (spec §10.6).
    pub fn sas_failure(&self) -> Option<SasFailure> {
        self.sas.as_ref().and_then(Sas::failure)
    }

    /// The E2E endpoint, for tests.
    #[cfg(test)]
    pub(crate) fn endpoint(&self) -> &Endpoint {
        &self.e2e
    }

    /// Lowers the ciphertext limit of every later envelope to
    /// `max_ciphertext`, the deployment's `Info.max_ciphertext` (spec §11.5,
    /// §12.3), when it is below the configured one.
    pub fn set_max_ciphertext(&mut self, max_ciphertext: usize) {
        let limit = max_ciphertext.min(self.config.max_ciphertext);
        self.e2e.set_max_ciphertext(limit);
    }

    /// The ciphertext limit sealing uses (spec §11.5).
    pub fn max_ciphertext(&self) -> usize {
        self.e2e.max_ciphertext()
    }

    /// The rendezvous state.
    pub fn state(&self) -> State {
        match self.terminal {
            Some(Terminal::Closed) => return State::Closed,
            Some(Terminal::Failed) => return State::Failed,
            None => {}
        }
        if self.done {
            return State::Done;
        }
        match self.phase {
            Phase::Greeting => State::Greeting,
            Phase::Offering => State::Offering,
            Phase::AwaitAnswer => State::AwaitingAnswer,
            Phase::Answering => State::Answering,
            Phase::Negotiated => State::Negotiated,
        }
    }

    /// Feeds one input at time `now` (milliseconds on the operating system's
    /// clock, spec §9) and returns the actions to execute, in order. Timers
    /// due at `now` are processed on every call; the time-based transitions
    /// among them come before the input (see the [module docs](self)).
    pub fn handle(&mut self, now: Millis, input: Input) -> Vec<Output> {
        self.now = now;
        if self.terminal.is_none() {
            // Even when the call comes late (a suspended device): a key pair
            // due for replacement goes before anything is opened with it, so
            // envelopes sealed to it are not accepted (spec §13.2, §18).
            self.on_deadlines(now);
            if self.terminal.is_none() {
                self.on_input(now, input);
            }
            if self.terminal.is_none() {
                self.on_timers(now);
            }
        }
        std::mem::take(&mut self.out)
    }

    /// The next time [`Session::handle`] must be called (with [`Input::Tick`])
    /// even if nothing else happens. `None` when no timer is pending. Times
    /// are relative to the latest `now` passed to [`Session::handle`]; a
    /// returned time at or before it means "call again now".
    pub fn poll_timeout(&self) -> Option<Millis> {
        if self.terminal.is_some() {
            return None;
        }
        let mut t: Option<Millis> = None;
        let mut at = |x: Millis| t = Some(t.map_or(x, |t| t.min(x)));
        if !self.done {
            if let Some(exp) = self.config.authorization_expiry {
                at(to_millis(exp));
            }
            match self.contact_since {
                Some(since) => at(since.saturating_add(self.config.rendezvous_timeout)),
                // Spec §13.2 "Waiting": a new key pair every 600 s.
                None => at(self.key_since.saturating_add(WAITING_KEY_LIFETIME)),
            }
        }
        if self.relay_up() && !self.handover_sent {
            if let Some((when, _, _)) = &self.hello_resend {
                at(*when);
            }
            if let Some(when) = self.pending_hello_reply {
                at(when);
            }
            if self.phase == Phase::AwaitAnswer {
                at(self.offer_retx_at);
            }
        }
        if let Some(when) = self.flush_at
            && self.can_flush()
        {
            at(when);
        }
        if let Some(when) = self.sas_deadline {
            at(when);
        }
        if let Some(when) = self.relay_timer() {
            at(when);
        }
        t
    }

    // -----------------------------------------------------------------------
    // Inputs

    fn on_input(&mut self, now: Millis, input: Input) {
        match input {
            Input::Tick => {}
            Input::Subscribed { expires_at } => self.on_subscribed(now, expires_at),
            Input::RelayEnvelope(env) => {
                if !self.done {
                    self.on_envelope(now, &env, Path::Relay);
                }
            }
            Input::RelayClosed(code) => self.on_relay_closed(now, code),
            Input::LocalOffer(sdp) => self.on_local_offer(now, sdp),
            Input::LocalAnswer(sdp) => self.on_local_answer(now, sdp),
            Input::LocalCandidate(c) => {
                self.pending_local.push(c);
                if self.flush_at.is_none() {
                    self.flush_at = Some(now.saturating_add(self.config.candidate_coalesce));
                }
            }
            Input::SignalingOpen => self.on_signaling_open(now),
            Input::SignalingMessage(env) => self.on_envelope(now, &env, Path::DataChannel),
            Input::App(data) => {
                if self.handover_sent {
                    self.send_dc(now, &SignalMessage::Application(data));
                } else {
                    if self.app_queue.len() == APP_QUEUE_CAPACITY {
                        self.app_queue.pop_front();
                    }
                    self.app_queue.push_back(data);
                }
            }
            Input::PeerFailed => {
                if self.done {
                    self.fail(FailReason::PeerConnection);
                } else if self.phase != Phase::Greeting {
                    // The attempt failed: give up on it, with a new key pair
                    // (spec §13.2).
                    self.abandon(now, true);
                }
            }
            Input::AttemptUntil(until) => self.attempt_until = self.attempt_until.max(until),
            Input::MaxLevel(level) => {
                if let (Some(s), false) = (&mut self.schedule, self.fallback) {
                    let _ = s.set_max_level(level);
                }
            }
            Input::FallbackSchedule(level) => {
                if self.on_demand {
                    match level {
                        Some(level) => {
                            if self.schedule.is_none()
                                && let Ok(s) = PresenceSchedule::from_keys(self.e2e.schedule(), level, to_secs(now))
                            {
                                self.schedule = Some(s.starting_at_max_level());
                                self.fallback = true;
                            }
                        }
                        None if self.fallback => {
                            self.schedule = None;
                            self.fallback = false;
                        }
                        None => {}
                    }
                }
            }
            Input::DoorbellNotOffered { max_level } => {
                if self.on_demand
                    && let Ok(s) = PresenceSchedule::from_keys(self.e2e.schedule(), max_level, to_secs(now))
                {
                    self.schedule = Some(s);
                    self.on_demand = false;
                    self.fallback = false;
                    self.config.presence = Presence::Schedule { max_level };
                }
            }
            Input::Close { code, reason } => {
                let msg = SignalMessage::Close { code, reason };
                if self.handover_sent {
                    self.send_dc(now, &msg);
                } else {
                    self.send_relay_message(now, &msg);
                }
                self.close_relay();
                self.end(Terminal::Closed);
            }
        }
    }

    fn on_subscribed(&mut self, now: Millis, expires_at: UnixTime) {
        if self.done {
            return;
        }
        let was_up = self.relay_up();
        if let RelayState::Up { expires_at: old } = self.relay
            && expires_at > old
        {
            self.rollover = None;
        }
        self.relay = RelayState::Up { expires_at };
        self.connect_failures = 0;
        self.fatal_failures = 0;
        match self.phase {
            // Spec §13.1: hello on every Subscribed while not negotiating.
            Phase::Greeting => self.send_hello(now),
            // Back after a gap: resend the pending negotiation envelope
            // (identical bytes, spec §13.3).
            Phase::AwaitAnswer if !was_up => {
                self.resend_offer();
                self.offer_retx_at = now.saturating_add(self.offer_backoff);
            }
            Phase::Negotiated if !was_up && self.role == Role::Responder => self.resend_answer(),
            _ => {}
        }
        if !was_up && !self.pending_local.is_empty() && self.flush_at.is_none() {
            self.flush_at = Some(now);
        }
    }

    fn on_relay_closed(&mut self, now: Millis, code: Option<ErrorCode>) {
        let was_up = self.relay_up();
        self.relay = RelayState::Idle;
        self.rollover = None;
        if self.done {
            return;
        }
        match code {
            Some(code) if is_fatal(code) => {
                self.fatal_failures += 1;
                if self.fatal_failures > self.config.fatal_retries {
                    self.fail(FailReason::Relay(code));
                    return;
                }
                self.reconnect_at = now.saturating_add(self.config.reconnect_initial);
            }
            _ if was_up => {
                // A normal end (session_expired) or a dropped connection:
                // reconnect at once if still wanted.
                self.connect_failures = 0;
                self.reconnect_at = now;
            }
            _ => {
                self.connect_failures = self.connect_failures.saturating_add(1);
                let shift = self.connect_failures.saturating_sub(1).min(16);
                let delay = self.config.reconnect_initial.saturating_mul(1 << shift).min(self.config.reconnect_max);
                self.reconnect_at = now.saturating_add(delay);
            }
        }
    }

    fn on_local_offer(&mut self, now: Millis, sdp: String) {
        match self.phase {
            Phase::Offering => {
                // Spec §13.2: seal the offer to the responder's pinned key.
                let Some(envs) = self.seal(now, &SignalMessage::Offer(sdp)) else {
                    return;
                };
                for e in &envs {
                    self.relay_send(e.clone());
                }
                self.offer = Some(envs);
                self.phase = Phase::AwaitAnswer;
                self.offer_backoff = self.config.offer_backoff_initial;
                self.offer_retx_at = now.saturating_add(self.offer_backoff);
                self.local_desc_sent = true;
                self.schedule_flush(now);
            }
            Phase::Negotiated if self.handover_sent => {
                // Renegotiation after handover (spec §14).
                self.making_offer = true;
                self.send_dc(now, &SignalMessage::Offer(sdp));
            }
            // A stale offer from an abandoned attempt.
            _ => {}
        }
    }

    fn on_local_answer(&mut self, now: Millis, sdp: String) {
        match self.phase {
            Phase::Answering => {
                let Some(envs) = self.seal(now, &SignalMessage::Answer(sdp)) else {
                    return;
                };
                for e in &envs {
                    self.relay_send(e.clone());
                }
                self.answer = Some(envs);
                self.phase = Phase::Negotiated;
                self.local_desc_sent = true;
                self.schedule_flush(now);
            }
            Phase::Negotiated if self.renegotiation_answer && self.handover_sent => {
                self.renegotiation_answer = false;
                self.send_dc(now, &SignalMessage::Answer(sdp));
            }
            _ => {}
        }
    }

    fn on_signaling_open(&mut self, now: Millis) {
        if self.phase != Phase::Negotiated || self.handover_sent {
            return;
        }
        self.signaling_open = true;
        // Spec §14: handover goes on the data channel, once.
        let Some(envs) = self.seal(now, &SignalMessage::Handover) else {
            return;
        };
        for e in envs {
            self.out.push(Output::SignalingSend(e));
        }
        self.handover_sent = true;
        self.hello_resend = None;
        self.pending_hello_reply = None;
        while let Some(data) = self.app_queue.pop_front() {
            self.send_dc(now, &SignalMessage::Application(data));
        }
        if !self.pending_local.is_empty() {
            self.flush_at = Some(now);
        }
        self.maybe_finish(now);
    }

    fn on_envelope(&mut self, now: Millis, env: &[u8], path: Path) {
        // Spec §10.5 "New keys": an offer may pin a new key only at a
        // responder that is not negotiating.
        let pinning = if self.role == Role::Responder && self.phase == Phase::Greeting && !self.done {
            Pinning::HelloOrOffer
        } else {
            Pinning::HelloOnly
        };
        match self.e2e.open(env, to_secs(now), path, pinning) {
            Ok(opened) => {
                self.remember(env, &opened);
                if self.backing_off() {
                    // Role contention (spec §13.2): the receiving state is
                    // kept up to date, but nothing is negotiated until the
                    // back-off ends.
                    return;
                }
                if !self.done && self.contact_since.is_none() {
                    // First contact: the first envelope accepted from the
                    // other peer in the current attempt (spec §13.2).
                    self.contact_since = Some(now);
                }
                if let PinChange::Replaced { .. } = opened.pin
                    && !self.done
                {
                    // Spec §13.2: only a fresh replacement counts toward role
                    // contention: by a hello sealed within 60 s of this clock,
                    // or by an offer. Acceptance is the same either way.
                    let fresh = match &opened.message {
                        Some(SignalMessage::Hello { sent_at }) => sent_at.abs_diff(to_secs(now)) <= ROLE_CONTENTION_FRESHNESS,
                        Some(SignalMessage::Offer(_)) => true,
                        _ => false,
                    };
                    self.on_restart(now, fresh);
                }
                if let Some(msg) = opened.message {
                    self.on_message(now, msg, path);
                }
            }
            Err(OpenError::Replay) => {
                let hash = siggy_proto::hash::sha256(env);
                if let Some(kind) = self.seen.iter().find(|s| s.hash == hash).and_then(|s| s.kind) {
                    self.on_duplicate(now, kind, path);
                }
            }
            // Spec §10.5: silently discard at the first failing check.
            Err(_) => {}
        }
    }

    /// The pinned peer key was replaced: the peer restarted, or a second
    /// party holds its role (spec §10.1, §13.2). `fresh`: the replacement
    /// counts toward role contention.
    fn on_restart(&mut self, now: Millis, fresh: bool) {
        // The attempt with the old key is over; keep the own key pair.
        self.abandon(now, false);
        // The revealing envelope counts as the first contact of the next attempt.
        self.contact_since = Some(now);
        let window = self.config.rendezvous_timeout;
        self.replacements.retain(|&t| now.saturating_sub(t) < window);
        if !fresh {
            return;
        }
        self.replacements.push_back(now);
        if self.replacements.len() >= ROLE_CONTENTION_REPLACEMENTS {
            // Spec §13.2: report role contention, and leave the relay for
            // one rendezvous_timeout before negotiating again.
            self.replacements.clear();
            self.out.push(Output::RoleContention);
            self.backoff_until = Some(now.saturating_add(window));
            self.contact_since = None;
            self.close_relay();
        }
    }

    fn on_message(&mut self, now: Millis, msg: SignalMessage, path: Path) {
        if self.backing_off() {
            return;
        }
        match (msg, path) {
            (SignalMessage::Hello { .. }, Path::Relay) => self.on_hello(now),
            (SignalMessage::Offer(sdp), Path::Relay) => {
                // Spec §13.2: on accepting an offer while not negotiating. If
                // no hello pinned the initiator's key, the offer's header did.
                if self.role == Role::Responder && self.phase == Phase::Greeting {
                    self.phase = Phase::Answering;
                    self.remote_set = true;
                    self.out.push(Output::SetRemote { sdp, is_offer: true });
                    self.out.push(Output::CreateAnswer);
                    self.flush_remote();
                }
            }
            (SignalMessage::Answer(sdp), Path::Relay) => {
                if self.role == Role::Initiator && self.phase == Phase::AwaitAnswer {
                    self.phase = Phase::Negotiated;
                    self.remote_set = true;
                    self.out.push(Output::SetRemote { sdp, is_offer: false });
                    self.flush_remote();
                }
            }
            (SignalMessage::Offer(sdp), Path::DataChannel) => {
                // Renegotiation (spec §14), perfect negotiation with the
                // responder as the polite peer.
                if self.phase == Phase::Negotiated {
                    let collision = self.making_offer;
                    if collision && self.role == Role::Initiator {
                        return;
                    }
                    self.making_offer = false;
                    self.renegotiation_answer = true;
                    self.out.push(Output::SetRemote { sdp, is_offer: true });
                    self.out.push(Output::CreateAnswer);
                }
            }
            (SignalMessage::Answer(sdp), Path::DataChannel) => {
                if self.phase == Phase::Negotiated && self.making_offer {
                    self.making_offer = false;
                    self.out.push(Output::SetRemote { sdp, is_offer: false });
                }
            }
            (SignalMessage::Candidates(list), _) => {
                if self.remote_set {
                    if !list.is_empty() {
                        self.out.push(Output::AddCandidates(list));
                    }
                } else {
                    self.pending_remote.extend(list);
                }
            }
            (SignalMessage::Application(data), _) => self.out.push(Output::App(data)),
            (SignalMessage::Handover, Path::DataChannel) => {
                self.handover_received = true;
                self.maybe_finish(now);
            }
            (SignalMessage::Close { code, reason }, _) => {
                self.out.push(Output::PeerClosed { code, reason });
                self.close_relay();
                self.end(Terminal::Closed);
            }
            (SignalMessage::Sas { step, value }, Path::DataChannel) => self.on_sas(now, step, &value),
            // Spec §11.3: discard a type not allowed on its path (handover or
            // sas via the relay); fragments never surface.
            _ => {}
        }
    }

    fn on_hello(&mut self, now: Millis) {
        match (self.phase, self.role) {
            // Spec §13.1: the initiator starts negotiating on any accepted
            // responder hello while not negotiating: one that pins the key,
            // replaces it, or comes under the key already pinned.
            (Phase::Greeting, Role::Initiator) => {
                self.phase = Phase::Offering;
                self.out.push(Output::CreateOffer);
            }
            // Spec §13.1: the responder replies to an initiator hello while
            // not negotiating, at most once per second.
            (Phase::Greeting, Role::Responder) => self.reply_hello(now),
            // Spec §13.3: a responder hello under the pinned key while the
            // initiator awaits the answer resends the offer.
            (Phase::AwaitAnswer, Role::Initiator) => self.responsive_offer(now),
            // Spec §13.1: any other hello only triggers the resends of §13.3.
            _ => {}
        }
    }

    fn on_duplicate(&mut self, now: Millis, kind: Kind, path: Path) {
        if path != Path::Relay || self.done || self.backing_off() {
            return;
        }
        match kind {
            // Spec §13.1: a duplicate initiator hello also gets a reply (a new
            // envelope), so a lost reply is repaired by the initiator's 2 s
            // resend. A duplicate never starts negotiation.
            Kind::Hello if self.role == Role::Responder && self.phase == Phase::Greeting => self.reply_hello(now),
            Kind::Hello if self.role == Role::Initiator && self.phase == Phase::AwaitAnswer => self.responsive_offer(now),
            Kind::Offer if self.role == Role::Responder && self.phase == Phase::Negotiated && self.answer.is_some() => {
                self.responsive_answer(now)
            }
            _ => {}
        }
    }

    /// A `sas` step on the data channel (spec §10.6).
    fn on_sas(&mut self, now: Millis, step: u8, value: &[u8; 32]) {
        let Some(sas) = &mut self.sas else {
            // Before the session has both sent and received handover: out of
            // order, which fails the SAS for this session.
            let mut failed = Sas::unavailable(self.role);
            failed.fail(SasFailure::OutOfOrder);
            self.sas = Some(failed);
            self.out.push(Output::SasFailed(SasFailure::OutOfOrder));
            return;
        };
        let started = sas.is_started();
        match sas.receive(step, value) {
            SasOutcome::Ignored => {}
            SasOutcome::Send(msg) => {
                if !started {
                    self.sas_deadline = Some(now.saturating_add(self.config.sas_timeout));
                }
                self.send_dc(now, &msg);
            }
            SasOutcome::SendAndComplete(msg, code) => {
                self.sas_deadline = None;
                self.send_dc(now, &msg);
                self.out.push(Output::SasCode(code));
            }
            SasOutcome::Complete(code) => {
                self.sas_deadline = None;
                self.out.push(Output::SasCode(code));
            }
            SasOutcome::Failed(f) => {
                self.sas_deadline = None;
                self.out.push(Output::SasFailed(f));
            }
        }
    }

    // -----------------------------------------------------------------------
    // Timers

    /// The time-based transitions, applied before every input and in every
    /// timer pass: the authorization's expiry (spec §6.3), the rendezvous
    /// timeout and the age of a waiting key pair (spec §13.2), and the short
    /// authentication string's deadline (spec §10.6). A role-contention
    /// back-off ends by itself: [`Session::backing_off`] compares with the
    /// current time.
    fn on_deadlines(&mut self, now: Millis) {
        if !self.done {
            if let Some(exp) = self.config.authorization_expiry
                && to_secs(now) >= exp
            {
                self.fail(FailReason::AuthorizationExpired);
                return;
            }
            if let Some(since) = self.contact_since
                && now >= since.saturating_add(self.config.rendezvous_timeout)
            {
                // Spec §13.2: give up, with a new key pair.
                self.abandon(now, true);
            }
            self.expire_waiting_key(now);
        }
        if let Some(when) = self.sas_deadline
            && now >= when
        {
            self.sas_deadline = None;
            if let Some(sas) = &mut self.sas
                && !sas.is_finished()
            {
                // Spec §10.6: a responder whose step 0 never came reports a
                // failure of its own kind.
                let reason = if sas.is_started() { SasFailure::Timeout } else { SasFailure::NotStarted };
                sas.fail(reason);
                self.out.push(Output::SasFailed(reason));
            }
        }
    }

    fn on_timers(&mut self, now: Millis) {
        self.on_deadlines(now);
        if self.terminal.is_some() {
            return;
        }
        if let Some((when, key, _)) = &self.hello_resend
            && now >= *when
        {
            let same_session = *key == self.e2e.own_key();
            if let Some((_, _, env)) = self.hello_resend.take()
                && same_session
                && self.phase == Phase::Greeting
            {
                self.relay_send(env);
            }
        }
        if let Some(when) = self.pending_hello_reply
            && now >= when
        {
            self.pending_hello_reply = None;
            if self.phase == Phase::Greeting {
                self.send_hello_reply(now);
            }
        }
        if self.phase == Phase::AwaitAnswer && self.relay_up() && now >= self.offer_retx_at {
            self.resend_offer();
            self.offer_backoff = self.offer_backoff.saturating_mul(2).min(self.config.offer_backoff_max);
            self.offer_retx_at = now.saturating_add(self.offer_backoff);
        }
        if let Some(when) = self.flush_at
            && now >= when
            && self.can_flush()
        {
            self.flush_candidates(now);
        }
        self.manage_relay(now);
    }

    /// Spec §13.2 "Waiting": a key pair without contact lives at most 600 s,
    /// which bounds how long envelopes sealed to it, recorded ones included,
    /// stay usable, and how long its reference time lasts (spec §10.1). The
    /// new session greets at once when subscribed.
    fn expire_waiting_key(&mut self, now: Millis) {
        if self.done || self.contact_since.is_some() || now < self.key_since.saturating_add(WAITING_KEY_LIFETIME) {
            return;
        }
        self.e2e.new_session();
        self.key_since = now;
        self.hello_resend = None;
        self.send_hello(now);
    }

    /// Connect, disconnect and roll over (spec §13.4, presence-schedule.md §3).
    fn manage_relay(&mut self, now: Millis) {
        if self.done || self.terminal.is_some() {
            return;
        }
        match self.relay {
            RelayState::Idle => {
                if let Some(from) = self.wanted_from(now)
                    && now >= from.max(self.reconnect_at)
                {
                    self.relay = RelayState::Connecting;
                    self.out.push(Output::Connect);
                }
            }
            RelayState::Connecting => {}
            RelayState::Up { expires_at } => {
                if !self.wanted_now(now) {
                    self.close_relay();
                    return;
                }
                if self.wanted_beyond(now, expires_at) {
                    let due = to_millis(expires_at).saturating_sub(self.config.rollover_lead);
                    let ask = match self.rollover {
                        None => now >= due,
                        Some((for_expiry, asked)) => for_expiry != expires_at || now >= asked.saturating_add(self.config.rollover_retry),
                    };
                    if ask && now < to_millis(expires_at) {
                        self.rollover = Some((expires_at, now));
                        self.out.push(Output::Rollover);
                    }
                }
            }
        }
    }

    /// The next relay-management deadline, for `poll_timeout`.
    fn relay_timer(&self) -> Option<Millis> {
        if self.done {
            return None;
        }
        let now = self.now;
        match self.relay {
            RelayState::Idle => self.wanted_from(now).map(|from| from.max(self.reconnect_at)),
            RelayState::Connecting => None,
            RelayState::Up { expires_at } => {
                let mut t = None;
                if !self.in_contact() && (self.schedule.is_some() || self.on_demand) {
                    // Presence ends with the current run of windows, or the
                    // doorbell's attempt.
                    t = Some(self.presence_end(now));
                }
                if self.wanted_beyond(now, expires_at) {
                    let roll = match self.rollover {
                        Some((for_expiry, asked)) if for_expiry == expires_at => asked.saturating_add(self.config.rollover_retry),
                        _ => to_millis(expires_at).saturating_sub(self.config.rollover_lead),
                    };
                    if roll < to_millis(expires_at) {
                        t = Some(t.map_or(roll, |x: Millis| x.min(roll)));
                    }
                }
                t
            }
        }
    }

    /// When the relay is wanted, if at all: now for contact or continuous
    /// presence, otherwise the start of the next presence window; never
    /// before a role-contention back-off ends.
    fn wanted_from(&self, now: Millis) -> Option<Millis> {
        if self.done || self.terminal.is_some() {
            return None;
        }
        let from = if self.in_contact() || now < self.attempt_until {
            now
        } else {
            match &self.schedule {
                None if self.on_demand => return None,
                None => now,
                Some(s) => to_millis(s.next_window(to_secs(now)).start).max(now),
            }
        };
        Some(from.max(self.backoff_until.unwrap_or(0)))
    }

    fn wanted_now(&self, now: Millis) -> bool {
        self.wanted_from(now).is_some_and(|from| from <= now)
    }

    /// Whether presence continues past `expires_at`, so a rollover is needed.
    fn wanted_beyond(&self, now: Millis, expires_at: UnixTime) -> bool {
        if self.in_contact() || self.attempt_until > to_millis(expires_at) {
            return true;
        }
        match &self.schedule {
            None if self.on_demand => false,
            None => true,
            Some(_) => self.presence_end(now) > to_millis(expires_at),
        }
    }

    /// When presence without contact ends: the end of the run of windows
    /// under way at `now` (none if `now` is between windows), or the
    /// doorbell's attempt, whichever is later.
    fn presence_end(&self, now: Millis) -> Millis {
        let run = self.schedule.as_ref().map_or(0, |s| {
            let run = s.presence_until(to_secs(now));
            if to_millis(run.start) <= now { to_millis(run.end) } else { 0 }
        });
        run.max(self.attempt_until)
    }

    // -----------------------------------------------------------------------
    // Actions

    fn relay_up(&self) -> bool {
        matches!(self.relay, RelayState::Up { .. })
    }

    /// Queues a relay send. Spec §13.1: never before our own `Subscribed`;
    /// spec §14: never after our own `handover`.
    fn relay_send(&mut self, env: Vec<u8>) {
        if self.relay_up() && !self.handover_sent {
            self.out.push(Output::RelaySend(env));
        }
    }

    /// Seals `msg` for the relay and sends it; returns the envelopes sent.
    fn send_relay_message(&mut self, now: Millis, msg: &SignalMessage) -> Option<Vec<Vec<u8>>> {
        if !self.relay_up() || self.handover_sent || self.e2e.pinned().is_none() {
            return None;
        }
        let envs = self.seal(now, msg)?;
        for e in &envs {
            self.relay_send(e.clone());
        }
        Some(envs)
    }

    fn send_dc(&mut self, now: Millis, msg: &SignalMessage) {
        if let Some(envs) = self.seal(now, msg) {
            for e in envs {
                self.out.push(Output::SignalingSend(e));
            }
        }
    }

    fn send_hello(&mut self, now: Millis) {
        if !self.relay_up() || self.handover_sent || self.backing_off() {
            return;
        }
        let Some(env) = self.seal_hello(now) else {
            return;
        };
        self.relay_send(env.clone());
        self.hello_resend = Some((now.saturating_add(self.config.hello_resend), self.e2e.own_key(), env));
    }

    fn reply_hello(&mut self, now: Millis) {
        match self.last_hello_reply {
            Some(t) if now < t.saturating_add(self.config.responsive_interval) => {
                self.pending_hello_reply = Some(t.saturating_add(self.config.responsive_interval));
            }
            _ => self.send_hello_reply(now),
        }
    }

    /// A reply is always a new envelope (spec §13.1).
    fn send_hello_reply(&mut self, now: Millis) {
        if !self.relay_up() || self.backing_off() {
            return;
        }
        if let Some(env) = self.seal_hello(now) {
            self.relay_send(env);
            self.last_hello_reply = Some(now);
        }
    }

    fn responsive_ok(&mut self, now: Millis) -> bool {
        match self.last_responsive {
            Some(t) if now < t.saturating_add(self.config.responsive_interval) => false,
            _ => {
                self.last_responsive = Some(now);
                true
            }
        }
    }

    fn responsive_offer(&mut self, now: Millis) {
        if self.offer.is_some() && self.responsive_ok(now) {
            self.resend_offer();
        }
    }

    fn responsive_answer(&mut self, now: Millis) {
        if self.responsive_ok(now) {
            self.resend_answer();
        }
    }

    /// Resends the offer, and the candidates sent since it: a responder that
    /// has not pinned our key discards candidates that overtook the offer
    /// (spec §10.5, §13.3).
    fn resend_offer(&mut self) {
        if let Some(envs) = self.offer.clone() {
            for e in envs.into_iter().chain(self.offer_candidates.clone()) {
                self.relay_send(e);
            }
        }
    }

    fn resend_answer(&mut self) {
        if let Some(envs) = self.answer.clone() {
            for e in envs {
                self.relay_send(e);
            }
        }
    }

    fn schedule_flush(&mut self, now: Millis) {
        if !self.pending_local.is_empty() {
            let when = self.flush_at.map_or(now, |t| t.max(now));
            self.flush_at = Some(when);
        }
    }

    fn can_flush(&self) -> bool {
        self.local_desc_sent && (self.handover_sent || self.relay_up())
    }

    fn flush_candidates(&mut self, now: Millis) {
        self.flush_at = None;
        if self.pending_local.is_empty() {
            return;
        }
        let msg = SignalMessage::Candidates(std::mem::take(&mut self.pending_local));
        if self.handover_sent {
            self.send_dc(now, &msg);
        } else if self.role == Role::Initiator && self.phase == Phase::AwaitAnswer {
            // Spec §13.3: kept, and resent with the offer until the answer.
            if let Some(envs) = self.send_relay_message(now, &msg) {
                self.offer_candidates.extend(envs);
            }
        } else {
            self.send_relay_message(now, &msg);
        }
    }

    fn flush_remote(&mut self) {
        if !self.pending_remote.is_empty() {
            let list = std::mem::take(&mut self.pending_remote);
            self.out.push(Output::AddCandidates(list));
        }
    }

    fn maybe_finish(&mut self, now: Millis) {
        if self.handover_sent && self.handover_received && !self.done {
            // Spec §14: close the relay once handover was sent and received.
            self.done = true;
            self.contact_since = None;
            self.hello_resend = None;
            self.pending_hello_reply = None;
            self.close_relay();
            self.out.push(Output::Done);
            // Spec §10.1: the peer key can no longer change, so the ephemeral
            // secret may go; the session keys stay for the data channel.
            self.e2e.erase_secret();
            self.start_sas(now);
        }
    }

    /// Spec §10.6: after both handovers, the initiator starts the exchange
    /// (when configured); the responder waits for step 0.
    fn start_sas(&mut self, now: Millis) {
        let keys = self.e2e.take_sas_keys();
        if self.sas.is_some() {
            // Already failed by an early step; S goes with `keys`.
            return;
        }
        let mut sas = match keys {
            // An initiator that does not start the exchange never needs S:
            // any step it receives is out of order (spec §10.6). S goes now
            // (spec §10.1).
            Some(_) if self.role == Role::Initiator && !self.config.sas => Sas::unavailable(self.role),
            Some(keys) => Sas::new(self.role, keys),
            None => Sas::unavailable(self.role),
        };
        if self.role == Role::Initiator && self.config.sas {
            match sas.start() {
                Ok(step0) => {
                    self.sas_deadline = Some(now.saturating_add(self.config.sas_timeout));
                    self.sas = Some(sas);
                    self.send_dc(now, &step0);
                    return;
                }
                Err(f) => self.out.push(Output::SasFailed(f)),
            }
        }
        if self.role == Role::Responder && self.config.sas && !sas.is_finished() {
            // Spec §10.6: expect step 0 within sas_timeout.
            self.sas_deadline = Some(now.saturating_add(self.config.sas_timeout));
        }
        self.sas = Some(sas);
    }

    fn close_relay(&mut self) {
        if self.relay != RelayState::Idle {
            self.out.push(Output::CloseRelay);
        }
        self.relay = RelayState::Idle;
        self.rollover = None;
    }

    /// Abandons the current attempt (spec §13.2) and returns to greeting.
    /// With `new_session`, starts a new own session with a new key pair
    /// (spec §10.1) and announces it with a `hello` if subscribed.
    fn abandon(&mut self, now: Millis, new_session: bool) {
        if new_session {
            self.e2e.new_session();
            self.key_since = now;
        }
        let negotiating = self.phase != Phase::Greeting;
        self.phase = Phase::Greeting;
        self.contact_since = None;
        self.hello_resend = None;
        self.pending_hello_reply = None;
        self.last_responsive = None;
        self.offer = None;
        self.offer_candidates.clear();
        self.answer = None;
        self.remote_set = false;
        self.pending_remote.clear();
        self.local_desc_sent = false;
        self.pending_local.clear();
        self.flush_at = None;
        self.signaling_open = false;
        self.handover_sent = false;
        self.handover_received = false;
        self.making_offer = false;
        self.renegotiation_answer = false;
        // The SAS belongs to the abandoned attempt: an early step there must
        // not disable the next attempt's exchange (spec §10.6).
        self.sas = None;
        self.sas_deadline = None;
        if negotiating || new_session {
            self.out.push(Output::ResetPeer);
        }
        if let Some(s) = &mut self.schedule {
            s.restart(to_secs(now));
        }
        if new_session {
            self.send_hello(now);
        }
    }

    fn fail(&mut self, reason: FailReason) {
        self.close_relay();
        self.out.push(Output::Failed(reason));
        self.end(Terminal::Failed);
    }

    /// The session ends: erase the ephemeral secret, session keys and `S`
    /// (spec §10.1).
    fn end(&mut self, terminal: Terminal) {
        self.terminal = Some(terminal);
        self.e2e.erase();
        if let Some(sas) = &mut self.sas {
            sas.fail(SasFailure::Timeout);
        }
        self.sas_deadline = None;
    }

    fn seal_hello(&mut self, now: Millis) -> Option<Vec<u8>> {
        match self.e2e.seal_hello(to_secs(now)) {
            Ok(env) => Some(env),
            Err(e) => {
                self.seal_failed(now, e);
                None
            }
        }
    }

    fn seal(&mut self, now: Millis, msg: &SignalMessage) -> Option<Vec<Vec<u8>>> {
        match self.e2e.seal(msg) {
            Ok(envs) => Some(envs),
            Err(e) => {
                self.seal_failed(now, e);
                None
            }
        }
    }

    fn seal_failed(&mut self, now: Millis, e: SealError) {
        match e {
            // Spec §10.3: end the session rather than wrap; start a new one.
            SealError::Exhausted if !self.done => self.abandon(now, true),
            // Nothing to seal to (yet, or any more): drop the message.
            SealError::NoPeer | SealError::NoKeys | SealError::Hello => {}
            e => self.fail(FailReason::Seal(e)),
        }
    }

    /// Remembers an accepted envelope so a retransmission of it, which the
    /// replay window rejects, can still be recognised (spec §13.3). A
    /// completed fragment set gives its kind to all its fragments.
    fn remember(&mut self, env: &[u8], opened: &Opened) {
        let kind = opened.message.as_ref().map(kind_of);
        if let (Some(kind), Some(id)) = (kind, opened.fragment_id) {
            for s in self.seen.iter_mut() {
                if s.key == opened.sender_ephemeral && s.fragment == Some(id) {
                    s.kind = Some(kind);
                }
            }
        }
        if self.seen.len() == SEEN_CAPACITY {
            self.seen.pop_front();
        }
        self.seen.push_back(Seen {
            hash: siggy_proto::hash::sha256(env),
            key: opened.sender_ephemeral,
            fragment: opened.fragment_id,
            kind,
        });
    }
}

fn kind_of(msg: &SignalMessage) -> Kind {
    match msg {
        SignalMessage::Hello { .. } => Kind::Hello,
        SignalMessage::Offer(_) => Kind::Offer,
        _ => Kind::Other,
    }
}

/// Codes a retry cannot fix without a change of configuration, time or
/// credentials (spec §12.2). Everything else is transient.
fn is_fatal(code: ErrorCode) -> bool {
    matches!(
        code,
        ErrorCode::BadRequest
            | ErrorCode::Unauthorized
            | ErrorCode::ClockSkew
            | ErrorCode::AdmissionRequired
            | ErrorCode::AdmissionRejected
            | ErrorCode::Forbidden
            | ErrorCode::NotFound
            | ErrorCode::TooLarge
            | ErrorCode::PlaintextSuspected
    )
}

//! The relay pipelines (spec §6.3, §11.6, §12.1, §15; docs/implementation.md §6).

use alloc::boxed::Box;
use alloc::string::String;
use alloc::vec::Vec;
use core::fmt;

use siggy_admission::{DoorbellPolicy, List, MIN_CONNECTION_AGE, MIN_LISTEN_AGE, Policy, PolicyError};
use siggy_guard::Verdict;
use siggy_proto::doorbell::{PROTOCOL_DOORBELL, PROTOCOL_SIGNALLER};
use siggy_proto::envelope::EnvelopeError;
use siggy_proto::hash::message_id;
use siggy_proto::request::is_valid_scheme_id;
use siggy_proto::ring::MAX_RING_BODY;
use siggy_proto::{DoorbellInfo, EnvelopeView, ErrorCode, Info, LogicalRequest, Offer, Op, Ring, Role, RoomRef, UnixTime};
use siggy_room::RoomScheme;

use crate::authz::{AuthContext, Authorized, ChannelId, ConnectOp, ListenOp, RingOp, SendOp, VerifiedCredential, authorize};
use crate::config::{Config, ConfigError, GuardMode};
use crate::ports::{
    ChannelKey, Clock, DoorbellGate, Gate, Limiter, NoReplayCache, Publication, Publisher, ReplayCache, ReplayKey, ReplayRefused, Source,
};

/// An accepted Connect (spec §12.1): what the host subscribes, and until when.
///
/// The host subscribes the connection to `channel`, sends `Subscribed` only
/// once that subscription is active, and closes the connection with
/// `session_expired` at `expires_at` (spec §12.1, §15). Dropping the
/// subscription drops `permit`, releasing the host's room counters.
#[derive(Debug)]
pub struct Subscription<P> {
    /// `channel(room, role)` (spec §8).
    pub channel: ChannelId,
    /// The authorized room.
    pub room: RoomRef,
    /// The authorized role.
    pub role: Role,
    /// `min(now + age, RoomAuth.expiry)` (spec §15).
    pub expires_at: UnixTime,
    /// The [`Limiter`]'s permit for [`Gate::RoomConnect`].
    pub permit: P,
    /// The Connect's credential, verified. A host whose sends on this
    /// connection inherit the credential passes it to
    /// [`Relay::send_admitted`] (binding-webtransport.md §6).
    pub credential: VerifiedCredential,
    /// The request's `(credential_hash, request_nonce)` (spec §9), which the
    /// relay's [`ReplayCache`] recorded. A host that remembers requests
    /// elsewhere, per channel for example, checks it there.
    pub replay: ReplayKey,
}

/// A Send or a Ring that passed the per-source publish gate
/// ([`Gate::SourcePublish`], docs/implementation.md §6, Send), taken before its body was
/// read.
///
/// Returned by [`Relay::admit_send`] or [`Relay::admit_ring`] and consumed by
/// [`Relay::send_admitted`] or [`Relay::ring_admitted`]. It holds the
/// [`Limiter`]'s permit, so a host that counts sends in flight per source
/// counts this one until it completes or is dropped.
#[derive(Debug)]
pub struct SendAdmission<P> {
    src: Source,
    permit: P,
}

impl<P> SendAdmission<P> {
    /// The source the gate admitted.
    pub fn source(&self) -> &Source {
        &self.src
    }
}

/// An accepted Listen (specs/doorbell-relay.md §4.2): what the host
/// subscribes, and until when.
///
/// The host registers the connection under `channel`, sends `Subscribed`
/// only once it is registered, delivers rings to it as binary frames, answers
/// its keepalives (§7.3), and closes it with `session_expired` at
/// `expires_at`. Dropping it drops `permit`, releasing the listener slot.
#[derive(Debug)]
pub struct Listening<P> {
    /// `doorbell(room, role)` (specs/doorbell-relay.md §3).
    pub channel: ChannelId,
    /// The authorized room.
    pub room: RoomRef,
    /// The authorized role.
    pub role: Role,
    /// `min(now + age, RoomAuth.expiry)` (§5.2).
    pub expires_at: UnixTime,
    /// The [`Limiter`]'s permit for [`DoorbellGate::RoomListen`], if it gave one.
    pub permit: Option<P>,
    /// The request's `(credential_hash, request_nonce)`, as for
    /// [`Subscription::replay`].
    pub replay: ReplayKey,
}

/// The doorbell a relay offers (specs/doorbell-relay.md): its policy, the
/// default Listen age, the ring rate it announces, and whether the
/// deployment also serves the signaller.
#[derive(Clone, Debug)]
pub struct DoorbellConfig {
    /// The doorbell's admission policy (§5.1).
    pub policy: DoorbellPolicy,
    /// `DoorbellInfo.max_listen_age`: the Listen age without an offer's own,
    /// in seconds (§5.2). At least 300; RECOMMENDED 14 400.
    pub max_listen_age: u64,
    /// `DoorbellInfo.ring_rate`: rings per minute per room and sender role
    /// the host enforces; 0 when it does not count (§6, §9).
    pub ring_rate: u64,
    /// Whether the deployment also serves the signaller (§6, `protocols`).
    pub signaller: bool,
}

impl Default for DoorbellConfig {
    /// No admission, four-hour Listens, 6 rings a minute, and the signaller too.
    fn default() -> Self {
        DoorbellConfig { policy: DoorbellPolicy::default(), max_listen_age: 14_400, ring_rate: 6, signaller: true }
    }
}

/// What the conformance test found, reported in [`GuardMode::Observe`]
/// (docs/implementation.md §9). Carries statistics only, never ciphertext.
#[derive(Clone, Copy, PartialEq, Debug)]
pub struct GuardFinding {
    /// The model that flagged the ciphertext.
    pub model: siggy_guard::Model,
    /// Bits the model saved over uniform (spec Appendix B).
    pub score: f64,
    /// Ciphertext length in bytes.
    pub len: usize,
}

/// An accepted Send: `Accepted(message_id)` (spec §12.1).
#[derive(Clone, PartialEq, Debug)]
pub struct Receipt {
    /// `message_id` of the published envelope (spec §9).
    pub message_id: String,
    /// Set when the conformance test flagged the ciphertext but the relay runs
    /// in [`GuardMode::Observe`], so it was published anyway.
    pub guard: Option<GuardFinding>,
}

/// Why [`Relay::try_new`] refused a setup.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
#[non_exhaustive]
pub enum SetupError {
    /// The configuration is outside the spec's limits.
    Config(ConfigError),
    /// The admission policy is invalid (spec §7.2).
    Policy(PolicyError),
    /// No `pk` scheme is registered; every relay SHALL implement it (spec §3.1).
    MissingPk,
    /// A room security scheme identifier is not `[a-z0-9-]{1,16}` (spec §3.1).
    InvalidRoomScheme(&'static str),
    /// A room security scheme is registered twice.
    DuplicateRoomScheme(&'static str),
    /// `DoorbellConfig.max_listen_age` below 300 seconds
    /// (specs/doorbell-relay.md §5.2).
    ListenAgeTooShort(u64),
}

impl fmt::Display for SetupError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            SetupError::Config(e) => write!(f, "config: {e}"),
            SetupError::Policy(e) => write!(f, "admission policy: {e}"),
            SetupError::MissingPk => f.write_str("the pk room security scheme is mandatory"),
            SetupError::InvalidRoomScheme(id) => write!(f, "invalid room security scheme identifier {id:?}"),
            SetupError::DuplicateRoomScheme(id) => write!(f, "room security scheme {id:?} registered twice"),
            SetupError::ListenAgeTooShort(a) => write!(f, "max_listen_age {a} s is below {MIN_LISTEN_AGE} s"),
        }
    }
}

impl core::error::Error for SetupError {}

impl From<ConfigError> for SetupError {
    fn from(e: ConfigError) -> Self {
        SetupError::Config(e)
    }
}

impl From<PolicyError> for SetupError {
    fn from(e: PolicyError) -> Self {
        SetupError::Policy(e)
    }
}

/// The relay: configuration, room security schemes, admission policy and
/// host ports (docs/implementation.md §5).
///
/// Every method is synchronous and stateless. A host shares one `Relay`
/// across all requests. A host with counters adds its nonce cache with
/// [`with_replay_cache`](Self::with_replay_cache); the default,
/// [`NoReplayCache`], remembers nothing (spec §9).
pub struct Relay<K, C, P, L, R = NoReplayCache> {
    config: Config,
    rooms: Vec<Box<dyn RoomScheme>>,
    policy: Policy,
    key: K,
    clock: C,
    publisher: P,
    limiter: L,
    replay: R,
    doorbell: Option<DoorbellConfig>,
}

impl<K, C, P, L, R> fmt::Debug for Relay<K, C, P, L, R> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Relay")
            .field("config", &self.config)
            .field("rooms", &self.rooms.iter().map(|s| s.id()).collect::<Vec<_>>())
            .field("policy", &self.policy)
            .finish_non_exhaustive()
    }
}

impl<K: ChannelKey, C: Clock, P: Publisher, L: Limiter> Relay<K, C, P, L, NoReplayCache> {
    /// Builds a relay without failing.
    ///
    /// `config` is [normalized](Config::normalized) into the spec's limits,
    /// and a room security scheme registered twice keeps its first entry.
    /// Connection ages below 30 seconds in the policy are raised to 30 when
    /// used (spec §15). Use [`try_new`](Self::try_new) to reject such setups
    /// instead.
    pub fn new(config: Config, rooms: Vec<Box<dyn RoomScheme>>, policy: Policy, key: K, clock: C, publisher: P, limiter: L) -> Self {
        let mut unique: Vec<Box<dyn RoomScheme>> = Vec::with_capacity(rooms.len());
        for s in rooms {
            if !unique.iter().any(|u| u.id() == s.id()) {
                unique.push(s);
            }
        }
        Relay { config: config.normalized(), rooms: unique, policy, key, clock, publisher, limiter, replay: NoReplayCache, doorbell: None }
    }

    /// Builds a relay after validating the setup: the configuration
    /// ([`Config::validate`]), the policy ([`Policy::validate`]), and the room
    /// security schemes (valid, unique identifiers including `pk`, spec §3.1).
    pub fn try_new(
        config: Config,
        rooms: Vec<Box<dyn RoomScheme>>,
        policy: Policy,
        key: K,
        clock: C,
        publisher: P,
        limiter: L,
    ) -> Result<Self, SetupError> {
        config.validate()?;
        policy.validate()?;
        for (i, s) in rooms.iter().enumerate() {
            let id = s.id();
            if !is_valid_scheme_id(id) {
                return Err(SetupError::InvalidRoomScheme(id));
            }
            if rooms[..i].iter().any(|o| o.id() == id) {
                return Err(SetupError::DuplicateRoomScheme(id));
            }
        }
        if !rooms.iter().any(|s| s.id() == "pk") {
            return Err(SetupError::MissingPk);
        }
        Ok(Self::new(config, rooms, policy, key, clock, publisher, limiter))
    }
}

impl<K, C, P, L, R> Relay<K, C, P, L, R> {
    /// The same relay with `replay` as its nonce cache (spec §9): it then
    /// refuses a request that repeats one that succeeded, with
    /// `unauthorized`. See [`ReplayCache`] for when relay-core records a
    /// request.
    pub fn with_replay_cache<R2: ReplayCache>(self, replay: R2) -> Relay<K, C, P, L, R2> {
        let Relay { config, rooms, policy, key, clock, publisher, limiter, replay: _, doorbell } = self;
        Relay { config, rooms, policy, key, clock, publisher, limiter, replay, doorbell }
    }

    /// Offers the doorbell (specs/doorbell-relay.md) with `doorbell`, after
    /// checking it: a Listen age of at least 300 s and a valid policy.
    /// Without it, Listen and Ring are `not_found` and there is no
    /// `DoorbellInfo`.
    pub fn with_doorbell(mut self, doorbell: DoorbellConfig) -> Result<Self, SetupError> {
        if doorbell.max_listen_age < MIN_LISTEN_AGE {
            return Err(SetupError::ListenAgeTooShort(doorbell.max_listen_age));
        }
        doorbell.policy.validate()?;
        self.doorbell = Some(doorbell);
        Ok(self)
    }
}

impl<K: ChannelKey, C: Clock, P: Publisher, L: Limiter, R: ReplayCache> Relay<K, C, P, L, R> {
    /// `DoorbellInfo` (specs/doorbell-relay.md §6), when the relay offers the
    /// doorbell: cheap, no signatures, no third parties.
    pub fn doorbell_info(&self) -> Option<DoorbellInfo> {
        let d = self.doorbell.as_ref()?;
        let mut protocols = Vec::new();
        if d.signaller {
            protocols.push(String::from(PROTOCOL_SIGNALLER));
        }
        protocols.push(String::from(PROTOCOL_DOORBELL));
        Some(DoorbellInfo { protocols, max_listen_age: d.max_listen_age, ring_rate: d.ring_rate, policy: d.policy.to_wire() })
    }

    /// The effective configuration.
    pub fn config(&self) -> &Config {
        &self.config
    }

    /// The admission policy.
    pub fn policy(&self) -> &Policy {
        &self.policy
    }

    /// `Info` (spec §12.3): cheap, no signatures, no third parties.
    pub fn info(&self) -> Info {
        Info {
            room_schemes: self.rooms.iter().map(|s| String::from(s.id())).collect(),
            max_ciphertext: self.config.max_ciphertext as u64,
            max_connection_age: self.config.max_connection_age,
            admission: self.policy.to_wire(),
        }
    }

    /// The policy's offers for `op`, for an `AdmissionChallenge` after
    /// `admission_required` or `admission_rejected` (spec §12.2).
    pub fn offers(&self, op: Op) -> Vec<Offer> {
        match op {
            Op::Listen | Op::Ring => self.doorbell.as_ref().map(|d| d.policy.offers(List::for_op(op))).unwrap_or_default(),
            _ => self.policy.offers(List::for_op(op)),
        }
    }

    fn auth_context(&self, now: UnixTime) -> AuthContext<'_> {
        AuthContext {
            rooms: &self.rooms,
            policy: &self.policy,
            doorbell: self.doorbell.as_ref().map(|d| &d.policy),
            config: &self.config,
            now,
        }
    }

    fn gate(&self, gate: Gate<'_>, now: UnixTime) -> Result<L::Permit, ErrorCode> {
        self.limiter.admit(gate, now).map_err(|_| ErrorCode::RateLimited)
    }

    /// The repeat check of spec §9, as one atomic insert-if-absent: records
    /// the request's `(credential_hash, request_nonce)` for `W + F` seconds,
    /// or refuses a request that repeats one that succeeded.
    ///
    /// Callers run it after every other check of the operation, just before
    /// its effect: a refused request is never recorded, and of two
    /// concurrent identical requests only one gets past it.
    fn record(&self, key: &ReplayKey, now: UnixTime) -> Result<(), ErrorCode> {
        let until = now.saturating_add(self.config.replay_horizon());
        self.replay.insert(key, until, now).map_err(|e| match e {
            ReplayRefused::Repeated => ErrorCode::Unauthorized,
            ReplayRefused::Full => ErrorCode::RateLimited,
        })
    }

    /// Connect (spec §12.1): authorizes the request and returns the
    /// subscription for `channel(room, role)`.
    ///
    /// Order (docs/implementation.md §6): source gate, then spec §6.3 with the `connect`
    /// admission list, then the room gate for the room and role, then the
    /// repeat check (spec §9), last, just before the subscription is handed
    /// to the host. The source permit is released when this returns; the
    /// room permit travels in the [`Subscription`].
    pub fn connect(&self, req: &LogicalRequest, src: &Source) -> Result<Subscription<L::Permit>, ErrorCode> {
        let now = self.clock.now();
        self.allowance(now)?;
        if self.doorbell.as_ref().is_some_and(|d| !d.signaller) {
            return Err(ErrorCode::NotFound);
        }
        let _source = self.gate(Gate::SourceConnect(src), now)?;
        let authz: Authorized<ConnectOp> = authorize(&self.auth_context(now), req, None)?;
        self.spend(now);
        let permit = self.gate(authz.room_gate(src, 0), now)?;
        self.record(authz.replay_key(), now)?;

        let age = authz.admitted_age().unwrap_or(self.config.max_connection_age).max(MIN_CONNECTION_AGE);
        let expires_at = now.saturating_add(age).min(authz.expiry());
        Ok(Subscription {
            channel: authz.channel(&self.key),
            room: authz.room().clone(),
            role: authz.role(),
            expires_at,
            permit,
            credential: authz.verified_credential(&req.auth.credential),
            replay: *authz.replay_key(),
        })
    }

    /// Send (spec §12.1): authorizes the request, checks the envelope
    /// (spec §11.6), and publishes the unchanged body to
    /// `channel(room, peer(role))`.
    ///
    /// Order (docs/implementation.md §6): source gate, body size, spec §6.3 with the `send`
    /// admission list, room gate, strict envelope decoding, sender role,
    /// conformance test, the repeat check (spec §9), publish. A rejected
    /// envelope is never published, and a refused Send is never recorded.
    ///
    /// This is [`admit_send`](Self::admit_send) followed by
    /// [`send_admitted`](Self::send_admitted). Hosts that read the body
    /// themselves call the two separately, so the source gate runs before the
    /// body arrives.
    pub fn send(&self, req: &LogicalRequest, src: &Source) -> Result<Receipt, ErrorCode> {
        let admission = self.admit_send(src)?;
        self.send_admitted(admission, req, None)
    }

    /// The first step of Send (docs/implementation.md §6, Send): the deployment's allowance
    /// (`unavailable`), `not_found` on a deployment that serves only the
    /// doorbell, and the per-source publish gate ([`Gate::SourcePublish`]),
    /// before any of the request is read or decoded. The returned admission
    /// holds the gate's permit.
    pub fn admit_send(&self, src: &Source) -> Result<SendAdmission<L::Permit>, ErrorCode> {
        let now = self.clock.now();
        self.allowance(now)?;
        if self.doorbell.as_ref().is_some_and(|d| !d.signaller) {
            return Err(ErrorCode::NotFound);
        }
        let permit = self.gate(Gate::SourcePublish(src), now)?;
        Ok(SendAdmission { src: src.clone(), permit })
    }

    /// The rest of Send, for a request whose source passed
    /// [`admit_send`](Self::admit_send): body size, spec §6.3, room gate,
    /// envelope checks, the repeat check, publish. A Send whose publish fails
    /// is forgotten again by the replay cache.
    ///
    /// `session` is the [`VerifiedCredential`] of the connection the Send
    /// arrived on, if its sends inherit the Connect's credential. When it
    /// covers the request's exact credential, only the request proof is
    /// verified; every other check still runs.
    pub fn send_admitted(
        &self,
        admission: SendAdmission<L::Permit>,
        req: &LogicalRequest,
        session: Option<&VerifiedCredential>,
    ) -> Result<Receipt, ErrorCode> {
        let now = self.clock.now();
        let src = &admission.src;
        if req.body.len() > self.config.max_body() {
            return Err(ErrorCode::TooLarge);
        }
        let authz: Authorized<SendOp> = authorize(&self.auth_context(now), req, session)?;
        self.spend(now);
        let _room = self.gate(authz.room_gate(src, req.body.len()), now)?;

        let view = EnvelopeView::parse(&req.body, self.config.max_ciphertext).map_err(envelope_error)?;
        if view.sender_role != authz.role() {
            return Err(ErrorCode::Forbidden);
        }
        let guard = self.run_guard(view.ciphertext())?;

        let channel = authz.channel(&self.key);
        let message_id = message_id(authz.room(), view.raw());
        let publication = Publication { channel: &channel, message_id: &message_id, envelope: view.raw() };
        self.record(authz.replay_key(), now)?;
        if self.publisher.publish(&publication).is_err() {
            self.replay.remove(authz.replay_key());
            return Err(ErrorCode::Internal);
        }
        drop(admission.permit);
        Ok(Receipt { message_id, guard })
    }

    /// Listen (specs/doorbell-relay.md §4.2): authorizes the request and
    /// returns the subscription to `doorbell(room, role)`.
    ///
    /// Order: offered (`not_found`), allowance (`unavailable`), source gate,
    /// spec §6.3 with the `listen` list, the listener gate, then the repeat
    /// check (spec §9), last, as for Connect.
    pub fn listen(&self, req: &LogicalRequest, src: &Source) -> Result<Listening<L::Permit>, ErrorCode> {
        let now = self.clock.now();
        let doorbell = self.doorbell.as_ref().ok_or(ErrorCode::NotFound)?;
        self.allowance(now)?;
        let _source = self.gate(Gate::SourceConnect(src), now)?;
        let authz: Authorized<ListenOp> = authorize(&self.auth_context(now), req, None)?;
        self.spend(now);
        let permit = self
            .limiter
            .admit_doorbell(DoorbellGate::RoomListen(src, authz.room(), authz.role()), now)
            .map_err(|_| ErrorCode::RateLimited)?;
        self.record(authz.replay_key(), now)?;
        let age = authz.admitted_age().unwrap_or(doorbell.max_listen_age).max(MIN_LISTEN_AGE);
        let expires_at = now.saturating_add(age).min(authz.expiry());
        Ok(Listening {
            channel: authz.channel(&self.key),
            room: authz.room().clone(),
            role: authz.role(),
            expires_at,
            permit,
            replay: *authz.replay_key(),
        })
    }

    /// Ring (specs/doorbell-relay.md §4.3): authorizes the request, checks
    /// the ring, and publishes the unchanged body to
    /// `doorbell(room, peer(role))`. Returns the ring's `message_id`.
    ///
    /// This is [`admit_ring`](Self::admit_ring) followed by
    /// [`ring_admitted`](Self::ring_admitted). Hosts that read the body
    /// themselves call the two separately, so the source gate runs before the
    /// body arrives, as for Send.
    pub fn ring(&self, req: &LogicalRequest, src: &Source) -> Result<String, ErrorCode> {
        let admission = self.admit_ring(src)?;
        self.ring_admitted(admission, req)
    }

    /// The first step of Ring: offered (`not_found`), the deployment's
    /// allowance (`unavailable`), and the per-source publish gate
    /// ([`Gate::SourcePublish`]), which Ring shares with Send, before any of
    /// the request is read or decoded. The returned admission holds the
    /// gate's permit.
    pub fn admit_ring(&self, src: &Source) -> Result<SendAdmission<L::Permit>, ErrorCode> {
        let now = self.clock.now();
        if self.doorbell.is_none() {
            return Err(ErrorCode::NotFound);
        }
        self.allowance(now)?;
        let permit = self.gate(Gate::SourcePublish(src), now)?;
        Ok(SendAdmission { src: src.clone(), permit })
    }

    /// The rest of Ring, for a request whose source passed
    /// [`admit_ring`](Self::admit_ring): body size, spec §6.3 with the
    /// `ring` list, canonical `Ring`, sender role, `created_at` equal to the
    /// request's timestamp, the ring gate, the repeat check (spec §9),
    /// publish. A Ring whose publish fails is forgotten again by the replay
    /// cache. The tag is never checked: its key comes from
    /// `signaling_secret`, which the relay never has.
    pub fn ring_admitted(&self, admission: SendAdmission<L::Permit>, req: &LogicalRequest) -> Result<String, ErrorCode> {
        let now = self.clock.now();
        let src = &admission.src;
        if req.body.len() > MAX_RING_BODY {
            return Err(ErrorCode::TooLarge);
        }
        let authz: Authorized<RingOp> = authorize(&self.auth_context(now), req, None)?;
        self.spend(now);
        let ring = Ring::decode(&req.body).map_err(|_| ErrorCode::BadRequest)?;
        if ring.sender_role != authz.role() {
            return Err(ErrorCode::Forbidden);
        }
        if ring.created_at != req.auth.timestamp {
            return Err(ErrorCode::BadRequest);
        }
        let _ring = self
            .limiter
            .admit_doorbell(DoorbellGate::RoomRing(src, authz.room(), authz.role()), now)
            .map_err(|_| ErrorCode::RateLimited)?;
        let channel = authz.channel(&self.key);
        let message_id = message_id(authz.room(), &req.body);
        let publication = Publication { channel: &channel, message_id: &message_id, envelope: &req.body };
        self.record(authz.replay_key(), now)?;
        if self.publisher.publish(&publication).is_err() {
            self.replay.remove(authz.replay_key());
            return Err(ErrorCode::Internal);
        }
        drop(admission.permit);
        Ok(message_id)
    }

    /// Refuses every request once the deployment's allowance is spent
    /// (specs/doorbell-relay.md §4.5). It only reads the allowance: see
    /// [`spend`](Self::spend).
    fn allowance(&self, now: UnixTime) -> Result<(), ErrorCode> {
        self.limiter.allowance(now).map_err(|_| ErrorCode::Unavailable)
    }

    /// Counts a request against the deployment's allowance once it is
    /// authenticated and admitted, so that a stranger without credentials
    /// or admission cannot spend it.
    fn spend(&self, now: UnixTime) {
        self.limiter.spend_allowance(now);
    }

    /// The conformance test under the configured [`GuardMode`] (spec §11.6).
    fn run_guard(&self, ciphertext: &[u8]) -> Result<Option<GuardFinding>, ErrorCode> {
        if self.config.guard == GuardMode::Off {
            return Ok(None);
        }
        match siggy_guard::check(ciphertext) {
            Verdict::Pass => Ok(None),
            Verdict::Reject { .. } if self.config.guard == GuardMode::Enforce => Err(ErrorCode::PlaintextSuspected),
            Verdict::Reject { model, score } => Ok(Some(GuardFinding { model, score, len: ciphertext.len() })),
        }
    }
}

/// Envelope errors (spec §11.6, §12.2): oversize ciphertext is `too_large`;
/// every other defect is `bad_request`.
fn envelope_error(e: EnvelopeError) -> ErrorCode {
    match e {
        EnvelopeError::CiphertextTooLong => ErrorCode::TooLarge,
        EnvelopeError::Decode(_) | EnvelopeError::Version | EnvelopeError::CiphertextTooShort => ErrorCode::BadRequest,
        _ => ErrorCode::BadRequest,
    }
}

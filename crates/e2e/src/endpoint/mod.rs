//! One peer's end-to-end state in a room (spec §9, §10, §11): its current
//! signaling session (an ephemeral X25519 key pair and one sequence counter)
//! and what it knows about the other peer (the pinned key, retired keys, the
//! replay window and the reference time).

use std::cell::Cell;
use std::collections::VecDeque;
use std::fmt;

use aes_gcm::aead::{Aead, KeyInit, Payload};
use aes_gcm::{Aes256Gcm, Nonce};
use siggy_proto::{Envelope, MAX_CIPHERTEXT, MAX_SAFE_UINT, MIN_CIPHERTEXT, Role, RoomRef, UnixTime};

use crate::ephemeral::{EphemeralKeyPair, SharedSecret, is_canonical_key};
use crate::fragment::{Absorb, Piece, Reassembler, fragment_count};
use crate::keys::{DirectionKeys, KeySchedule, SessionSecret, nonce, transcript_hash};
use crate::message::{MAX_PLAINTEXT, Padding, SignalMessage};
use crate::replay::ReplayWindow;
use crate::sas::SasKeys;
use crate::secret::SignalingSecret;

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests;

/// Retired peer keys a receiver remembers and rejects (spec §9, §10.1).
pub const RETIRED_KEYS: usize = 64;
/// A receiver discards a `hello` whose `sent_at` differs from its own clock
/// by more than this many seconds (spec §10.1).
pub const HELLO_MAX_SKEW: u64 = 600;
/// Key agreements with new sender keys, before any authentication, that a
/// responder that is not negotiating computes per second; it discards the
/// excess (spec §10.5 "Cost of new keys").
pub const NEW_KEY_AGREEMENTS_PER_SECOND: u32 = 16;
/// Recent new sender keys whose envelopes failed decryption that a receiver
/// remembers, to discard further session envelopes under them before the key
/// agreement (spec §10.5 "Cost of new keys").
pub const FAILED_KEYS: usize = 8;
/// AES-GCM tag length (spec §10.4).
const TAG: usize = 16;

/// Where an envelope arrived (spec §10.5, §14).
#[derive(Clone, Copy, PartialEq, Eq, Hash, Debug)]
pub enum Path {
    /// Delivered by the relay. Only this path changes the pinned key.
    Relay,
    /// Received on the signaling data channel: only session envelopes from
    /// the pinned key are accepted (spec §14).
    DataChannel,
}

/// Which messages may pin a new peer key: one that is neither pinned nor
/// retired (spec §10.5 "New keys"). The session chooses it for each envelope
/// from its own state.
#[derive(Clone, Copy, PartialEq, Eq, Hash, Debug)]
pub enum Pinning {
    /// Only a `hello`: at the initiator, and at a responder that is
    /// negotiating (spec §13.2). A session envelope under a new key is
    /// discarded with [`OpenError::CannotPin`] before any key agreement.
    HelloOnly,
    /// A `hello`, or an `offer`, also one in fragments: at a responder that
    /// is not negotiating. Any other message under a new key is discarded
    /// with [`OpenError::CannotPin`] after decryption. An initiator treats
    /// this as [`Pinning::HelloOnly`]: it never pins a key from a session
    /// envelope.
    HelloOrOffer,
}

/// How an accepted envelope changed the pinned peer key (spec §10.1).
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum PinChange {
    /// The envelope came under the key already pinned.
    Unchanged,
    /// The first envelope accepted from the other peer pinned its key.
    First,
    /// A different key replaced the pinned one: the peer restarted, or a
    /// second party holds its role (spec §10.1, §13.2). The old key is now
    /// retired, and its session keys are erased.
    Replaced {
        /// The key that was pinned before.
        retired: [u8; 32],
    },
}

/// An accepted envelope (spec §10.5 step 8).
#[derive(Clone, PartialEq, Eq, Debug)]
pub struct Opened {
    /// The message. `None` when the envelope carried a fragment that did not
    /// complete its set, or duplicated one already held (spec §11.5).
    pub message: Option<SignalMessage>,
    /// The sender's ephemeral key, now the pinned key.
    pub sender_ephemeral: [u8; 32],
    /// The envelope's sequence number.
    pub sequence: u64,
    /// For a fragment, its set's `fragment_id` (the sequence number of the
    /// envelope carrying index 0, spec §11.5).
    pub fragment_id: Option<u64>,
    /// What happened to the pinned key.
    pub pin: PinChange,
}

/// Why an envelope was discarded (spec §10.5), in the order of the checks.
/// Nothing is marked as seen and nothing is pinned for a discarded envelope.
/// The only state a discarded envelope can change is the cost bounds of
/// step 4 ([`OpenError::Throttled`], [`OpenError::Decrypt`] under a new key)
/// and a held fragment ([`OpenError::Held`]).
#[derive(Clone, Copy, PartialEq, Eq, Hash, Debug)]
#[non_exhaustive]
pub enum OpenError {
    /// Step 1: not the canonical encoding of a valid `Envelope` (spec §5,
    /// §11.1): among others, a sequence number above 2⁵³ − 1, or a key field
    /// that is not a canonical X25519 encoding (spec §10.1).
    Malformed,
    /// Step 1: `sender_role` is not the other peer's role.
    WrongRole,
    /// Step 2: `receiver_ephemeral` names a key other than this peer's
    /// current one, or is null on the data channel.
    WrongReceiver,
    /// Step 2: on the data channel, `sender_ephemeral` is not the pinned key.
    NotPinned,
    /// Step 3: `sender_ephemeral` is a retired peer key (spec §9).
    RetiredKey,
    /// Step 3: the replay window rejects the sequence number (spec §9).
    Replay,
    /// Step 4 or 6: a session envelope under a new key that it cannot pin
    /// (spec §10.5 "New keys"): with [`Pinning::HelloOnly`] before the key
    /// agreement, otherwise after decryption, for any message but an
    /// `offer`.
    CannotPin,
    /// Step 4: a key agreement with a new key was skipped: over
    /// [`NEW_KEY_AGREEMENTS_PER_SECOND`], or the key's envelopes recently
    /// failed decryption (spec §10.5 "Cost of new keys").
    Throttled,
    /// Step 4 or 8: the X25519 output with `sender_ephemeral` is all zero
    /// (spec §10.2).
    SmallOrder,
    /// Step 4: session keys for a new peer key need the own ephemeral secret,
    /// which was erased after handover (spec §10.1).
    NoSecret,
    /// Step 5: authentication failed (spec §11.6).
    Decrypt,
    /// Step 6: the plaintext is not a valid `SignalMessage` (spec §11.3).
    BadPlaintext,
    /// Step 6: a `hello` under session keys, or another type under hello keys.
    WrongKind,
    /// Step 6: a fragment violates spec §11.5: `index ≥ count`, a `count`
    /// differing within its set, or a reassembled `fragment`, `hello` or
    /// `handover`.
    Fragment,
    /// Step 6: a fragment under a new key, held in its set without pinning
    /// the key or marking its sequence number, until the set completes
    /// (spec §10.5 "New keys"). Not accepted yet: nothing to act on.
    Held,
    /// Step 7: `sent_at` differs from the receiver's clock by more than 600 s.
    Stale,
    /// Step 7: a `hello` under a new key sent before the pinned key's
    /// reference time.
    BeforeReference,
}

impl fmt::Display for OpenError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            OpenError::Malformed => "malformed envelope",
            OpenError::WrongRole => "envelope from the wrong role",
            OpenError::WrongReceiver => "envelope sealed to another receiver key",
            OpenError::NotPinned => "envelope from a key that is not pinned",
            OpenError::RetiredKey => "envelope under a retired peer key",
            OpenError::Replay => "replayed or stale envelope",
            OpenError::CannotPin => "envelope under a new peer key that it cannot pin",
            OpenError::Throttled => "key agreement with a new peer key skipped",
            OpenError::SmallOrder => "peer key of small order",
            OpenError::NoSecret => "ephemeral secret already erased",
            OpenError::Decrypt => "envelope failed authentication",
            OpenError::BadPlaintext => "invalid plaintext",
            OpenError::WrongKind => "message type under the wrong kind of key",
            OpenError::Fragment => "invalid fragment",
            OpenError::Held => "fragment under a new peer key held until its set completes",
            OpenError::Stale => "hello sent too far from the receiver's clock",
            OpenError::BeforeReference => "hello older than the pinned key's reference time",
        })
    }
}

impl std::error::Error for OpenError {}

/// Why sealing failed.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
#[non_exhaustive]
pub enum SealError {
    /// The session's sequence space, up to 2⁵³ − 1, is used up; start a new
    /// session (spec §10.3).
    Exhausted,
    /// The message does not fit: over 16 fragments (spec §11.5), or a
    /// `fragment` message too large for one envelope.
    TooLarge,
    /// An integer of the message exceeds 2⁵³ − 1, so no receiver would
    /// decode it (spec §10.3, §11.3).
    OutOfRange,
    /// A `hello` passed to [`Endpoint::seal`]: `hello` has its own
    /// [`Endpoint::seal_hello`], under hello keys (spec §10.5).
    Hello,
    /// No peer key is pinned, so there are no session keys to seal to
    /// (spec §10.5: only `hello` before a key is pinned).
    NoPeer,
    /// The pinned key's session keys are gone: the own ephemeral secret was
    /// erased, or the key has small order (spec §10.1, §10.2).
    NoKeys,
    /// The ciphertext failed the sender's own conformance self-check
    /// (spec §11.6, Appendix B). With a correct AES-GCM this happens with
    /// probability below 2⁻¹²⁸; it indicates a broken encryption path.
    GuardRejected,
    /// The AEAD refused to encrypt.
    Encrypt,
}

impl fmt::Display for SealError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            SealError::Exhausted => "sequence numbers exhausted",
            SealError::TooLarge => "message too large",
            SealError::OutOfRange => "integer above 2^53 - 1",
            SealError::Hello => "hello is sealed with seal_hello",
            SealError::NoPeer => "no peer key pinned",
            SealError::NoKeys => "no session keys for the pinned key",
            SealError::GuardRejected => "ciphertext failed the conformance self-check",
            SealError::Encrypt => "encryption failed",
        })
    }
}

impl std::error::Error for SealError {}

/// An AES-256-GCM key with its nonce prefix (spec §10.3, §10.4).
struct Cipher {
    aead: Aes256Gcm,
    prefix: [u8; 4],
}

impl Cipher {
    fn new(keys: &DirectionKeys) -> Self {
        Cipher { aead: Aes256Gcm::new((&keys.key).into()), prefix: keys.nonce_prefix }
    }

    fn open(&self, sequence: u64, aad: &[u8], ciphertext: &[u8]) -> Result<Vec<u8>, OpenError> {
        self.aead.decrypt(&Nonce::from(nonce(&self.prefix, sequence)), Payload { msg: ciphertext, aad }).map_err(|_| OpenError::Decrypt)
    }
}

/// The session keys between the own current key pair and one peer key
/// (spec §10.2), with `th` and `S` for the short authentication string.
struct SessionKeys {
    th: [u8; 32],
    /// `S`, kept until the short authentication string takes it (spec §10.1).
    s: Option<SessionSecret>,
    send: Cipher,
    recv: Cipher,
}

impl SessionKeys {
    fn derive(schedule: &KeySchedule, room: &RoomRef, role: Role, own: &[u8; 32], peer: &[u8; 32], dh: &SharedSecret) -> Self {
        let th = match role {
            Role::Initiator => transcript_hash(room, own, peer),
            Role::Responder => transcript_hash(room, peer, own),
        };
        let s = schedule.session_secret(dh);
        let send = Cipher::new(&s.direction(role, &th));
        let recv = Cipher::new(&s.direction(role.peer(), &th));
        SessionKeys { th, s: Some(s), send, recv }
    }
}

/// The own signaling session: key pair, sequence counter, hello keys.
struct Own {
    /// `None` once erased (spec §10.1).
    pair: Option<EphemeralKeyPair>,
    public: [u8; 32],
    next: u64,
    hello: Cipher,
}

impl Own {
    fn new(schedule: &KeySchedule, role: Role, pair: EphemeralKeyPair) -> Self {
        let public = *pair.public();
        Own { hello: Cipher::new(&schedule.hello_keys(role, &public)), public, pair: Some(pair), next: 0 }
    }
}

/// The pinned peer key and what belongs to it (spec §9, §10.1).
struct Pinned {
    key: [u8; 32],
    window: ReplayWindow,
    /// The `sent_at` of the first `hello` accepted under this key during the
    /// own current session.
    reference: Option<UnixTime>,
    /// Session keys with the own current key pair; `None` only if they
    /// cannot be derived.
    session: Option<SessionKeys>,
}

/// The result of steps 1 to 7, before anything is changed.
struct Checked {
    sender: [u8; 32],
    sequence: u64,
    pinned: bool,
    message: SignalMessage,
    /// Session keys derived for a new peer key.
    session: Option<SessionKeys>,
    /// A fragment's piece and what it does to its set.
    fragment: Option<(Piece, Absorb)>,
    /// A fragment under a new key that does not complete its set: held,
    /// not accepted (spec §10.5).
    held: bool,
}

/// The cost bounds on key agreements with new keys before authentication
/// (spec §10.5 "Cost of new keys"). Not receiving state: they change for
/// discarded envelopes too, so they live in cells.
#[derive(Default)]
struct Throttle {
    /// The second the count applies to, and the key agreements in it.
    second: Cell<(UnixTime, u32)>,
    /// Recent new keys whose envelopes failed decryption, a ring.
    failed: Cell<[Option<[u8; 32]>; FAILED_KEYS]>,
    next: Cell<usize>,
}

impl Throttle {
    /// Whether one more key agreement fits the bound for `now`, and counts it.
    fn take(&self, now: UnixTime) -> bool {
        let (second, used) = self.second.get();
        let used = if second == now { used } else { 0 };
        if used >= NEW_KEY_AGREEMENTS_PER_SECOND {
            self.second.set((now, used));
            return false;
        }
        self.second.set((now, used + 1));
        true
    }

    fn failed_before(&self, key: &[u8; 32]) -> bool {
        self.failed.get().iter().any(|k| k.as_ref() == Some(key))
    }

    fn remember_failure(&self, key: [u8; 32]) {
        let mut ring = self.failed.get();
        let i = self.next.get();
        ring[i] = Some(key);
        self.failed.set(ring);
        self.next.set((i + 1) % FAILED_KEYS);
    }
}

/// One peer's end-to-end state in a room (spec §9–§11): its current
/// signaling session (an ephemeral X25519 key pair and one sequence counter)
/// and what it knows about the other peer (the pinned key, the last 64
/// retired keys, the replay window and the reference time).
///
/// - [`Endpoint::seal_hello`] seals `hello` under hello keys; [`Endpoint::seal`]
///   seals every other type under session keys for the pinned peer key,
///   fragmenting when needed (spec §10.5, §11.5). One sequence counter spans
///   both kinds of key (spec §10.3).
/// - [`Endpoint::open`] runs the receive steps of spec §10.5 in order.
/// - [`Endpoint::new_session`] starts a new session with a fresh key pair
///   (spec §10.1); the receiving state carries over, except the reference
///   time.
///
/// The key pair always comes from the OS RNG: no public constructor takes a
/// key pair or a start sequence (spec §10.1). `Debug` is redacted.
pub struct Endpoint {
    room: RoomRef,
    role: Role,
    schedule: KeySchedule,
    padding: Padding,
    /// The largest encoded `SignalMessage` one sealed envelope carries: the
    /// sender's ciphertext limit less the tag (spec §11.5).
    max_plaintext: usize,
    own: Own,
    pinned: Option<Pinned>,
    retired: VecDeque<[u8; 32]>,
    fragments: Reassembler,
    throttle: Throttle,
}

impl fmt::Debug for Endpoint {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Endpoint").field("role", &self.role).field("next", &self.own.next).finish_non_exhaustive()
    }
}

impl Endpoint {
    /// The state of `role` in `room`, with a fresh key pair from the OS RNG
    /// (spec §10.1) and the default size buckets (spec §11.4).
    ///
    /// Panics only if the OS RNG is unavailable, as `rand_core::OsRng` does.
    pub fn new(room: &RoomRef, secret: &SignalingSecret, role: Role) -> Self {
        Self::with_pair(room, secret, role, EphemeralKeyPair::generate())
    }

    /// Like [`Endpoint::new`] with a fixed key pair, for deterministic test
    /// vectors only (spec §10.1).
    #[cfg(any(test, feature = "insecure-test-vectors"))]
    pub fn with_key_pair(room: &RoomRef, secret: &SignalingSecret, role: Role, pair: EphemeralKeyPair) -> Self {
        Self::with_pair(room, secret, role, pair)
    }

    fn with_pair(room: &RoomRef, secret: &SignalingSecret, role: Role, pair: EphemeralKeyPair) -> Self {
        let schedule = KeySchedule::new(room, secret);
        let own = Own::new(&schedule, role, pair);
        Endpoint {
            room: room.clone(),
            role,
            schedule,
            padding: Padding::default(),
            max_plaintext: MAX_PLAINTEXT,
            own,
            pinned: None,
            retired: VecDeque::with_capacity(RETIRED_KEYS),
            fragments: Reassembler::default(),
            throttle: Throttle::default(),
        }
    }

    /// Sets the padding of every later envelope (spec §11.4).
    pub fn set_padding(&mut self, padding: Padding) {
        self.padding = padding;
    }

    /// Limits every later envelope this endpoint seals to `max_ciphertext`
    /// bytes of ciphertext, clamped to 144 to 49 152: the deployment's lower
    /// limit on the relay path (spec §11.5, §11.6), from `Info.max_ciphertext`
    /// or configuration. Larger messages are fragmented against it. Opening
    /// always accepts up to 49 152 bytes (spec §11.5).
    pub fn set_max_ciphertext(&mut self, max_ciphertext: usize) {
        self.max_plaintext = max_ciphertext.clamp(MIN_CIPHERTEXT, MAX_CIPHERTEXT) - TAG;
    }

    /// The ciphertext limit of sealing (spec §11.5).
    pub fn max_ciphertext(&self) -> usize {
        self.max_plaintext + TAG
    }

    /// The padding in use.
    pub fn padding(&self) -> Padding {
        self.padding
    }

    /// This peer's role.
    pub fn role(&self) -> Role {
        self.role
    }

    /// The room.
    pub fn room(&self) -> &RoomRef {
        &self.room
    }

    /// The room's key schedule (for conventions such as the presence schedule).
    pub fn schedule(&self) -> &KeySchedule {
        &self.schedule
    }

    /// The own current ephemeral public key (spec §10.1).
    pub fn own_key(&self) -> [u8; 32] {
        self.own.public
    }

    /// The pinned peer key, if any envelope from the peer was accepted.
    pub fn pinned(&self) -> Option<[u8; 32]> {
        self.pinned.as_ref().map(|p| p.key)
    }

    /// Whether `key` is one of the last 64 retired peer keys (spec §9).
    pub fn is_retired(&self, key: &[u8; 32]) -> bool {
        self.retired.contains(key)
    }

    /// The pinned key's reference time (spec §10.1).
    pub fn reference_time(&self) -> Option<UnixTime> {
        self.pinned.as_ref().and_then(|p| p.reference)
    }

    /// The sequence number the next envelope will carry (spec §10.3).
    pub fn next_sequence(&self) -> u64 {
        self.own.next
    }

    /// The transcript hash `th` of the session with the pinned key (spec §10.2).
    pub fn transcript_hash(&self) -> Option<[u8; 32]> {
        self.pinned.as_ref().and_then(|p| p.session.as_ref()).map(|s| s.th)
    }

    /// Whether the own ephemeral secret is still held (spec §10.1).
    pub fn has_secret(&self) -> bool {
        self.own.pair.is_some()
    }

    /// Starts a new signaling session: a fresh key pair from the OS RNG and
    /// sequence 0 (spec §10.1). The old secret, the session keys and `S` for
    /// it are erased. The receiving state carries over, except the reference
    /// time, and incomplete fragment sets, whose remaining fragments are
    /// sealed to the old key, are dropped.
    pub fn new_session(&mut self) {
        self.install(EphemeralKeyPair::generate());
    }

    /// Like [`Endpoint::new_session`] with a fixed key pair, for test vectors only.
    #[cfg(any(test, feature = "insecure-test-vectors"))]
    pub fn new_session_with(&mut self, pair: EphemeralKeyPair) {
        self.install(pair);
    }

    fn install(&mut self, pair: EphemeralKeyPair) {
        self.own = Own::new(&self.schedule, self.role, pair);
        self.fragments.clear();
        if let Some(p) = &mut self.pinned {
            p.reference = None;
            p.session = self.own.pair.as_ref().and_then(|own| {
                let dh = own.agree(&p.key)?;
                Some(SessionKeys::derive(&self.schedule, &self.room, self.role, &self.own.public, &p.key, &dh))
            });
        }
    }

    /// Erases the own ephemeral secret (spec §10.1: allowed once `handover`
    /// was both sent and received). The session keys for the pinned key stay
    /// for the data channel; envelopes from any other key can no longer be
    /// opened.
    pub fn erase_secret(&mut self) {
        self.own.pair = None;
    }

    /// Ends the session (spec §10.1): erases the ephemeral secret, the session
    /// keys with the pinned key, `S`, and incomplete fragment sets. Nothing
    /// can be sealed to or opened from the peer afterwards, except `hello`.
    pub fn erase(&mut self) {
        self.own.pair = None;
        if let Some(p) = &mut self.pinned {
            p.session = None;
        }
        self.fragments.clear();
    }

    /// Takes `th` and `S` of the session with the pinned key for the short
    /// authentication string (spec §10.6). `S` leaves the endpoint: a second
    /// call returns `None`.
    pub fn take_sas_keys(&mut self) -> Option<SasKeys> {
        let session = self.pinned.as_mut()?.session.as_mut()?;
        let s = session.s.take()?;
        Some(SasKeys::new(session.th, s))
    }

    /// Starts the session at `next` instead of 0, for deterministic test
    /// vectors only: resuming a session's sequence violates spec §10.1.
    #[cfg(any(test, feature = "insecure-test-vectors"))]
    pub fn set_next_sequence(&mut self, next: u64) {
        self.own.next = next;
    }

    // -----------------------------------------------------------------------
    // Sending (spec §10.5)

    /// Seals `hello` with `sent_at` = the sender's clock, under the own hello
    /// keys and with a null `receiver_ephemeral` (spec §10.1, §10.5).
    pub fn seal_hello(&mut self, sent_at: UnixTime) -> Result<Vec<u8>, SealError> {
        if sent_at > MAX_SAFE_UINT {
            return Err(SealError::OutOfRange);
        }
        let pt = SignalMessage::Hello { sent_at }.encode_within(self.padding, self.max_plaintext);
        self.seal_plaintext(false, &pt)
    }

    /// Seals any type but `hello` under the session keys for the pinned peer
    /// key (spec §10.5), padded as configured (spec §11.4). A message whose
    /// encoding exceeds 49 136 bytes is split into 2 to 16 `fragment`
    /// messages (spec §11.5); `fragment_id` is the sequence number of the
    /// envelope carrying index 0. Returns one envelope per fragment, in order.
    ///
    /// A message that would need more than 16 fragments, or a `fragment`
    /// message that does not fit, fails with [`SealError::TooLarge`] without
    /// consuming sequence numbers.
    pub fn seal(&mut self, msg: &SignalMessage) -> Result<Vec<Vec<u8>>, SealError> {
        if msg.is_hello() {
            return Err(SealError::Hello);
        }
        if !msg.in_range() {
            return Err(SealError::OutOfRange);
        }
        let pinned = self.pinned.as_ref().ok_or(SealError::NoPeer)?;
        if pinned.session.is_none() {
            return Err(SealError::NoKeys);
        }
        let max = self.max_plaintext;
        let m = msg.encode();
        if m.len() <= max {
            return Ok(vec![self.seal_plaintext(true, &msg.encode_within(self.padding, max))?]);
        }
        if matches!(msg, SignalMessage::Fragment { .. }) {
            return Err(SealError::TooLarge);
        }
        let id = self.own.next;
        let count = fragment_count(m.len(), id, max).ok_or(SealError::TooLarge)?;
        // All fragments must fit in the remaining sequence space, which ends
        // at 2⁵³ − 1 (spec §10.3).
        if id.saturating_add(count as u64 - 1) > MAX_SAFE_UINT {
            return Err(SealError::Exhausted);
        }
        let chunk = m.len().div_ceil(count);
        let count = m.len().div_ceil(chunk) as u64;
        let mut out = Vec::with_capacity(count as usize);
        for (index, data) in m.chunks(chunk).enumerate() {
            let frag = SignalMessage::Fragment { id, index: index as u64, count, data: data.to_vec() };
            out.push(self.seal_plaintext(true, &frag.encode_within(self.padding, max))?);
        }
        Ok(out)
    }

    /// Encrypts one plaintext under the hello keys (`session` false) or the
    /// pinned key's session keys, and builds the envelope.
    fn seal_plaintext(&mut self, session: bool, plaintext: &[u8]) -> Result<Vec<u8>, SealError> {
        self.seal_with(session, plaintext, |aead, nonce, aad, pt| {
            aead.encrypt(&Nonce::from(*nonce), Payload { msg: pt, aad }).map_err(|_| SealError::Encrypt)
        })
    }

    /// The sealing pipeline with a pluggable encryption step, so tests can
    /// prove that the guard self-check catches a broken cipher.
    fn seal_with(
        &mut self,
        session: bool,
        plaintext: &[u8],
        encrypt: impl FnOnce(&Aes256Gcm, &[u8; 12], &[u8], &[u8]) -> Result<Vec<u8>, SealError>,
    ) -> Result<Vec<u8>, SealError> {
        if plaintext.len() > self.max_plaintext {
            return Err(SealError::TooLarge);
        }
        let (cipher, receiver) = if session {
            let pinned = self.pinned.as_ref().ok_or(SealError::NoPeer)?;
            let keys = pinned.session.as_ref().ok_or(SealError::NoKeys)?;
            (&keys.send, Some(pinned.key))
        } else {
            (&self.own.hello, None)
        };
        if self.own.next > MAX_SAFE_UINT {
            return Err(SealError::Exhausted);
        }
        let sequence = self.own.next;
        // Consume the sequence number before encrypting: a nonce is never used twice.
        self.own.next += 1;
        let mut env = Envelope {
            sender_role: self.role,
            sender_ephemeral: self.own.public,
            receiver_ephemeral: receiver,
            sequence,
            ciphertext: Vec::new(),
        };
        let aad = env.aad(&self.room);
        let ciphertext = encrypt(&cipher.aead, &nonce(&cipher.prefix, sequence), &aad, plaintext)?;
        if !(MIN_CIPHERTEXT..=self.max_plaintext + TAG).contains(&ciphertext.len()) || ciphertext.len() != plaintext.len() + TAG {
            return Err(SealError::GuardRejected);
        }
        if siggy_guard::check(&ciphertext) != siggy_guard::Verdict::Pass {
            return Err(SealError::GuardRejected);
        }
        env.ciphertext = ciphertext;
        Ok(env.encode())
    }

    // -----------------------------------------------------------------------
    // Receiving (spec §10.5)

    /// Processes one envelope received on `path` at `now` (seconds), running
    /// the steps of spec §10.5 in order. `pinning` says which messages may pin
    /// a new peer key; the session sets it from its state (spec §10.5
    /// "New keys"). On success the envelope is accepted: its sequence number
    /// is marked as seen and pinning applied (spec §10.1).
    ///
    /// A failed check discards the envelope without changing the receiving
    /// state. Two exceptions, both bounded: the cost bounds of step 4
    /// ([`NEW_KEY_AGREEMENTS_PER_SECOND`], [`FAILED_KEYS`]) count discarded
    /// envelopes too, and a fragment under a new key is held in its set
    /// ([`OpenError::Held`]).
    pub fn open(&mut self, envelope: &[u8], now: UnixTime, path: Path, pinning: Pinning) -> Result<Opened, OpenError> {
        self.fragments.expire(now);
        let checked = self.check(envelope, now, path, pinning)?;
        if checked.held {
            if let Some((piece, outcome)) = checked.fragment {
                self.fragments.commit(piece, outcome, now, checked.sequence);
            }
            return Err(OpenError::Held);
        }
        Ok(self.accept(checked, now))
    }

    /// Runs the receive checks (steps 1 to 7, and the small-order check of
    /// step 8) on `envelope` without changing the receiving state, and
    /// returns its message, for tests and test vectors only. The cost bounds
    /// of step 4 still count it.
    #[cfg(any(test, feature = "insecure-test-vectors"))]
    pub fn peek(&self, envelope: &[u8], now: UnixTime, path: Path, pinning: Pinning) -> Result<SignalMessage, OpenError> {
        match self.check(envelope, now, path, pinning)? {
            c if c.held => Err(OpenError::Held),
            c => Ok(c.message),
        }
    }

    /// Decrypts an envelope this endpoint sealed in its current session, for
    /// tests only.
    #[cfg(any(test, feature = "insecure-test-vectors"))]
    pub fn inspect_sealed(&self, envelope: &[u8]) -> Option<SignalMessage> {
        let env = Envelope::decode(envelope, MAX_CIPHERTEXT).ok()?;
        if env.sender_role != self.role || env.sender_ephemeral != self.own.public {
            return None;
        }
        let cipher = match env.receiver_ephemeral {
            None => &self.own.hello,
            Some(k) => {
                let p = self.pinned.as_ref().filter(|p| p.key == k)?;
                &p.session.as_ref()?.send
            }
        };
        let pt = cipher.open(env.sequence, &env.aad(&self.room), &env.ciphertext).ok()?;
        SignalMessage::decode(&pt).ok()
    }

    fn check(&self, envelope: &[u8], now: UnixTime, path: Path, pinning: Pinning) -> Result<Checked, OpenError> {
        // 1. Structure. On both paths up to 49 152 bytes of ciphertext,
        // whatever the sending limit (spec §11.5).
        let env = Envelope::decode(envelope, MAX_CIPHERTEXT).map_err(|_| OpenError::Malformed)?;
        if env.sender_role != self.role.peer() {
            return Err(OpenError::WrongRole);
        }
        if !is_canonical_key(&env.sender_ephemeral) || env.receiver_ephemeral.is_some_and(|r| !is_canonical_key(&r)) {
            return Err(OpenError::Malformed);
        }
        // 2. Receiver key.
        match env.receiver_ephemeral {
            Some(r) if r != self.own.public => return Err(OpenError::WrongReceiver),
            None if path == Path::DataChannel => return Err(OpenError::WrongReceiver),
            _ => {}
        }
        let pinned = self.pinned.as_ref().filter(|p| p.key == env.sender_ephemeral);
        if path == Path::DataChannel && pinned.is_none() {
            return Err(OpenError::NotPinned);
        }
        // 3. Replay.
        if self.retired.contains(&env.sender_ephemeral) {
            return Err(OpenError::RetiredKey);
        }
        if let Some(p) = pinned
            && !p.window.check(env.sequence)
        {
            return Err(OpenError::Replay);
        }
        // 4. Keys, and 5. decryption. A session envelope under a new key
        // (neither pinned nor retired) gets a key agreement only where an
        // offer may pin the key, within the cost bounds (spec §10.5).
        let new_session_key = pinned.is_none() && env.receiver_ephemeral.is_some();
        if new_session_key {
            if !self.offer_may_pin(pinning) {
                return Err(OpenError::CannotPin);
            }
            if self.throttle.failed_before(&env.sender_ephemeral) || !self.throttle.take(now) {
                return Err(OpenError::Throttled);
            }
        }
        let aad = env.aad(&self.room);
        let mut session = None;
        let plaintext = match env.receiver_ephemeral {
            None => {
                Cipher::new(&self.schedule.hello_keys(env.sender_role, &env.sender_ephemeral)).open(env.sequence, &aad, &env.ciphertext)?
            }
            Some(_) => match pinned {
                Some(p) => p.session.as_ref().ok_or(OpenError::NoSecret)?.recv.open(env.sequence, &aad, &env.ciphertext)?,
                None => {
                    let keys = self.derive(&env.sender_ephemeral)?;
                    let pt = keys.recv.open(env.sequence, &aad, &env.ciphertext).inspect_err(|_| {
                        self.throttle.remember_failure(env.sender_ephemeral);
                    })?;
                    session = Some(keys);
                    pt
                }
            },
        };
        // 6. Kind.
        let message = SignalMessage::decode(&plaintext).map_err(|_| OpenError::BadPlaintext)?;
        if message.is_hello() != env.receiver_ephemeral.is_none() {
            return Err(OpenError::WrongKind);
        }
        let fragment = match &message {
            SignalMessage::Fragment { id, index, count, data } => {
                let piece = Piece { key: env.sender_ephemeral, id: *id, index: *index, count: *count, data: data.clone() };
                let outcome = self.fragments.check(&piece, now)?;
                Some((piece, outcome))
            }
            _ => None,
        };
        // Under a new key, only an offer pins it; a fragment is held until its
        // set completes into one (spec §10.5 "New keys").
        let mut held = false;
        if new_session_key {
            match (&message, &fragment) {
                (SignalMessage::Offer(_), _) => {}
                (_, Some((_, Absorb::Complete(SignalMessage::Offer(_))))) => {}
                (_, Some((_, Absorb::Incomplete | Absorb::Duplicate))) => held = true,
                _ => return Err(OpenError::CannotPin),
            }
        }
        // 7. Freshness.
        if let SignalMessage::Hello { sent_at } = message {
            if sent_at.abs_diff(now) > HELLO_MAX_SKEW {
                return Err(OpenError::Stale);
            }
            if pinned.is_none()
                && let Some(reference) = self.reference_time()
                && sent_at < reference
            {
                return Err(OpenError::BeforeReference);
            }
            // 8. Before a hello pins a new key: dh must not be all zero.
            if pinned.is_none() {
                session = Some(self.derive(&env.sender_ephemeral)?);
            }
        }
        Ok(Checked { sender: env.sender_ephemeral, sequence: env.sequence, pinned: pinned.is_some(), message, session, fragment, held })
    }

    /// Whether an offer may pin a new key under `pinning`: only at a
    /// responder (spec §10.5).
    fn offer_may_pin(&self, pinning: Pinning) -> bool {
        pinning == Pinning::HelloOrOffer && self.role == Role::Responder
    }

    /// Session keys with a new peer key (steps 4 and 8).
    fn derive(&self, peer: &[u8; 32]) -> Result<SessionKeys, OpenError> {
        let pair = self.own.pair.as_ref().ok_or(OpenError::NoSecret)?;
        let dh = pair.agree(peer).ok_or(OpenError::SmallOrder)?;
        Ok(SessionKeys::derive(&self.schedule, &self.room, self.role, &self.own.public, peer, &dh))
    }

    /// Step 8: marks the sequence as seen, applies pinning, and absorbs a
    /// fragment.
    fn accept(&mut self, c: Checked, now: UnixTime) -> Opened {
        let sent_at = match c.message {
            SignalMessage::Hello { sent_at } => Some(sent_at),
            _ => None,
        };
        let pin = if c.pinned {
            if let Some(p) = &mut self.pinned {
                p.window.commit(c.sequence);
                if p.reference.is_none() {
                    p.reference = sent_at;
                }
            }
            PinChange::Unchanged
        } else {
            let mut window = ReplayWindow::new();
            window.commit(c.sequence);
            let fresh = Pinned { key: c.sender, window, reference: sent_at, session: c.session };
            match self.pinned.replace(fresh) {
                None => PinChange::First,
                Some(old) => {
                    self.retire(old.key);
                    // `old` drops here: its session keys and S are erased (spec §10.1).
                    PinChange::Replaced { retired: old.key }
                }
            }
        };
        let (message, fragment_id) = match c.fragment {
            Some((piece, outcome)) => {
                let id = piece.id;
                let complete = self.fragments.commit(piece, outcome, now, c.sequence);
                let message = complete.map(|(message, sequences)| {
                    // A completed set marks every fragment's sequence number,
                    // also those held before its key was pinned (spec §10.5).
                    if let Some(p) = &mut self.pinned {
                        for s in sequences {
                            p.window.commit(s);
                        }
                    }
                    message
                });
                (message, Some(id))
            }
            None => (Some(c.message), None),
        };
        Opened { message, sender_ephemeral: c.sender, sequence: c.sequence, fragment_id, pin }
    }

    fn retire(&mut self, key: [u8; 32]) {
        if self.retired.len() == RETIRED_KEYS {
            self.retired.pop_front();
        }
        self.retired.push_back(key);
        // Sets under the old key can never complete (spec §11.5).
        self.fragments.drop_key(&key);
    }
}

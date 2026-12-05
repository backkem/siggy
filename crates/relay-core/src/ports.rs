//! Host ports (docs/implementation.md §5): everything relay-core needs from its host.
//!
//! All ports are synchronous. There is deliberately no storage port: the relay
//! keeps no state beyond what a host's [`Limiter`] counts and its
//! [`ReplayCache`] remembers, both transient (spec §1, §9, §16).

use alloc::vec::Vec;
use core::fmt;

use hmac::{Hmac, Mac};
use sha2::Sha256;
use siggy_proto::{Role, RoomRef, UnixTime};
use zeroize::{Zeroize, ZeroizeOnDrop};

use crate::authz::ChannelId;

/// The relay's clock (spec §9, §15).
pub trait Clock: Send + Sync {
    /// Current time, in seconds since the Unix epoch.
    fn now(&self) -> UnixTime;
}

/// The keyed PRF behind channel derivation: HMAC-SHA256 under `K_channel`
/// (spec §8).
///
/// Relay-core owns the input format; the host owns the key, for example in a
/// secret store.
pub trait ChannelKey: Send + Sync {
    /// `HMAC-SHA256(K_channel, input)`.
    fn prf(&self, input: &[u8]) -> [u8; 32];
}

/// A [`ChannelKey`] holding `K_channel` in memory (spec §8).
///
/// The key is zeroized on drop, and its `Debug` output is redacted.
#[derive(Zeroize, ZeroizeOnDrop)]
pub struct StaticChannelKey([u8; 32]);

impl StaticChannelKey {
    /// Wraps a 32-byte random `K_channel` (spec §8: at least 32 random bytes).
    pub fn new(key: [u8; 32]) -> Self {
        StaticChannelKey(key)
    }
}

impl fmt::Debug for StaticChannelKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("StaticChannelKey(<redacted>)")
    }
}

impl ChannelKey for StaticChannelKey {
    fn prf(&self, input: &[u8]) -> [u8; 32] {
        // HMAC pads keys shorter than the 64-byte block with zeros (RFC 2104),
        // so this is HMAC-SHA256 under the 32-byte key, without a fallible
        // variable-length constructor.
        let mut block = [0u8; 64];
        block[..32].copy_from_slice(&self.0);
        let mut mac = <Hmac<Sha256> as Mac>::new(&block.into());
        block.zeroize();
        mac.update(input);
        mac.finalize().into_bytes().into()
    }
}

/// Where a request comes from, as the host sees it: an address, a prefix, or
/// any other host-chosen bytes. Opaque to relay-core; only [`Limiter`]s look
/// inside (spec §16, §17).
#[derive(Clone, PartialEq, Eq, Hash, Debug, Default)]
pub struct Source(pub Vec<u8>);

/// A point at which the relay asks the host's [`Limiter`] for permission
/// (spec §16, §17; docs/implementation.md §6).
///
/// Source gates run before any authentication. Room gates run only after the
/// request is authenticated and admitted, so a room reference passed to a
/// limiter is always authentic.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Gate<'a> {
    /// A Connect arrives from this source (per-source connection rate).
    SourceConnect(&'a Source),
    /// A Send arrives from this source (per-source publish rate), before its
    /// body is read when the host uses [`Relay::admit_send`](crate::Relay::admit_send).
    /// The permit is held until the Send completes, so hosts can count sends
    /// in flight per source.
    SourcePublish(&'a Source),
    /// An authenticated Connect for this room and role. The permit is held
    /// for the connection's lifetime, inside the
    /// [`Subscription`](crate::Subscription), so hosts can count concurrent
    /// connections per room and role (spec §16), and per source.
    RoomConnect(&'a Source, &'a RoomRef, Role),
    /// An authenticated Send of this many envelope bytes for this room
    /// (per-room and per-source publish rates, in messages and in bytes).
    RoomPublish(&'a Source, &'a RoomRef, usize),
}

/// A point at which the relay asks the host's [`Limiter`] about a doorbell
/// request (specs/doorbell-relay.md §9). Both run after authentication, so
/// the room and role are authentic.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
#[non_exhaustive]
pub enum DoorbellGate<'a> {
    /// A Listen on the doorbell channel of this room and role. The permit
    /// is held for the Listen's lifetime, so hosts can count listeners per
    /// channel.
    RoomListen(&'a Source, &'a RoomRef, Role),
    /// A Ring by this role in this room (rings per minute).
    RoomRing(&'a Source, &'a RoomRef, Role),
}

/// A limiter refused the request. Relay-core answers `rate_limited`
/// (spec §12.2).
#[derive(Clone, Copy, PartialEq, Eq, Hash, Debug, Default)]
pub struct Limited;

impl fmt::Display for Limited {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("limit exceeded")
    }
}

impl core::error::Error for Limited {}

/// Host counters and blocklists (spec §16, §17).
///
/// Hosts without counters use [`NoLimits`], or a limiter that only consults a
/// blocklist.
pub trait Limiter: Send + Sync {
    /// Proof of admission. Hosts with counters release them when it drops.
    type Permit: Send;

    /// Admits or refuses a request at `gate`.
    fn admit(&self, gate: Gate<'_>, now: UnixTime) -> Result<Self::Permit, Limited>;

    /// Admits or refuses a doorbell request at `gate`
    /// (specs/doorbell-relay.md §9). `Ok(None)` admits without a permit. The
    /// default admits everything: hosts without counters.
    fn admit_doorbell(&self, gate: DoorbellGate<'_>, now: UnixTime) -> Result<Option<Self::Permit>, Limited> {
        let _ = (gate, now);
        Ok(None)
    }

    /// Refuses when the deployment's allowance is spent: relay-core then
    /// answers `unavailable` to every operation (specs/doorbell-relay.md
    /// §4.5, core §12.2). It only reads the allowance: relay-core counts a
    /// request with [`spend_allowance`](Self::spend_allowance) once it is
    /// authenticated and admitted, so that what anyone can send without
    /// credentials (`Info`, `DoorbellInfo`, requests that fail authentication
    /// or admission) cannot spend it. The default has no allowance.
    fn allowance(&self, now: UnixTime) -> Result<(), Limited> {
        let _ = now;
        Ok(())
    }

    /// Counts one authenticated and admitted request against the
    /// deployment's allowance (specs/doorbell-relay.md §4.5). The default
    /// has no allowance.
    fn spend_allowance(&self, now: UnixTime) {
        let _ = now;
    }
}

/// A [`Limiter`] that admits everything: for hosts without counters
/// (spec §16).
#[derive(Clone, Copy, PartialEq, Eq, Hash, Debug, Default)]
pub struct NoLimits;

impl Limiter for NoLimits {
    type Permit = ();

    fn admit(&self, _gate: Gate<'_>, _now: UnixTime) -> Result<(), Limited> {
        Ok(())
    }
}

/// One envelope to publish (spec §12.1).
///
/// `envelope` is the Send body exactly as received (spec §11.6). Its `Debug`
/// output shows only the length: ciphertext and channel names must never be
/// logged.
#[derive(Clone, Copy)]
pub struct Publication<'a> {
    /// The receiving channel, `channel(room, peer(role))` (spec §8, §12.1).
    pub channel: &'a ChannelId,
    /// `message_id` for short-term duplicate suppression (spec §9).
    pub message_id: &'a str,
    /// The unchanged envelope bytes.
    pub envelope: &'a [u8],
}

impl fmt::Debug for Publication<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Publication")
            .field("channel", self.channel)
            .field("message_id", &self.message_id)
            .field("envelope_len", &self.envelope.len())
            .finish()
    }
}

/// Delivers envelopes to every connection subscribed to a channel
/// (spec §12.1): Fanout's Publishing API, an in-process broker, …
pub trait Publisher: Send + Sync {
    /// Why a publish failed. Relay-core answers `internal` (spec §12.2).
    type Error: fmt::Debug;

    /// Publishes one envelope.
    fn publish(&self, p: &Publication<'_>) -> Result<(), Self::Error>;
}

/// The pair that identifies a request for repeat detection (spec §9):
/// `(credential_hash, request_nonce)`, where `credential_hash` is
/// `SHA-256(RequestAuth.credential)` as in the request proof (spec §6.2).
///
/// A request's proof covers both, so only the holder of the credential's
/// key can produce a request with a given pair. Its `Debug` output is
/// redacted: like `RequestAuth`, it is never logged.
#[derive(Clone, Copy, PartialEq, Eq, Hash)]
pub struct ReplayKey {
    credential_hash: [u8; 32],
    request_nonce: [u8; 16],
}

impl ReplayKey {
    /// The key of a request whose credential hashes to `credential_hash`.
    pub fn new(credential_hash: [u8; 32], request_nonce: [u8; 16]) -> Self {
        ReplayKey { credential_hash, request_nonce }
    }

    /// `SHA-256(RequestAuth.credential)`.
    pub fn credential_hash(&self) -> &[u8; 32] {
        &self.credential_hash
    }

    /// `RequestAuth.request_nonce`.
    pub fn request_nonce(&self) -> &[u8; 16] {
        &self.request_nonce
    }

    /// `credential_hash ‖ request_nonce`, 48 bytes, for hosts that key a
    /// table by bytes or hash the pair (spec §9).
    pub fn to_bytes(&self) -> [u8; 48] {
        let mut out = [0u8; 48];
        out[..32].copy_from_slice(&self.credential_hash);
        out[32..].copy_from_slice(&self.request_nonce);
        out
    }
}

impl fmt::Debug for ReplayKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("ReplayKey(<redacted>)")
    }
}

/// Why a [`ReplayCache`] refused to record a request.
#[derive(Clone, Copy, PartialEq, Eq, Hash, Debug)]
pub enum ReplayRefused {
    /// The pair is already remembered: the request repeats one that
    /// succeeded. Relay-core answers `unauthorized` (spec §9, §12.2).
    Repeated,
    /// The cache is at its capacity and cannot remember another pair without
    /// forgetting one it must keep. Relay-core answers `rate_limited`
    /// (spec §16).
    Full,
}

impl fmt::Display for ReplayRefused {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            ReplayRefused::Repeated => f.write_str("request repeated"),
            ReplayRefused::Full => f.write_str("replay cache full"),
        }
    }
}

impl core::error::Error for ReplayRefused {}

/// The nonce cache of hosts with counters (spec §9): it remembers each
/// request that succeeds, so that an exact repeat is refused.
///
/// Relay-core calls [`insert`](Self::insert) once per request, after every
/// other check has passed and just before the operation takes effect (the
/// subscription is handed to the host, or the envelope is published). A
/// refused request is therefore never recorded (spec §9): a client may retry
/// it unchanged, for example after `admission_required`. If the effect then
/// fails anyway (the publish), relay-core calls [`remove`](Self::remove).
///
/// Hosts without counters use [`NoReplayCache`].
pub trait ReplayCache: Send + Sync {
    /// Remembers `key` until at least `until` (inclusive), unless it is
    /// remembered already.
    ///
    /// Check and record MUST be one atomic step: of any number of concurrent
    /// calls with the same key, at most one returns `Ok`. `now` is the
    /// relay's clock for this request, for sweeping entries whose `until`
    /// has passed. A host at its capacity returns [`ReplayRefused::Full`]
    /// rather than forget a pair before its `until`.
    fn insert(&self, key: &ReplayKey, until: UnixTime, now: UnixTime) -> Result<(), ReplayRefused>;

    /// Forgets `key`, which [`insert`](Self::insert) recorded for a request
    /// whose effect then failed, so that a retry is not a repeat.
    fn remove(&self, key: &ReplayKey);
}

/// A [`ReplayCache`] that remembers nothing: for hosts without counters,
/// where an identical request can be replayed within the window (spec §9).
#[derive(Clone, Copy, PartialEq, Eq, Hash, Debug, Default)]
pub struct NoReplayCache;

impl ReplayCache for NoReplayCache {
    fn insert(&self, _key: &ReplayKey, _until: UnixTime, _now: UnixTime) -> Result<(), ReplayRefused> {
        Ok(())
    }

    fn remove(&self, _key: &ReplayKey) {}
}

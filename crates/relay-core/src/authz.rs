//! Request authorization (spec §6.3, §7.3) and channel derivation (spec §8).
//!
//! [`authorize`] is the only constructor of [`Authorized`], and
//! [`Authorized::channel`] is the only constructor of [`ChannelId`]. Both
//! types keep their fields private to this module, so nothing in the crate
//! can derive a channel for a request that was not authenticated and
//! admitted (spec §8, docs/implementation.md §5). Likewise only an [`Authorized`] request
//! yields a [`VerifiedCredential`].

use alloc::boxed::Box;
use alloc::string::String;
use alloc::vec::Vec;
use core::fmt;
use core::marker::PhantomData;

use siggy_admission::{DoorbellPolicy, InlineCtx, List, Policy, encoded_admission_len};
use siggy_proto::admission::MAX_ADMISSION;
use siggy_proto::hash::{channel_input, doorbell_channel_input};
use siggy_proto::{ErrorCode, LogicalRequest, Op, Permissions, RequestAuth, RequestProof, Role, RoomRef, UnixTime, b64};
use siggy_room::{RoomAuth, RoomScheme};

use crate::config::{Config, MAX_REQUEST_AUTH};
use crate::ports::{ChannelKey, Gate, ReplayKey, Source};

/// An internal relay channel: `HMAC-SHA256(K_channel, "webrtc-signal-v1" ‖
/// canonical([room, receiver_role]))` (spec §8).
///
/// Only the relay pipeline creates one, from an authenticated and admitted
/// request. It has no `Display`, and its `Debug` output is redacted: clients
/// never learn channel names (spec §8, §12.4), and hosts must not log them.
#[derive(Clone, PartialEq, Eq, Hash)]
pub struct ChannelId([u8; 32]);

impl ChannelId {
    /// `base64url(channel_id)`, for hosts that need a textual channel name,
    /// such as Fanout (spec §8). Host-internal: never send it to a client or
    /// write it to a log.
    pub fn name(&self) -> String {
        b64::encode(&self.0)
    }
}

impl fmt::Debug for ChannelId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("ChannelId(<redacted>)")
    }
}

mod sealed {
    pub trait Sealed {}
}

/// A logical operation that carries request authentication, as a type
/// (spec §6.2). Sealed: only [`ConnectOp`], [`SendOp`], [`ListenOp`] and
/// [`RingOp`] exist.
pub(crate) trait Operation: sealed::Sealed {
    /// The operation.
    const OP: Op;
    /// The permission bit the claim must carry (spec §6.3).
    const PERMISSION: Permissions;
    /// Whether the operation is the doorbell's, on doorbell channels
    /// (specs/doorbell-relay.md §3) under the doorbell's policy (§5.1).
    const DOORBELL: bool = false;
    /// The receiving role of the channel this operation uses (spec §12.1):
    /// Connect and Listen subscribe to their own role, Send and Ring publish
    /// to the peer's.
    fn receiver(role: Role) -> Role;
}

/// The core's operations, which pass the room gates of the [`Limiter`](crate::Limiter).
pub(crate) trait RoomGated: Operation {
    /// The room gate for this operation (docs/implementation.md §6), for a peer of `role`
    /// and a body of `bytes`.
    fn room_gate<'a>(src: &'a Source, room: &'a RoomRef, role: Role, bytes: usize) -> Gate<'a>;
}

/// Connect (spec §12.1).
pub(crate) enum ConnectOp {}
/// Send (spec §12.1).
pub(crate) enum SendOp {}
/// Listen (specs/doorbell-relay.md §4.2).
pub(crate) enum ListenOp {}
/// Ring (specs/doorbell-relay.md §4.3).
pub(crate) enum RingOp {}

impl sealed::Sealed for ConnectOp {}
impl sealed::Sealed for SendOp {}
impl sealed::Sealed for ListenOp {}
impl sealed::Sealed for RingOp {}

impl Operation for ConnectOp {
    const OP: Op = Op::Connect;
    const PERMISSION: Permissions = Permissions::CONNECT;
    fn receiver(role: Role) -> Role {
        role
    }
}

impl RoomGated for ConnectOp {
    fn room_gate<'a>(src: &'a Source, room: &'a RoomRef, role: Role, _bytes: usize) -> Gate<'a> {
        Gate::RoomConnect(src, room, role)
    }
}

impl Operation for SendOp {
    const OP: Op = Op::Send;
    const PERMISSION: Permissions = Permissions::SEND;
    fn receiver(role: Role) -> Role {
        role.peer()
    }
}

impl RoomGated for SendOp {
    fn room_gate<'a>(src: &'a Source, room: &'a RoomRef, _role: Role, bytes: usize) -> Gate<'a> {
        Gate::RoomPublish(src, room, bytes)
    }
}

/// Proof that relay-core verified one exact credential with its room security
/// scheme ([`RoomScheme::verify_credential`], part of spec §6.3 `verify`).
///
/// [`Relay::connect`](crate::Relay::connect) returns one in the
/// [`Subscription`](crate::Subscription). A host whose later requests on the
/// same connection carry the same credential (the WebTransport binding's
/// sends, binding-webtransport.md §6) passes it to
/// [`Relay::send_admitted`](crate::Relay::send_admitted). The relay then
/// skips only the credential's own signatures, and only when the request's
/// scheme and credential bytes equal the token's exactly. Everything else in
/// spec §6.3 still runs per request: the timestamp window, the claim, the
/// permission and expiry, admission, and the request proof.
///
/// Only relay-core creates one, and it is only meaningful to the relay that
/// created it. Its `Debug` output shows the scheme and length only.
#[derive(Clone, PartialEq, Eq)]
pub struct VerifiedCredential {
    scheme: &'static str,
    credential: Vec<u8>,
}

impl VerifiedCredential {
    /// The room security scheme that verified the credential.
    pub fn scheme(&self) -> &'static str {
        self.scheme
    }

    /// The verified credential bytes, exactly as the request carried them.
    pub fn credential(&self) -> &[u8] {
        &self.credential
    }

    /// Whether a request for `scheme` carrying `credential` is covered.
    fn covers(&self, scheme: &str, credential: &[u8]) -> bool {
        self.scheme == scheme && self.credential == credential
    }
}

impl fmt::Debug for VerifiedCredential {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("VerifiedCredential").field("scheme", &self.scheme).field("credential_len", &self.credential.len()).finish()
    }
}

impl Operation for ListenOp {
    const OP: Op = Op::Listen;
    const PERMISSION: Permissions = Permissions::CONNECT;
    const DOORBELL: bool = true;
    fn receiver(role: Role) -> Role {
        role
    }
}

impl Operation for RingOp {
    const OP: Op = Op::Ring;
    const PERMISSION: Permissions = Permissions::SEND;
    const DOORBELL: bool = true;
    fn receiver(role: Role) -> Role {
        role.peer()
    }
}

/// A request that passed spec §6.3 for operation `O`: authenticated by its
/// room security scheme and admitted by the policy.
pub(crate) struct Authorized<O> {
    room: RoomRef,
    auth: RoomAuth,
    /// The admitting offer's `max_connection_age` (spec §15).
    age: Option<u64>,
    /// The scheme's identifier.
    scheme: &'static str,
    /// `(credential_hash, request_nonce)`, for the replay cache (spec §9).
    replay: ReplayKey,
    _op: PhantomData<fn() -> O>,
}

impl<O: Operation> Authorized<O> {
    /// A token for the request's credential, which [`authorize`] verified
    /// (spec §6.3).
    pub(crate) fn verified_credential(&self, credential: &[u8]) -> VerifiedCredential {
        VerifiedCredential { scheme: self.scheme, credential: credential.to_vec() }
    }

    /// `[scheme, claim.room_id]` (spec §6.3).
    pub(crate) fn room(&self) -> &RoomRef {
        &self.room
    }

    /// The authorized role.
    pub(crate) fn role(&self) -> Role {
        self.auth.role
    }

    /// The authorization's expiry (spec §3.1).
    pub(crate) fn expiry(&self) -> UnixTime {
        self.auth.expiry
    }

    /// The admitting offer's connection age, if it set one (spec §15).
    pub(crate) fn admitted_age(&self) -> Option<u64> {
        self.age
    }

    /// The request's `(credential_hash, request_nonce)` (spec §9).
    pub(crate) fn replay_key(&self) -> &ReplayKey {
        &self.replay
    }

    /// The channel this operation uses: `channel(room, role)` for Connect,
    /// `channel(room, peer(role))` for Send (spec §8, §12.1); the doorbell
    /// channel of the same for Listen and Ring (specs/doorbell-relay.md §3).
    pub(crate) fn channel(&self, key: &impl ChannelKey) -> ChannelId {
        let receiver = O::receiver(self.auth.role);
        let input = if O::DOORBELL { doorbell_channel_input(&self.room, receiver) } else { channel_input(&self.room, receiver) };
        ChannelId(key.prf(&input))
    }
}

impl<O: RoomGated> Authorized<O> {
    /// The room gate for this authenticated request, whose body is `bytes`
    /// long.
    pub(crate) fn room_gate<'a>(&'a self, src: &'a Source, bytes: usize) -> Gate<'a> {
        O::room_gate(src, &self.room, self.auth.role, bytes)
    }
}

/// Everything [`authorize`] needs besides the request.
pub(crate) struct AuthContext<'a> {
    pub(crate) rooms: &'a [Box<dyn RoomScheme>],
    pub(crate) policy: &'a Policy,
    /// The doorbell's policy, when the relay offers the doorbell.
    pub(crate) doorbell: Option<&'a DoorbellPolicy>,
    pub(crate) config: &'a Config,
    pub(crate) now: UnixTime,
}

/// Runs spec §6.3 for operation `O`, cheapest checks first (docs/implementation.md §6):
///
/// 1. the request is for `O`, and its sizes are within limits;
/// 2. resolve the room security scheme (`not_found`);
/// 3. timestamp window `now − W ≤ timestamp ≤ now + F` (`clock_skew`);
/// 4. `scheme.claim` (`unauthorized`);
/// 5. permission (`forbidden`) and expiry (`unauthorized`);
/// 6. inline admission (spec §7.3);
/// 7. `scheme.verify` (`unauthorized`): only the request proof when
///    `verified` covers the request's exact credential, both parts otherwise.
///
/// The Send body size is checked by the caller before this runs. The
/// repeat check of spec §9 is not part of this: the caller records the
/// request in its replay cache after every other check of the operation,
/// just before the operation takes effect.
pub(crate) fn authorize<O: Operation>(
    ctx: &AuthContext<'_>,
    req: &LogicalRequest,
    verified: Option<&VerifiedCredential>,
) -> Result<Authorized<O>, ErrorCode> {
    let auth = &req.auth;

    // 1. Shape and size (spec §6.2, §16). A request relabelled to another
    //    operation is refused outright; its proof would not verify anyway,
    //    because the proof below is always built for `O`.
    if req.op != O::OP {
        return Err(ErrorCode::BadRequest);
    }
    if matches!(O::OP, Op::Connect | Op::Listen) && !req.body.is_empty() {
        return Err(ErrorCode::BadRequest);
    }
    if encoded_request_auth_len(auth) > MAX_REQUEST_AUTH {
        return Err(ErrorCode::TooLarge);
    }
    if auth.admission.as_ref().is_some_and(|a| encoded_admission_len(a) > MAX_ADMISSION) {
        return Err(ErrorCode::TooLarge);
    }

    // 2. Scheme from the path (spec §6.3).
    let scheme = ctx.rooms.iter().find(|s| s.id() == req.scheme).ok_or(ErrorCode::NotFound)?;

    // 3. Timestamp window (spec §9): at most W old, at most F ahead.
    if !ctx.config.in_window(auth.timestamp, ctx.now) {
        return Err(ErrorCode::ClockSkew);
    }

    // 4. Cheap claim (spec §3.1), on every request.
    let claim = scheme.claim(&auth.credential).map_err(|_| ErrorCode::Unauthorized)?;

    // 5. Permission and expiry (spec §6.3).
    if !claim.permissions.contains(O::PERMISSION) {
        return Err(ErrorCode::Forbidden);
    }
    if ctx.now >= claim.expiry {
        return Err(ErrorCode::Unauthorized);
    }

    // 6. Inline admission, local only (spec §7.3).
    let room = claim.room_ref(scheme.id());
    let request_proof = RequestProof::new(O::OP, scheme.id(), &auth.credential, auth.timestamp, auth.request_nonce, &req.body);
    let replay = ReplayKey::new(request_proof.credential_hash, auth.request_nonce);
    let proof = request_proof.encode();
    let inline = InlineCtx { op: O::OP, request_proof: &proof, room: &room, claim: &claim, now: ctx.now };
    let list = List::for_op(O::OP);
    let age = if O::DOORBELL {
        ctx.doorbell.ok_or(ErrorCode::NotFound)?.evaluate(list, auth.admission.as_ref(), &inline)?
    } else {
        ctx.policy.evaluate(list, auth.admission.as_ref(), &inline)?
    };

    // 7. Confirm the claim cryptographically (spec §6.3). A credential this
    //    relay already verified needs only the request proof.
    let result = match verified {
        Some(v) if v.covers(scheme.id(), &auth.credential) => scheme.verify_proof(&claim, &auth.credential, &auth.proof, &proof),
        _ => scheme.verify(&claim, &auth.credential, &auth.proof, &proof),
    };
    result.map_err(|_| ErrorCode::Unauthorized)?;

    Ok(Authorized { room, auth: claim, age, scheme: scheme.id(), replay, _op: PhantomData })
}

/// Length of a canonical CBOR head for argument `n`.
fn head_len(n: u64) -> usize {
    match n {
        0..=23 => 1,
        24..=0xff => 2,
        0x100..=0xffff => 3,
        0x1_0000..=0xffff_ffff => 5,
        _ => 9,
    }
}

fn bstr_len(len: usize) -> usize {
    head_len(len as u64).saturating_add(len)
}

/// `|canonical(RequestAuth)|`, computed without encoding (spec §6.1).
pub(crate) fn encoded_request_auth_len(auth: &RequestAuth) -> usize {
    let admission = auth.admission.as_ref().map_or(1, encoded_admission_len);
    head_len(5)
        .saturating_add(bstr_len(auth.credential.len()))
        .saturating_add(head_len(auth.timestamp))
        .saturating_add(bstr_len(auth.request_nonce.len()))
        .saturating_add(bstr_len(auth.proof.len()))
        .saturating_add(admission)
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;
    use alloc::vec;
    use siggy_proto::Admission;

    #[test]
    fn request_auth_len_matches_encoder() {
        for (cred, ts, proof, adm) in [
            (0usize, 0u64, 0usize, None),
            (23, 23, 64, Some((3usize, 8usize))),
            (24, 24, 255, Some((0, 0))),
            (300, 1_800_000_000, 256, Some((16, 9000))),
            (70_000, u64::MAX, 65_536, None),
        ] {
            let auth = RequestAuth {
                credential: vec![1; cred],
                timestamp: ts,
                request_nonce: [2; 16],
                proof: vec![3; proof],
                admission: adm.map(|(s, c)| Admission { scheme: "x".repeat(s), credential: vec![4; c] }),
            };
            assert_eq!(encoded_request_auth_len(&auth), auth.encode().len());
        }
    }

    #[test]
    fn channel_id_debug_is_redacted() {
        let c = ChannelId([0xab; 32]);
        let d = alloc::format!("{c:?}");
        assert_eq!(d, "ChannelId(<redacted>)");
        assert!(!d.contains(&c.name()));
        assert!(!d.to_lowercase().contains("ab"));
    }
}

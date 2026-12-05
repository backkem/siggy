//! Key schedule (spec §10.2) and nonces (spec §10.3).
//!
//! ```text
//! master = HKDF-SHA256(salt = canonical(RoomRef), IKM = signaling_secret, info = "webrtc-signaling-v1", L = 32)
//!
//! hello keys (receiver_ephemeral = null), from the sender's key e_s:
//!     K = HKDF-Expand(master, label ‖ " hello key"   ‖ e_s, 32)
//!     P = HKDF-Expand(master, label ‖ " hello nonce" ‖ e_s, 4)
//!
//! session keys, between e_i and e_r:
//!     th = SHA-256(canonical(["siggy-session", 1, room, e_i, e_r]))
//!     S  = HKDF-Extract(salt = master, IKM = dh)
//!     K  = HKDF-Expand(S, label ‖ " key"   ‖ th, 32)
//!     P  = HKDF-Expand(S, label ‖ " nonce" ‖ th, 4)
//! ```

use core::fmt;

use hkdf::Hkdf;
use sha2::Sha256;
use siggy_proto::cbor::{self, Value};
use siggy_proto::{Role, RoomRef};
use zeroize::{Zeroize, ZeroizeOnDrop, Zeroizing};

/// HKDF info for `master` (spec §10.2, Appendix A).
const MASTER_INFO: &[u8] = b"webrtc-signaling-v1";
/// HKDF info for the presence-schedule phase (specs/presence-schedule.md §2).
const PHASE_INFO: &[u8] = b"rendezvous phase";
/// The presence-schedule phase is reduced modulo this many seconds
/// (specs/presence-schedule.md §2: 30 · 2⁶).
pub const PRESENCE_PHASE_PERIOD: u64 = 1920;
/// Longest HKDF-Expand output (RFC 5869 §2.3: 255 · HashLen).
const MAX_EXPAND: usize = 255 * 32;
/// Context string of `SessionTranscript` (spec §10.2, Appendix A).
pub const SESSION_CONTEXT: &str = "siggy-session";

/// The direction label of a sender role (spec §10.2).
pub fn label(sender: Role) -> &'static [u8] {
    match sender {
        Role::Initiator => b"initiator-to-responder",
        Role::Responder => b"responder-to-initiator",
    }
}

/// `HKDF-Expand(PRK = prk, info = parts concatenated, L = out.len())`.
/// Returns false (with `out` zeroed) only when `out` exceeds the HKDF limit.
fn expand(prk: &[u8; 32], parts: &[&[u8]], out: &mut [u8]) -> bool {
    // A 32-byte PRK is exactly HashLen, so `from_prk` accepts it.
    let Ok(hk) = Hkdf::<Sha256>::from_prk(prk) else {
        out.zeroize();
        return false;
    };
    if hk.expand_multi_info(parts, out).is_err() {
        out.zeroize();
        return false;
    }
    true
}

/// The E2E key schedule of one room (spec §10.2).
///
/// Holds `master`. Zeroized on drop; `Debug` is redacted.
#[derive(Zeroize, ZeroizeOnDrop)]
pub struct KeySchedule {
    master: [u8; 32],
}

/// An AES-256-GCM key and nonce prefix: hello keys or one direction of
/// session keys (spec §10.2). Zeroized on drop; `Debug` is redacted. The key
/// stays inside: only the vector generator and tests read it, through the
/// `insecure-test-vectors` feature.
#[derive(Zeroize, ZeroizeOnDrop, Clone)]
pub struct DirectionKeys {
    /// `K`, the AES-256-GCM key.
    pub(crate) key: [u8; 32],
    /// `P`, the nonce prefix.
    pub(crate) nonce_prefix: [u8; 4],
}

impl KeySchedule {
    /// Derives `master` for `room` from `secret` (spec §10.2).
    pub fn new(room: &RoomRef, secret: &crate::SignalingSecret) -> Self {
        let salt = room.encode();
        let hk = Hkdf::<Sha256>::new(Some(&salt), secret.as_bytes());
        let mut master = [0u8; 32];
        // 32 ≤ 255 · 32: HKDF-Expand cannot fail for this length.
        if hk.expand(MASTER_INFO, &mut master).is_err() {
            master.zeroize();
        }
        KeySchedule { master }
    }

    /// The master key: the doorbell derives its keys from it
    /// (specs/doorbell.md §4), and test vectors check it (spec Appendix C).
    /// Treat as secret.
    pub fn master(&self) -> &[u8; 32] {
        &self.master
    }

    /// The hello keys of an envelope sent by `sender` under its ephemeral
    /// public key `sender_ephemeral` (spec §10.2).
    pub fn hello_keys(&self, sender: Role, sender_ephemeral: &[u8; 32]) -> DirectionKeys {
        let l = label(sender);
        let mut keys = DirectionKeys { key: [0; 32], nonce_prefix: [0; 4] };
        // Both lengths are far below the HKDF limit.
        expand(&self.master, &[l, b" hello key", sender_ephemeral], &mut keys.key);
        expand(&self.master, &[l, b" hello nonce", sender_ephemeral], &mut keys.nonce_prefix);
        keys
    }

    /// `S = HKDF-Extract(salt = master, IKM = dh)` (spec §10.2).
    pub fn session_secret(&self, dh: &[u8; 32]) -> SessionSecret {
        let (prk, _) = Hkdf::<Sha256>::extract(Some(&self.master), dh);
        let mut prk: Zeroizing<[u8; 32]> = Zeroizing::new(prk.into());
        let s = SessionSecret { s: *prk };
        prk.zeroize();
        s
    }

    /// `HKDF-Expand(PRK = master, info, L = out.len())`, for conventions that
    /// derive further values from `master` (for example
    /// specs/presence-schedule.md §2).
    ///
    /// Outputs longer than 8160 bytes (RFC 5869 §2.3) cannot be produced; `out`
    /// is then zero-filled. Use [`KeySchedule::try_expand`] to detect that.
    pub fn expand(&self, info: &[u8], out: &mut [u8]) {
        expand(&self.master, &[info], out);
    }

    /// Like [`KeySchedule::expand`], but reports an over-long output as `Err(())`.
    #[allow(clippy::result_unit_err)]
    pub fn try_expand(&self, info: &[u8], out: &mut [u8]) -> Result<(), ()> {
        if out.len() > MAX_EXPAND {
            return Err(());
        }
        if expand(&self.master, &[info], out) { Ok(()) } else { Err(()) }
    }

    /// The presence-schedule phase in seconds (specs/presence-schedule.md §2):
    /// `u64be(HKDF-Expand(master, "rendezvous phase", 8)) mod 1920`.
    pub fn presence_phase(&self) -> u64 {
        let mut b = Zeroizing::new([0u8; 8]);
        expand(&self.master, &[PHASE_INFO], &mut *b);
        u64::from_be_bytes(*b) % PRESENCE_PHASE_PERIOD
    }
}

/// `S`, the pseudorandom key of one session between two ephemeral keys
/// (spec §10.2). Session keys and the short authentication string's code
/// expand from it (spec §10.6). Zeroized on drop; `Debug` is redacted; not
/// `Clone`.
#[derive(Zeroize, ZeroizeOnDrop)]
pub struct SessionSecret {
    s: [u8; 32],
}

impl SessionSecret {
    /// The session keys of the direction whose sender is `sender`, for the
    /// transcript hash `th` (spec §10.2).
    pub fn direction(&self, sender: Role, th: &[u8; 32]) -> DirectionKeys {
        let l = label(sender);
        let mut keys = DirectionKeys { key: [0; 32], nonce_prefix: [0; 4] };
        expand(&self.s, &[l, b" key", th], &mut keys.key);
        expand(&self.s, &[l, b" nonce", th], &mut keys.nonce_prefix);
        keys
    }

    /// `HKDF-Expand(PRK = S, info = parts concatenated, L = out.len())`.
    pub(crate) fn expand(&self, parts: &[&[u8]], out: &mut [u8]) {
        expand(&self.s, parts, out);
    }

    /// The bytes of `S`, for test vectors only (spec Appendix C).
    #[cfg(any(test, feature = "insecure-test-vectors"))]
    pub fn as_bytes(&self) -> &[u8; 32] {
        &self.s
    }
}

impl fmt::Debug for KeySchedule {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("KeySchedule(<redacted>)")
    }
}

impl fmt::Debug for SessionSecret {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("SessionSecret(<redacted>)")
    }
}

impl fmt::Debug for DirectionKeys {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("DirectionKeys(<redacted>)")
    }
}

impl DirectionKeys {
    /// `K`, the AES-256-GCM key, for test vectors only (spec Appendix C).
    #[cfg(any(test, feature = "insecure-test-vectors"))]
    pub fn key(&self) -> &[u8; 32] {
        &self.key
    }

    /// `P`, the nonce prefix, for test vectors only.
    #[cfg(any(test, feature = "insecure-test-vectors"))]
    pub fn nonce_prefix(&self) -> &[u8; 4] {
        &self.nonce_prefix
    }

    /// `nonce = P ‖ u64be(sequence)` (spec §10.3).
    pub fn nonce(&self, sequence: u64) -> [u8; 12] {
        nonce(&self.nonce_prefix, sequence)
    }
}

/// `nonce = P ‖ u64be(sequence)`: 12 bytes (spec §10.3).
pub fn nonce(prefix: &[u8; 4], sequence: u64) -> [u8; 12] {
    let mut n = [0u8; 12];
    n[..4].copy_from_slice(prefix);
    n[4..].copy_from_slice(&sequence.to_be_bytes());
    n
}

/// `canonical(SessionTranscript)` with `SessionTranscript = ["siggy-session",
/// 1, room, initiator_ephemeral, responder_ephemeral]` (spec §10.2).
pub fn session_transcript(room: &RoomRef, initiator_ephemeral: &[u8; 32], responder_ephemeral: &[u8; 32]) -> Vec<u8> {
    cbor::encode(&Value::Array(vec![
        Value::text(SESSION_CONTEXT),
        Value::Uint(siggy_proto::VERSION),
        room.to_value(),
        Value::bytes(initiator_ephemeral),
        Value::bytes(responder_ephemeral),
    ]))
}

/// `th = SHA-256(canonical(SessionTranscript))` (spec §10.2).
pub fn transcript_hash(room: &RoomRef, initiator_ephemeral: &[u8; 32], responder_ephemeral: &[u8; 32]) -> [u8; 32] {
    siggy_proto::hash::sha256(&session_transcript(room, initiator_ephemeral, responder_ephemeral))
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;
    use crate::SignalingSecret;
    use hmac::{Hmac, Mac};
    use sha2::Digest;

    fn room() -> RoomRef {
        RoomRef::new("pk", vec![0x11; 32])
    }

    fn hmac(key: &[u8], data: &[&[u8]]) -> [u8; 32] {
        let mut m = <Hmac<Sha256> as Mac>::new_from_slice(key).unwrap();
        for d in data {
            m.update(d);
        }
        m.finalize().into_bytes().into()
    }

    /// Independent RFC 5869 computation from raw HMAC-SHA256.
    #[test]
    fn matches_rfc5869_by_hand() {
        let secret = SignalingSecret::from_bytes([0x42; 32]);
        let ks = KeySchedule::new(&room(), &secret);
        let prk = hmac(&room().encode(), &[&[0x42; 32]]);
        let master = hmac(&prk, &[MASTER_INFO, &[1]]);
        assert_eq!(ks.master(), &master);
        // Hello keys.
        let e = [9u8; 32];
        let k = hmac(&master, &[b"responder-to-initiator hello key", &e, &[1]]);
        let p = hmac(&master, &[b"responder-to-initiator hello nonce", &e, &[1]]);
        let d = ks.hello_keys(Role::Responder, &e);
        assert_eq!(d.key, k);
        assert_eq!(d.nonce_prefix, p[..4]);
        // Session keys.
        let dh = [0x77u8; 32];
        let s = hmac(&master, &[&dh]);
        let ss = ks.session_secret(&dh);
        assert_eq!(ss.as_bytes(), &s);
        let th = [5u8; 32];
        let k = hmac(&s, &[b"initiator-to-responder key", &th, &[1]]);
        let p = hmac(&s, &[b"initiator-to-responder nonce", &th, &[1]]);
        let d = ss.direction(Role::Initiator, &th);
        assert_eq!(d.key, k);
        assert_eq!(d.nonce_prefix, p[..4]);
        // Presence phase.
        let ph = hmac(&master, &[PHASE_INFO, &[1]]);
        let expect = u64::from_be_bytes(ph[..8].try_into().unwrap()) % 1920;
        assert_eq!(ks.presence_phase(), expect);
    }

    #[test]
    fn keys_separate_direction_kind_key_room_secret() {
        let s = SignalingSecret::from_bytes([1; 32]);
        let ks = KeySchedule::new(&room(), &s);
        let a = ks.hello_keys(Role::Initiator, &[0; 32]);
        assert_ne!(a.key, ks.hello_keys(Role::Responder, &[0; 32]).key);
        assert_ne!(a.key, ks.hello_keys(Role::Initiator, &[1; 32]).key);
        let other_room = KeySchedule::new(&RoomRef::new("x-test", vec![0x11; 32]), &s);
        assert_ne!(a.key, other_room.hello_keys(Role::Initiator, &[0; 32]).key);
        let other_secret = KeySchedule::new(&room(), &SignalingSecret::from_bytes([2; 32]));
        assert_ne!(a.key, other_secret.hello_keys(Role::Initiator, &[0; 32]).key);
        let ss = ks.session_secret(&[3; 32]);
        let th = [0u8; 32];
        let b = ss.direction(Role::Initiator, &th);
        assert_ne!(a.key, b.key, "hello and session keys differ");
        assert_ne!(b.key, ss.direction(Role::Responder, &th).key);
        assert_ne!(b.key, ss.direction(Role::Initiator, &[1; 32]).key);
        assert_ne!(b.key, ks.session_secret(&[4; 32]).direction(Role::Initiator, &th).key);
    }

    #[test]
    fn transcript_layout() {
        let t = session_transcript(&room(), &[1; 32], &[2; 32]);
        let v = cbor::decode(&t).unwrap().into_array("t").unwrap();
        assert_eq!(v.len(), 5);
        assert_eq!(v[0], Value::text("siggy-session"));
        assert_eq!(v[1], Value::Uint(1));
        assert_eq!(v[2], room().to_value());
        assert_eq!(v[3], Value::bytes(&[1; 32]));
        assert_eq!(v[4], Value::bytes(&[2; 32]));
        let th: [u8; 32] = Sha256::digest(&t).into();
        assert_eq!(transcript_hash(&room(), &[1; 32], &[2; 32]), th);
        assert_ne!(transcript_hash(&room(), &[2; 32], &[1; 32]), th, "the order of the keys matters");
    }

    #[test]
    fn expand_limits() {
        let ks = KeySchedule::new(&room(), &SignalingSecret::from_bytes([1; 32]));
        let mut ok = vec![0u8; MAX_EXPAND];
        assert!(ks.try_expand(b"x", &mut ok).is_ok());
        let mut big = vec![1u8; MAX_EXPAND + 1];
        assert!(ks.try_expand(b"x", &mut big).is_err());
        ks.expand(b"x", &mut big);
        assert!(big.iter().all(|&b| b == 0));
        let mut a = [0u8; 8];
        ks.expand(PHASE_INFO, &mut a);
        assert_eq!(u64::from_be_bytes(a) % 1920, ks.presence_phase());
    }

    #[test]
    fn nonce_layout() {
        assert_eq!(nonce(&[1, 2, 3, 4], 0x0102), [1, 2, 3, 4, 0, 0, 0, 0, 0, 0, 1, 2]);
        let d = DirectionKeys { key: [0; 32], nonce_prefix: [9; 4] };
        assert_eq!(d.nonce(u64::MAX), [9, 9, 9, 9, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff]);
    }

    #[test]
    fn debug_is_redacted() {
        let ks = KeySchedule::new(&room(), &SignalingSecret::from_bytes([1; 32]));
        assert_eq!(format!("{ks:?}"), "KeySchedule(<redacted>)");
        assert_eq!(format!("{:?}", ks.hello_keys(Role::Initiator, &[0; 32])), "DirectionKeys(<redacted>)");
        assert_eq!(format!("{:?}", ks.session_secret(&[1; 32])), "SessionSecret(<redacted>)");
    }
}

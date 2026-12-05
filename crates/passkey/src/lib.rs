//! Keys from a passkey: every `pk` room, peer key and signaling secret a user
//! needs, derived from the 32-byte root that a passkey's PRF extension gives
//! (specs/passkey-keys.md).
//!
//! This crate is the derivation only. It runs no WebAuthn ceremony: the
//! application obtains the root from its platform's authenticator API, with
//! the PRF input [`PRF_INPUT`] and user verification required
//! (passkey-keys.md §1), and hands it to [`Root::from_bytes`]. Nothing here
//! reads a clock or draws random bytes: a capability's expiry and nonce come
//! from the caller.
//!
//! - [`Root`]: the root, from which [`Root::room`] derives a room's keys
//!   ([`RoomKeys`], §2) and [`Root::fingerprint`] the fingerprint users
//!   compare (§6).
//! - [`pair_room`] and [`home_label`]: the labels of pair rooms and home
//!   rooms, with the caller's role in a pair room (§4).
//! - [`RoomKeys::bundle`]: a capability minted locally, in the credential
//!   bundle a client connects with (§3).
//!
//! ```
//! use siggy_passkey::{Root, pair_room};
//!
//! // From the passkey ceremony, on every device that holds the passkey.
//! let root = Root::from_bytes([7; 32]);
//!
//! // The laptop's side of its room with the phone; the phone computes the
//! // same label and gets the other role.
//! let pair = pair_room("com.example.notes", "laptop", "phone")?;
//! let room = root.room(pair.label(), 0)?;
//! let expiry = 1_900_000_000; // the caller's clock, plus an hour or a day
//! let nonce = [0x5a; 16]; // the caller's random bytes
//! let bundle = room.bundle(pair.role(), expiry, nonce, Vec::new());
//! assert_eq!(bundle.room_scheme, "pk");
//! # Ok::<(), siggy_passkey::LabelError>(())
//! ```
//!
//! The derived secrets are zeroized when dropped, and `Debug` never shows
//! them.
#![forbid(unsafe_code)]
#![warn(missing_docs)]

use core::fmt;

use hkdf::Hkdf;
use sha2::{Digest, Sha256};
use siggy_e2e::{CredentialBundle, RelayHint, SignalingSecret};
use siggy_proto::{MAX_SAFE_UINT, Permissions, Role, RoomRef, UnixTime, Value, cbor};
use siggy_room_client::SessionKey;
use siggy_room_client::pk::{PkClientCredential, RoomAuthority};
use zeroize::Zeroizing;

/// The PRF input a client evaluates the passkey with: the UTF-8 bytes of
/// `"siggy/v1/root"` (passkey-keys.md §1).
pub const PRF_INPUT: &[u8] = b"siggy/v1/root";

/// The longest label, in bytes (passkey-keys.md §2).
pub const MAX_LABEL: usize = 256;

/// The largest generation: 2⁵³ − 1 (passkey-keys.md §2).
pub const MAX_GENERATION: u64 = MAX_SAFE_UINT;

/// `HKDF-Extract`'s salt (passkey-keys.md §2).
const PRK_SALT: &[u8] = b"siggy-passkey-v1";

/// `PasskeyInfo.context`.
const CONTEXT: &str = "siggy-passkey";

/// What a derived key is for: `PasskeyInfo.purpose` (passkey-keys.md §2).
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
enum Purpose {
    Room,
    Initiator,
    Responder,
    Signaling,
}

impl Purpose {
    #[cfg(any(test, feature = "test-vectors"))]
    const ALL: [Purpose; 4] = [Purpose::Room, Purpose::Initiator, Purpose::Responder, Purpose::Signaling];

    fn name(self) -> &'static str {
        match self {
            Purpose::Room => "room",
            Purpose::Initiator => "initiator",
            Purpose::Responder => "responder",
            Purpose::Signaling => "signaling",
        }
    }
}

/// Why a label, a name or a generation derives nothing (passkey-keys.md §2,
/// §4).
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
#[non_exhaustive]
pub enum LabelError {
    /// A label, an application identifier or a device name is empty.
    Empty,
    /// A label is longer than [`MAX_LABEL`] bytes.
    TooLong,
    /// An application identifier or a device name contains `/`.
    Slash,
    /// A pair room names one device twice.
    SameDevice,
    /// A generation above [`MAX_GENERATION`].
    Generation,
}

impl fmt::Display for LabelError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            LabelError::Empty => "an empty label, application identifier or device name",
            LabelError::TooLong => "a label longer than 256 bytes",
            LabelError::Slash => "an application identifier or device name containing '/'",
            LabelError::SameDevice => "a pair room of a device with itself",
            LabelError::Generation => "a generation above 2^53 - 1",
        })
    }
}

impl std::error::Error for LabelError {}

/// The passkey's root secret: `prf.results.first` of a ceremony with the
/// input [`PRF_INPUT`] and user verification (passkey-keys.md §1).
///
/// Zeroized on drop. `Debug` is redacted; there is no `Display` and no
/// `Clone`.
pub struct Root(Zeroizing<[u8; 32]>);

impl fmt::Debug for Root {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("Root(<redacted>)")
    }
}

impl Root {
    /// Wraps the 32 bytes a PRF evaluation returned.
    pub fn from_bytes(bytes: [u8; 32]) -> Self {
        Root(Zeroizing::new(bytes))
    }

    fn hkdf(&self) -> Hkdf<Sha256> {
        Hkdf::<Sha256>::new(Some(PRK_SALT), self.0.as_slice())
    }

    /// `PRK = HKDF-Extract(salt = "siggy-passkey-v1", IKM = root)`, for test
    /// vectors only. Treat as secret.
    #[cfg(feature = "test-vectors")]
    pub fn prk(&self) -> [u8; 32] {
        let (prk, _) = Hkdf::<Sha256>::extract(Some(PRK_SALT), self.0.as_slice());
        prk.into()
    }

    /// The keys of the room labelled `label` at `generation`
    /// (passkey-keys.md §2): its room key, both roles' peer keys and its
    /// `signaling_secret`.
    ///
    /// Any label of 1 to 256 bytes derives a room. [`pair_room`] and
    /// [`home_label`] build the labels the convention recommends (§4).
    pub fn room(&self, label: &str, generation: u64) -> Result<RoomKeys, LabelError> {
        check_label(label)?;
        check_generation(generation)?;
        let hk = self.hkdf();
        let derive = |purpose: Purpose| -> Zeroizing<[u8; 32]> {
            let mut out = Zeroizing::new([0u8; 32]);
            let info = info(purpose, label, generation);
            // 32 bytes is far below HKDF-SHA-256's limit of 8160, so this
            // cannot fail.
            if hk.expand(&info, out.as_mut_slice()).is_err() {
                unreachable!("HKDF-Expand of 32 bytes");
            }
            out
        };
        let room = derive(Purpose::Room);
        let secret = derive(Purpose::Signaling);
        Ok(RoomKeys {
            authority: RoomAuthority::from_seed(*room),
            initiator: derive(Purpose::Initiator),
            responder: derive(Purpose::Responder),
            signaling_secret: SignalingSecret::from_bytes(*secret),
        })
    }

    /// The fingerprint users compare to check that two devices derived the
    /// same root for `app` (passkey-keys.md §6): the first 8 bytes of
    /// `SHA-256(room_pk)` for the label `app "/fingerprint"` at generation 0.
    pub fn fingerprint(&self, app: &str) -> Result<Fingerprint, LabelError> {
        check_name(app)?;
        let room = self.room(&[app, "/fingerprint"].concat(), 0)?;
        let digest = Sha256::digest(room.room_pk());
        let mut out = [0u8; 8];
        out.copy_from_slice(&digest[..8]);
        Ok(Fingerprint(out))
    }
}

/// `canonical(PasskeyInfo)` (passkey-keys.md §2) for a checked label and
/// generation.
fn info(purpose: Purpose, label: &str, generation: u64) -> Vec<u8> {
    cbor::encode(&Value::Array(vec![
        Value::text(CONTEXT),
        Value::Uint(1),
        Value::text(purpose.name()),
        Value::text(label),
        Value::Uint(generation),
    ]))
}

/// The four `info` encodings of a room, in the order room, initiator,
/// responder, signaling, with their purposes; for test vectors only.
#[cfg(feature = "test-vectors")]
pub fn info_encodings(label: &str, generation: u64) -> Result<Vec<(&'static str, Vec<u8>)>, LabelError> {
    check_label(label)?;
    check_generation(generation)?;
    Ok(Purpose::ALL.iter().map(|&p| (p.name(), info(p, label, generation))).collect())
}

fn check_label(label: &str) -> Result<(), LabelError> {
    match label.len() {
        0 => Err(LabelError::Empty),
        n if n > MAX_LABEL => Err(LabelError::TooLong),
        _ => Ok(()),
    }
}

fn check_generation(generation: u64) -> Result<(), LabelError> {
    if generation > MAX_GENERATION { Err(LabelError::Generation) } else { Ok(()) }
}

/// An application identifier or a device name: at least one byte, no `/`
/// (passkey-keys.md §4).
fn check_name(name: &str) -> Result<(), LabelError> {
    if name.is_empty() {
        Err(LabelError::Empty)
    } else if name.contains('/') {
        Err(LabelError::Slash)
    } else {
        Ok(())
    }
}

/// A room's keys, derived from a [`Root`] (passkey-keys.md §2).
///
/// A holder derives both roles' keys and the room key, so it mints a
/// capability for itself whenever it needs one (§3). Zeroized on drop.
/// `Debug` shows only `room_pk`.
pub struct RoomKeys {
    authority: RoomAuthority,
    initiator: Zeroizing<[u8; 32]>,
    responder: Zeroizing<[u8; 32]>,
    signaling_secret: SignalingSecret,
}

impl fmt::Debug for RoomKeys {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("RoomKeys").field("room_pk", &siggy_proto::b64::encode(&self.room_pk())).finish_non_exhaustive()
    }
}

impl RoomKeys {
    /// `room_pk`, the room's identity (room-pk.md §1).
    pub fn room_pk(&self) -> [u8; 32] {
        self.authority.room_pk()
    }

    /// `RoomRef = ["pk", room_pk]`.
    pub fn room_ref(&self) -> RoomRef {
        self.authority.room_ref()
    }

    /// The room key (`room_sk`), which signs capabilities (room-pk.md §2,
    /// §3).
    pub fn authority(&self) -> &RoomAuthority {
        &self.authority
    }

    /// The peer key (`peer_sk`) of `role`.
    pub fn peer_key(&self, role: Role) -> SessionKey {
        SessionKey::from_seed(match role {
            Role::Initiator => *self.initiator,
            Role::Responder => *self.responder,
        })
    }

    /// The public key (`peer_pk`) of `role`'s peer key.
    pub fn peer_pk(&self, role: Role) -> [u8; 32] {
        self.peer_key(role).public()
    }

    /// The room's `signaling_secret` (spec §4).
    pub fn signaling_secret(&self) -> &SignalingSecret {
        &self.signaling_secret
    }

    /// A client credential for `role`: its peer key, and a capability for
    /// it with both permissions, valid while `now < expiry`, minted with
    /// `capability_nonce` (passkey-keys.md §3). The nonce SHOULD be 16 random
    /// bytes; the expiry short, for example an hour or a day from now.
    pub fn credential(&self, role: Role, expiry: UnixTime, capability_nonce: [u8; 16]) -> PkClientCredential {
        let peer_sk = self.peer_key(role);
        let capability = self.authority.issue_with_nonce(peer_sk.public(), role, Permissions::ALL, expiry, capability_nonce);
        PkClientCredential { peer_sk, capability }
    }

    /// The credential bundle for `role` (spec §4.1), built locally from
    /// [`credential`](Self::credential): `room_scheme` `"pk"`, this room's
    /// `signaling_secret`, and `relays`.
    pub fn bundle(&self, role: Role, expiry: UnixTime, capability_nonce: [u8; 16], relays: Vec<RelayHint>) -> CredentialBundle {
        self.credential(role, expiry, capability_nonce).into_bundle(&self.signaling_secret, relays)
    }
}

/// A pair room as one device sees it: the label and that device's role
/// (passkey-keys.md §4).
#[derive(Clone, PartialEq, Eq, Debug)]
pub struct PairRoom {
    label: String,
    role: Role,
}

impl PairRoom {
    /// The label `app "/pair/" a "/" b`.
    pub fn label(&self) -> &str {
        &self.label
    }

    /// This device's role: initiator if its name sorts first, responder
    /// otherwise.
    pub fn role(&self) -> Role {
        self.role
    }
}

/// The pair room of the device named `own` with the device named `other`,
/// for the application `app` (passkey-keys.md §4): the label
/// `app "/pair/" a "/" b` with `a` and `b` the two names in bytewise order,
/// and `own`'s role, initiator if it is `a`. The other device gets the same
/// label and the other role.
pub fn pair_room(app: &str, own: &str, other: &str) -> Result<PairRoom, LabelError> {
    check_name(app)?;
    check_name(own)?;
    check_name(other)?;
    if own == other {
        return Err(LabelError::SameDevice);
    }
    let (a, b, role) = if own < other { (own, other, Role::Initiator) } else { (other, own, Role::Responder) };
    let label = [app, "/pair/", a, "/", b].concat();
    check_label(&label)?;
    Ok(PairRoom { label, role })
}

/// The label of `device`'s home room for the application `app`
/// (passkey-keys.md §4): `app "/home/" device`. The device listens as the
/// responder; any other device calls in as the initiator.
pub fn home_label(app: &str, device: &str) -> Result<String, LabelError> {
    check_name(app)?;
    check_name(device)?;
    let label = [app, "/home/", device].concat();
    check_label(&label)?;
    Ok(label)
}

/// The fingerprint of a root for one application (passkey-keys.md §6):
/// 8 bytes, shown as 16 lowercase hexadecimal digits in four groups of
/// four.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct Fingerprint([u8; 8]);

impl Fingerprint {
    /// The 8 bytes.
    pub fn as_bytes(&self) -> &[u8; 8] {
        &self.0
    }
}

impl fmt::Display for Fingerprint {
    /// For example `3f2a 9c01 77de 0b45`.
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        for (i, pair) in self.0.chunks(2).enumerate() {
            if i > 0 {
                f.write_str(" ")?;
            }
            for b in pair {
                write!(f, "{b:02x}")?;
            }
        }
        Ok(())
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests;

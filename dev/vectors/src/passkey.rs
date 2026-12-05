//! `passkey-keys.json`: keys derived from a passkey's root
//! (specs/passkey-keys.md §2, §4, §6).
//!
//! Case kinds (field `"kind"`):
//! - `derive`: a root, a label and a generation → the PRK, the four
//!   `PasskeyInfo` encodings, the seeds and public keys of the room and both
//!   roles, and `signaling_secret`.
//! - `bundle`: a room's credential bundle for one role, minted with a fixed
//!   expiry and capability nonce (§3), as `canonical(CredentialBundle)`.
//! - `pair`: an application, the caller's name and the other device's name →
//!   the pair room's label and the caller's role.
//! - `home`: an application and a device name → the home room's label.
//! - `invalid`: a label (`derive`), a pair or a home room that derives
//!   nothing → `error`: `empty`, `too_long`, `slash`, `same_device` or
//!   `generation`. A generation above 2⁵³ − 1 is given as a decimal string.
//! - `fingerprint`: a root and an application → the fingerprint's 8 bytes
//!   and its text.

use siggy_passkey::{LabelError, MAX_GENERATION, MAX_LABEL, Root, home_label, info_encodings, pair_room};
use siggy_proto::Role;

use crate::VectorFile;
use crate::fixtures::{EXPIRY, pattern, role_name};
use crate::json::{J, h, obj};

fn roots() -> [[u8; 32]; 2] {
    [[0x01; 32], pattern(0x40, 32).try_into().unwrap()]
}

fn error_name(e: LabelError) -> &'static str {
    match e {
        LabelError::Empty => "empty",
        LabelError::TooLong => "too_long",
        LabelError::Slash => "slash",
        LabelError::SameDevice => "same_device",
        LabelError::Generation => "generation",
        other => panic!("no vector name for {other:?}"),
    }
}

fn derive_case(name: &str, root: [u8; 32], label: &str, generation: u64) -> J {
    let r = Root::from_bytes(root);
    let room = r.room(label, generation).unwrap();
    let mut case = obj([
        ("name", name.into()),
        ("kind", "derive".into()),
        ("root", h(root)),
        ("label", label.into()),
        ("generation", generation.into()),
        ("prk", h(r.prk())),
    ]);
    for (purpose, bytes) in info_encodings(label, generation).unwrap() {
        case = case.with(&format!("info_{purpose}"), h(bytes));
    }
    case.with("room_seed", h(room.authority().seed()))
        .with("room_pk", h(room.room_pk()))
        .with("initiator_seed", h(room.peer_key(Role::Initiator).seed()))
        .with("initiator_pk", h(room.peer_pk(Role::Initiator)))
        .with("responder_seed", h(room.peer_key(Role::Responder).seed()))
        .with("responder_pk", h(room.peer_pk(Role::Responder)))
        .with("signaling_secret", h(room.signaling_secret().as_bytes()))
}

fn bundle_case(name: &str, root: [u8; 32], label: &str, role: Role, nonce: [u8; 16]) -> J {
    let room = Root::from_bytes(root).room(label, 0).unwrap();
    let bundle = room.bundle(role, EXPIRY, nonce, Vec::new());
    obj([
        ("name", name.into()),
        ("kind", "bundle".into()),
        ("root", h(root)),
        ("label", label.into()),
        ("generation", 0u64.into()),
        ("role", role_name(role).into()),
        ("expiry", EXPIRY.into()),
        ("capability_nonce", h(nonce)),
        ("bundle", h(bundle.encode())),
    ])
}

fn pair_case(name: &str, app: &str, own: &str, other: &str) -> J {
    let pair = pair_room(app, own, other).unwrap();
    obj([
        ("name", name.into()),
        ("kind", "pair".into()),
        ("app", app.into()),
        ("own", own.into()),
        ("other", other.into()),
        ("label", pair.label().into()),
        ("role", role_name(pair.role()).into()),
    ])
}

fn home_case(name: &str, app: &str, device: &str) -> J {
    obj([
        ("name", name.into()),
        ("kind", "home".into()),
        ("app", app.into()),
        ("device", device.into()),
        ("label", home_label(app, device).unwrap().into()),
    ])
}

fn invalid_pair(name: &str, app: &str, own: &str, other: &str) -> J {
    let e = pair_room(app, own, other).unwrap_err();
    obj([
        ("name", name.into()),
        ("kind", "invalid".into()),
        ("of", "pair".into()),
        ("app", app.into()),
        ("own", own.into()),
        ("other", other.into()),
        ("error", error_name(e).into()),
    ])
}

fn invalid_home(name: &str, app: &str, device: &str) -> J {
    let e = home_label(app, device).unwrap_err();
    obj([
        ("name", name.into()),
        ("kind", "invalid".into()),
        ("of", "home".into()),
        ("app", app.into()),
        ("device", device.into()),
        ("error", error_name(e).into()),
    ])
}

fn invalid_derive(name: &str, label: &str, generation: u64) -> J {
    let e = Root::from_bytes([0x01; 32]).room(label, generation).unwrap_err();
    let g: J = if generation > MAX_GENERATION { generation.to_string().into() } else { generation.into() };
    obj([
        ("name", name.into()),
        ("kind", "invalid".into()),
        ("of", "derive".into()),
        ("label", label.into()),
        ("generation", g),
        ("error", error_name(e).into()),
    ])
}

fn fingerprint_case(name: &str, root: [u8; 32], app: &str) -> J {
    let fp = Root::from_bytes(root).fingerprint(app).unwrap();
    obj([
        ("name", name.into()),
        ("kind", "fingerprint".into()),
        ("root", h(root)),
        ("app", app.into()),
        ("fingerprint", h(fp.as_bytes())),
        ("text", fp.to_string().into()),
    ])
}

pub fn file() -> VectorFile {
    let [a, b] = roots();
    let pair = "com.example.notes/pair/laptop/phone";
    let long = "l".repeat(MAX_LABEL);
    let cases = vec![
        derive_case("derive pair room", a, pair, 0),
        derive_case("derive pair room, generation 1", a, pair, 1),
        derive_case("derive pair room, other root", b, pair, 0),
        derive_case("derive home room", a, "com.example.notes/home/box", 0),
        derive_case("derive one-byte label", a, "a", 0),
        derive_case("derive non-ASCII label", a, "com.example.café/pair/clé/été", 0),
        derive_case("derive 256-byte label", b, &long, 0),
        derive_case("derive largest generation", b, pair, MAX_GENERATION),
        bundle_case("bundle initiator", a, pair, Role::Initiator, [0x71; 16]),
        bundle_case("bundle responder", a, pair, Role::Responder, [0x72; 16]),
        pair_case("pair, own name first", "com.example.notes", "laptop", "phone"),
        pair_case("pair, own name second", "com.example.notes", "phone", "laptop"),
        pair_case("pair, bytewise order", "app", "b", "B"),
        pair_case("pair, non-ASCII names", "com.example.café", "été", "clé"),
        home_case("home", "com.example.notes", "box"),
        invalid_derive("invalid empty label", "", 0),
        invalid_derive("invalid 257-byte label", &"l".repeat(MAX_LABEL + 1), 0),
        invalid_derive("invalid generation above 2^53 - 1", pair, MAX_GENERATION + 1),
        invalid_pair("invalid pair, same device", "app", "box", "box"),
        invalid_pair("invalid pair, empty name", "app", "", "box"),
        invalid_pair("invalid pair, empty app", "", "laptop", "phone"),
        invalid_pair("invalid pair, slash in a name", "app", "lap/top", "phone"),
        invalid_pair("invalid pair, slash in the app", "com/example", "laptop", "phone"),
        invalid_pair("invalid pair, label too long", "app", "laptop", &"p".repeat(MAX_LABEL - 15)),
        invalid_home("invalid home, slash in the device", "app", "a/b"),
        invalid_home("invalid home, empty device", "app", ""),
        fingerprint_case("fingerprint", a, "com.example.notes"),
        fingerprint_case("fingerprint, other root", b, "com.example.notes"),
        fingerprint_case("fingerprint, other app", a, "org.example.chat"),
    ];
    VectorFile { name: "passkey-keys.json", cases }
}

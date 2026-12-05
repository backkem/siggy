//! `doorbell.json`: the doorbell's derivations and its ring
//! (specs/doorbell.md §4, §5; specs/doorbell-relay.md §3; the pinned derivations of specs/doorbell-nostr.md).
//!
//! `E(info, L)` is `HKDF-Expand(PRK = master, info, L)`, with `master` from
//! core §10.2. Case kinds (field `"kind"`):
//! - `keys`: room and `signaling_secret` → `master`,
//!   `ring_key_initiator`/`ring_key_responder` = `E("doorbell ring key" ‖ u8(role), 32)`,
//!   `rank_key` = `E("doorbell rank key", 32)`, `epoch_offset_bytes` =
//!   `E("doorbell epoch offset", 8)` and `epoch_offset` = its `u64be` mod 86 400.
//! - `ring`: sender role and `created_at` → `tag_input` =
//!   `"siggy-ring" ‖ u8(1) ‖ u8(sender_role) ‖ u64be(created_at)`, `tag` = the
//!   first 16 bytes of `HMAC-SHA256(ring_key(sender_role), tag_input)`, and
//!   `ring` = `canonical([1, sender_role, created_at, tag])`.
//! - `ring_invalid`: bytes that are not a valid `Ring` encoding, with the reason.
//! - `ring_check`: a ring as a receiver of `receiver_role` at `now` checks it
//!   (specs/doorbell.md §5.3, without the replay memory) → `result`: `accept`,
//!   `malformed`, `wrong_role`, `stale` or `bad_tag`, the first check that fails.
//! - `epoch`: `epoch(t) = floor((t + epoch_offset) / 86 400)` for several `t`.
//! - `rank`: an epoch and a pool of transport addresses → each address's
//!   `score` = `HMAC-SHA256(rank_key, u64be(epoch) ‖ address)` and the pool in
//!   ranked order (scores descending, as unsigned big-endian numbers).
//! - `transport_seed`: role, epoch and address → `seed` =
//!   `E("doorbell transport key" ‖ u8(role) ‖ u64be(epoch) ‖ address, 48)`.
//! - `channel`: the relay's doorbell channel: room and receiver role →
//!   `channel_input` = `"siggy-doorbell-v1" ‖ canonical([room, receiver_role])`
//!   and, with the test `k_channel`, `channel_id` = `HMAC-SHA256(k_channel, channel_input)`.

use hmac::{Hmac, Mac};
use sha2::Sha256;
use siggy_doorbell::{RingKeys, check_ring, rotation};
use siggy_e2e::{KeySchedule, SignalingSecret};
use siggy_proto::cbor::{self, Value};
use siggy_proto::hash::doorbell_channel_input;
use siggy_proto::{Ring, Role, b64};

use crate::VectorFile;
use crate::fixtures::{self, arr, pattern, pk_room, role_name, room_json};
use crate::json::{J, h, obj};

/// Seconds in one rotation period (specs/doorbell-nostr.md, "Derivations already pinned").
const PERIOD: u64 = 86_400;

// Everything below goes through `siggy-doorbell` (and `siggy-proto` for the
// ring's bytes and the channel input): the vectors are the crate's output.

fn hmac(key: &[u8], parts: &[&[u8]]) -> [u8; 32] {
    let mut mac = <Hmac<Sha256> as Mac>::new_from_slice(key).unwrap();
    for p in parts {
        mac.update(p);
    }
    mac.finalize().into_bytes().into()
}

fn ring_key(ks: &KeySchedule, role: Role) -> Vec<u8> {
    RingKeys::from_master(ks.master()).key(role).to_vec()
}

fn rank_key(ks: &KeySchedule) -> Vec<u8> {
    rotation::rank_key(ks.master()).to_vec()
}

fn epoch_offset(ks: &KeySchedule) -> (Vec<u8>, u64) {
    let (b, n) = rotation::epoch_offset(ks.master());
    assert_eq!(rotation::EPOCH_PERIOD, PERIOD);
    (b.to_vec(), n)
}

fn tag_input(role: Role, created_at: u64) -> Vec<u8> {
    siggy_doorbell::tag_input(role, created_at).to_vec()
}

fn tag(ks: &KeySchedule, role: Role, created_at: u64) -> [u8; 16] {
    RingKeys::from_master(ks.master()).tag(role, created_at)
}

fn ring(role: Role, created_at: u64, tag: &[u8]) -> Vec<u8> {
    Ring { sender_role: role, created_at, tag: tag.try_into().unwrap() }.encode()
}

/// The receiver's checks of specs/doorbell.md §5.3, in order, without the
/// replay memory.
fn check(ks: &KeySchedule, receiver: Role, now: u64, bytes: &[u8]) -> &'static str {
    match check_ring(ks.master(), receiver, now, bytes) {
        Ok(()) => "accept",
        Err(r) => r.name(),
    }
}

fn rank(ks: &KeySchedule, epoch: u64, pool: &[&str]) -> (Vec<J>, Vec<J>) {
    let key = rotation::rank_key(ks.master());
    let scores = pool.iter().map(|a| obj([("address", (*a).into()), ("score", h(rotation::score(&key, epoch, a.as_bytes())))])).collect();
    let ranked = rotation::rank(&key, epoch, pool).into_iter().map(J::from).collect();
    (scores, ranked)
}

fn transport_seed(ks: &KeySchedule, role: Role, epoch: u64, address: &str) -> Vec<u8> {
    rotation::transport_seed(ks.master(), role, epoch, address.as_bytes()).to_vec()
}

const POOL: [&str; 6] = [
    "wss://relay-a.example",
    "wss://relay-b.example",
    "wss://relay-c.example:8443",
    "wss://relay-d.example/nostr",
    "wss://relay-e.example",
    "wss://relay-f.example",
];

pub fn file() -> VectorFile {
    let secret = SignalingSecret::from_bytes(arr(fixtures::SECRET));
    let mut rooms = vec![pk_room()];
    rooms.extend(fixtures::other_rooms());
    let mut cases: Vec<J> = Vec::new();

    for (ri, room) in rooms.iter().enumerate() {
        let ks = KeySchedule::new(room, &secret);
        let (offset_bytes, offset) = epoch_offset(&ks);
        cases.push(obj([
            ("name", format!("keys room {ri} {}", room.scheme).into()),
            ("kind", "keys".into()),
            ("room", room_json(room)),
            ("secret", h(secret.as_bytes())),
            ("master", h(ks.master())),
            ("ring_key_initiator", h(ring_key(&ks, Role::Initiator))),
            ("ring_key_responder", h(ring_key(&ks, Role::Responder))),
            ("rank_key", h(rank_key(&ks))),
            ("epoch_offset_bytes", h(offset_bytes)),
            ("epoch_offset", offset.into()),
        ]));
    }
    let zero = SignalingSecret::from_bytes([0; 32]);
    let ks0 = KeySchedule::new(&pk_room(), &zero);
    cases.push(obj([
        ("name", "keys zero secret".into()),
        ("kind", "keys".into()),
        ("room", room_json(&pk_room())),
        ("secret", h(zero.as_bytes())),
        ("master", h(ks0.master())),
        ("ring_key_initiator", h(ring_key(&ks0, Role::Initiator))),
        ("ring_key_responder", h(ring_key(&ks0, Role::Responder))),
        ("rank_key", h(rank_key(&ks0))),
        ("epoch_offset_bytes", h(epoch_offset(&ks0).0)),
        ("epoch_offset", epoch_offset(&ks0).1.into()),
    ]));

    let ks = KeySchedule::new(&pk_room(), &secret);
    let t = fixtures::TIMESTAMP;
    // Rings: both roles, a few times, including one past 2^32 (a longer encoding).
    for role in [Role::Initiator, Role::Responder] {
        for created_at in [t, t + 1, t + 2, 4_294_967_296] {
            let tg = tag(&ks, role, created_at);
            let r = ring(role, created_at, &tg);
            assert_eq!(check(&ks, role.peer(), created_at, &r), "accept");
            cases.push(obj([
                ("name", format!("ring {} at {created_at}", role_name(role)).into()),
                ("kind", "ring".into()),
                ("room", room_json(&pk_room())),
                ("secret", h(secret.as_bytes())),
                ("sender_role", u64::from(role.as_u8()).into()),
                ("created_at", created_at.into()),
                ("ring_key", h(ring_key(&ks, role))),
                ("tag_input", h(tag_input(role, created_at))),
                ("tag", h(tg)),
                ("ring", h(&r)),
                ("ring_size", r.len().into()),
            ]));
        }
    }
    let good = ring(Role::Initiator, t, &tag(&ks, Role::Initiator, t));
    assert_eq!(good.len(), 25);

    // Encodings a decoder MUST reject.
    let tg = tag(&ks, Role::Initiator, t).to_vec();
    let mut trailing = good.clone();
    trailing.push(0);
    let mut long_uint = vec![0x84, 0x01, 0x00, 0x1b];
    long_uint.extend_from_slice(&t.to_be_bytes());
    long_uint.push(0x50);
    long_uint.extend_from_slice(&tg);
    let mut indefinite = vec![0x9f];
    indefinite.extend_from_slice(&good[1..]);
    indefinite.push(0xff);
    let invalid: Vec<(&str, Vec<u8>)> = vec![
        ("trailing byte", trailing),
        ("created_at not in shortest form", long_uint),
        ("indefinite-length array", indefinite),
        ("version 2", {
            let mut b = good.clone();
            b[1] = 0x02;
            b
        }),
        ("sender_role 2", ring_raw(&[Value::Uint(1), Value::Uint(2), Value::Uint(t), Value::Bytes(tg.clone())])),
        ("tag of 15 bytes", ring_raw(&[Value::Uint(1), Value::Uint(0), Value::Uint(t), Value::Bytes(tg[..15].to_vec())])),
        ("tag of 17 bytes", ring_raw(&[Value::Uint(1), Value::Uint(0), Value::Uint(t), Value::Bytes([tg.as_slice(), &[0]].concat())])),
        ("three fields", ring_raw(&[Value::Uint(1), Value::Uint(0), Value::Uint(t)])),
        ("five fields", ring_raw(&[Value::Uint(1), Value::Uint(0), Value::Uint(t), Value::Bytes(tg.clone()), Value::Null])),
        (
            "created_at as bytes",
            ring_raw(&[Value::Uint(1), Value::Uint(0), Value::Bytes(t.to_be_bytes().to_vec()), Value::Bytes(tg.clone())]),
        ),
        ("tag as text", ring_raw(&[Value::Uint(1), Value::Uint(0), Value::Uint(t), Value::Text("0123456789abcdef".into())])),
        ("65 bytes", pattern(0x84, 65)),
    ];
    for (reason, bytes) in invalid {
        assert_eq!(check(&ks, Role::Responder, t, &bytes), "malformed", "{reason}");
        cases.push(obj([
            ("name", format!("ring invalid: {reason}").into()),
            ("kind", "ring_invalid".into()),
            ("ring", h(&bytes)),
            ("reason", reason.into()),
        ]));
    }

    // The receiver's checks, in order.
    let mut flipped = tag(&ks, Role::Initiator, t);
    flipped[15] ^= 1;
    let other_room = KeySchedule::new(&fixtures::other_rooms()[0], &secret);
    let checks: Vec<(&str, Role, u64, Vec<u8>)> = vec![
        ("accept", Role::Responder, t, good.clone()),
        ("accept at +30 s", Role::Responder, t + 30, good.clone()),
        ("accept at -30 s", Role::Responder, t - 30, good.clone()),
        ("stale at +31 s", Role::Responder, t + 31, good.clone()),
        ("stale at -31 s", Role::Responder, t - 31, good.clone()),
        ("own role", Role::Initiator, t, good.clone()),
        ("flipped tag bit", Role::Responder, t, ring(Role::Initiator, t, &flipped)),
        ("tag of the other role's key", Role::Responder, t, ring(Role::Initiator, t, &tag(&ks, Role::Responder, t))),
        ("tag from another room", Role::Responder, t, ring(Role::Initiator, t, &tag(&other_room, Role::Initiator, t))),
        ("tag for another time", Role::Responder, t, ring(Role::Initiator, t, &tag(&ks, Role::Initiator, t + 1))),
        ("malformed before stale", Role::Responder, t + 1000, [good.as_slice(), &[0]].concat()),
        ("wrong role before stale", Role::Initiator, t + 1000, good.clone()),
        ("stale before bad tag", Role::Responder, t + 31, ring(Role::Initiator, t, &flipped)),
    ];
    for (label, receiver, now, bytes) in checks {
        cases.push(obj([
            ("name", format!("ring check: {label}").into()),
            ("kind", "ring_check".into()),
            ("room", room_json(&pk_room())),
            ("secret", h(secret.as_bytes())),
            ("receiver_role", u64::from(receiver.as_u8()).into()),
            ("now", now.into()),
            ("ring", h(&bytes)),
            ("result", check(&ks, receiver, now, &bytes).into()),
        ]));
    }

    // Epochs around a boundary.
    let (_, offset) = epoch_offset(&ks);
    let boundary = (t + offset) / PERIOD * PERIOD + PERIOD - offset;
    let times = [t, boundary - 1, boundary, boundary + 1, boundary + PERIOD, 0];
    let epochs: Vec<J> = times.iter().map(|&x| obj([("t", x.into()), ("epoch", ((x + offset) / PERIOD).into())])).collect();
    assert_eq!((boundary - 1 + offset) / PERIOD + 1, (boundary + offset) / PERIOD);
    cases.push(obj([
        ("name", "epochs of the pk room".into()),
        ("kind", "epoch".into()),
        ("room", room_json(&pk_room())),
        ("secret", h(secret.as_bytes())),
        ("period", PERIOD.into()),
        ("epoch_offset", offset.into()),
        ("epochs", J::Arr(epochs)),
    ]));

    // Ranking: the same pool in two epochs, and a pool with one address more
    // (adding an address never reorders the others).
    let e = (t + offset) / PERIOD;
    for (label, epoch, pool) in
        [("rank epoch e", e, &POOL[..5]), ("rank epoch e+1", e + 1, &POOL[..5]), ("rank epoch e, one address more", e, &POOL[..])]
    {
        let (scores, ranked) = rank(&ks, epoch, pool);
        cases.push(obj([
            ("name", label.into()),
            ("kind", "rank".into()),
            ("room", room_json(&pk_room())),
            ("secret", h(secret.as_bytes())),
            ("rank_key", h(rank_key(&ks))),
            ("epoch", epoch.into()),
            ("pool", J::Arr(pool.iter().map(|a| J::from(*a)).collect())),
            ("scores", J::Arr(scores)),
            ("ranked", J::Arr(ranked)),
        ]));
    }

    for role in [Role::Initiator, Role::Responder] {
        for (epoch, address) in [(e, POOL[0]), (e + 1, POOL[0]), (e, POOL[3])] {
            cases.push(obj([
                ("name", format!("transport seed {} epoch {epoch} {address}", role_name(role)).into()),
                ("kind", "transport_seed".into()),
                ("room", room_json(&pk_room())),
                ("secret", h(secret.as_bytes())),
                ("role", u64::from(role.as_u8()).into()),
                ("epoch", epoch.into()),
                ("address", address.into()),
                ("seed", h(transport_seed(&ks, role, epoch, address))),
            ]));
        }
    }

    let k = pattern(fixtures::K_CHANNEL, 32);
    for (ri, room) in rooms.iter().enumerate() {
        for role in [Role::Initiator, Role::Responder] {
            let input = doorbell_channel_input(room, role);
            let id = hmac(&k, &[&input]);
            assert_ne!(id, hmac(&k, &[&siggy_proto::hash::channel_input(room, role)]));
            cases.push(obj([
                ("name", format!("doorbell channel room {ri} {} receiver {}", room.scheme, role_name(role)).into()),
                ("kind", "channel".into()),
                ("room", room_json(room)),
                ("receiver_role", u64::from(role.as_u8()).into()),
                ("channel_input", h(&input)),
                ("k_channel", h(&k)),
                ("channel_id", h(id)),
                ("channel_name", b64::encode(&id).into()),
            ]));
        }
    }
    VectorFile { name: "doorbell.json", cases }
}

fn ring_raw(items: &[Value]) -> Vec<u8> {
    cbor::encode(&Value::Array(items.to_vec()))
}

//! Every case of `vectors/v1/doorbell.json` through this crate's code
//! (specs/doorbell.md §15).
#![allow(clippy::unwrap_used)]

use hmac::{Hmac, Mac};
use serde_json::Value;
use sha2::Sha256;
use siggy_doorbell::{Reject, Ring, RingKeys, check_ring, rotation, tag_input};
use siggy_proto::hash::doorbell_channel_input;
use siggy_proto::{Role, RoomRef};

fn cases() -> Vec<Value> {
    let path = concat!(env!("CARGO_MANIFEST_DIR"), "/../../vectors/v1/doorbell.json");
    let text = std::fs::read_to_string(path).unwrap();
    serde_json::from_str::<Value>(&text).unwrap().as_array().unwrap().clone()
}

fn kind<'a>(all: &'a [Value], k: &str) -> Vec<&'a Value> {
    let v: Vec<&Value> = all.iter().filter(|c| c["kind"] == k).collect();
    assert!(!v.is_empty(), "no {k} cases");
    v
}

fn hx(v: &Value) -> Vec<u8> {
    hex::decode(v.as_str().unwrap()).unwrap()
}

fn arr32(v: &Value) -> [u8; 32] {
    hx(v).try_into().unwrap()
}

fn u(v: &Value) -> u64 {
    v.as_u64().unwrap()
}

fn role(v: &Value) -> Role {
    Role::from_u64(u(v)).unwrap()
}

/// `master` as the e2e key schedule derives it, for the cases that give only
/// the room and secret.
fn master_of(c: &Value) -> [u8; 32] {
    let room = RoomRef::new(c["room"]["scheme"].as_str().unwrap(), hx(&c["room"]["room_id"]));
    let secret: [u8; 32] = arr32(&c["secret"]);
    // HKDF-SHA256(salt = canonical(RoomRef), IKM = secret, info = "webrtc-signaling-v1"), core §10.2.
    let hk = hkdf::Hkdf::<Sha256>::new(Some(&room.encode()), &secret);
    let mut m = [0u8; 32];
    hk.expand(b"webrtc-signaling-v1", &mut m).unwrap();
    m
}

#[test]
fn keys() {
    for c in kind(&cases(), "keys") {
        let master = arr32(&c["master"]);
        assert_eq!(master_of(c), master, "{}", c["name"]);
        let k = RingKeys::from_master(&master);
        assert_eq!(k.key(Role::Initiator).to_vec(), hx(&c["ring_key_initiator"]), "{}", c["name"]);
        assert_eq!(k.key(Role::Responder).to_vec(), hx(&c["ring_key_responder"]), "{}", c["name"]);
        assert_eq!(rotation::rank_key(&master).to_vec(), hx(&c["rank_key"]));
        let (bytes, offset) = rotation::epoch_offset(&master);
        assert_eq!(bytes.to_vec(), hx(&c["epoch_offset_bytes"]));
        assert_eq!(offset, u(&c["epoch_offset"]));
    }
}

#[test]
fn rings() {
    for c in kind(&cases(), "ring") {
        let k = RingKeys::from_master(&master_of(c));
        let (r, t) = (role(&c["sender_role"]), u(&c["created_at"]));
        assert_eq!(k.key(r).to_vec(), hx(&c["ring_key"]));
        assert_eq!(tag_input(r, t).to_vec(), hx(&c["tag_input"]));
        assert_eq!(k.tag(r, t).to_vec(), hx(&c["tag"]));
        let bytes = k.ring(r, t).encode();
        assert_eq!(bytes, hx(&c["ring"]), "{}", c["name"]);
        assert_eq!(bytes.len() as u64, u(&c["ring_size"]));
        assert_eq!(Ring::decode(&bytes).unwrap(), k.ring(r, t));
        assert!(k.verify(&k.ring(r, t)));
    }
}

#[test]
fn invalid_rings_are_rejected() {
    let all = cases();
    let master = master_of(kind(&all, "ring")[0]);
    for c in kind(&all, "ring_invalid") {
        let bytes = hx(&c["ring"]);
        assert!(Ring::decode(&bytes).is_err(), "{}", c["name"]);
        assert_eq!(check_ring(&master, Role::Responder, 1_700_000_000, &bytes), Err(Reject::Malformed), "{}", c["name"]);
    }
}

#[test]
fn ring_checks_in_order() {
    for c in kind(&cases(), "ring_check") {
        let got = check_ring(&master_of(c), role(&c["receiver_role"]), u(&c["now"]), &hx(&c["ring"]));
        let name = match got {
            Ok(()) => "accept",
            Err(r) => r.name(),
        };
        assert_eq!(name, c["result"].as_str().unwrap(), "{}", c["name"]);
    }
}

#[test]
fn epochs() {
    for c in kind(&cases(), "epoch") {
        let (_, offset) = rotation::epoch_offset(&master_of(c));
        assert_eq!(offset, u(&c["epoch_offset"]));
        assert_eq!(rotation::EPOCH_PERIOD, u(&c["period"]));
        for e in c["epochs"].as_array().unwrap() {
            assert_eq!(rotation::epoch(offset, u(&e["t"])), u(&e["epoch"]));
        }
    }
}

#[test]
fn ranking() {
    for c in kind(&cases(), "rank") {
        let key = rotation::rank_key(&master_of(c));
        assert_eq!(key.to_vec(), hx(&c["rank_key"]));
        let epoch = u(&c["epoch"]);
        for s in c["scores"].as_array().unwrap() {
            let addr = s["address"].as_str().unwrap();
            assert_eq!(rotation::score(&key, epoch, addr.as_bytes()).to_vec(), hx(&s["score"]));
        }
        let pool: Vec<&str> = c["pool"].as_array().unwrap().iter().map(|a| a.as_str().unwrap()).collect();
        let ranked: Vec<&str> = c["ranked"].as_array().unwrap().iter().map(|a| a.as_str().unwrap()).collect();
        assert_eq!(rotation::rank(&key, epoch, &pool), ranked, "{}", c["name"]);
    }
}

#[test]
fn transport_seeds() {
    for c in kind(&cases(), "transport_seed") {
        let seed = rotation::transport_seed(&master_of(c), role(&c["role"]), u(&c["epoch"]), c["address"].as_str().unwrap().as_bytes());
        assert_eq!(seed.to_vec(), hx(&c["seed"]), "{}", c["name"]);
    }
}

#[test]
fn doorbell_channels() {
    for c in kind(&cases(), "channel") {
        let room = RoomRef::new(c["room"]["scheme"].as_str().unwrap(), hx(&c["room"]["room_id"]));
        let input = doorbell_channel_input(&room, role(&c["receiver_role"]));
        assert_eq!(input, hx(&c["channel_input"]), "{}", c["name"]);
        let mut mac = <Hmac<Sha256> as Mac>::new_from_slice(&hx(&c["k_channel"])).unwrap();
        mac.update(&input);
        assert_eq!(mac.finalize().into_bytes().to_vec(), hx(&c["channel_id"]));
    }
}

//! `schedule.json`: the presence-schedule phase (specs/presence-schedule.md §2).
//!
//! Case: room and `signaling_secret` → `master` (core §10.2),
//! `phase_bytes = HKDF-Expand(master, "rendezvous phase", 8)` and
//! `phase = u64be(phase_bytes) mod 1920`. `first_slots` lists, per level
//! L = 0…6, the first slot at or after `reference_time`
//! (`slots(L) = { phase + n · 30 · 2^L }`).

use siggy_e2e::{KeySchedule, PRESENCE_PHASE_PERIOD, SignalingSecret};
use siggy_proto::RoomRef;

use crate::VectorFile;
use crate::fixtures::{self, arr, pattern, pk_room, room_json};
use crate::json::{J, h, obj};

const REFERENCE_TIME: u64 = fixtures::TIMESTAMP;

fn first_slot(phase: u64, level: u32, t: u64) -> u64 {
    let period = 30u64 << level;
    // Slots are ≡ phase (mod period); phase < 1920, and period divides 1920 only
    // for L ≤ 6, where every slot of level L is also a slot of level L − 1.
    let offset = phase % period;
    let base = t - (t % period) + offset;
    if base >= t { base } else { base + period }
}

fn case(name: &str, room: &RoomRef, secret: &SignalingSecret) -> J {
    let ks = KeySchedule::new(room, secret);
    let mut b = [0u8; 8];
    ks.expand(b"rendezvous phase", &mut b);
    let phase = ks.presence_phase();
    assert_eq!(phase, u64::from_be_bytes(b) % PRESENCE_PHASE_PERIOD);
    let slots: Vec<J> = (0..=6u32)
        .map(|l| {
            let s = first_slot(phase, l, REFERENCE_TIME);
            assert!(s >= REFERENCE_TIME && s - REFERENCE_TIME < 30 << l);
            assert_eq!(s.wrapping_sub(phase) % (30 << l), 0);
            obj([("level", u64::from(l).into()), ("slot", s.into())])
        })
        .collect();
    obj([
        ("name", name.into()),
        ("room", room_json(room)),
        ("secret", h(secret.as_bytes())),
        ("master", h(ks.master())),
        ("phase_bytes", h(b)),
        ("phase", phase.into()),
        ("reference_time", REFERENCE_TIME.into()),
        ("first_slots", J::Arr(slots)),
    ])
}

pub fn file() -> VectorFile {
    let secret = SignalingSecret::from_bytes(arr(fixtures::SECRET));
    let others = fixtures::other_rooms();
    let mut cases = vec![
        case("pk room", &pk_room(), &secret),
        case("other pk room", &others[0], &secret),
        case("x-test room", &others[1], &secret),
        case("zero secret", &pk_room(), &SignalingSecret::from_bytes([0; 32])),
    ];
    for i in 0..4u8 {
        let s = SignalingSecret::from_bytes(pattern(0x41 + i * 16, 32).try_into().unwrap());
        cases.push(case(&format!("pk room secret variant {i}"), &pk_room(), &s));
    }
    VectorFile { name: "schedule.json", cases }
}

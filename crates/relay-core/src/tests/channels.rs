//! Channel derivation (spec §8): deterministic, keyed, and separated by room,
//! role and scheme.

use super::*;
use hmac::{Hmac, Mac};
use sha2::Sha256;
use siggy_proto::hash::channel_input;

use crate::ChannelKey;

fn channel(h: &Harness, peer: &dyn Peer) -> ChannelId {
    h.connect(&req(peer, Op::Connect, b"")).unwrap().channel
}

#[test]
fn channels_are_deterministic() {
    let h = harness();
    let (a, _) = pk_pair("room-det");
    assert_eq!(channel(&h, &a), channel(&h, &a));
    // Another relay instance with the same key.
    let h2 = harness();
    assert_eq!(channel(&h, &a), channel(&h2, &a));
    // Another peer key with the same room and role.
    let a2 = pk_peer("room-det", "other-initiator", Role::Initiator, Permissions::ALL, EXPIRY);
    assert_eq!(channel(&h, &a), channel(&h, &a2));
}

#[test]
fn channels_differ_per_room() {
    let h = harness();
    let (a, _) = pk_pair("room-x");
    let (b, _) = pk_pair("room-y");
    assert_ne!(channel(&h, &a), channel(&h, &b));
    let (w1, _) = x_pair("passkey/label-1", Permissions::ALL, EXPIRY);
    let (w2, _) = x_pair("passkey/label-2", Permissions::ALL, EXPIRY);
    assert_ne!(channel(&h, &w1), channel(&h, &w2));
}

#[test]
fn channels_differ_per_role() {
    let h = harness();
    let (a, b) = pk_pair("room-roles");
    assert_ne!(channel(&h, &a), channel(&h, &b));
    let (w1, w2) = x_pair("passkey-roles/label", Permissions::ALL, EXPIRY);
    assert_ne!(channel(&h, &w1), channel(&h, &w2));
}

#[test]
fn channels_differ_per_scheme() {
    // The same pk credential verified under two scheme identifiers yields the
    // same room_id in both; the channels must still differ (spec §3.1, §8).
    let rooms: Vec<Box<dyn RoomScheme>> =
        vec![Box::new(PkScheme), Box::new(Counting { id: "pk-alias", inner: Box::new(PkScheme), counts: Default::default() })];
    let clock = TestClock(Arc::new(AtomicU64::new(NOW)));
    let relay = Relay::try_new(
        Config::default(),
        rooms,
        Policy::default(),
        StaticChannelKey::new(KEY),
        clock,
        RecPublisher::default(),
        crate::NoLimits,
    )
    .unwrap();
    let (a, _) = pk_pair("room-alias");
    let s1 = relay.connect(&req(&a, Op::Connect, b""), &src()).unwrap();
    let mut r = req(&a, Op::Connect, b"");
    r.scheme = "pk-alias".into();
    resign(&a, &mut r);
    let s2 = relay.connect(&r, &src()).unwrap();
    assert_eq!(s1.room.room_id, s2.room.room_id);
    assert_eq!(s2.room.scheme, "pk-alias");
    assert_ne!(s1.channel, s2.channel);
}

#[test]
fn channels_differ_per_key() {
    let (a, _) = pk_pair("room-keys");
    let h1 = harness_with(Config::default(), Policy::default(), [1; 32]);
    let h2 = harness_with(Config::default(), Policy::default(), [2; 32]);
    assert_ne!(channel(&h1, &a), channel(&h2, &a));
}

#[test]
fn channel_matches_spec_formula() {
    let h = harness();
    let (a, b) = pk_pair("room-formula");
    for p in [&a as &dyn Peer, &b] {
        let mut mac = Hmac::<Sha256>::new_from_slice(&KEY).unwrap();
        let mut input = b"webrtc-signal-v1".to_vec();
        input.extend_from_slice(&siggy_proto::cbor::encode(&siggy_proto::Value::Array(vec![p.room().to_value(), p.role().to_value()])));
        assert_eq!(input, channel_input(&p.room(), p.role()));
        mac.update(&input);
        let expected = b64::encode(&mac.finalize().into_bytes());
        let name = channel(&h, p).name();
        assert_eq!(name, expected);
        assert_eq!(name.len(), 43);
        assert!(name.bytes().all(|c| c.is_ascii_alphanumeric() || c == b'-' || c == b'_'));
    }
}

#[test]
fn static_channel_key_is_hmac_sha256() {
    // Vectors computed with Python's hmac module.
    let k = StaticChannelKey::new([42; 32]);
    assert_eq!(
        k.prf(b"siggy channel key test"),
        <[u8; 32]>::try_from(
            (0..32)
                .map(|i| u8::from_str_radix(&"d0ed4137f9d8b365d8c175ea5e445ddb14707b018b24a539236f7defc15125f7"[2 * i..2 * i + 2], 16)
                    .unwrap())
                .collect::<Vec<_>>()
        )
        .unwrap()
    );
    let mut key = [0u8; 32];
    for (i, b) in key.iter_mut().enumerate() {
        *b = i as u8;
    }
    let out = StaticChannelKey::new(key).prf(b"");
    let hex: String = out.iter().map(|b| std::format!("{b:02x}")).collect();
    assert_eq!(hex, "d38b42096d80f45f826b44a9d5607de72496a415d3f4a1a8c88e3bb9da8dc1cb");
    // And against the variable-length constructor.
    let mut mac = Hmac::<Sha256>::new_from_slice(&key).unwrap();
    mac.update(b"");
    assert_eq!(out, <[u8; 32]>::from(mac.finalize().into_bytes()));
}

#[test]
fn channel_and_key_debug_are_redacted() {
    let h = harness();
    let (a, _) = pk_pair("room-redact");
    let sub = h.connect(&req(&a, Op::Connect, b"")).unwrap();
    let name = sub.channel.name();
    for d in [std::format!("{:?}", sub.channel), std::format!("{sub:?}")] {
        assert!(d.contains("ChannelId(<redacted>)"));
        assert!(!d.contains(&name));
        assert!(!d.contains(&name[..8]));
    }
    let k = std::format!("{:?}", StaticChannelKey::new([0xab; 32]));
    assert_eq!(k, "StaticChannelKey(<redacted>)");
    let relay = std::format!("{:?}", h.relay);
    assert!(!relay.contains("42, 42"));
}

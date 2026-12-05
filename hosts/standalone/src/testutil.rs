//! Unit-test helpers: real channels from real `pk` credentials.
#![allow(clippy::unwrap_used)]

use ed25519_dalek::{Signer as _, SigningKey};
use siggy_admission::Policy;
use siggy_proto::{LogicalRequest, Op, Permissions, RequestAuth, Role};
use siggy_relay_core::{ChannelId, Config, NoLimits, Relay, Source, StaticChannelKey};
use siggy_room_pk::{PkScheme, RoomCapability, SignedCapability};

use crate::broker::Broker;
use crate::clock::{SystemClock, unix_now};

/// The channel an initiator of room `label` subscribes to.
pub fn channel(label: u8) -> ChannelId {
    let room = SigningKey::from_bytes(&[label; 32]);
    let peer = SigningKey::from_bytes(&[label ^ 0xff; 32]);
    let cap = RoomCapability {
        room_pk: room.verifying_key().to_bytes(),
        peer_pk: peer.verifying_key().to_bytes(),
        role: Role::Initiator,
        permissions: Permissions::ALL,
        expiry: unix_now() + 3600,
        capability_nonce: [label; 16],
    }
    .encode();
    let signature = room.sign(&cap).to_bytes();
    let credential = SignedCapability { capability: cap, signature }.encode();
    let mut req = LogicalRequest {
        op: Op::Connect,
        scheme: "pk".into(),
        auth: RequestAuth { credential, timestamp: unix_now(), request_nonce: [label; 16], proof: Vec::new(), admission: None },
        body: Vec::new(),
    };
    req.auth.proof = peer.sign(&req.proof().encode()).to_bytes().to_vec();
    let relay = Relay::new(
        Config::default(),
        vec![Box::new(PkScheme)],
        Policy::default(),
        StaticChannelKey::new([7; 32]),
        SystemClock,
        Broker::default(),
        NoLimits,
    );
    relay.connect(&req, &Source::default()).unwrap().channel
}

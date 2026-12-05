//! relay-core as this host runs it: the room security schemes, the policy
//! from [`HostConfig`], `K_channel`, and a [`Publisher`] that hands the
//! publication back to the Worker.
//!
//! relay-core's ports are synchronous; reaching a channel object is not.
//! So the [`Outbox`] only records what relay-core decided to publish, and
//! the Worker sends it to the object after relay-core returns. A failure to
//! reach the object is then the Worker's to answer (`unavailable`).

use std::convert::Infallible;
use std::fmt;
use std::sync::{Arc, Mutex, PoisonError};

use siggy_relay_core::{Clock, NoLimits, Publication, Publisher, Relay, SetupError, StaticChannelKey};
use siggy_room::RoomScheme;
use siggy_room_pk::PkScheme;

use crate::config::HostConfig;

/// One publication relay-core made: the object it goes to and the bytes.
pub struct Outgoing {
    /// `base64url(channel_id)`: the name of the receiving channel object.
    /// Host-internal; never sent to a client or logged (core §8).
    pub object: String,
    /// The `message_id` (core §9).
    pub message_id: String,
    /// The envelope or ring, unchanged.
    pub body: Vec<u8>,
}

impl fmt::Debug for Outgoing {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Outgoing").field("message_id", &self.message_id).field("body_len", &self.body.len()).finish_non_exhaustive()
    }
}

/// A [`Publisher`] that keeps the last publication for the Worker to send.
#[derive(Clone, Debug, Default)]
pub struct Outbox(Arc<Mutex<Option<Outgoing>>>);

impl Outbox {
    /// The publication relay-core made, if it made one.
    pub fn take(&self) -> Option<Outgoing> {
        self.0.lock().unwrap_or_else(PoisonError::into_inner).take()
    }
}

impl Publisher for Outbox {
    type Error = Infallible;

    fn publish(&self, p: &Publication<'_>) -> Result<(), Infallible> {
        let out = Outgoing { object: p.channel.name(), message_id: p.message_id.to_owned(), body: p.envelope.to_vec() };
        *self.0.lock().unwrap_or_else(PoisonError::into_inner) = Some(out);
        Ok(())
    }
}

/// The relay this host runs. No counters in the Worker: the channel objects
/// count their own sockets and rings (host-cloudflare.md §3.2, §4).
pub type HostRelay<C> = Relay<StaticChannelKey, C, Outbox, NoLimits>;

/// Builds the relay: `pk`, the policy and doorbell of
/// `config`, `K_channel`.
pub fn build<C: Clock>(config: &HostConfig, key: [u8; 32], clock: C, outbox: Outbox) -> Result<HostRelay<C>, SetupError> {
    let rooms: Vec<Box<dyn RoomScheme>> = vec![Box::new(PkScheme)];
    let relay = Relay::try_new(config.relay, rooms, config.policy(), StaticChannelKey::new(key), clock, outbox, NoLimits)?;
    match config.doorbell_config() {
        Some(d) => relay.with_doorbell(d),
        None => Ok(relay),
    }
}

#[cfg(all(test, not(all(target_arch = "wasm32", target_os = "unknown"))))]
#[allow(clippy::unwrap_used)]
mod tests {
    use ed25519_dalek::{Signer as _, SigningKey};
    use rand_core::{OsRng, RngCore};
    use siggy_proto::{Envelope, ErrorCode, LogicalRequest, Op, Permissions, RequestAuth, Ring, Role, UnixTime};
    use siggy_relay_core::Source;
    use siggy_room_pk::{RoomCapability, SignedCapability};

    use super::*;

    const NOW: UnixTime = 1_800_000_000;

    struct Fixed;
    impl Clock for Fixed {
        fn now(&self) -> UnixTime {
            NOW
        }
    }

    struct Peer {
        key: SigningKey,
        credential: Vec<u8>,
        role: Role,
    }

    fn room() -> (Peer, Peer) {
        let room_key = SigningKey::generate(&mut OsRng);
        let peer = |role| {
            let key = SigningKey::generate(&mut OsRng);
            let capability = RoomCapability {
                room_pk: room_key.verifying_key().to_bytes(),
                peer_pk: key.verifying_key().to_bytes(),
                role,
                permissions: Permissions::ALL,
                expiry: NOW + 3600,
                capability_nonce: [role.as_u8(); 16],
            }
            .encode();
            let signature = room_key.sign(&capability).to_bytes();
            Peer { key, credential: SignedCapability { capability, signature }.encode(), role }
        };
        (peer(Role::Initiator), peer(Role::Responder))
    }

    fn request(p: &Peer, op: Op, body: Vec<u8>) -> LogicalRequest {
        let mut nonce = [0u8; 16];
        OsRng.fill_bytes(&mut nonce);
        let mut req = LogicalRequest {
            op,
            scheme: "pk".into(),
            auth: RequestAuth {
                credential: p.credential.clone(),
                timestamp: NOW,
                request_nonce: nonce,
                proof: Vec::new(),
                admission: None,
            },
            body,
        };
        req.auth.proof = p.key.sign(&req.proof().encode()).to_bytes().to_vec();
        req
    }

    /// A configuration without proof of work, for tests that do not solve it.
    fn open() -> HostConfig {
        HostConfig { pow_bits: 0, send_pow_bits: 0, ..HostConfig::default() }
    }

    fn relay(config: &HostConfig) -> (HostRelay<Fixed>, Outbox) {
        let outbox = Outbox::default();
        (build(config, [9; 32], Fixed, outbox.clone()).unwrap(), outbox)
    }

    #[test]
    fn a_send_goes_to_the_object_the_peer_subscribed_to() {
        let (relay, outbox) = relay(&open());
        let (i, r) = room();
        let src = Source::default();
        let sub = relay.connect(&request(&r, Op::Connect, Vec::new()), &src).unwrap();
        assert_eq!(sub.expires_at, NOW + 60);
        assert!(outbox.take().is_none(), "a Connect publishes nothing");

        let mut ciphertext = vec![0u8; 200];
        OsRng.fill_bytes(&mut ciphertext);
        let envelope =
            Envelope { sender_role: i.role, sender_ephemeral: [9; 32], receiver_ephemeral: Some([7; 32]), sequence: 1, ciphertext }
                .encode();
        let receipt = relay.send(&request(&i, Op::Send, envelope.clone()), &src).unwrap();
        let out = outbox.take().unwrap();
        assert_eq!(out.object, sub.channel.name());
        assert_eq!((out.message_id, out.body), (receipt.message_id, envelope));
        assert!(outbox.take().is_none(), "taken once");
    }

    #[test]
    fn a_ring_goes_to_the_listening_peers_doorbell_object_only() {
        let (relay, outbox) = relay(&open());
        let (i, r) = room();
        let src = Source::default();
        let listening = relay.listen(&request(&r, Op::Listen, Vec::new()), &src).unwrap();
        assert_eq!(listening.expires_at, NOW + 3600, "four hours, capped by the capability");
        let sub = relay.connect(&request(&r, Op::Connect, Vec::new()), &src).unwrap();
        assert_ne!(listening.channel.name(), sub.channel.name(), "a doorbell channel is not a signaling channel");

        let ring = Ring { sender_role: i.role, created_at: NOW, tag: [7; 16] }.encode();
        relay.ring(&request(&i, Op::Ring, ring.clone()), &src).unwrap();
        let out = outbox.take().unwrap();
        assert_eq!((out.object, out.body), (listening.channel.name(), ring));
    }

    #[test]
    fn without_the_doorbell_listen_and_ring_are_not_found() {
        let config = HostConfig { doorbell: None, ..open() };
        let (relay, _) = relay(&config);
        let (_, r) = room();
        assert_eq!(relay.listen(&request(&r, Op::Listen, Vec::new()), &Source::default()).unwrap_err(), ErrorCode::NotFound);
        assert!(relay.doorbell_info().is_none());
        assert_eq!(relay.info().room_schemes, vec!["pk".to_string()]);
    }

    #[test]
    fn pow_is_required_when_configured() {
        let config = HostConfig { pow_bits: 8, ..open() };
        let (relay, _) = relay(&config);
        let (_, r) = room();
        let src = Source::default();
        assert_eq!(relay.connect(&request(&r, Op::Connect, Vec::new()), &src).unwrap_err(), ErrorCode::AdmissionRequired);
        assert_eq!(relay.listen(&request(&r, Op::Listen, Vec::new()), &src).unwrap_err(), ErrorCode::AdmissionRequired);
        assert_eq!(relay.offers(Op::Connect)[0].max_connection_age, Some(30));
        assert_eq!(relay.offers(Op::Listen)[0].max_connection_age, Some(14_400));
    }
}

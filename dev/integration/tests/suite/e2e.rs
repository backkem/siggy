//! End-to-end integrity: envelopes the relay accepts and forwards, because
//! it cannot tell them apart, are discarded by the receiving session
//! (spec §9, §10, §11.6), and the rendezvous completes regardless.

use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::Duration;

use futures::future::BoxFuture;
use siggy_client::{FakePeerPair, NoAdmission, RelayConnection, RelayTransport, TransportError};
use siggy_e2e::{Endpoint, SignalingSecret};
use siggy_proto::{Envelope, Info, LogicalRequest, MAX_CIPHERTEXT, Op, Role};
use siggy_room_client::pk::PkClientCredential;

use crate::common::*;

/// Sits between an SDK client and its transport, like a relay operator or
/// anyone holding the peer's relay credential but not the room secret. For
/// every envelope the client sends it also injects, through the same
/// connection and with fresh valid request authentication:
/// a copy with one ciphertext bit flipped, a replay of the previous envelope,
/// an envelope sealed under another secret, and a header-tampered copy.
#[derive(Debug)]
struct Injector {
    inner: Arc<dyn RelayTransport>,
    peer: Arc<RawPeer>,
    room: siggy_proto::RoomRef,
    accepted: Arc<AtomicUsize>,
}

impl RelayTransport for Injector {
    fn info(&self) -> BoxFuture<'_, Result<Info, TransportError>> {
        self.inner.info()
    }

    fn connect(&self, request: LogicalRequest) -> BoxFuture<'_, Result<Box<dyn RelayConnection>, TransportError>> {
        Box::pin(async move {
            let inner = self.inner.connect(request).await?;
            Ok(Box::new(Injecting {
                inner,
                peer: self.peer.clone(),
                room: self.room.clone(),
                accepted: self.accepted.clone(),
                last: Arc::new(std::sync::Mutex::new(None)),
            }) as Box<dyn RelayConnection>)
        })
    }
}

struct Injecting {
    inner: Box<dyn RelayConnection>,
    peer: Arc<RawPeer>,
    room: siggy_proto::RoomRef,
    accepted: Arc<AtomicUsize>,
    last: Arc<std::sync::Mutex<Option<Vec<u8>>>>,
}

impl std::fmt::Debug for Injecting {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("Injecting")
    }
}

impl RelayConnection for Injecting {
    fn next_event(&mut self) -> BoxFuture<'_, Option<siggy_proto::RelayEvent>> {
        self.inner.next_event()
    }

    fn send(&self, request: LogicalRequest) -> BoxFuture<'static, Result<String, TransportError>> {
        let original = request.body.clone();
        let previous = self.last.lock().unwrap().replace(original.clone());
        let mut extras = Vec::new();
        let mut flipped = original.clone();
        let last = flipped.len() - 1;
        flipped[last] ^= 0x01;
        extras.push(flipped);
        if let Some(p) = previous {
            extras.push(p);
        }
        extras.push(Endpoint::new(&self.room, &SignalingSecret::generate(), self.peer.role).seal_hello(now()).unwrap());
        if let Ok(mut env) = Envelope::decode(&original, MAX_CIPHERTEXT) {
            // Aimed at another receiver key: discarded before decryption.
            env.receiver_ephemeral = Some([0x42; 32]);
            extras.push(env.encode());
        }
        if let Ok(mut env) = Envelope::decode(&original, MAX_CIPHERTEXT) {
            // Same ciphertext under another sequence number: the AAD differs.
            env.sequence += 1_000;
            extras.push(env.encode());
        }
        // The connection's send futures are 'static and lazy: create them all
        // now, and run the forgeries before the original. Every original the
        // rendezvous needed then had its forgeries answered first, so what
        // the test counts at handover does not depend on timing.
        let first = self.inner.send(request);
        let injected: Vec<_> = extras.into_iter().map(|body| self.inner.send(req(&*self.peer, Op::Send, body))).collect();
        let accepted = self.accepted.clone();
        Box::pin(async move {
            for f in injected {
                if f.await.is_ok() {
                    accepted.fetch_add(1, Ordering::SeqCst);
                }
            }
            first.await
        })
    }

    fn close(&mut self) -> BoxFuture<'_, ()> {
        self.inner.close()
    }
}

fn raw_peer(room: &Room, role: Role) -> RawPeer {
    let cred = PkClientCredential::decode(&room.bundle(role).client_credential).unwrap();
    RawPeer { key: cred.peer_sk, credential: cred.capability, role, room: room.room.clone(), scheme: "pk" }
}

#[tokio::test]
async fn injected_envelopes_are_discarded_by_the_session() {
    let server = start(|_| {}).await;
    for (bi, br) in [(B::Ws, B::Wt), (B::Wt, B::Ws)] {
        let room = pk_room();
        let accepted = Arc::new(AtomicUsize::new(0));
        let wrap = |b: B, role: Role| -> Arc<dyn RelayTransport> {
            Arc::new(Injector {
                inner: transport(&server, b),
                peer: Arc::new(raw_peer(&room, role)),
                room: room.room.clone(),
                accepted: accepted.clone(),
            })
        };
        let ci = client(room.bundle(Role::Initiator), wrap(bi, Role::Initiator), cont(), NoAdmission);
        let cr = client(room.bundle(Role::Responder), wrap(br, Role::Responder), cont(), NoAdmission);
        let (pa, pb) = FakePeerPair::new();
        let (mut a, mut b) = meet(ci, cr, Duration::from_millis(300), pa, pb).await;
        talk(&mut a, &mut b).await;
        // The relay accepted the forgeries (a replayed one it may drop as a
        // duplicate): only the sessions could reject them. The offer and the
        // answer each come with four, answered before them.
        assert!(accepted.load(Ordering::SeqCst) >= 8, "{}", accepted.load(Ordering::SeqCst));
        assert!(a.session().is_done() && b.session().is_done());
    }
}

/// A holder of the initiator's relay credential floods the responder with
/// well-formed junk before and during the rendezvous.
#[tokio::test]
async fn junk_from_a_credential_holder_does_not_break_the_rendezvous() {
    let server = start(|_| {}).await;
    let room = pk_room();
    let attacker = raw_peer(&room, Role::Initiator);
    let t = transport(&server, B::Ws);
    let flood_conn = listen(&t, &attacker).await;
    let flood = tokio::spawn(async move {
        for i in 0..60 {
            let env = match i % 3 {
                0 => envelope_with(Role::Initiator, random(300)),
                1 => Endpoint::new(&attacker.room, &SignalingSecret::generate(), Role::Initiator).seal_hello(now()).unwrap(),
                // A hello with a small-order key: it would decrypt under
                // hello keys from the real secret, but this one has none.
                _ => {
                    let mut e = Envelope::decode(&envelope(Role::Initiator), MAX_CIPHERTEXT).unwrap();
                    e.sender_ephemeral = [0; 32];
                    e.encode()
                }
            };
            let f = flood_conn.conn.send(req(&attacker, Op::Send, env));
            f.await.unwrap();
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
        flood_conn
    });
    let (mut a, mut b) = meet_over(&server, &room, B::Wt, B::Ws).await;
    talk(&mut a, &mut b).await;
    let _ = flood.await.unwrap();
}

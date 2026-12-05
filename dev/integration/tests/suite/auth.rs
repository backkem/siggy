//! Request authentication and room security (spec §3, §6, §9) over both
//! bindings, with exact codes and nothing delivered.

use std::sync::Arc;
use std::time::Duration;

use ed25519_dalek::SigningKey;
use siggy_client::{ClientError, Clock, FakePeerPair, Millis, NoAdmission, SystemClock, TransportError};
use siggy_proto::{ErrorCode, Op, Permissions, Role};
use siggy_room_client::SessionKey;

use crate::common::*;

fn code_of(r: Result<Listener, TransportError>) -> Option<ErrorCode> {
    match r {
        Ok(_) => panic!("connect unexpectedly accepted"),
        Err(e) => e.code(),
    }
}

async fn refused_connect(b: B, t: &Arc<dyn siggy_client::RelayTransport>, r: siggy_proto::LogicalRequest, code: ErrorCode) {
    assert_eq!(code_of(listen_with(t, r).await), Some(code), "connect over {b:?}");
}

#[tokio::test]
async fn forged_capability_is_unauthorized() {
    let server = start(|_| {}).await;
    let room = pk_room();
    let room_pk = room.authority.as_ref().unwrap().room_pk();
    let key = SessionKey::generate();
    let forger = SigningKey::from_bytes(&[9; 32]);
    let credential = forged_capability(&forger, room_pk, key.public(), Role::Initiator, Permissions::ALL, now() + 3600);
    let forged = RawPeer { key, credential, role: Role::Initiator, room: room.room.clone(), scheme: "pk" };
    for b in BINDINGS {
        let mut p = pair(&server, &room, b).await;
        refused_connect(b, &p.t, req(&forged, Op::Connect, vec![]), ErrorCode::Unauthorized).await;
        p.refused(req(&forged, Op::Send, envelope(Role::Initiator)), ErrorCode::Unauthorized).await;
    }
}

/// A valid capability for another room reaches only that room (spec §8).
#[tokio::test]
async fn another_rooms_capability_stays_in_its_room() {
    let server = start(|_| {}).await;
    let room = pk_room();
    let other = pk_room();
    for b in BINDINGS {
        let mut p = pair(&server, &room, b).await;
        let stranger = other.peer(Role::Initiator, Permissions::ALL, now() + 3600);
        let other_listener_peer = other.peer(Role::Responder, Permissions::ALL, now() + 3600);
        let conn = listen(&p.t, &stranger).await;
        let mut other_listener = listen(&p.t, &other_listener_peer).await;
        let env = envelope(Role::Initiator);
        conn.send(req(&stranger, Op::Send, env.clone())).await.unwrap();
        assert_eq!(other_listener.next_deliver(T).await.unwrap(), env);
        // Nothing crossed into the first room.
        p.sentinel().await;
        // The stranger's credential on the first room's connection is refused
        // over WebTransport (the session's credential signs) and lands in its
        // own room over HTTPS.
        let r = req(&stranger, Op::Send, envelope(Role::Initiator));
        match b {
            B::Wt => p.refused(r, ErrorCode::Unauthorized).await,
            B::Ws => {
                p.sending.send(r).await.unwrap();
                assert!(other_listener.next_deliver(T).await.is_some());
                p.sentinel().await;
            }
        }
    }
}

#[tokio::test]
async fn expired_capability_is_unauthorized() {
    let server = start(|_| {}).await;
    let room = pk_room();
    let expired = room.peer(Role::Initiator, Permissions::ALL, now() - 10);
    for b in BINDINGS {
        let mut p = pair(&server, &room, b).await;
        refused_connect(b, &p.t, req(&expired, Op::Connect, vec![]), ErrorCode::Unauthorized).await;
        p.refused(req(&expired, Op::Send, envelope(Role::Initiator)), ErrorCode::Unauthorized).await;
    }
}

#[tokio::test]
async fn missing_permissions_are_forbidden() {
    let server = start(|_| {}).await;
    let room = pk_room();
    for b in BINDINGS {
        let mut p = pair(&server, &room, b).await;
        let send_only = room.peer(Role::Initiator, Permissions::SEND, now() + 3600);
        refused_connect(b, &p.t, req(&send_only, Op::Connect, vec![]), ErrorCode::Forbidden).await;
        let connect_only = room.peer(Role::Initiator, Permissions::CONNECT, now() + 3600);
        let own = listen(&p.t, &connect_only).await;
        match own.send(req(&connect_only, Op::Send, envelope(Role::Initiator))).await {
            Err(e) => assert_eq!(e.code(), Some(ErrorCode::Forbidden), "{b:?}"),
            Ok(_) => panic!("send without permission accepted"),
        }
        p.sentinel().await;
    }
}

#[tokio::test]
async fn wrong_signer_is_unauthorized() {
    let server = start(|_| {}).await;
    let room = pk_room();
    for b in BINDINGS {
        let mut p = pair(&server, &room, b).await;
        let impostor = RawPeer {
            key: SessionKey::generate(),
            credential: p.sender.credential.clone(),
            role: Role::Initiator,
            room: room.room.clone(),
            scheme: "pk",
        };
        refused_connect(b, &p.t, req(&impostor, Op::Connect, vec![]), ErrorCode::Unauthorized).await;
        p.refused(req(&impostor, Op::Send, envelope(Role::Initiator)), ErrorCode::Unauthorized).await;
    }
}

#[tokio::test]
async fn tampered_body_is_unauthorized() {
    let server = start(|_| {}).await;
    let room = pk_room();
    for b in BINDINGS {
        let mut p = pair(&server, &room, b).await;
        let mut r = req(&p.sender, Op::Send, envelope(Role::Initiator));
        r.body = envelope(Role::Initiator);
        p.refused(r, ErrorCode::Unauthorized).await;
        // A flipped ciphertext bit under the original proof.
        let mut r = req(&p.sender, Op::Send, envelope(Role::Initiator));
        let last = r.body.len() - 1;
        r.body[last] ^= 1;
        p.refused(r, ErrorCode::Unauthorized).await;
    }
}

/// A proof names its operation (spec §6.2): replaying it for another
/// operation fails.
#[tokio::test]
async fn proof_replayed_on_another_operation_is_unauthorized() {
    let server = start(|_| {}).await;
    let room = pk_room();
    for b in BINDINGS {
        let mut p = pair(&server, &room, b).await;
        let mut as_send = req(&p.sender, Op::Connect, vec![]);
        as_send.op = Op::Send;
        as_send.body = envelope(Role::Initiator);
        p.refused(as_send, ErrorCode::Unauthorized).await;
        let mut as_connect = req(&p.sender, Op::Send, vec![]);
        as_connect.op = Op::Connect;
        refused_connect(b, &p.t, as_connect, ErrorCode::Unauthorized).await;
        // The path of a scheme the relay does not offer.
        let mut other_scheme = req(&p.sender, Op::Connect, vec![]);
        other_scheme.scheme = "x-test".into();
        refused_connect(b, &p.t, other_scheme, ErrorCode::NotFound).await;
    }
}

#[tokio::test]
async fn clock_skew_both_ways() {
    let server = start(|_| {}).await;
    let room = pk_room();
    for b in BINDINGS {
        let mut p = pair(&server, &room, b).await;
        // 30 s back and 10 s ahead (spec §9); a margin of 2 s for the clock
        // ticking between client and relay.
        for skew in [-120i64, 120, -31, 31, 12] {
            let ts = now().checked_add_signed(skew).unwrap();
            refused_connect(b, &p.t, req_at(&p.sender, Op::Connect, vec![], ts), ErrorCode::ClockSkew).await;
            p.refused(req_at(&p.sender, Op::Send, envelope(Role::Initiator), ts), ErrorCode::ClockSkew).await;
        }
        // Inside the window is fine.
        for ts in [now() - 20, now() + 8] {
            p.sending.send(req_at(&p.sender, Op::Send, envelope(Role::Initiator), ts)).await.unwrap();
            assert!(p.receiving.next_deliver(T).await.is_some());
        }
    }
}

/// A device whose clock is five minutes off gets a clear failure (spec §9).
#[tokio::test]
async fn sdk_with_a_wrong_clock_reports_clock_skew() {
    #[derive(Debug)]
    struct Skewed(i64);
    impl Clock for Skewed {
        fn now_ms(&self) -> Millis {
            SystemClock.now_ms().checked_add_signed(self.0).unwrap()
        }
    }
    let server = start(|_| {}).await;
    let room = pk_room();
    for (b, skew) in [(B::Ws, -300_000), (B::Wt, 300_000)] {
        let c = siggy_client::Client::builder()
            .bundle(room.bundle(Role::Initiator))
            .transport(transport(&server, b))
            .session_config(cont())
            .admission(NoAdmission)
            .clock(Arc::new(Skewed(skew)))
            .build()
            .unwrap();
        let (pa, _pb) = FakePeerPair::new();
        let err = tokio::time::timeout(Duration::from_secs(20), c.run(pa)).await.unwrap().unwrap_err();
        let ClientError::ClockSkew { offset } = err.clone() else { panic!("{b:?}: {err:?}") };
        assert!(err.to_string().contains("clock"));
        match b {
            // The HTTPS binding exposes the relay's Date: the offset shows
            // how far off the device clock is, device minus relay, so
            // negative for this device (spec §9). Nothing corrected it.
            B::Ws => {
                let o = offset.expect("an offset from Date");
                assert!((o + 300).abs() <= 2, "{o}");
                assert!(err.to_string().contains("behind"), "{err}");
            }
            // WebTransport carries no clock.
            B::Wt => assert_eq!(offset, None),
        }
    }
}

#[tokio::test]
async fn unknown_scheme_is_not_found() {
    let server = start(|_| {}).await;
    let room = pk_room();
    for b in BINDINGS {
        let mut p = pair(&server, &room, b).await;
        let mut r = req(&p.sender, Op::Connect, vec![]);
        r.scheme = "nope".into();
        refused_connect(b, &p.t, r, ErrorCode::NotFound).await;
        if b == B::Ws {
            // Over WebTransport a send inherits its session's scheme.
            let mut r = req(&p.sender, Op::Send, envelope(Role::Initiator));
            r.scheme = "nope".into();
            p.refused(r, ErrorCode::NotFound).await;
        }
    }
}

/// A request the relay accepted cannot be replayed (spec §9), over either
/// binding, and a refused one can be retried.
#[tokio::test]
async fn replayed_requests_are_unauthorized() {
    let server = start(|_| {}).await;
    let room = pk_room();
    for b in BINDINGS {
        let mut p = pair(&server, &room, b).await;
        let connect = req(&p.sender, Op::Connect, vec![]);
        let _first = listen_with(&p.t, connect.clone()).await.expect("first connect");
        refused_connect(b, &p.t, connect, ErrorCode::Unauthorized).await;
        let send = req(&p.sender, Op::Send, envelope(Role::Initiator));
        p.sending.send(send.clone()).await.expect("first send");
        assert!(p.receiving.next_deliver(T).await.is_some());
        p.refused(send, ErrorCode::Unauthorized).await;
    }
}

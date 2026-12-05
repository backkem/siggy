//! Counter-based limits of the standalone host (spec §16), over both
//! bindings. Every test runs its own relay, since counters are shared by
//! the bindings (one source: 127.0.0.1).

use siggy_client::TransportError;
use siggy_host_standalone::Rate;
use siggy_proto::{ErrorCode, Op, Permissions, Role};

use crate::common::*;

#[tokio::test]
async fn publish_rate_per_source() {
    for b in BINDINGS {
        let server = start(|c| c.limits.publish_rate_per_source = Rate::new(0.001, 3.0)).await;
        let room = pk_room();
        let mut p = pair(&server, &room, b).await;
        for _ in 0..3 {
            p.sending.send(req(&p.sender, Op::Send, envelope(Role::Initiator))).await.unwrap();
            assert!(p.receiving.next_deliver(T).await.is_some());
        }
        let e = p.sending.send(req(&p.sender, Op::Send, envelope(Role::Initiator))).await.unwrap_err();
        assert_eq!(e.code(), Some(ErrorCode::RateLimited), "{b:?}");
        assert_eq!(p.receiving.next_deliver(QUIET).await, None);
    }
}

#[tokio::test]
async fn publish_rate_per_room() {
    for b in BINDINGS {
        let server = start(|c| c.limits.publish_rate_per_room = Rate::new(0.001, 2.0)).await;
        let room = pk_room();
        let mut p = pair(&server, &room, b).await;
        for _ in 0..2 {
            p.sending.send(req(&p.sender, Op::Send, envelope(Role::Initiator))).await.unwrap();
            assert!(p.receiving.next_deliver(T).await.is_some());
        }
        let e = p.sending.send(req(&p.sender, Op::Send, envelope(Role::Initiator))).await.unwrap_err();
        assert_eq!(e.code(), Some(ErrorCode::RateLimited), "{b:?}");
        assert_eq!(p.receiving.next_deliver(QUIET).await, None);
        // Another room is unaffected.
        let other = pk_room();
        let mut q = pair(&server, &other, b).await;
        q.sentinel().await;
    }
}

/// Room slots are counted per role (spec §16): holders of one role, such
/// as the recipients of a forwarded invitation, cannot take the other
/// role's slots.
#[tokio::test]
async fn connections_per_room_and_role() {
    for b in BINDINGS {
        let server = start(|c| c.limits.connections_per_room_role = 2).await;
        let room = pk_room();
        let t = transport(&server, b);
        let peer = |role| room.peer(role, Permissions::ALL, now() + 3600);
        let _a = listen(&t, &peer(Role::Initiator)).await;
        let _b = listen(&t, &peer(Role::Initiator)).await;
        let third = listen_with(&t, req(&peer(Role::Initiator), Op::Connect, vec![])).await;
        assert_eq!(third.unwrap_err().code(), Some(ErrorCode::RateLimited), "{b:?}");
        let _c = listen(&t, &peer(Role::Responder)).await;
        let _d = listen(&t, &peer(Role::Responder)).await;
        let fifth = listen_with(&t, req(&peer(Role::Responder), Op::Connect, vec![])).await;
        assert_eq!(fifth.unwrap_err().code(), Some(ErrorCode::RateLimited), "{b:?}");
        let other = pk_room();
        let _e = listen(&t, &other.peer(Role::Initiator, Permissions::ALL, now() + 3600)).await;
    }
}

#[tokio::test]
async fn connect_rate_per_source() {
    for b in BINDINGS {
        let server = start(|c| c.limits.connect_rate_per_source = Rate::new(0.001, 2.0)).await;
        let room = pk_room();
        let t = transport(&server, b);
        let _a = listen(&t, &room.peer(Role::Initiator, Permissions::ALL, now() + 3600)).await;
        let _b = listen(&t, &room.peer(Role::Responder, Permissions::ALL, now() + 3600)).await;
        let third = listen_with(&t, req(&room.peer(Role::Responder, Permissions::ALL, now() + 3600), Op::Connect, vec![])).await;
        assert_eq!(third.unwrap_err().code(), Some(ErrorCode::RateLimited), "{b:?}");
    }
}

/// Open connections per source. HTTPS refuses the upgrade with 429
/// (`rate_limited`); WebTransport refuses the QUIC connection before any
/// session exists, so the client sees a refused connection without a code
/// (which the SDK treats as transient).
#[tokio::test]
async fn connections_per_source() {
    for b in BINDINGS {
        let server = start(|c| c.limits.connections_per_source = 2).await;
        let room = pk_room();
        let t = transport(&server, b);
        let first = listen(&t, &room.peer(Role::Initiator, Permissions::ALL, now() + 3600)).await;
        let _second = listen(&t, &room.peer(Role::Responder, Permissions::ALL, now() + 3600)).await;
        let third = listen_with(&t, req(&room.peer(Role::Responder, Permissions::ALL, now() + 3600), Op::Connect, vec![])).await;
        match (b, third) {
            (B::Ws, Err(e)) => assert_eq!(e.code(), Some(ErrorCode::RateLimited)),
            (B::Wt, Err(e)) => assert!(matches!(e, TransportError::Io(_) | TransportError::Closed), "{e:?}"),
            (_, Ok(_)) => panic!("third connection accepted over {b:?}"),
        }
        // Closing one frees a slot.
        let mut first = first;
        first.conn.close().await;
        drop(first);
        let deadline = tokio::time::Instant::now() + T;
        loop {
            let r = listen_with(&t, req(&room.peer(Role::Responder, Permissions::ALL, now() + 3600), Op::Connect, vec![])).await;
            if r.is_ok() {
                break;
            }
            assert!(tokio::time::Instant::now() < deadline, "slot never freed over {b:?}");
            tokio::time::sleep(std::time::Duration::from_millis(100)).await;
        }
    }
}

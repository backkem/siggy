//! The doorbell's paths log nothing of a room (AGENTS.md invariants), in a
//! test binary of its own: a global log subscriber sees every event, and no
//! other test runs beside it to race tracing's per-callsite caches.
#![allow(clippy::unwrap_used)]

#[allow(dead_code, unused_imports)]
#[path = "suite/common.rs"]
mod common;

use std::time::Duration;

use common::*;
use siggy_client::{Binding, Client, FakePeerPair, NoAdmission, Presence, SessionConfig};
use siggy_host_standalone::{DoorbellOptions, RunningServer};
use siggy_proto::Role;

fn with_doorbell(server: &RunningServer, room: &Room, role: Role) -> Client {
    Client::builder()
        .bundle(room.bundle(role))
        .relay(server.ws_url().expect("ws"), Binding::Ws)
        .ws_options(ws_options(server))
        .session_config(SessionConfig { presence: Presence::default(), ..SessionConfig::default() })
        .admission(NoAdmission)
        .doorbell_on_relay()
        .doorbell_config(siggy_doorbell::Config { peer_rings: true, ..siggy_doorbell::Config::DEFAULT })
        .build()
        .expect("client")
}

/// A log sink for the whole test, at every level.
#[derive(Clone, Default)]
struct Captured(std::sync::Arc<std::sync::Mutex<Vec<u8>>>);

impl std::io::Write for Captured {
    fn write(&mut self, b: &[u8]) -> std::io::Result<usize> {
        self.0.lock().unwrap().extend_from_slice(b);
        Ok(b.len())
    }
    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

impl<'a> tracing_subscriber::fmt::MakeWriter<'a> for Captured {
    type Writer = Captured;
    fn make_writer(&'a self) -> Captured {
        self.clone()
    }
}

/// AGENTS.md invariants on the doorbell's paths: nothing of the room or its
/// credentials in a log line at any level, and `RequestAuth` never logged,
/// through a doorbell rendezvous and refused Listen and Ring requests.
#[tokio::test]
async fn the_doorbell_logs_nothing_of_a_room() {
    let sink = Captured::default();
    let subscriber = tracing_subscriber::fmt().with_writer(sink.clone()).with_max_level(tracing::Level::TRACE).with_ansi(false).finish();
    tracing::subscriber::set_global_default(subscriber).expect("the only subscriber in this binary");

    let server = start(|c| c.doorbell = Some(DoorbellOptions::default())).await;
    let room = pk_room();
    let (pa, pb) = FakePeerPair::new();
    let a = with_doorbell(&server, &room, Role::Responder);
    let b = with_doorbell(&server, &room, Role::Initiator);
    let (ra, rb) = tokio::time::timeout(Duration::from_secs(60), async { tokio::join!(a.run(pa), b.run(pb)) }).await.expect("in time");
    let (mut ra, mut rb) = (ra.expect("a"), rb.expect("b"));
    talk(&mut ra, &mut rb).await;

    // Refused requests with known RequestAuth: a ring that is not a ring, a
    // ring for another role, a Listen with a body-less Connect proof.
    let peer = room.peer(Role::Initiator, siggy_proto::Permissions::ALL, now() + 3600);
    let mut auths = Vec::new();
    for body in [vec![0x80], vec![0u8; 40]] {
        let r = req(&peer, siggy_proto::Op::Ring, body.clone());
        auths.push(siggy_binding::wspost::encode_auth(&r.auth));
        let resp = http(&server)
            .post(format!("{}/v1/r/pk/ring", server.ws_url().unwrap()))
            .header(siggy_binding::wspost::AUTH_HEADER, siggy_binding::wspost::encode_auth(&r.auth))
            .body(body)
            .send()
            .await
            .unwrap();
        assert!(resp.status().is_client_error());
    }
    let wrong = req(&peer, siggy_proto::Op::Connect, vec![]);
    auths.push(siggy_binding::wspost::encode_auth(&wrong.auth));
    let refused_listen = http(&server)
        .get(format!("{}/v1/r/pk/listen", server.ws_url().unwrap()))
        .header(siggy_binding::wspost::AUTH_HEADER, siggy_binding::wspost::encode_auth(&wrong.auth))
        .send()
        .await
        .unwrap();
    assert!(refused_listen.status().is_client_error());
    server.shutdown().await;

    let log = String::from_utf8_lossy(&sink.0.lock().unwrap()).to_string();
    assert!(log.len() > 100, "the test captured the relay's logs");
    let hex = |b: &[u8]| b.iter().map(|x| format!("{x:02x}")).collect::<String>();
    let mut secrets: Vec<(String, String)> = Vec::new();
    for role in [Role::Initiator, Role::Responder] {
        let bundle = room.bundle(role);
        secrets.push(("credential".into(), siggy_proto::b64::encode(&bundle.client_credential)));
        secrets.push(("credential hex".into(), hex(&bundle.client_credential)));
        secrets.push(("secret".into(), hex(bundle.signaling_secret.as_bytes())));
    }
    secrets.push(("room id".into(), siggy_proto::b64::encode(&room.room.room_id)));
    secrets.push(("room id hex".into(), hex(&room.room.room_id)));
    secrets.push(("peer credential".into(), siggy_proto::b64::encode(&peer.credential)));
    for a in auths {
        secrets.push(("RequestAuth".into(), a));
    }
    for (what, s) in secrets {
        assert!(!log.contains(&s), "{what} appears in the logs");
    }
}

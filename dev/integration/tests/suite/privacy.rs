//! Channel names never reach clients (spec §8, §12.4): not in any event,
//! message id, error, Info, handshake header or raw frame of either binding.

use std::sync::Arc;
use std::time::Duration;

use siggy_binding::wspost;
use siggy_client::{FakePeerPair, NoAdmission, RelayTransport};
use siggy_proto::hash::channel_input;
use siggy_proto::{Op, Permissions, Role, b64};
use siggy_relay_core::{ChannelKey, StaticChannelKey};

use crate::common::*;

fn hex(b: &[u8]) -> String {
    b.iter().map(|x| format!("{x:02x}")).collect()
}

#[tokio::test]
async fn channel_names_never_appear_in_client_visible_bytes() {
    let key = [0x5a; 32];
    let server = start(|c| c.channel_key = Some(key)).await;
    let room = pk_room();
    let ids: Vec<[u8; 32]> =
        [Role::Initiator, Role::Responder].iter().map(|&r| StaticChannelKey::new(key).prf(&channel_input(&room.room, r))).collect();
    let mut seen: Vec<Vec<u8>> = Vec::new();

    // A full SDK rendezvous across bindings, recording everything.
    let ti = Recorder::new(transport(&server, B::Ws));
    let tr = Recorder::new(transport(&server, B::Wt));
    let _ = ti.info().await;
    let _ = tr.info().await;
    let ci = client(room.bundle(Role::Initiator), ti.clone(), cont(), NoAdmission);
    let cr = client(room.bundle(Role::Responder), tr.clone(), cont(), NoAdmission);
    let (pa, pb) = FakePeerPair::new();
    let (mut a, mut b) = meet(ci, cr, Duration::from_millis(300), pa, pb).await;
    talk(&mut a, &mut b).await;
    seen.extend(ti.seen.lock().unwrap().iter().cloned());
    seen.extend(tr.seen.lock().unwrap().iter().cloned());

    // Raw HTTPS: handshake headers, send responses, error responses.
    let peer = room.peer(Role::Initiator, Permissions::ALL, now() + 3600);
    let other = room.peer(Role::Responder, Permissions::ALL, now() + 3600);
    {
        use tokio_tungstenite::tungstenite::client::IntoClientRequest;
        let url = format!("{}/v1/r/pk/connect", server.ws_url().unwrap().replacen("https", "wss", 1));
        let mut r = url.into_client_request().unwrap();
        let [v1, token] = wspost::client_subprotocols(&req(&other, Op::Connect, vec![]).auth);
        r.headers_mut().insert(wspost::PROTOCOL_HEADER, format!("{v1}, {token}").parse().unwrap());
        let connector = tokio_tungstenite::Connector::Rustls(Arc::new(tls_config(&server, &[])));
        let (ws, resp) = tokio_tungstenite::connect_async_tls_with_config(r, None, true, Some(connector)).await.unwrap();
        for (k, v) in resp.headers() {
            seen.push(format!("{k}: {}", String::from_utf8_lossy(v.as_bytes())).into_bytes());
            assert_ne!(v.as_bytes(), token.as_bytes(), "the auth token is never echoed");
        }
        drop(ws);
    }
    let client = http(&server);
    for (auth_peer, body) in [(&peer, envelope(Role::Initiator)), (&peer, envelope(Role::Responder)), (&peer, vec![0; 300])] {
        let resp = client
            .post(format!("{}/v1/r/pk/send", server.ws_url().unwrap()))
            .header(wspost::AUTH_HEADER, wspost::encode_auth(&req(auth_peer, Op::Send, body.clone()).auth))
            .body(body)
            .send()
            .await
            .unwrap();
        for (k, v) in resp.headers() {
            seen.push(format!("{k}: {}", String::from_utf8_lossy(v.as_bytes())).into_bytes());
        }
        seen.push(resp.bytes().await.unwrap().to_vec());
    }

    // Raw WebTransport: connect reply, delivery-stream bytes, send responses.
    let endpoint = wt_endpoint(&server).await;
    let conn = wt_raw(&endpoint, &server, "/v1/r/pk/connect").await.unwrap();
    seen.push(wt_exchange(&conn, &req(&other, Op::Connect, vec![]).auth.encode()).await.unwrap());
    let mut uni = conn.accept_uni().await.unwrap();
    let sender = listen(&transport(&server, B::Ws), &peer).await;
    sender.send(req(&peer, Op::Send, envelope(Role::Initiator))).await.unwrap();
    let body = siggy_binding::wt::SendRequest::from_auth(&req(&other, Op::Send, envelope(Role::Responder)).auth, envelope(Role::Responder))
        .encode();
    seen.push(wt_exchange(&conn, &body).await.unwrap_or_default());
    let mut buf = [0u8; 8192];
    while let Ok(Ok(Some(n))) = tokio::time::timeout(Duration::from_millis(500), uni.read(&mut buf)).await {
        seen.push(buf[..n].to_vec());
    }

    assert!(seen.len() > 20, "{} blobs", seen.len());
    for blob in &seen {
        let text = String::from_utf8_lossy(blob);
        for id in &ids {
            assert!(!blob.windows(32).any(|w| w == id), "raw channel id leaked");
            assert!(!text.contains(&b64::encode(id)), "base64url channel name leaked");
            assert!(!text.contains(&hex(id)), "hex channel id leaked");
        }
    }
}

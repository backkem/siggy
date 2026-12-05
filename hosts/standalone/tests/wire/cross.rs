//! Both bindings over one broker (host-standalone.md §4), and channel names
//! never leaving the relay (spec §12.4).

use std::time::Duration;

use futures::StreamExt;
use siggy_binding::wspost;
use siggy_proto::hash::channel_input;
use siggy_proto::{Op, Role, b64};
use siggy_relay_core::{ChannelKey, StaticChannelKey};
use tokio_tungstenite::tungstenite::Message;

use crate::common::*;

#[tokio::test]
async fn ws_and_wt_peers_meet() {
    let server = start(|_| {}).await;
    let client = http(&server);
    let (i, r) = room();

    // Initiator on WebTransport, responder on WebSocket.
    let mut sub_i = wt_subscribe(&server, &i).await;
    let (mut ws_r, _) = ws_subscribe(&server, &r).await;

    let env = i.envelope(400);
    assert_eq!(sub_i.send(&i, &env).await.code, 0);
    assert_eq!(ws_next_binary(&mut ws_r, T).await.unwrap(), env, "WT send reaches the WS peer");

    let back = r.envelope(400);
    assert_eq!(post_send(&client, &server, &r, &back).await.status(), 202);
    assert_eq!(sub_i.next_deliver(T).await.unwrap(), back, "WS send reaches the WT peer");
    server.shutdown().await;
}

#[tokio::test]
async fn channel_names_never_appear() {
    let key = [0x5a; 32];
    let server = start(|c| c.channel_key = Some(key)).await;
    let client = http(&server);
    let (i, r) = room();

    let names: Vec<(String, [u8; 32])> = [Role::Initiator, Role::Responder]
        .iter()
        .map(|&role| {
            let id = StaticChannelKey::new(key).prf(&channel_input(&i.room, role));
            (b64::encode(&id), id)
        })
        .collect();
    let mut seen: Vec<Vec<u8>> = Vec::new();

    // WebSocket connect: handshake headers, subscribed frame, deliveries.
    let (mut ws_r, resp) = ws_connect_with(&server, &r.auth(Op::Connect, b""), Carrier::Subprotocol).await.unwrap();
    for (k, v) in resp.headers() {
        seen.push(format!("{k}: {}", String::from_utf8_lossy(v.as_bytes())).into_bytes());
    }
    // WebTransport connect.
    let mut sub_i = wt_subscribe(&server, &i).await;
    seen.push(sub_i.expires_at.to_string().into_bytes());

    // Info, sends over both bindings, and error responses.
    let info = client.get(format!("{}/v1/info", ws_base(&server))).send().await.unwrap();
    seen.push(info.bytes().await.unwrap().to_vec());
    let env = i.envelope(200);
    let wt_resp = sub_i.send(&i, &env).await;
    seen.push(wt_resp.encode());
    let back = r.envelope(200);
    let resp = post_send(&client, &server, &r, &back).await;
    for (k, v) in resp.headers() {
        seen.push(format!("{k}: {}", String::from_utf8_lossy(v.as_bytes())).into_bytes());
    }
    seen.push(resp.bytes().await.unwrap().to_vec());
    let bad = post_send(&client, &server, &r, &i.envelope(200)).await;
    seen.push(bad.bytes().await.unwrap().to_vec());

    loop {
        match tokio::time::timeout(Duration::from_millis(300), ws_r.next()).await {
            Ok(Some(Ok(Message::Text(t)))) => seen.push(t.as_bytes().to_vec()),
            Ok(Some(Ok(Message::Binary(b)))) => seen.push(b.to_vec()),
            _ => break,
        }
    }
    while let Some(v) = sub_i.next_deliver(Duration::from_millis(300)).await {
        seen.push(v);
    }

    assert!(seen.len() > 8);
    for blob in &seen {
        for (name, raw) in &names {
            let text = String::from_utf8_lossy(blob);
            assert!(!text.contains(name.as_str()), "channel name leaked");
            assert!(!blob.windows(32).any(|w| w == raw), "raw channel id leaked");
        }
    }
    // Sanity: the auth token was never echoed either.
    for blob in &seen {
        assert!(!String::from_utf8_lossy(blob).contains(wspost::AUTH_SUBPROTOCOL_PREFIX));
    }
}

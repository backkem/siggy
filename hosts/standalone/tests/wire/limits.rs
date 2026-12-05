//! Counter-based limits (spec §16; host-standalone.md §3–§5).
//!
//! The relay trusts `CF-Connecting-IP` from loopback here, so tests can act
//! as distinct sources.

use std::time::Duration;

use siggy_host_standalone::{LimitsConfig, Rate, TrustProxy};
use siggy_proto::{ErrorCode, Op};
use tokio_tungstenite::Connector;

use crate::common::*;

const PROXY_HEADER: &str = "cf-connecting-ip";

fn tight(f: impl FnOnce(&mut LimitsConfig)) -> impl FnOnce(&mut siggy_host_standalone::ServerConfig) {
    move |c| {
        c.trust_proxy = Some(TrustProxy::Loopback);
        f(&mut c.limits);
    }
}

async fn send_from(client: &reqwest::Client, server: &siggy_host_standalone::RunningServer, peer: &Peer, ip: &str) -> u16 {
    let env = peer.envelope(160);
    client
        .post(format!("{}/v1/r/pk/send", ws_base(server)))
        .header(siggy_binding::wspost::AUTH_HEADER, siggy_binding::wspost::encode_auth(&peer.auth(Op::Send, &env)))
        .header(PROXY_HEADER, ip)
        .body(env)
        .send()
        .await
        .unwrap()
        .status()
        .as_u16()
}

async fn connect_from(server: &siggy_host_standalone::RunningServer, peer: &Peer, ip: Option<&str>) -> Result<Ws, u16> {
    let mut req = ws_request(server, "/v1/r/pk/connect", &peer.auth(Op::Connect, b""), Carrier::Header);
    if let Some(ip) = ip {
        req.headers_mut().insert(PROXY_HEADER, ip.parse().unwrap());
    }
    match ws_open(server, req).await {
        Ok((mut ws, _)) => {
            ws_subscribed(&mut ws).await;
            Ok(ws)
        }
        Err(tokio_tungstenite::tungstenite::Error::Http(resp)) => Err(resp.status().as_u16()),
        Err(e) => panic!("{e:?}"),
    }
}

#[tokio::test]
async fn publish_rate_per_source() {
    let server = start(tight(|l| l.publish_rate_per_source = Rate::new(0.01, 3.0))).await;
    let client = http(&server);
    let (i, _) = room();
    for _ in 0..3 {
        assert_eq!(send_from(&client, &server, &i, "203.0.113.1").await, 202);
    }
    let env = i.envelope(160);
    let resp = client
        .post(format!("{}/v1/r/pk/send", ws_base(&server)))
        .header(siggy_binding::wspost::AUTH_HEADER, siggy_binding::wspost::encode_auth(&i.auth(Op::Send, &env)))
        .header(PROXY_HEADER, "203.0.113.1")
        .body(env)
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), 429);
    assert_eq!(resp.text().await.unwrap(), "rate_limited");
    // Another source, same room: still allowed.
    assert_eq!(send_from(&client, &server, &i, "203.0.113.2").await, 202);
    // The same IPv6 /64 is one source.
    let (a, _) = room();
    for _ in 0..3 {
        assert_eq!(send_from(&client, &server, &a, "2001:db8:1:2::1").await, 202);
    }
    assert_eq!(send_from(&client, &server, &a, "2001:db8:1:2::ffff").await, 429);
}

#[tokio::test]
async fn publish_rate_per_room() {
    let server = start(tight(|l| l.publish_rate_per_room = Rate::new(0.01, 2.0))).await;
    let client = http(&server);
    let (i, r) = room();
    assert_eq!(send_from(&client, &server, &i, "203.0.113.1").await, 202);
    assert_eq!(send_from(&client, &server, &r, "203.0.113.2").await, 202);
    assert_eq!(send_from(&client, &server, &i, "203.0.113.3").await, 429, "room limit spans sources and roles");
    let (other, _) = room();
    assert_eq!(send_from(&client, &server, &other, "203.0.113.3").await, 202);
}

#[tokio::test]
async fn publish_rate_over_webtransport() {
    let server = start(tight(|l| l.publish_rate_per_room = Rate::new(0.01, 1.0))).await;
    let (i, _) = room();
    let sub = wt_subscribe(&server, &i).await;
    assert_eq!(sub.send(&i, &i.envelope(160)).await.code, 0);
    assert_eq!(sub.send(&i, &i.envelope(160)).await.code, ErrorCode::RateLimited.close_code());
}

#[tokio::test]
async fn connections_per_source() {
    let server = start(tight(|l| l.connections_per_source = 2)).await;
    let (i, r) = room();
    let a = connect_from(&server, &i, None).await.unwrap();
    let _b = connect_from(&server, &r, None).await.unwrap();
    assert_eq!(connect_from(&server, &i, None).await.err(), Some(429));
    // Unauthenticated WebTransport sessions count against the same source.
    let endpoint = wt_endpoint(&server).await;
    let url = format!("https://127.0.0.1:{}/v1/r/pk/connect", wt_addr(&server).port());
    assert!(endpoint.connect(url.clone()).await.is_err(), "WT session refused at the limit");
    // Other sources are unaffected.
    assert!(connect_from(&server, &i, Some("203.0.113.9")).await.is_ok());

    // Closing a connection frees its slot.
    drop(a);
    let mut freed = false;
    for _ in 0..50 {
        tokio::time::sleep(Duration::from_millis(50)).await;
        if let Ok(_c) = connect_from(&server, &i, None).await {
            freed = true;
            break;
        }
    }
    assert!(freed);
}

#[tokio::test]
async fn connections_per_room_and_role() {
    let server = start(tight(|l| l.connections_per_room_role = 2)).await;
    let (i, r) = room();
    // Two initiator connections, one per binding: the initiator's slots are full.
    let _a = connect_from(&server, &i, Some("203.0.113.1")).await.unwrap();
    let _b = wt_subscribe(&server, &i).await;
    assert_eq!(connect_from(&server, &i, Some("203.0.113.3")).await.err(), Some(429));
    match wt_subscribe_auth(&server, &i.auth(Op::Connect, b"")).await {
        Err((code, _)) => assert_eq!(code, ErrorCode::RateLimited.close_code()),
        Ok(_) => panic!("room limit not enforced over WebTransport"),
    }
    // A second holder of the initiator role cannot take the responder's
    // slots (spec §16): the responder still gets both of its own.
    let _c = connect_from(&server, &r, Some("203.0.113.4")).await.unwrap();
    let _d = wt_subscribe(&server, &r).await;
    assert_eq!(connect_from(&server, &r, Some("203.0.113.5")).await.err(), Some(429));
    assert_eq!(server.stats().room_connections, 4);
    let (other, _) = room();
    assert!(connect_from(&server, &other, Some("203.0.113.3")).await.is_ok());
}

#[tokio::test]
async fn default_room_slots_are_four_per_role() {
    let server = start(|c| {
        c.trust_proxy = Some(TrustProxy::Loopback);
        c.limits.connections_per_room_role = LimitsConfig::default().connections_per_room_role;
    })
    .await;
    let (i, r) = room();
    let mut held = Vec::new();
    for (n, peer) in [&i, &i, &i, &i, &r, &r, &r, &r].into_iter().enumerate() {
        held.push(connect_from(&server, peer, Some(&format!("203.0.113.{n}"))).await.unwrap());
    }
    assert_eq!(connect_from(&server, &i, Some("203.0.113.100")).await.err(), Some(429));
    assert_eq!(connect_from(&server, &r, Some("203.0.113.101")).await.err(), Some(429));
    assert_eq!(server.stats().room_connections, 8);
}

#[tokio::test]
async fn connect_rate_per_source() {
    let server = start(tight(|l| l.connect_rate_per_source = Rate::new(0.01, 2.0))).await;
    let client = http(&server);
    let info = |ip: &'static str| {
        let client = client.clone();
        let url = format!("{}/v1/info", ws_base(&server));
        async move { client.get(url).header(PROXY_HEADER, ip).send().await.unwrap().status().as_u16() }
    };
    assert_eq!(info("203.0.113.1").await, 200);
    let (i, _) = room();
    assert!(connect_from(&server, &i, Some("203.0.113.1")).await.is_ok());
    assert_eq!(info("203.0.113.1").await, 429);
    assert_eq!(connect_from(&server, &i, Some("203.0.113.1")).await.err(), Some(429));
    assert_eq!(info("203.0.113.2").await, 200);
}

#[tokio::test]
async fn untrusted_proxy_header_ignored() {
    // Without --trust-proxy every client counts as its TCP peer address.
    let server = start(|c| c.limits.connections_per_source = 1).await;
    let (i, r) = room();
    let _a = connect_from(&server, &i, Some("203.0.113.1")).await.unwrap();
    assert_eq!(connect_from(&server, &r, Some("203.0.113.2")).await.err(), Some(429));
}

#[tokio::test]
async fn slow_consumer_is_closed() {
    let server = start(|c| c.queue_depth = 2).await;
    let client = http(&server);
    let (i, r) = room();

    // A responder that never reads, with a tiny receive buffer.
    let socket = tokio::net::TcpSocket::new_v4().unwrap();
    socket.set_recv_buffer_size(4096).unwrap();
    let tcp = socket.connect(server.ws_addr.unwrap()).await.unwrap();
    let req = ws_request(&server, "/v1/r/pk/connect", &r.auth(Op::Connect, b""), Carrier::Header);
    let (mut ws, _) =
        tokio_tungstenite::client_async_tls_with_config(req, tcp, None, Some(Connector::Rustls(tls_config(&server)))).await.unwrap();
    ws_subscribed(&mut ws).await;
    assert_eq!(server.stats().subscriptions, 1);

    let mut removed = false;
    for _ in 0..400 {
        assert_eq!(post_send(&client, &server, &i, &i.envelope(16 * 1024)).await.status(), 202);
        if server.stats().subscriptions == 0 {
            removed = true;
            break;
        }
    }
    assert!(removed, "slow consumer was not removed");
    let mut released = false;
    for _ in 0..50 {
        if server.stats().room_connections == 0 {
            released = true;
            break;
        }
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    assert!(released, "its room slot is released");

    // Draining the socket shows the close code when the relay could still
    // write it; otherwise the connection just ends.
    if let Some(code) = ws_close_code(&mut ws, T).await {
        assert_eq!(code, ErrorCode::SlowConsumer.close_code());
    }
}

#[tokio::test]
async fn ipv6_prefixes_share_budgets() {
    // One connection per /64, two per /56, three per /48.
    let server = start(tight(|l| {
        l.connections_per_source = 1;
        l.ipv6 = siggy_host_standalone::Ipv6Aggregation { per_56: 2, per_48: 3 };
    }))
    .await;
    let (i, r) = room();
    let _a = connect_from(&server, &i, Some("2001:db8:1:100::1")).await.unwrap();
    assert_eq!(connect_from(&server, &r, Some("2001:db8:1:100::2")).await.err(), Some(429), "same /64");
    let _b = connect_from(&server, &r, Some("2001:db8:1:101::1")).await.unwrap();
    assert_eq!(connect_from(&server, &i, Some("2001:db8:1:102::1")).await.err(), Some(429), "the /56 is full");
    let _c = connect_from(&server, &i, Some("2001:db8:1:200::1")).await.unwrap();
    assert_eq!(connect_from(&server, &r, Some("2001:db8:1:300::1")).await.err(), Some(429), "the /48 is full");
    assert!(connect_from(&server, &r, Some("2001:db8:2::1")).await.is_ok(), "another /48");
}

#[tokio::test]
async fn publish_bytes_per_room() {
    let server = start(tight(|l| l.publish_bytes_per_room = Rate::new(1.0, 60_000.0))).await;
    let client = http(&server);
    let (i, r) = room();
    let big = i.envelope(40_000);
    assert_eq!(post_send(&client, &server, &i, &big).await.status(), 202);
    // The room's byte budget is spent, whoever sends; a message count
    // would still allow it.
    let resp = post_send(&client, &server, &r, &r.envelope(40_000)).await;
    assert_eq!(resp.status(), 429);
    // Small messages still fit the rest.
    assert_eq!(post_send(&client, &server, &r, &r.envelope(1_000)).await.status(), 202);
    let (other, _) = room();
    assert_eq!(post_send(&client, &server, &other, &other.envelope(40_000)).await.status(), 202, "another room");
}

#[tokio::test]
async fn publish_bytes_per_source() {
    let server = start(tight(|l| l.publish_bytes_per_source = Rate::new(1.0, 60_000.0))).await;
    let client = http(&server);
    let (a, _) = room();
    let (b, _) = room();
    assert_eq!(send_sized_from(&client, &server, &a, "203.0.113.1", 40_000).await, 202);
    assert_eq!(send_sized_from(&client, &server, &b, "203.0.113.1", 40_000).await, 429, "across rooms");
    assert_eq!(send_sized_from(&client, &server, &b, "203.0.113.2", 40_000).await, 202, "another source");
}

async fn send_sized_from(client: &reqwest::Client, server: &siggy_host_standalone::RunningServer, peer: &Peer, ip: &str, n: usize) -> u16 {
    let env = peer.envelope(n);
    client
        .post(format!("{}/v1/r/pk/send", ws_base(server)))
        .header(siggy_binding::wspost::AUTH_HEADER, siggy_binding::wspost::encode_auth(&peer.auth(Op::Send, &env)))
        .header(PROXY_HEADER, ip)
        .body(env)
        .send()
        .await
        .unwrap()
        .status()
        .as_u16()
}

#[tokio::test]
async fn blocklist_prefixes_and_rooms() {
    let dir = std::env::temp_dir().join(format!("siggy-blocklist-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let file = dir.join("blocklist");
    let (i, r) = room();
    std::fs::write(&file, format!("203.0.113.0/24\n{}\n", siggy_host_standalone::blocklist::room_entry(&i.room))).unwrap();
    let path = file.clone();
    let server = start(move |c| {
        c.trust_proxy = Some(TrustProxy::Loopback);
        c.blocklist = Some(path);
    })
    .await;
    let client = http(&server);

    // A blocked client address, as the proxy reports it.
    let (x, _) = room();
    assert_eq!(connect_from(&server, &x, Some("203.0.113.7")).await.err(), Some(429));
    assert_eq!(send_from(&client, &server, &x, "203.0.113.7").await, 429);
    assert!(connect_from(&server, &x, Some("198.51.100.7")).await.is_ok());
    // A blocked room, from any address and over either binding.
    assert_eq!(connect_from(&server, &i, Some("198.51.100.8")).await.err(), Some(429));
    assert_eq!(send_from(&client, &server, &r, "198.51.100.8").await, 429);
    match wt_subscribe_auth(&server, &i.auth(Op::Connect, b"")).await {
        Err((code, _)) => assert_eq!(code, ErrorCode::RateLimited.close_code()),
        Ok(_) => panic!("blocked room admitted over WebTransport"),
    }

    // Reloading an emptied file lifts the blocks; a broken file keeps them.
    std::fs::write(&file, "not an address\n").unwrap();
    assert!(server.reload_blocklist().is_err());
    assert_eq!(send_from(&client, &server, &r, "198.51.100.8").await, 429, "previous list still in force");
    std::fs::write(&file, "# nothing\n").unwrap();
    assert_eq!(server.reload_blocklist().unwrap(), 0);
    assert_eq!(send_from(&client, &server, &r, "198.51.100.8").await, 202);
    assert!(connect_from(&server, &x, Some("203.0.113.7")).await.is_ok());
    let _ = std::fs::remove_dir_all(dir);
}

#[tokio::test]
async fn blocked_peers_are_dropped_at_accept() {
    // Without a proxy the TCP and QUIC peer is the client: a blocked address
    // gets no TLS handshake and no QUIC handshake.
    let server = start(|_| {}).await;
    server.set_blocklist(siggy_host_standalone::Blocklist::parse("127.0.0.0/8").unwrap());
    let (i, _) = room();
    let req = ws_request(&server, "/v1/r/pk/connect", &i.auth(Op::Connect, b""), Carrier::Header);
    assert!(ws_open(&server, req).await.is_err());
    let endpoint = wt_endpoint(&server).await;
    let url = format!("https://127.0.0.1:{}/v1/info", wt_addr(&server).port());
    assert!(tokio::time::timeout(Duration::from_secs(1), endpoint.connect(url)).await.map(|r| r.is_err()).unwrap_or(true));
    assert_eq!(server.stats().connections, 0);
}

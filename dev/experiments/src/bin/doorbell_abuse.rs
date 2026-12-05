//! The doorbell review's experiments (docs/security/doorbell-and-workers.md,
//! Appendix A), against a relay that is already running on loopback: a
//! standalone `siggy-relay --doorbell`, or the Workers host under
//! `wrangler dev`. Each makes its own `pk` rooms, as any stranger can, and
//! prints what the relay did; it judges nothing.
//!
//! ```sh
//! cargo build --release -p siggy-experiments
//! # Client frames on one admitted Connect or Listen: how many the relay takes
//! # before it closes the socket (A.1).
//! target/release/doorbell-abuse frames http://127.0.0.1:8787 connect '{"type":"ping"}' 2000
//! target/release/doorbell-abuse frames http://127.0.0.1:8787 listen '{"type": "ping"}' 2000
//! # Rings from one room and sender role, one a second (A.2).
//! target/release/doorbell-abuse rings http://127.0.0.1:8080 70
//! # Requests without credentials, then whether a served ring still passes (A.3).
//! target/release/doorbell-abuse allowance http://127.0.0.1:8080 200
//! # Listens held from several loopback sources, then a Connect from another (A.4).
//! target/release/doorbell-abuse hold http://127.0.0.1:8080 4 16 90
//! ```
//!
//! `--pow BITS` (before the subcommand's arguments) solves `pow` of that
//! difficulty for every Connect, Listen, Send and Ring.

use std::net::{Ipv4Addr, SocketAddr};
use std::time::{Duration, Instant};

use ed25519_dalek::{Signer, SigningKey};
use futures::{SinkExt, StreamExt};
use siggy_binding::wspost;
use siggy_proto::{Admission, LogicalRequest, Op, Permissions, RequestAuth, Ring, Role};
use siggy_room_pk::{RoomCapability, SignedCapability};
use tokio::net::TcpSocket;
use tokio_tungstenite::tungstenite::Message;
use tokio_tungstenite::tungstenite::client::IntoClientRequest;

fn random<const N: usize>() -> [u8; N] {
    let mut b = [0u8; N];
    getrandom::getrandom(&mut b).expect("randomness");
    b
}

fn now() -> u64 {
    std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).expect("clock").as_secs()
}

/// One peer of a fresh `pk` room, as anyone can make one.
struct Peer {
    key: SigningKey,
    credential: Vec<u8>,
    role: Role,
    pow: u8,
}

/// A fresh room's two peers, valid for an hour.
fn room(pow: u8) -> (Peer, Peer) {
    let room_key = SigningKey::from_bytes(&random::<32>());
    let peer = |role: Role| {
        let key = SigningKey::from_bytes(&random::<32>());
        let capability = RoomCapability {
            room_pk: room_key.verifying_key().to_bytes(),
            peer_pk: key.verifying_key().to_bytes(),
            role,
            permissions: Permissions::ALL,
            expiry: now() + 3600,
            capability_nonce: random::<16>(),
        }
        .encode();
        let signature = room_key.sign(&capability).to_bytes();
        Peer { key, credential: SignedCapability { capability, signature }.encode(), role, pow }
    };
    (peer(Role::Initiator), peer(Role::Responder))
}

impl Peer {
    fn auth(&self, op: Op, body: &[u8], timestamp: u64) -> RequestAuth {
        let mut req = LogicalRequest {
            op,
            scheme: "pk".into(),
            auth: RequestAuth {
                credential: self.credential.clone(),
                timestamp,
                request_nonce: random::<16>(),
                proof: Vec::new(),
                admission: None,
            },
            body: body.to_vec(),
        };
        let proof = req.proof().encode();
        req.auth.proof = self.key.sign(&proof).to_bytes().to_vec();
        if self.pow > 0 {
            let credential = siggy_admission_pow::solve(&proof, self.pow);
            req.auth.admission = Some(Admission { scheme: "pow".into(), credential: credential.to_vec() });
        }
        req.auth
    }
}

fn ws_url(base: &str, op: Op) -> String {
    let base = base.replacen("http://", "ws://", 1).replacen("https://", "wss://", 1);
    format!("{base}{}", if op == Op::Listen { "/v1/r/pk/listen" } else { "/v1/r/pk/connect" })
}

type Ws = tokio_tungstenite::WebSocketStream<tokio_tungstenite::MaybeTlsStream<tokio::net::TcpStream>>;

/// Opens a Connect or Listen for `peer`, from the local address `from` when
/// given; `Err` carries the HTTP status of a refusal.
async fn open(base: &str, peer: &Peer, op: Op, from: Option<Ipv4Addr>) -> Result<Ws, String> {
    let mut req = ws_url(base, op).into_client_request().map_err(|e| e.to_string())?;
    let auth = wspost::encode_auth(&peer.auth(op, b"", now()));
    req.headers_mut().insert(wspost::AUTH_HEADER, auth.parse().map_err(|_| "header".to_string())?);
    let host = req.uri().host().unwrap_or("127.0.0.1").to_owned();
    let port = req.uri().port_u16().unwrap_or(80);
    let addr: SocketAddr = format!("{host}:{port}").parse().map_err(|e| format!("{e}"))?;
    let socket = TcpSocket::new_v4().map_err(|e| e.to_string())?;
    if let Some(ip) = from {
        socket.bind(SocketAddr::from((ip, 0))).map_err(|e| e.to_string())?;
    }
    let stream = socket.connect(addr).await.map_err(|e| e.to_string())?;
    match tokio_tungstenite::client_async(req, tokio_tungstenite::MaybeTlsStream::Plain(stream)).await {
        Ok((mut ws, _)) => match tokio::time::timeout(Duration::from_secs(10), ws.next()).await {
            Ok(Some(Ok(Message::Text(t)))) if t.contains("subscribed") => Ok(ws),
            other => Err(format!("no subscribed frame: {other:?}")),
        },
        Err(tokio_tungstenite::tungstenite::Error::Http(resp)) => Err(format!("HTTP {}", resp.status().as_u16())),
        Err(e) => Err(e.to_string()),
    }
}

/// A.1: `count` copies of `text` on one admitted socket, as fast as they go.
async fn frames(base: &str, pow: u8, op: Op, text: &str, count: usize) {
    let (_, r) = room(pow);
    let mut ws = match open(base, &r, op, None).await {
        Ok(ws) => ws,
        Err(e) => return println!("{op:?} refused: {e}"),
    };
    let started = Instant::now();
    let mut sent = 0;
    for _ in 0..count {
        if ws.send(Message::Text(text.to_owned().into())).await.is_err() {
            break;
        }
        sent += 1;
    }
    let written = started.elapsed();
    let mut answers = 0;
    let mut close = None;
    let end = Instant::now() + Duration::from_secs(5);
    while let Ok(Some(msg)) = tokio::time::timeout_at(end.into(), ws.next()).await {
        match msg {
            Ok(Message::Text(_)) => answers += 1,
            Ok(Message::Close(c)) => {
                close = Some(c.map_or(0, |c| u16::from(c.code)));
                break;
            }
            Ok(_) => {}
            Err(_) => break,
        }
    }
    println!(
        "{op:?}: {sent} of {count} frames {text:?} written in {:.2} s; {answers} text answers; closed: {}",
        written.as_secs_f64(),
        close.map_or("no, still open 5 s after the last frame".to_owned(), |c| format!("yes, code {c}")),
    );
    let _ = ws.close(None).await;
}

async fn post_ring(client: &reqwest::Client, base: &str, peer: &Peer, t: u64) -> u16 {
    let body = Ring { sender_role: peer.role, created_at: t, tag: random::<16>() }.encode();
    let auth = wspost::encode_auth(&peer.auth(Op::Ring, &body, t));
    match client
        .post(format!("{base}/v1/r/pk/ring"))
        .header(wspost::AUTH_HEADER, auth)
        .header("content-type", wspost::CONTENT_TYPE_CBOR)
        .body(body)
        .send()
        .await
    {
        Ok(r) => r.status().as_u16(),
        Err(_) => 0,
    }
}

/// A.2: one ring a second for `secs` seconds from one room and sender role,
/// with a Listen on the other side counting what it hears.
async fn rings(base: &str, pow: u8, secs: u64) {
    let (i, r) = room(pow);
    let mut ws = match open(base, &r, Op::Listen, None).await {
        Ok(ws) => ws,
        Err(e) => return println!("Listen refused: {e}"),
    };
    let heard = tokio::spawn(async move {
        let mut n = 0u32;
        while let Some(Ok(m)) = ws.next().await {
            if matches!(m, Message::Binary(_)) {
                n += 1;
            }
        }
        n
    });
    let client = reqwest::Client::new();
    let mut accepted = Vec::new();
    let mut refused = 0;
    let start = now();
    for s in 0..secs {
        while now() < start + s {
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
        match post_ring(&client, base, &i, now()).await {
            202 => accepted.push(s),
            429 => refused += 1,
            other => println!("ring at {s} s: HTTP {other}"),
        }
    }
    let first_minute = accepted.iter().filter(|s| **s < 60).count();
    let worst = (0..secs.saturating_sub(59)).map(|w| accepted.iter().filter(|s| (w..w + 60).contains(*s)).count()).max().unwrap_or(0);
    println!(
        "rings: {} accepted, {refused} refused (429) in {secs} s; {first_minute} accepted in the first minute; at most {worst} in any 60 s",
        accepted.len()
    );
    println!("accepted at (s): {accepted:?}");
    heard.abort();
}

/// A.3: `n` `Info`, `n` `DoorbellInfo` and `n` Sends that fail verification,
/// from one source, then a served Listen and Ring.
async fn allowance(base: &str, pow: u8, n: usize) {
    let client = reqwest::Client::new();
    let mut codes = std::collections::BTreeMap::<(&str, u16), usize>::new();
    let (stranger, _) = room(0);
    for _ in 0..n {
        let s = client.get(format!("{base}/v1/info")).send().await.map_or(0, |r| r.status().as_u16());
        *codes.entry(("info", s)).or_default() += 1;
        let s = client.get(format!("{base}/v1/doorbell")).send().await.map_or(0, |r| r.status().as_u16());
        *codes.entry(("doorbell", s)).or_default() += 1;
        let mut auth = stranger.auth(Op::Send, b"x", now());
        auth.proof = vec![0; 64];
        let s = client
            .post(format!("{base}/v1/r/pk/send"))
            .header(wspost::AUTH_HEADER, wspost::encode_auth(&auth))
            .header("content-type", wspost::CONTENT_TYPE_OCTET_STREAM)
            .body("x")
            .send()
            .await
            .map_or(0, |r| r.status().as_u16());
        *codes.entry(("forged send", s)).or_default() += 1;
    }
    println!("without credentials, from one source: {codes:?}");
    let (i, r) = room(pow);
    // From other sources: the flood above spent this source's request and
    // publish rates.
    let listen = open(base, &r, Op::Listen, Some(Ipv4Addr::new(127, 0, 0, 3))).await;
    println!(
        "then a peer's Listen, from another source: {}",
        if listen.is_ok() { "subscribed".to_owned() } else { listen.err().unwrap_or_default() }
    );
    let other = reqwest::Client::builder().local_address(std::net::IpAddr::from(Ipv4Addr::new(127, 0, 0, 4))).build().expect("client");
    println!("and its peer's Ring, from a third source: HTTP {}", post_ring(&other, base, &i, now()).await);
}

/// A.4: `per_source` Listens from each of `sources` loopback addresses
/// (127.0.0.2 …), each in a room of its own, held `hold` seconds, with a
/// Connect from 127.0.0.200 at the start and at the end.
async fn hold(base: &str, pow: u8, sources: u8, per_source: usize, hold: u64) {
    let started = Instant::now();
    let mut held = Vec::new();
    let mut refused = std::collections::BTreeMap::<String, usize>::new();
    for s in 0..sources {
        let ip = Ipv4Addr::new(127, 0, 0, 2 + s);
        for _ in 0..per_source {
            let (_, r) = room(pow);
            match open(base, &r, Op::Listen, Some(ip)).await {
                Ok(ws) => held.push(ws),
                Err(e) => *refused.entry(e).or_default() += 1,
            }
        }
    }
    println!("{} Listens held from {sources} sources in {:.1} s; refused: {refused:?}", held.len(), started.elapsed().as_secs_f64());
    let other = Ipv4Addr::new(127, 0, 0, 200);
    let probe = |label: &'static str| async move {
        let (_, r) = room(pow);
        match open(base, &r, Op::Connect, Some(other)).await {
            Ok(mut ws) => {
                println!("{label}: a Connect from another source is subscribed");
                let _ = ws.close(None).await;
            }
            Err(e) => println!("{label}: a Connect from another source fails: {e}"),
        }
    };
    probe("at once").await;
    tokio::time::sleep(Duration::from_secs(hold)).await;
    let mut open_now = 0;
    for ws in &mut held {
        // A Ping frame: an open socket answers it.
        if ws.send(Message::Ping(Vec::new().into())).await.is_ok()
            && matches!(tokio::time::timeout(Duration::from_secs(2), ws.next()).await, Ok(Some(Ok(_))))
        {
            open_now += 1;
        }
    }
    println!("after {hold} s: {open_now} of {} Listens still open", held.len());
    probe(Box::leak(format!("after {hold} s").into_boxed_str())).await;
}

#[tokio::main]
async fn main() {
    let mut args: Vec<String> = std::env::args().skip(1).collect();
    let mut pow = 0u8;
    if args.first().is_some_and(|a| a == "--pow") {
        pow = args.get(1).and_then(|b| b.parse().ok()).expect("--pow BITS");
        args.drain(..2);
    }
    let arg = |i: usize| args.get(i).cloned().unwrap_or_default();
    let base = arg(1);
    match arg(0).as_str() {
        "frames" => {
            let op = if arg(2) == "listen" { Op::Listen } else { Op::Connect };
            frames(&base, pow, op, &arg(3), arg(4).parse().expect("count")).await;
        }
        "rings" => rings(&base, pow, arg(2).parse().expect("seconds")).await,
        "allowance" => allowance(&base, pow, arg(2).parse().expect("count")).await,
        "hold" => {
            hold(&base, pow, arg(2).parse().expect("sources"), arg(3).parse().expect("per source"), arg(4).parse().expect("seconds")).await
        }
        _ => eprintln!("usage: doorbell-abuse [--pow BITS] frames|rings|allowance|hold BASE_URL …  (see the source)"),
    }
}

//! B.2, the slow-body Send (TM-F-02): 400 connections from one source each
//! send the headers of `POST /v1/r/pk/send` with a canonical but unsigned
//! `RequestAuth` and `Content-Length: 49000`, then one body byte every 8 s. A
//! 401st connection reads `GET /v1/info` and then idles. Prints how many
//! slow Sends the relay took, how long it held them, how many it refused at
//! once, and when it closed the idle connection. The relay listens on plain
//! HTTP on loopback with `--trust-proxy loopback`, the tunnel recipe of the
//! original experiment.
//!
//! ```sh
//! cargo build --release -p siggy-host-standalone -p siggy-experiments
//! target/release/slow-body
//! ```

use std::time::{Duration, Instant};

use siggy_binding::wspost;
use siggy_experiments::{Relay, settle};
use siggy_proto::RequestAuth;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;

const CONNECTIONS: usize = 400;
const BODY: usize = 49_000;
const BYTE_EVERY: Duration = Duration::from_secs(8);
const RUN: Duration = Duration::from_secs(70);
/// An answer within this time counts as "at once".
const AT_ONCE: Duration = Duration::from_millis(500);

/// What happened to one slow Send.
#[derive(Debug)]
enum Fate {
    /// Answered at once with this status line.
    AtOnce(String),
    /// Taken (no answer at once), then answered or closed after this long.
    Ended(Duration, String),
    /// Still open when the run ended.
    Held,
}

async fn slow_send(addr: String, auth: String) -> Fate {
    let Ok(mut tcp) = TcpStream::connect(&addr).await else {
        return Fate::AtOnce("connect refused".into());
    };
    let head = format!(
        "POST /v1/r/pk/send HTTP/1.1\r\nHost: {addr}\r\n{}: {auth}\r\nContent-Type: application/cbor\r\nContent-Length: {BODY}\r\n\r\n",
        wspost::AUTH_HEADER
    );
    let start = Instant::now();
    if tcp.write_all(head.as_bytes()).await.is_err() {
        return Fate::AtOnce("closed while sending headers".into());
    }
    let mut buf = [0u8; 512];
    loop {
        let next_byte = tokio::time::sleep(if start.elapsed() < AT_ONCE { AT_ONCE } else { BYTE_EVERY });
        tokio::select! {
            read = tcp.read(&mut buf) => {
                let what = match read {
                    Ok(0) | Err(_) => "closed".to_owned(),
                    Ok(n) => String::from_utf8_lossy(&buf[..n]).lines().next().unwrap_or_default().to_owned(),
                };
                return if start.elapsed() < AT_ONCE { Fate::AtOnce(what) } else { Fate::Ended(start.elapsed(), what) };
            }
            _ = next_byte => {
                if start.elapsed() >= RUN {
                    return Fate::Held;
                }
                if start.elapsed() >= AT_ONCE && tcp.write_all(b"x").await.is_err() {
                    return Fate::Ended(start.elapsed(), "closed (write failed)".into());
                }
            }
        }
    }
}

/// A keep-alive connection that reads `Info` once and idles: when does the
/// relay close it?
async fn idle_keep_alive(addr: String) -> String {
    let Ok(mut tcp) = TcpStream::connect(&addr).await else {
        return "connect refused".into();
    };
    let _ = tcp.write_all(format!("GET /v1/info HTTP/1.1\r\nHost: {addr}\r\n\r\n").as_bytes()).await;
    let start = Instant::now();
    let mut buf = [0u8; 4096];
    let mut answered = false;
    loop {
        match tokio::time::timeout(RUN, tcp.read(&mut buf)).await {
            Ok(Ok(0)) | Ok(Err(_)) => {
                return format!("closed by the relay after {:.1} s (answered: {answered})", start.elapsed().as_secs_f64());
            }
            Ok(Ok(_)) => answered = true,
            Err(_) => return format!("still open after {} s", RUN.as_secs()),
        }
    }
}

#[tokio::main]
async fn main() {
    let relay = Relay::start(&["--ws-listen", "127.0.0.1:0", "--trust-proxy", "loopback", "--no-wt"]);
    let base = relay.ws_url.clone().expect("WebSocket listener");
    let addr = base.trim_start_matches("http://").trim_end_matches('/').to_owned();
    settle(Duration::from_secs(1)).await;
    let auth = RequestAuth { credential: vec![0; 64], timestamp: 0, request_nonce: [0; 16], proof: vec![0; 64], admission: None };
    let auth = wspost::encode_auth(&auth);

    let idle = tokio::spawn(idle_keep_alive(addr.clone()));
    let tasks: Vec<_> = (0..CONNECTIONS).map(|_| tokio::spawn(slow_send(addr.clone(), auth.clone()))).collect();
    settle(Duration::from_secs(2)).await;
    println!("relay file descriptors with the slow Sends in place: {}", relay.open_fds());
    let mut at_once = std::collections::BTreeMap::<String, usize>::new();
    let mut ended = Vec::new();
    let mut held = 0;
    for t in tasks {
        match t.await.expect("task") {
            Fate::AtOnce(what) => *at_once.entry(what).or_default() += 1,
            Fate::Ended(after, what) => ended.push((after, what)),
            Fate::Held => held += 1,
        }
    }
    println!("{CONNECTIONS} slow Sends from one source, one body byte every {} s, for {} s:", BYTE_EVERY.as_secs(), RUN.as_secs());
    for (what, n) in &at_once {
        println!("  answered at once: {n} with {what:?}");
    }
    let longest = ended.iter().map(|(d, _)| *d).max().unwrap_or_default();
    let mut how = std::collections::BTreeMap::<&str, usize>::new();
    for (_, what) in &ended {
        *how.entry(what.as_str()).or_default() += 1;
    }
    println!("  taken, then ended: {} (the last after {:.1} s): {how:?}", ended.len(), longest.as_secs_f64());
    println!("  still held at the end: {held}");
    println!("the idle keep-alive connection: {}", idle.await.expect("task"));
}

//! B.1, the WebTransport stream flood (TM-F-01): one source opens a Connect
//! session, opens the auth stream and writes nothing, then opens 95 more
//! bidirectional streams and writes up to 1 200 000 bytes to each without
//! finishing them. Prints the credit the relay granted per session and the
//! relay's memory, for 1, 3 and 16 sessions, and whether a 17th session from
//! the same source is refused.
//!
//! ```sh
//! cargo build --release -p siggy-host-standalone -p siggy-experiments
//! target/release/wt-flood
//! ```

use std::time::{Duration, Instant};

use siggy_experiments::{Relay, settle};
use wtransport::endpoint::endpoint_side::Client;
use wtransport::tls::Sha256Digest;
use wtransport::{ClientConfig, Connection, Endpoint, SendStream};

const STREAMS: usize = 95;
const PER_STREAM: usize = 1_200_000;
const CHUNK: usize = 16 * 1024;
/// How long one write or one stream opening may block before the flood
/// gives up on it: the relay grants no more credit.
const STALL: Duration = Duration::from_millis(500);
/// How long the flood runs; the relay closes a session that has not
/// authenticated after 10 s (binding-webtransport.md §2).
const WINDOW: Duration = Duration::from_secs(8);

fn endpoint(hash: [u8; 32]) -> Endpoint<Client> {
    let config = ClientConfig::builder().with_bind_default().with_server_certificate_hashes([Sha256Digest::new(hash)]).build();
    Endpoint::client(config).expect("endpoint")
}

/// What one flooding session achieved, and what it holds open until dropped.
struct Flood {
    streams: usize,
    bytes: usize,
    _held: (Connection, Vec<SendStream>),
}

async fn flood(url: String, hash: [u8; 32]) -> Result<Flood, String> {
    let conn = endpoint(hash).connect(&url).await.map_err(|e| e.to_string())?;
    let mut held = Vec::new();
    // The auth stream, with nothing written on it.
    let (auth, _) = conn.open_bi().await.map_err(|e| e.to_string())?.await.map_err(|e| e.to_string())?;
    held.push(auth);
    let (mut streams, mut bytes) = (0, 0);
    let chunk = vec![0x5au8; CHUNK];
    let deadline = Instant::now() + WINDOW;
    'streams: for _ in 0..STREAMS {
        let opening = async { conn.open_bi().await.map_err(|e| e.to_string())?.await.map_err(|e| e.to_string()) };
        let Ok(Ok((mut send, _))) = tokio::time::timeout(STALL, opening).await else {
            break;
        };
        streams += 1;
        let mut written = 0;
        while written < PER_STREAM && Instant::now() < deadline {
            match tokio::time::timeout(STALL, send.write_all(&chunk)).await {
                Ok(Ok(())) => written += CHUNK,
                _ => {
                    bytes += written;
                    held.push(send);
                    break 'streams;
                }
            }
        }
        bytes += written;
        held.push(send);
    }
    Ok(Flood { streams, bytes, _held: (conn, held) })
}

async fn round(relay: &Relay, url: &str, hash: [u8; 32], sessions: usize) -> Vec<Flood> {
    let before = relay.rss_kb();
    let tasks: Vec<_> = (0..sessions).map(|_| tokio::spawn(flood(url.to_owned(), hash))).collect();
    let mut peak = before;
    let end = Instant::now() + WINDOW;
    while Instant::now() < end {
        peak = peak.max(relay.rss_kb());
        settle(Duration::from_millis(100)).await;
    }
    let mut floods = Vec::new();
    let mut failed = 0;
    for t in tasks {
        match t.await.expect("task") {
            Ok(f) => floods.push(f),
            Err(_) => failed += 1,
        }
    }
    peak = peak.max(relay.rss_kb());
    let per: Vec<String> = floods.iter().map(|f| format!("{} B in {} streams", f.bytes, f.streams)).collect();
    println!(
        "{sessions} session(s): credit accepted {}; {failed} refused; relay RSS {before} kB -> peak {peak} kB (+{} kB)",
        per.join(", "),
        peak.saturating_sub(before)
    );
    floods
}

#[tokio::main]
async fn main() {
    let relay = Relay::start(&["--no-ws", "--wt-listen", "127.0.0.1:0", "--dev-cert"]);
    let base = relay.wt_url.clone().expect("WebTransport listener");
    let hash = relay.cert_hash.expect("development certificate");
    let url = format!("{base}/v1/r/pk/connect");
    settle(Duration::from_secs(1)).await;
    println!("relay RSS at rest: {} kB", relay.rss_kb());
    for sessions in [1, 3] {
        drop(round(&relay, &url, hash, sessions).await);
        // The unauthenticated sessions close at their 10 s deadline.
        settle(Duration::from_secs(4)).await;
        println!("  after the auth deadline: relay RSS {} kB", relay.rss_kb());
    }
    let held = round(&relay, &url, hash, 16).await;
    let extra = tokio::time::timeout(Duration::from_secs(5), endpoint(hash).connect(&url)).await;
    let verdict = match extra {
        Ok(Ok(_)) => "accepted".to_owned(),
        Ok(Err(e)) => format!("refused ({e})"),
        Err(_) => "refused (no answer in 5 s)".to_owned(),
    };
    println!("a 17th session from the same source, while 16 are open: {verdict}");
    drop(held);
}

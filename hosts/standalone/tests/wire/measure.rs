//! Measures against another host at `SIGGY_WIRE_RELAY` (`remote.rs`), not
//! checks: how long a Listen takes to open, and whether one held with no
//! client frame at all, for `SIGGY_WIRE_QUIET_SECS` (default 600), still hears
//! a ring. Six requests: the offers, three Listens and one Ring.
//!
//! ```sh
//! SIGGY_WIRE_RELAY=https://… cargo test -p siggy-host-standalone --test wire measure:: -- --ignored --nocapture
//! ```

use std::time::{Duration, Instant};

use futures::{SinkExt, StreamExt};
use siggy_proto::Op;
use tokio_tungstenite::tungstenite::Message;

use crate::common::*;
use crate::doorbell::{listen, post_ring, ring_at};
use crate::remote::VAR;

#[tokio::test]
#[ignore = "a measure against the host at SIGGY_WIRE_RELAY, not a check"]
async fn a_listen_opens_and_a_quiet_one_still_hears_a_ring() {
    let base = std::env::var(VAR).unwrap_or_else(|_| panic!("set {VAR} to the relay's base URL"));
    let quiet = std::env::var("SIGGY_WIRE_QUIET_SECS").ok().and_then(|s| s.parse().ok()).unwrap_or(600);
    let server = Remote::discover(&base).await;
    let (i, r) = room_until(now() + 86_400);

    let solve = Instant::now();
    let _ = r.auth_for(&server, Op::Listen, b"");
    let solved = solve.elapsed();
    let mut opened = Vec::new();
    let mut held = None;
    for k in 0..3 {
        let start = Instant::now();
        let (mut ws, _) = listen(&server, &r, Carrier::Header).await;
        opened.push(start.elapsed());
        if k < 2 {
            ws.close(None).await.ok();
        } else {
            held = Some(ws);
        }
    }
    eprintln!("Listen: pow at {} bits solved in {solved:?}; open to subscribed, pow included: {opened:?}", server.pow_bits(Op::Listen));

    let mut ws = held.expect("a Listen held");
    let start = Instant::now();
    let deadline = tokio::time::Instant::now() + Duration::from_secs(quiet);
    loop {
        match tokio::time::timeout_at(deadline, ws.next()).await {
            Err(_) => break,
            Ok(Some(Ok(Message::Ping(_) | Message::Pong(_)))) => {
                eprintln!("a protocol ping or pong from the relay at {:?}", start.elapsed())
            }
            Ok(other) => panic!("the quiet Listen ended or got a frame after {:?}: {other:?}", start.elapsed()),
        }
    }
    let t = now();
    let ring = ring_at(&i, t);
    let rang = Instant::now();
    assert_eq!(post_ring(&server, &i, &ring, t).await.status(), 202);
    let accepted = rang.elapsed();
    let heard = ws_next_binary(&mut ws, T).await;
    let delivered = rang.elapsed();
    eprintln!(
        "a Listen held {quiet} s with no client frame: the ring {}; accepted in {accepted:?}, heard {delivered:?} after it was sent",
        if heard.as_deref() == Some(ring.as_slice()) { "arrived" } else { "did not arrive" }
    );
    assert_eq!(heard, Some(ring), "the ring reaches the quiet Listen");
    ws.close(None).await.ok();
    let _ = ws.flush().await;
}

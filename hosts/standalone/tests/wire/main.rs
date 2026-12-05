//! Wire tests: real clients against an in-process standalone relay, over
//! HTTPS + WebSocket and WebTransport; and, in `remote`, the cases that
//! hold for any host of the HTTPS + WebSocket binding, against another host.
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic, clippy::result_large_err, missing_debug_implementations)]

mod admission;
mod availability;
mod browser;
mod common;
mod cross;
mod doorbell;
mod limits;
mod measure;
mod remote;
mod replay;
mod ws;
mod wt;

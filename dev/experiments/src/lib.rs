//! The security reviews' experiments (docs/security/threat-model-standalone.md,
//! Appendix B), as programs a stranger can run again: a release `siggy-relay`
//! started as a child process on loopback, a client that does what the
//! reviewer's throwaway driver did, and the relay's resident memory read from
//! `/proc` (Linux only).
//!
//! They measure; they do not judge. The numbers they print are compared by
//! hand with docs/security/README.md §4.3.

use std::io::{BufRead, BufReader};
use std::process::{Child, Command, Stdio};
use std::time::Duration;

/// A `siggy-relay` started for an experiment, killed when dropped.
#[derive(Debug)]
pub struct Relay {
    child: Child,
    /// `http://127.0.0.1:port` or `https://127.0.0.1:port`, when the
    /// WebSocket listener is on.
    pub ws_url: Option<String>,
    /// `https://127.0.0.1:port`, when the WebTransport listener is on.
    pub wt_url: Option<String>,
    /// The development certificate's SHA-256, for `serverCertificateHashes`.
    pub cert_hash: Option<[u8; 32]>,
}

impl Relay {
    /// Starts the relay binary at `$SIGGY_RELAY_BIN` (default
    /// `target/release/siggy-relay`) with `args`, and reads its listeners from
    /// what it prints.
    pub fn start(args: &[&str]) -> Relay {
        let bin = std::env::var("SIGGY_RELAY_BIN").unwrap_or_else(|_| "target/release/siggy-relay".into());
        let mut child = Command::new(&bin)
            .args(args)
            .env("RUST_LOG", "warn")
            .stdout(Stdio::piped())
            .stderr(Stdio::inherit())
            .spawn()
            .unwrap_or_else(|e| panic!("{bin}: {e} (build it with `cargo build --release -p siggy-host-standalone`)"));
        let out = child.stdout.take().expect("stdout");
        let mut relay = Relay { child, ws_url: None, wt_url: None, cert_hash: None };
        let wants_wt = args.contains(&"--wt-listen");
        let wants_ws = args.contains(&"--ws-listen");
        for line in BufReader::new(out).lines() {
            let line = line.expect("relay output");
            if line.starts_with("WebTransport:") {
                relay.wt_url = line.split_whitespace().find(|w| w.starts_with("https")).map(str::to_owned);
            } else if line.starts_with("HTTPS + WebSocket:") || line.starts_with("HTTP + WebSocket:") {
                relay.ws_url = line.split_whitespace().find(|w| w.starts_with("http")).map(str::to_owned);
            } else if let Some(h) = line.strip_prefix("Certificate SHA-256: ") {
                let mut hash = [0u8; 32];
                hex::decode_to_slice(h.trim(), &mut hash).expect("certificate hash");
                relay.cert_hash = Some(hash);
            }
            if (!wants_wt || (relay.wt_url.is_some() && relay.cert_hash.is_some())) && (!wants_ws || relay.ws_url.is_some()) {
                break;
            }
        }
        relay
    }

    /// The relay's resident memory in kilobytes (`VmRSS` of `/proc/<pid>/status`).
    pub fn rss_kb(&self) -> u64 {
        let status = std::fs::read_to_string(format!("/proc/{}/status", self.child.id())).expect("/proc (Linux only)");
        status
            .lines()
            .find_map(|l| l.strip_prefix("VmRSS:"))
            .and_then(|v| v.split_whitespace().next())
            .and_then(|v| v.parse().ok())
            .expect("VmRSS")
    }

    /// The number of file descriptors the relay holds open.
    pub fn open_fds(&self) -> usize {
        std::fs::read_dir(format!("/proc/{}/fd", self.child.id())).map(|d| d.count()).unwrap_or(0)
    }
}

impl Drop for Relay {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

/// Waits `d`, for settling between phases.
pub async fn settle(d: Duration) {
    tokio::time::sleep(d).await;
}

//! `siggy-relay`: the standalone siggy relay binary (host-standalone.md).
#![forbid(unsafe_code)]

use std::process::ExitCode;

use clap::Parser;
use siggy_host_standalone::{Cli, DEFAULT_LOG_FILTER, RunningServer, Server};
use tracing_subscriber::EnvFilter;

#[tokio::main]
async fn main() -> ExitCode {
    // Logs carry addresses, operations and error codes only: never
    // RequestAuth, ciphertext or channel names. Dependencies that could trace
    // headers or stream data stay at `warn` unless RUST_LOG says otherwise
    // (never trace them in production).
    tracing_subscriber::fmt()
        .with_env_filter(EnvFilter::try_from_default_env().unwrap_or_else(|_| EnvFilter::new(DEFAULT_LOG_FILTER)))
        .init();

    let config = match Cli::parse().into_config() {
        Ok(c) => c,
        Err(e) => {
            eprintln!("siggy-relay: {e}");
            return ExitCode::from(2);
        }
    };
    let server = match Server::start(config).await {
        Ok(s) => s,
        Err(e) => {
            eprintln!("siggy-relay: {e}");
            return ExitCode::FAILURE;
        }
    };

    if let Some(url) = server.ws_url() {
        if server.ws_tls {
            println!("HTTPS + WebSocket: {url}   (bundle hint [0, \"{url}\", null])");
        } else {
            println!("HTTP + WebSocket:  {url}   (plain, for the TLS proxy; bundles carry the proxy's public https URL)");
        }
    }
    if let Some(url) = server.wt_url() {
        println!("WebTransport:      {url}   (bundle hint [1, \"{url}\", null])");
    }
    if let (Some(hash), true) = (server.cert_hash, server.wt_addr.is_some()) {
        let bytes: Vec<String> = hash.iter().map(|b| b.to_string()).collect();
        println!("Certificate SHA-256: {}", hex::encode(hash));
        println!("  serverCertificateHashes: [{{ algorithm: \"sha-256\", value: new Uint8Array([{}]) }}]", bytes.join(", "));
    }

    run_until_shutdown(&server).await;
    tracing::info!("shutting down");
    server.shutdown().await;
    ExitCode::SUCCESS
}

/// Serves until Ctrl-C or SIGTERM; reloads the blocklist on SIGHUP (Unix).
async fn run_until_shutdown(server: &RunningServer) {
    #[cfg(unix)]
    {
        use tokio::signal::unix::{SignalKind, signal};
        let (Ok(mut term), Ok(mut hup)) = (signal(SignalKind::terminate()), signal(SignalKind::hangup())) else {
            let _ = tokio::signal::ctrl_c().await;
            return;
        };
        loop {
            tokio::select! {
                _ = tokio::signal::ctrl_c() => return,
                _ = term.recv() => return,
                _ = hup.recv() => match server.reload_blocklist() {
                    Ok(entries) => tracing::info!(entries, "blocklist reloaded"),
                    Err(e) => tracing::error!(error = %e, "blocklist not reloaded; the previous list stays in force"),
                },
            }
        }
    }
    #[cfg(not(unix))]
    {
        let _ = server;
        let _ = tokio::signal::ctrl_c().await;
    }
}

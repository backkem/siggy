//! The host-independent cases of this suite against another host of the
//! HTTPS + WebSocket binding, at the URL in `SIGGY_WIRE_RELAY`: the Workers
//! host under its local runtime (`hosts/cloudflare/test-local.sh`), or a
//! deployment of it at its `https://` address. Ignored unless asked for:
//!
//! ```sh
//! SIGGY_WIRE_RELAY=http://127.0.0.1:8787 cargo test -p siggy-host-standalone --test wire remote:: -- --ignored
//! ```
//!
//! The other host runs with the doorbell's default options and either no
//! admission or `pow`: each case first reads the relay's offers, as a client
//! does, and solves what they ask ([`Remote::discover`]). What only the
//! standalone relay has (its counters, its options, WebTransport, shutdown)
//! is not run here.
//!
//! A deployment is someone's service: run the cases once, one at a time
//! (`--test-threads 1`), and the limit cases (the two ping floods and
//! `listener_and_ring_limits_hold`) no more than once. All of them together
//! make about 120 requests (counted under the local runtime).

use crate::common::Remote;
use crate::{doorbell, ws};

/// The relay's base URL, `http://host:port` or `https://host`.
pub const VAR: &str = "SIGGY_WIRE_RELAY";

async fn remote() -> Remote {
    let base = std::env::var(VAR).unwrap_or_else(|_| panic!("set {VAR} to the relay's base URL"));
    Remote::discover(&base).await
}

macro_rules! cases {
    ($($name:ident => $case:path;)*) => {
        $(
            #[tokio::test]
            #[ignore = "needs another host at SIGGY_WIRE_RELAY"]
            async fn $name() {
                let _ = $case(&remote().await).await;
            }
        )*
    };
}

cases! {
    info => ws::case_info;
    round_trip_header_and_subprotocol => ws::case_round_trip_header_and_subprotocol;
    subprotocol_answer_never_echoes_auth => ws::case_subprotocol_answer_never_echoes_auth;
    missing_and_duplicate_auth => ws::case_missing_and_duplicate_auth;
    auth_in_query_string_rejected => ws::case_auth_in_query_string_rejected;
    unknown_paths_schemes_and_admit => ws::case_unknown_paths_schemes_and_admit;
    cors_preflight => ws::case_cors_preflight;
    plaintext_rejected_and_not_delivered => ws::case_plaintext_rejected_and_not_delivered;
    request_errors => ws::case_request_errors;
    duplicate_envelope_delivered_once => ws::case_duplicate_envelope_delivered_once;
    client_frames => ws::case_client_frames;
    lifetime_expiry_closes_with_session_expired => ws::case_lifetime_expiry_closes_with_session_expired;
    a_listener_hears_a_ring_byte_for_byte => doorbell::case_a_listener_hears_a_ring_byte_for_byte;
    the_browser_keepalive_is_answered_on_listen_only => doorbell::case_the_browser_keepalive_is_answered_on_listen_only;
    bad_rings_are_refused_with_their_codes => doorbell::case_bad_rings_are_refused_with_their_codes;
    doorbell_info => doorbell::case_doorbell_info;
    a_repeated_connect_or_listen_is_refused => doorbell::case_a_repeated_connect_or_listen_is_refused;
    a_ping_flood_on_connect_is_closed => ws::case_a_ping_flood_on_connect_is_closed;
    a_ping_flood_on_listen_is_closed => doorbell::case_a_ping_flood_on_listen_is_closed;
}

/// The doorbell's default limits (specs/doorbell-relay.md §9): 4 Listens
/// per channel, 6 rings a minute.
#[tokio::test]
#[ignore = "needs another host at SIGGY_WIRE_RELAY"]
async fn listener_and_ring_limits_hold() {
    let _open = doorbell::case_listener_and_ring_limits_hold(&remote().await, 4, 6).await;
}

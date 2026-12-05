//! The siggy relay on Cloudflare Workers (specs/host-cloudflare.md), in
//! Rust: the front Worker runs relay-core, and one Durable Object per
//! channel holds that channel's WebSockets through the hibernation
//! interface.
//!
//! - [`config`]: Workers variables and the `K_CHANNEL` secret;
//! - [`relay`]: relay-core with this host's schemes, policy and publisher;
//! - [`channel`]: what the channel objects keep in memory, and the internal
//!   requests between the Worker and them;
//! - `front` and `objects` (wasm32-unknown-unknown only): the Worker's fetch handler and the
//!   two Durable Object classes, on the `worker` crate.
//!
//! Natively the crate builds everything but the Workers glue, so the
//! workspace's tests cover its logic; `worker-build` builds the Worker
//! (`hosts/cloudflare/README.md`).
//!
//! No storage is written; no room appears in any URL; `RequestAuth`,
//! envelopes and channel names are never logged.
#![forbid(unsafe_code)]
#![warn(missing_docs)]

pub mod channel;
pub mod config;
pub mod relay;

#[cfg(all(target_arch = "wasm32", target_os = "unknown"))]
mod front;
#[cfg(all(target_arch = "wasm32", target_os = "unknown"))]
// `#[durable_object]` generates public, undocumented JavaScript glue.
#[allow(missing_docs)]
mod objects;

#[cfg(all(target_arch = "wasm32", target_os = "unknown"))]
pub use objects::{DoorbellChannel, SignalChannel};

/// The Worker's entry point.
#[cfg(all(target_arch = "wasm32", target_os = "unknown"))]
#[worker::event(fetch)]
async fn fetch(req: worker::Request, env: worker::Env, _ctx: worker::Context) -> worker::Result<worker::Response> {
    front::handle(req, env).await
}

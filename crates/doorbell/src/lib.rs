//! The doorbell (specs/doorbell.md) as a sans-IO machine: a waiting peer
//! hears a ring and comes to the signaller at once.
//!
//! - [`keys`]: ring keys from the room's E2E master key, the tag, and the
//!   receiver's checks in the specified order (specs/doorbell.md §4, §5.3).
//! - [`replay`]: the replay memory, written only after a tag verified (§5.4).
//! - [`machine`]: [`Doorbell`], which takes time, transport events and the
//!   application's wishes, and returns commands: subscribe, keepalive,
//!   close, publish a ring, "attempt on the signaller now", and the presence
//!   schedule's maximum level (§6 to §9).
//! - [`rotation`]: the epoch, ranking and seed derivations pinned for the
//!   Nostr mapping (specs/doorbell-nostr.md).
//!
//! No clock, no randomness of its own, no I/O: the caller passes the time in
//! milliseconds and a seed for the backoff jitter. `no_std` with `alloc`.
//! The ring keys come from `signaling_secret`, so this crate is client-only:
//! the relay never depends on it (the ring's wire codec is in `siggy-proto`).
#![warn(missing_docs)]
#![no_std]
#![forbid(unsafe_code)]

extern crate alloc;

pub mod keys;
pub mod machine;
pub mod replay;
pub mod rotation;

pub use keys::{Reject, RingKeys, tag_input, validate};
pub use machine::{
    AttemptReason, Command, Config, ConfigError, Doorbell, Health, Input, Millis, SubId, TransportConfig, TransportEvent, TransportId,
    check_ring,
};
pub use replay::ReplayMemory;
pub use siggy_proto::{Ring, RingError};

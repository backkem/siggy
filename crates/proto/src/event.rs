//! Relay-to-client events (spec §12.1).

use alloc::vec::Vec;

use crate::error::ErrorCode;
use crate::types::UnixTime;

/// An event on a Connect stream (spec §12.1).
#[derive(Clone, PartialEq, Eq, Debug)]
pub enum RelayEvent {
    /// The subscription is active; the connection closes at `expires_at`.
    Subscribed {
        /// When the relay closes the connection (spec §15).
        expires_at: UnixTime,
    },
    /// An envelope published to the connection's channel, byte for byte.
    Deliver(Vec<u8>),
    /// The connection ended with this code.
    Closing(ErrorCode),
}

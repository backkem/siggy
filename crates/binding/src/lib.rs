//! Pure wire codecs for the two siggy bindings (spec §12.4).
//!
//! - [`wspost`]: the HTTPS + WebSocket binding (`specs/binding-https-ws.md`,
//!   binding id 0): paths, the `Siggy-Auth` header and subprotocol carriers,
//!   WebSocket control frames, HTTP status mapping, error bodies and CORS.
//! - [`wt`]: the WebTransport binding (`specs/binding-webtransport.md`,
//!   binding id 1): QUIC varints, unidirectional-stream framing and the
//!   canonical CBOR messages of bidirectional streams.
//!
//! Everything here is a pure function over bytes and strings: no I/O, no
//! async, no clocks. Hosts and clients do the transport work and call in.
//! The codecs never inspect envelope ciphertext; envelopes pass through as
//! opaque bytes (AGENTS.md invariants).
#![forbid(unsafe_code)]
#![warn(missing_docs)]

pub mod error;
pub mod wspost;
pub mod wt;

pub use error::BindingError;

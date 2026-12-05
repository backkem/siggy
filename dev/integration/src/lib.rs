//! Client-server integration tests for siggy (docs/implementation.md,
//! `dev/integration`): the Rust SDK (`siggy-client`) against the in-process
//! standalone relay (`siggy-host-standalone`), over HTTPS + WebSocket,
//! WebTransport and across the two.
//!
//! The tests live in `tests/suite/`, one binary with a module per area:
//!
//! - `rendezvous`: full rendezvous over every binding pair, `pk` rooms and
//!   rooms derived from a passkey, pow admission, the subprotocol auth form, rollover, capability
//!   expiry, the presence schedule, Info, bundle hints, shutdown.
//! - `envelope`: the relay's envelope checks (spec §11.6) over the wire.
//! - `auth`: request authentication (spec §6) and room security.
//! - `binding`: binding-level framing and carriers (auth in URLs, duplicate
//!   carriers, non-canonical CBOR, oversize, WebTransport timeouts).
//! - `admission`: `pow` admission (spec §7.3) and Admit not offered.
//! - `limits`: the counter-based limits (spec §16).
//! - `privacy`: channel names never reach clients (spec §8).
//! - `e2e`: tampered, replayed and foreign envelopes that the relay forwards
//!   and the receiving session discards (spec §9, §10, §11.6).
//!
//! This library is intentionally empty.
#![forbid(unsafe_code)]

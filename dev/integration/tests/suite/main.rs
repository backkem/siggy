//! Client-server integration suite: the Rust SDK against the in-process
//! standalone relay, over both bindings and across them. See
//! `src/lib.rs` for the map of modules.
#![allow(clippy::unwrap_used)]

mod common;

mod admission;
mod auth;
mod binding;
mod doorbell;
mod e2e;
mod envelope;
mod limits;
mod privacy;
mod rendezvous;

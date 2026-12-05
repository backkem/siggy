# Contributing to siggy

siggy is a stateless, end-to-end encrypted WebRTC signaling relay. This guide is for anyone changing it, people and coding agents alike.

- [spec.md](spec.md) is the core protocol, and [specs/](specs/) its extensions. The specification is the source of truth: flag a conflict, don't silently diverge.
- [docs/implementation.md](docs/implementation.md) is how the code is organized: the crates, their layers, the relay pipelines and the interface contracts.
- [README.md](README.md) says how to build, run and test everything.
- [SECURITY.md](SECURITY.md) says how to report a vulnerability.

## How to change things

- **Specification first.** A change to the protocol changes `spec.md` or a document under `specs/` first, then the code, in the same pull request.
- **Both SDKs.** The Rust and TypeScript clients implement the same rules from the same vectors. A client-side change lands in both, or says why not.
- **Vectors.** `vectors/v1/` is generated: change `dev/vectors`, run `cargo run -p siggy-vectors`, and commit the result. The `up_to_date` test fails when the files and the generator disagree. The TypeScript SDK reads every file.
- **Checks.** Before a pull request: `cargo fmt --all --check`, `cargo clippy --workspace --all-targets --all-features -- -D warnings`, `cargo test --workspace --all-features`, and in `ts/` `pnpm -r typecheck` and `pnpm -r test`. Continuous integration (`.github/workflows/`) runs these and more.
- **Small commits,** one subject each, whose message says what changed and why. A new dependency is named in the commit message with its reason.
- **pnpm, not npm,** in `ts/` and `hosts/cloudflare/`.

The package rules (crate attributes, no panics on outside input, documentation, tests, secrets, logging) are in docs/implementation.md §11.

## Architecture rule: core vs host vs extensions

The core specification is neutral to hosts, transports, room security schemes and admission schemes. The code must be too.

- **Core** (protocol, host-agnostic):
  - room security dispatch (claim, then verify) and request-proof construction;
  - canonical CBOR encoding;
  - the admission framework: policy, inline evaluation, Admit, tickets;
  - channel derivation, and routing (role to destination);
  - limits, envelope checks and the ciphertext conformance test.

  Pure Rust, no host SDK, no I/O. Builds and tests on native targets.
- **Room security schemes**: one crate each behind a trait, local and stateless. Relay core never depends on a concrete scheme. `pk` is the one built. Passkeys reach siggy only as `pk` rooms derived from a passkey's PRF output ([specs/passkey-keys.md](specs/passkey-keys.md)); the relay never sees a passkey.
- **Admission schemes** (`pow` built; `bearer`, `x402`, `mpp`, `cashu`, `upstream` specified): one crate each, behind a sans-IO trait. They return outbound requests; hosts execute them. Relay core never depends on a concrete scheme.
- **Host adapters**, thin; they call into core through traits for secrets, publish, clock and limits, and execute admission outbound requests:
  - Standalone (built): QUIC/WebTransport entry and optionally HTTP/WebSocket entry, sharing one in-memory broker; transient counters.
  - Cloudflare Workers (built): HTTP/WebSocket entry in a Rust Worker; one Durable Object per channel holding hibernated WebSockets; secrets; no storage writes.
  - Fastly Compute (specified): HTTP/WebSocket entry, Fanout/GRIP, Secret Store and Config Store; no counters.
- **Client** (separate): E2E encryption (ephemeral X25519 session keys, HKDF, AES-GCM, sequence and nonce handling, the short authentication string), envelope building, admission providers, rendezvous and handover, the doorbell, passkey-derived keys. Never in the relay.

Host-specific details live in `specs/host-*.md` and belong to the adapters. Wire details of a binding live in `specs/binding-*.md`.

## Invariants

- The relay never sees room or peer private keys (`room_sk`, `peer_sk`), `signaling_secret`, a passkey's output, or credential bundles.
- Relay URLs carry only the room security scheme (`/v1/r/pk/…`). Room identifiers, credentials, proofs and admission credentials never appear in URLs, and `RequestAuth` is never logged.
- The relay never decrypts, decodes or interprets ciphertext. It may compute byte statistics for the conformance test (spec §11.6, Appendix B). It forwards envelope bytes unchanged.
- Clients never learn or choose channel names.
- Sign deterministic CBOR only, never JSON. Upstream formats may be JSON inside byte strings (x402 and MPP payloads); siggy verifies them as received and never signs them.
- No persistent state: no database, no KV.
- Admission never replaces room security. Connect and Send never wait on third parties; only Admit may call them.
- Admission credentials (tokens, payment payloads, ecash) are never logged or stored.
- Crates used by the core, the room security or admission schemes, or the Fastly adapter build for `wasm32-wasip1`. Those used by the Cloudflare adapter also build for `wasm32-unknown-unknown`. The standalone host, and `siggy-client`'s transports (`ws`, `webtransport`), are native only.

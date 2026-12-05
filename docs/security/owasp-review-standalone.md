# siggy standalone relay: OWASP-style implementation security review

- **Extends:** siggy core protocol v1 ([spec.md](../../spec.md)); host profile [host-standalone.md](../../specs/host-standalone.md); bindings [binding-https-ws.md](../../specs/binding-https-ws.md), [binding-webtransport.md](../../specs/binding-webtransport.md); schemes [room-pk.md](../../specs/room-pk.md), room-webauthn.md (removed since), [admission-pow.md](../../specs/admission-pow.md).
- **Kind:** implementation security review (informative).
- **Since:** the doorbell and the Workers host came later and are not covered, and the `webauthn` scheme this report reads was removed on 2026-12-05; see [README.md §0](README.md#0-scope-and-what-changed-since-2026-12-05).
- **Scope:**
  - relay binary `siggy-relay` and its library: `hosts/standalone` (axum HTTPS/WebSocket, wtransport WebTransport, broker, limiter, TLS, config, source);
  - the host-agnostic request pipeline: `crates/relay-core`, `crates/proto` (canonical CBOR), `crates/room`, `crates/room-pk`, `crates/room-webauthn`, `crates/admission`, `crates/admission-pow`, `crates/guard`, `crates/binding`;
  - the E2E and client crates as they bear on relay-facing behavior: `crates/e2e`, `crates/room-client`, `crates/client`;
  - the browser side: `ts/packages/client` (SDK) and `ts/apps/example`.
  - **Out of scope:** Admit / ticket / grant / payment schemes (not built in this revision), and the Fastly and Cloudflare hosts.
- **Reviewed revision:** commit `2396546` on `main` (working tree clean at review start).
- **Standards used:** OWASP Top 10 (2021, with 2025-draft framing where relevant), OWASP API Security Top 10 (2023), OWASP ASVS 4.0/5.0 (chapters V1–V14), and the OWASP WebSocket Security cheat sheet, extended to WebTransport.

Findings are marked **Verified** (reproduced against a running relay, or by test/experiment) or **Suspected** (argued from code reading only). Severities use CVSS-style reasoning; because this is a permissionless, stateless relay whose stated threat model already accepts anonymous abuse (spec §17), most impact is availability, not confidentiality or integrity.

> **Status after the fixes** is tracked in [README §4](README.md#4-status-after-the-fixes). This report is historical and left as written.

---

## 1. Scope, method and tools

### 1.1 Method

1. Read the spec and every in-scope sub-spec, then every non-test source file in the crates and the standalone host, plus the TypeScript SDK and example app. Cross-checked implementation against the spec's normative checks (canonical decoding, sender-role binding, ciphertext bounds, timestamp window, expiry edge, permission bits, PoW-before-signature order, Ed25519 strict rules).
2. Ran the existing suites and audited dependencies.
3. Wrote throwaway experiments outside the repo (in a scratch directory) driving the real `siggy-relay` binary over WebTransport (a custom QUIC transport config) and over TLS/HTTP sockets, to measure pre-authentication resource use.

### 1.2 Tools run and results

| Tool | Result |
|---|---|
| `cargo test -p siggy-host-standalone` | 41 passed, 0 failed (+1 doctest). |
| `cargo test -p siggy-integration-tests` (`dev/integration`) | 47 passed, 0 failed. |
| `cargo test --workspace` | 473 passed, 0 failed across 35 binaries. |
| `pnpm -r test` (TS) | 490 passed (11 files), 0 failed. |
| `pnpm audit` | No known vulnerabilities. |
| `cargo audit` (advisory-db 1267 advisories) | **1 vulnerability:** `time 0.3.45` RUSTSEC-2026-0009 (see F-09). |

The relay has no `unsafe` (workspace lint `unsafe_code = "forbid"`; `#![forbid(unsafe_code)]` in `main.rs:2`, `lib.rs:38`, and every core crate). `#![warn(missing_docs)]` and `clippy::unwrap_used = "warn"` are on workspace-wide.

### 1.3 Experiments (reproducible)

Built a small client, outside the repository, against a relay started with `siggy-relay --dev-cert --ws-listen 127.0.0.1:18443 --wt-listen 127.0.0.1:18433 --max-connection-age 30`:

- `wt-flood`: open unauthenticated Connect sessions, keep the auth stream un-finished, and open ~97 client-initiated bidi streams per session each carrying ~1.25 MB. Measured relay RSS growth of **~95–125 MB per unauthenticated session** (F-01).
- `wt-nouni`: authenticate a Connect but starve the relay of credit to open its unidirectional delivery stream (client sets `max_concurrent_uni_streams=1`); the session **stayed open with no `Subscribed` and no close for 75 s**, whereas a normal session closed at 30 s with `session_expired` (F-02).
- `ws_probe.py slowbody`: a `POST /v1/r/pk/send` with a large `Content-Length`, drip-fed 1 byte / 9 s, **stayed open past 81 s** (F-03).
- `ws_probe.py many`: **300 concurrent** slow `POST /send` connections from a single source were all accepted and held; the HTTP path enforces no per-source connection cap (F-03).
- Idle/keep-alive HTTP connections were closed by the relay at ~10 s (header read timeout) — good.

---

## 2. Architecture and attack surface

### 2.1 Listeners and endpoints

One process, one `Relay` (relay-core), one `Broker`, one `Limits`, one `K_channel`, shared by both bindings (`server.rs:105`–`123`).

- **WebTransport (UDP/QUIC/HTTP3)** — `wt.rs`. Sessions: `/v1/info`, `/v1/r/{scheme}/connect`, `/v1/r/{scheme}/admit` (returns `not_found`), `/v1/r/{scheme}/send` path is refused at session level. Connect and Info sessions are accepted **before authentication** (spec/binding requirement); auth arrives on the first bidi stream, with a 10 s timeout.
- **HTTPS + WebSocket (TCP)** — `ws.rs`. `GET /v1/info`, `GET /v1/r/{scheme}/connect` (WS upgrade), `POST /v1/r/{scheme}/send`, `OPTIONS` (CORS preflight). Admit is `not_found`. Optionally plain HTTP behind a trusted proxy on a loopback/private interface.

Room security schemes registered: `pk` and `webauthn` (`server.rs:107`). Admission: empty policy by default, or inline `pow` on Connect when `--pow-bits` is set (`config.rs:111`). No grants/tickets/Admit in this build.

### 2.2 Pre-auth vs post-auth work

| Stage | Work done before the request is authenticated |
|---|---|
| TCP/QUIC accept | Per-source session slot taken (`limits.session`) for **WS Connect** and **all WT sessions**; **not** for HTTP `POST /send` or `GET /info` (F-03). |
| TLS/QUIC handshake | rustls/quinn crypto; `header_read_timeout`/handshake timeout 10 s. |
| Framing | CBOR decode of `RequestAuth` (bounded 12 KiB WS / 9216 B WT); strict canonical decoder. |
| Cheap checks | scheme resolve, timestamp window, `scheme.claim` (no crypto), permission bit, expiry. |
| Inline admission | `pow` verify (one SHA-256) — runs **before** signature verification (correct, spec §6.3/§17.1). |
| Signature | Ed25519 (`pk`) or ECDSA-P256 + Ed25519 (`webauthn`) — the expensive step, last. |

The design deliberately front-loads cheap rejection (positive, §5). The residual pre-auth surface is transport-level buffering (F-01, F-03) and the WT delivery-stream lifetime gap (F-02).

---

## 3. Category-by-category review

### 3.1 OWASP A01:2021 Broken Access Control / API1 (BOLA), API5 (BFLA)

**How it applies.** The "object" is a room+role channel. Authorization must come only from the room's own credential, the destination role must be inferred (never client-chosen), and channel names must never leak.

**What the code does.** `authorize()` (`relay-core/src/authz.rs:157`) is the sole constructor of `Authorized<O>`, and `Authorized::channel` (`authz.rs:133`) the sole constructor of `ChannelId`; both keep fields private, so no channel is derivable without passing §6.3. Destination is `O::receiver(role)` — Connect subscribes to its own role, Send publishes to `role.peer()` (`authz.rs:76`,`87`), client cannot select a channel. Permission bits are enforced (`authz.rs:188`: Connect needs `CONNECT`, Send needs `SEND`; `Permissions::from_bits` rejects bits >3, `types.rs:56`). `pk`/`webauthn` bind the claim to the credential (`room-pk/src/lib.rs:113`, `room-webauthn/src/lib.rs:215`) and self-certify with the room key. Send re-checks the envelope's `sender_role == authorized role` (`relay.go` → `relay.rs:243`). `ChannelId`'s `Debug` is redacted (`authz.rs:41`) and the integration test `channel_names_never_appear` passes.

**Verdict: OK.** No BOLA/BFLA found. Access is cryptographically gated and role-bound; channel identifiers are unforgeable HMACs and never exposed.

### 3.2 A02:2021 Cryptographic Failures / ASVS V6

**How it applies.** Relay must never see `signaling_secret`/`room_sk`/`peer_sk`; sign only canonical CBOR; use strong AEAD and strict signature rules; handle keys safely.

**What the code does.**
- The relay never decrypts and forwards envelope bytes unchanged (`relay.rs:249`–`251`, `EnvelopeView::raw`). E2E crypto (AES-256-GCM, HKDF-SHA256) lives only in `crates/e2e`/client, never in the relay's dependency graph. **Invariant upheld.**
- Ed25519 uses `verify_strict` with a re-encode canonicality check and small-order rejection (`room/src/ed25519.rs:9`–`22`), matching room-pk.md §8. WebAuthn parses P-256 points via SEC1, checks batch membership, UP flag, strict duplicate-key JSON, and challenge equality (`room-webauthn/src/lib.rs`, `json.rs`).
- Secrets are zeroized: `SignalingSecret`/`KeySchedule`/`DirectionKeys` derive `ZeroizeOnDrop` and redact `Debug` (`e2e/src/secret.rs`, `keys.rs`); secret equality is constant-time (`subtle::ct_eq`, `secret.rs:19`). `StaticChannelKey::prf` zeroizes its temporary HMAC block (`ports.rs:59`).
- Signatures are over canonical CBOR only; every signed struct starts with a distinct context string (`"siggy-cap"`, `"siggy-req"`, `"siggy-aad"`, …), so cross-type confusion is impossible.
- `K_channel` is 32 bytes from `getrandom` when no key file is given (`server.rs:99`).

**Verdict: OK**, with one low note (F-08): `StaticChannelKey([u8;32])` and the config's `channel_key: [u8;32]` are not zeroized on drop; `K_channel` therefore lingers in process memory for the process lifetime. Low impact (single long-lived value, no `Debug` leak).

### 3.3 A03:2021 Injection / ASVS V5 (validation, CBOR/JSON parsers)

**How it applies.** The parser is the primary pre-auth attack surface: canonical CBOR, WebAuthn JSON, base64url, varints.

**What the code does.**
- The CBOR decoder (`proto/src/cbor.rs`) is a strict subset: rejects non-shortest integers/lengths, indefinite lengths, non-null simple values and floats, invalid UTF-8, trailing bytes; caps array nesting at `MAX_DEPTH = 16` (`cbor.rs:196`); pre-checks array length against remaining bytes before allocating (`cbor.rs:215`) so a declared huge array cannot pre-allocate; `take()` uses `checked_add` (`cbor.rs:134`). Structure codecs enforce exact field counts and fixed byte-string sizes. Duplicate-key rejection and no re-serialization for `clientDataJSON` (`json.rs`). base64url is strict, no padding (`b64.rs`). Varint reader bounds length and uses `checked_add` (`binding/src/wt.rs:166`); `FrameReader` caps frame length at `max_frame` and drops the buffer on overflow.
- Every size is bounded before decode: `RequestAuth` 12 KiB (WS) / 9216 B (WT), admission ≤ 8192 B, envelope ≤ `max_ciphertext+32`, Send body via `Content-Length` pre-check and streaming cap.
- The TS SDK mirrors these limits (`proto/cbor.ts` `MAX_DEPTH=16`, safe-integer checks; strict JSON in `util/json.ts`).

No SQL/OS/command surface exists (no DB, no shell, no `eval`). **Verdict: OK.** The parser is careful and matches the spec's strict-decoding mandate.

### 3.4 A04:2021 Insecure Design / API4 (Unrestricted Resource Consumption) / ASVS V11–V12

This is the category with the real findings. The stated design (spec §16/§17) relies on transient counters to make abuse "degrade service instead of growing the bill." The **counters cover the logical operations but not the transport layer beneath them**, and one lifetime enforcement path can be stalled.

- **F-01 (High, Verified):** Pre-authentication QUIC stream buffering on WebTransport. `wt::bind` (`wt.rs:56`) builds the server with only `keep_alive_interval` and `max_idle_timeout`; it keeps quinn's default `TransportConfig` (`max_concurrent_uni_streams=100`, `max_concurrent_bidi_streams=100`, `stream_receive_window≈1.25 MB`, `receive_window=VarInt::MAX`). An unauthenticated peer that opens the auth bidi stream but never finishes it can, within the 10 s auth window, open ~97 further bidi streams the relay never accepts and fill each stream's receive window. Measured **~95–125 MB relay RSS per session**; with the default `connections_per_source=16` that is **~1.5–2 GB of kernel/quinn buffers per source IP/`/64`**, all before any signature check. See §3.4 detail and F-01.
- **F-02 (Medium, Verified):** Connection-lifetime enforcement depends on opening the delivery stream. After a successful auth, `connect_session` (`wt.rs:196`) does `conn.open_uni().await` and only then arms the `sleep_until(deadline)` timer (`wt.rs:208`,`217`). A client that refuses stream credit for the relay's uni stream leaves the session parked in `open_uni().await` with **no expiry timer and no `Subscribed`**; it survives well past `max_connection_age` (75 s observed vs 30 s configured), bounded only by QUIC idle timeout (30 s) — which the client defeats by keep-alive. This violates spec §15 "MUST close each connection at `expires_at` … independently of client behavior."
- **F-03 (Medium, Verified):** No per-source connection cap and no body timeout on the HTTP path. `POST /v1/r/{scheme}/send` and `GET /v1/info` never call `limits.session` (`ws.rs:143`,`156`); only the WS Connect upgrade does (`ws.rs:196`). Body bytes are buffered by `axum::body::to_bytes` up to `max_body` (~49 KB) with no read timeout (`ws.rs:170`; `header_read_timeout` covers headers only). 300 concurrent drip-fed `POST /send` connections from one source were accepted and held (slowloris-on-body); each buffers up to ~49 KB. Bounded overall by the process file-descriptor limit rather than by any siggy counter.
- **Broker growth (OK):** per-channel dedup ring is capped (`DEDUP_CAPACITY=64`, 30 s window, `broker.rs:159`); membership/channels are removed when empty (`broker.rs:165`,`213`); slow consumers are evicted with `slow_consumer` (`broker.rs:144`). Delivery never blocks the publisher (`try_send`). Good.
- **Limiter maps (OK):** `sessions`/`rooms` counts are removed at zero (RAII drops, `limiter.rs:285`,`315`); rate buckets are swept once drained above a floor of 256 keys (`limiter.rs:129`). Verified `idle_buckets_swept` test. No unbounded growth.
- **Fragment reassembly (OK, client-side):** `MAX_PENDING_SETS=8`, 30 s timeout, `count≤16`, `index<count` enforced (`e2e/src/open.rs`).

**Verdict: finding** (F-01 High, F-02 Medium, F-03 Medium). The logical-layer limits are sound; the transport layer under them is not fully bounded, which matters precisely for the "free public relay" deployment the profile recommends.

### 3.5 A05:2021 Security Misconfiguration / ASVS V14

**What the code does.** Secure-by-default posture is strong:
- `validate()` refuses plain HTTP on a non-private interface (`config.rs:128`), refuses WS/WT without TLS (`config.rs:131`,`135`), refuses PoW age <30 s / bits >32, refuses zero queue depth. The proxy header is trusted **only** from the configured proxy peer (see §3.11).
- Guard defaults to `Enforce` (`config.rs:256`), timestamp window default 30 s (≤300 cap enforced), `max_connection_age` default 60 s.
- No `Info` leakage of internals; `Cache-Control: no-store` on `Info`.

**Notes (Low/Info):**
- **F-07 (Low):** `--dev-cert` (self-signed ECDSA P-256, 14-day) is accepted on any interface, including a public one, with no "not for production" guard. Over the WS listener a browser rejects it; over WT it is only usable via pinned `serverCertificateHashes`. Operator-error risk, not a direct vuln. The CLI help does say "development".
- **Info:** default listen addresses are loopback (`127.0.0.1:4443/4433`), so a bare `siggy-relay` is not exposed by accident. Good.

**Verdict: OK** (config is secure by default; F-07 is an operator-guidance note).

### 3.6 A06:2021 Vulnerable and Outdated Components / API (supply chain)

**What the code does.** Cargo workspace pins exact minor versions; `Cargo.lock` committed. Key deps current: `rustls 0.23.45`, `ring 0.17.14`, `quinn 0.11.18`, `wtransport 0.7.0`, `ed25519-dalek 2.2`, `aes-gcm 0.10.3`, `axum 0.8.9`, `hyper 1.11`, `tokio 1.53`. TS uses `@noble/*` 2.4 audited-clean.

- **F-09 (Low, Verified):** `cargo audit` flags **RUSTSEC-2026-0009** — `time 0.3.45` stack exhaustion when parsing RFC 2822 with attacker input; fixed in ≥0.3.47. Dependency path: `time → asn1-rs/x509-parser/rcgen → wtransport`. The relay does not parse RFC-2822 dates from network input (it is pulled in transitively for certificate handling), so exploitability here is **low/none**, but the pin should be bumped (`cargo update -p time`). No advisory hit in the crates the relay actually drives at request time.

**Verdict: finding (Low).** Otherwise components are current and pinned.

### 3.7 A07:2021 Identification & Authentication / ASVS V2–V3

**How it applies.** "Authentication" is per-request cryptographic proof; there are no sessions/passwords/cookies. Replay resistance and the timestamp window matter.

**What the code does.** Verification order matches spec §6.3 exactly and cheapest-first (`authz.rs:157`–`204`): scheme → timestamp window (`abs_diff > W`) → claim → permission → expiry (`now >= expiry` rejects, correct `≤ now` edge) → inline admission → signature. Nonces are 16 bytes, per request. WS carries `RequestAuth` in header **or** subprotocol, never both (`connect_auth`, `wspost.rs:122`); duplicate auth is `bad_request`. The relay answers `Sec-WebSocket-Protocol: siggy.v1` and never echoes the `siggy.auth.` token (`ws.rs:217`).

**Replay:** the relay is deliberately stateless, so full server-side replay prevention is out of scope by design (spec §9); the ±W window plus message-id dedup ring is the intended mitigation, and both are implemented. Receiver-side sliding window (64) and retired-salt list (4) are implemented in `crates/e2e` per spec §9/§10.1. **This is a design property, not a defect.**

**Verdict: OK.** Authentication is correct and spec-conformant; replay behavior is by design.

### 3.8 A08:2021 Software & Data Integrity / API8

Envelope integrity is AES-GCM (E2E); the relay adds structural integrity checks (§11.6): strict canonical `Envelope`, exact `sender_role`, ciphertext length 144…`max_ciphertext`, and the conformance guard rejecting non-random ciphertext (default `Enforce`). `run_guard` never logs/forwards rejected ciphertext (`relay.rs:256`). Message-id is a deterministic hash over room+envelope (`hash.rs:17`). The guard's false-positive bound (2⁻¹²⁸, τ=132, floor-rounded) is implemented as specified (`guard/src/lib.rs`). **Verdict: OK.**

### 3.9 A09:2021 Logging & Monitoring / ASVS V7

**How it applies.** Logs must never carry `RequestAuth`, ciphertext, channel names, or admission credentials (spec §19, binding §2).

**What the code does.** Grepped every `tracing::` call. Logs carry addresses, operation segments, error-code names, and guard statistics (`model/score/len`) only. `ChannelId` `Debug` is redacted; `StaticChannelKey`/`KeySchedule`/secrets redact `Debug`. `main.rs:12` documents the intent. `tracing::debug!(op, code, "request refused")` logs the code name, not credentials (`ws.rs:341`, `wt.rs:181`,`335`). No `Siggy-Auth`/subprotocol value is logged. The default `EnvFilter` is `info`.

**Verdict: OK.** No secret/PII leakage into logs found. (Monitoring/alerting is an operator concern; see the hardening checklist.)

### 3.10 A10:2021 SSRF

The relay makes no outbound requests (inline admission is local by construction — `AdmissionScheme::check_inline` has no I/O capability; grants/Admit are not built). **Verdict: OK / not applicable.**

### 3.11 Proxy trust / IP spoofing (ASVS V14, spec host-standalone §4)

**F-06 (Info/Low, Verified by reading + tests).** `ClientAddr::resolve` (`source.rs:89`) trusts the proxy header **only** when the TCP peer is the configured proxy (`TrustProxy::Loopback` or exact `Addr`), the header appears exactly once, and holds one valid IP; otherwise it falls back to the real peer. A direct attacker cannot spoof `CF-Connecting-IP` to escape per-source limits. Correct. Two minor notes: (a) the header is not comma-split, so an operator who points `--proxy-header` at an `X-Forwarded-For`-style multi-hop header will get a parse-failure fallback to the proxy IP, collapsing all clients to one bucket — a mis-tuning footgun, fail-safe but service-degrading; (b) trust is peer-IP based, so any process sharing the trusted host/IP is trusted. **Verdict: OK by design**, documented as an operator note.

### 3.12 CORS (binding-https-ws §8, ASVS V13)

`Access-Control-Allow-Origin: *`, `Allow-Methods: GET, POST`, `Allow-Headers: content-type, siggy-auth`, `Max-Age: 3600`, `Expose-Headers: siggy-message-id`; no credentials (`wspost.rs:193`, `ws.rs:361`,`374`). This is correct and safe: the relay uses no cookies/ambient authority, and `RequestAuth` is a bearer proof in a custom header, so `*` grants nothing an attacker page couldn't already send. **Verdict: OK.** Preflight is answered for any `/v1/` path; unknown non-`/v1/` OPTIONS get `not_found`.

### 3.13 WebSocket / WebTransport specifics (OWASP WS cheat sheet)

- **Origin checking:** intentionally none — the relay is an open, permissionless service authenticated by capability, not by origin. Consistent with the design; not a defect.
- **TLS (wss/https):** enforced unless plain-behind-proxy on a private interface. Good.
- **Message caps:** WS client frames capped at 4096 B (`ws.rs:49`,`222`); clients may only send `{"type":"ping"}` or close; binary/other → `bad_request` (`ws.rs:298`). WT send stream bounded, ≤16 concurrent send handlers per session (`wt.rs:53`,`297`).
- **Handshake/timeouts:** WS TLS + header read 10 s; WT auth 10 s; close/linger bounded. Good — except F-02 (uni-stream stall) and F-03 (HTTP body slowloris).
- **Subprotocol handling:** correct, never echoes the auth token.

**Verdict:** OK except the two DoS findings already recorded (F-01/F-02 on WT, F-03 on WS/HTTP).

### 3.14 Panics / memory safety / integer overflow (ASVS V5/V12)

- No `unsafe`. Grep of non-test source found **no** `unwrap`/`expect`/`panic!`/`unreachable!` on network-reachable paths; the crypto-length "cannot fail" spots are handled with `is_err()`→zeroize, not unwrap (`e2e/keys.rs:55`,`74`). Envelope/CBOR indexing is bounds-checked (`checked_add`, slice-guards). Timestamp/expiry use `saturating_add`; `unix_now` clamps pre-1970 to 0; `until()` uses `duration_since(...).unwrap_or(ZERO)`. Varint/length casts are guarded by `usize::try_from` and `max_frame`. Broker `next_id` uses `wrapping_add` (id reuse is harmless; collision only across 2⁶⁴ live members).
- One upstream `expect("time overflow")` exists inside `wtransport`'s cert verifier (client-side only, not the relay). Not reachable from the relay's request path.

**Verdict: OK.** No reachable panic or overflow found.

---

## 4. Findings table

| ID | Title | Severity | Location | Status |
|---|---|---|---|---|
| F-01 | Pre-auth QUIC stream buffering exhausts relay memory (WebTransport) | **High** | `hosts/standalone/src/wt.rs:56` (`bind`), `wt.rs:90` (`session`) | Verified |
| F-02 | Connection-lifetime timer not armed until the delivery uni-stream opens | **Medium** | `hosts/standalone/src/wt.rs:196`–`217` | Verified |
| F-03 | HTTP path: no per-source connection cap, no request-body timeout (slowloris) | **Medium** | `hosts/standalone/src/ws.rs:113`,`156`,`170` | Verified |
| F-04 | No global connection / concurrency ceiling; per-source limits multiply across sources | **Medium** | `hosts/standalone/src/limiter.rs`; `ws.rs`, `wt.rs` accept loops | Suspected |
| F-05 | Guard `Off`/`Observe` and `--pow-bits 0` are one flag away from an open, plaintext-forwarding relay | **Low** | `config.rs:256`,`111`; `relay.rs:257` | Verified (behavioral) |
| F-06 | Proxy-header trust is single-value only; misconfig collapses all clients to one bucket | **Low/Info** | `hosts/standalone/src/source.rs:89` | Verified |
| F-07 | `--dev-cert` usable on public interfaces with no production guard | **Low** | `config.rs:230`–`238`, `tls.rs:260` | Verified |
| F-08 | `K_channel` (`StaticChannelKey`, config `channel_key`) not zeroized on drop | **Low** | `relay-core/src/ports.rs:36`; `config.rs:47` | Verified (code) |
| F-09 | Transitive dependency `time 0.3.45` (RUSTSEC-2026-0009) | **Low** | `Cargo.lock` (via `wtransport`) | Verified |

### F-01 — Pre-auth QUIC stream buffering (High)

**CVSS-style reasoning:** AV:N/AC:L/PR:N/UI:N — network, no auth, trivial. Impact A:H, C:N/I:N → ~7.5. A single source can reach the per-source connection limit (16) with unauthenticated sessions and pin gigabytes of buffers, degrading or OOM-killing a small public node — the exact deployment the profile recommends for free relays.

**Description.** `wt::bind` does not constrain quinn's transport config, so each accepted WT session grants a remote peer up to 100 concurrent bidirectional and 100 unidirectional streams, each with a ~1.25 MB receive window and an effectively unbounded connection-level `receive_window` (`VarInt::MAX`). The relay only ever *accepts* the first bidi (auth) stream during the 10 s auth window; further streams the attacker opens are not accepted by application code but their bytes are still buffered by quinn. Memory is charged before any signature is verified and before the delivery stream exists.

**Reproduction.** Start `siggy-relay --dev-cert --wt-listen 127.0.0.1:18433`. Run the scratch client `owasp-exp wt-flood 18433 <certhash> <relay-pid> 4 97 1250000`. Observed relay RSS climbing ~95–125 MB per session (16 KB → ~350 MB across 4 sessions), retained through the 10 s auth window; releases only on session close. (97 rather than 100 avoids tripping quinn's own stream-limit close.)

**Recommended fix.** Build the WT endpoint with an explicit `QuicTransportConfig` (`with_custom_transport`): set `max_concurrent_bidi_streams` and `max_concurrent_uni_streams` to the small number the protocol actually needs (1 auth stream + a bounded send concurrency, e.g. ≤ ~20), lower `stream_receive_window` to the max send-request size (~57 KB), and set a finite connection `receive_window`. This alone caps pre-auth buffering to tens of KB per session.

### F-02 — Lifetime timer armed too late (Medium)

**CVSS-style reasoning:** AV:N/AC:L/PR:L/UI:N, A:H → ~6.5 (needs a valid capability, which anyone can self-issue with `pk`). Violates spec §15's "independently of client behavior."

**Description.** In `connect_session`, after `ConnectReply::ok` the relay awaits `conn.open_uni()` to create the delivery stream (`wt.rs:196`) and only then enters the `tokio::select!` that arms `sleep_until(deadline)` (`wt.rs:213`–`217`). A malicious client can accept the session, send valid auth, but never grant credit for the server-initiated uni stream, leaving the task blocked in `open_uni().await` with the expiry timer never created. Reproduced: session held 75 s with `max_connection_age=30`; a normal client closed at ~30 s (`wt-control`). QUIC idle-timeout (30 s) is the only backstop, and it is defeated by the attacker's keep-alive.

**Recommended fix.** Arm the `expires_at` deadline (and the shutdown branch) *before or concurrently with* `open_uni()`, e.g. wrap the uni-stream open in the same `select!` as the deadline, or `tokio::time::timeout(until(expires_at), open_uni())`. Combined with F-01's stream caps this closes the stall.

### F-03 — HTTP connection cap / body timeout (Medium)

**CVSS-style reasoning:** AV:N/AC:L/PR:N, A:L→M → ~5.3. Slowloris on the body plus no per-source connection cap lets one source occupy many file descriptors and buffers; bounded by the OS FD limit, so impact is service degradation, not full memory blowup.

**Description.** `handle`→`send`/`info` never take a `SessionPermit`; only the WS Connect upgrade does. `axum::body::to_bytes(body, max_body)` streams up to ~49 KB with no timeout, and hyper's `header_read_timeout` does not cover the body. A source can therefore open many simultaneous `POST /send` connections and feed the body one byte at a time. Reproduced: 300 concurrent slow POSTs from one source all accepted and held; a single slow body stayed open >81 s.

**Recommended fix.** (a) Take a per-source session permit for `POST /send` and `GET /info` too (or a dedicated lighter per-source in-flight-request counter), so `connections_per_source` actually bounds the HTTP listener. (b) Wrap body reading in a timeout (e.g. `tokio::time::timeout` around `to_bytes`), and/or set hyper request timeouts. (c) Consider a global accept-side concurrency limit (see F-04).

### F-04 — No global ceiling (Medium, Suspected)

**Description.** All limits are per-source or per-room; there is no absolute cap on total open connections, total sessions, or total memory. With `connections_per_source=16` and per-`/64` source keying, a botnet or an IPv6-rich attacker multiplies the ceiling arbitrarily. The accept loops spawn a task per connection with no semaphore. This is consistent with the spec's "abuse degrades service" stance, but a small node has no hard stop before OOM.

**Reproduction.** Not independently reproduced beyond F-01/F-03 (which exercise a single source); flagged from the accept-loop code (`ws.rs:56`, `wt.rs:68`) having no global gate.

**Recommended fix.** Add an optional global `max_connections` / `Semaphore` on accept, and document a per-node memory budget. Pair with F-01's transport caps to make the budget predictable.

### F-05 — Weakenable guard / open admission (Low)

**Description.** Defaults are safe (`Enforce`, admission optional per spec, PoW off by default which the spec permits — "A standalone relay MAY publish an empty policy"). But `--guard off`/`observe` disables the plaintext conformance test, and with no admission the relay forwards anything that is well-formed ciphertext-shaped. These are intended operator knobs; the risk is an operator running a public relay with `--guard off` and no `--pow-bits`, i.e. an open plaintext-tolerant relay. Behavioral, not a code bug.

**Recommended fix.** Keep the safe defaults; in operator docs, warn that `--guard off/observe` weakens §11.6 accidental-plaintext protection and should be paired with admission. Consider a startup warning line when a *public* (non-loopback) listener runs with `guard != Enforce`.

### F-06 — Proxy header single-value (Low/Info)

See §3.11. Fail-safe (falls back to the real/proxy peer), but a mis-pointed `--proxy-header` degrades limiting. **Fix:** document that the header must carry exactly the client IP (Cloudflare `CF-Connecting-IP` semantics), not an XFF chain, or add explicit right-most-hop parsing if XFF support is wanted.

### F-07 — Dev cert on public interfaces (Low)

See §3.5. **Fix:** print a warning when `--dev-cert` is combined with a non-loopback listen address, and state the 14-day/serverCertificateHashes constraint in `--help`.

### F-08 — `K_channel` not zeroized (Low)

**Description.** `StaticChannelKey([u8;32])` (`ports.rs:36`) and `ServerConfig.channel_key` hold `K_channel` with no `Zeroize`/`ZeroizeOnDrop`; it persists in heap/stack for the process lifetime and in any core dump. `Debug` is redacted, so it will not leak to logs. **Fix:** wrap in `Zeroizing`/`ZeroizeOnDrop`; low priority since the value lives the whole process anyway.

### F-09 — `time` advisory (Low)

See §3.6. **Fix:** `cargo update -p time --precise 0.3.47` (or newer); re-run `cargo audit` in CI (`cargo deny`/`cargo audit` gate).

---

## 5. Positive observations

- **Clean core/host separation** exactly as AGENTS.md mandates: relay-core is `#![no_std]`, no Fastly SDK, no I/O; the host adapter is thin. E2E crypto is structurally excluded from the relay's dependency graph, so the "relay never sees secrets" invariant is enforced by the type/dependency system, not by discipline.
- **Type-enforced authorization:** `Authorized<O>` and `ChannelId` have private fields and single constructors, making "derive a channel only after §6.3" a compile-time invariant. This is unusually strong.
- **Strict, careful parsers** with depth caps, canonical-form enforcement, pre-allocation guards, and `checked_add` throughout; the TS SDK mirrors them. No `unsafe` anywhere; `unwrap` linted and absent from reachable paths.
- **Correct verification order** (cheap → expensive, PoW before signature) per spec §6.3/§17.1, minimizing rejection cost — verified in `relay-core` order tests.
- **No secret/PII in logs**; redacted `Debug` for keys and channels; constant-time secret comparison; strict Ed25519 (`verify_strict`) and strict WebAuthn JSON.
- **RAII resource accounting**: permits, memberships, and rate buckets are released/swept automatically; broker evicts slow consumers and buffers nothing for empty channels.
- **Secure-by-default config**: loopback defaults, TLS required off private interfaces, guard `Enforce`, bounded windows, thorough `validate()`.
- **Strong test coverage**: 473 Rust + 490 TS tests green, including wire-level DoS/lifetime/slow-consumer/channel-secrecy tests; clean `pnpm audit`.
- **Browser app hygiene**: no `innerHTML`/`eval`; DOM built via `createElement`/`textContent` (`ui.ts`), so no reflected XSS of chat/room text; invitation secret carried in the URL *fragment*, read once and stripped via `history.replaceState`, with `referrer: no-referrer` and validated stored values; WebTransport cert-hash pinning validated to 64 hex digits. Rust client offers custom-root/cert-hash pinning but **no** "disable verification" path (no `NoServerVerification` use).

---

## 6. Hardening checklist for operators

1. **Cap WebTransport transport limits (fixes F-01).** Until the binary sets an explicit `QuicTransportConfig`, run the relay under a strict memory cap (cgroup `memory.max` / systemd `MemoryMax=`) sized for `connections_per_source × ~150 MB` worst case, and lower `--max-conns-per-source` (e.g. 4) on exposed nodes.
2. **Bound the process** with `LimitNOFILE=` (mitigates F-03/F-04 FD exhaustion) and a global connection cap at the reverse proxy / firewall.
3. **Front the HTTP listener with a hardened proxy/tunnel** (nginx, Cloudflare Tunnel) enforcing request-body and slow-client timeouts and per-IP connection limits, and pass the real client IP in the exact header named by `--proxy-header` (Cloudflare `CF-Connecting-IP`); set `--trust-proxy` to that proxy only.
4. **Keep the guard on** (`--guard enforce`, the default) on any public relay; if you must weaken it, pair with admission.
5. **Require admission on public nodes** (`--pow-bits`, e.g. 18 for Connect) so anonymous Connect costs the client work (spec/PoW is anti-spam, not anti-GPU — combine with counters).
6. **Use a real, browser-trusted certificate** for the HTTPS/WebSocket listener; reserve `--dev-cert` for local development and WebTransport `serverCertificateHashes` demos (F-07).
7. **Persist `K_channel` and `K_ticket`** via key files if you need channel stability across restarts; otherwise a restart rotates them (acceptable for signaling). Restrict file permissions.
8. **Patch dependencies:** `cargo update -p time` to ≥0.3.47 and add `cargo audit`/`cargo deny` and `pnpm audit` to CI (F-09).
9. **Set connection ages low** (`--max-connection-age` near 30–60 s) so any stalled/abusive session self-limits; note F-02 until the lifetime timer is armed earlier.
10. **Monitor** RSS, open FDs, accept-error (EMFILE) warnings, and `rate_limited`/`slow_consumer` rates; alert on sustained growth.
11. **Run as an unprivileged user**, read-only root filesystem, no ambient network egress needed (the relay makes none).

---

## 7. Summary

The cryptographic and authorization core is well-designed and, in several places, enforced by the type system rather than by convention; parsers are strict; there is no `unsafe`, no reachable panic, no secret in logs, and the browser/client code avoids the usual XSS/verification-disable pitfalls. The residual risk is availability at the transport layer of the standalone host: an unauthenticated WebTransport peer can pin ~100 MB+ of QUIC buffers per session (F-01, High), the connection-lifetime timer can be stalled (F-02), and the HTTP listener has no per-source connection cap or body timeout (F-03) — all of which undercut the "abuse degrades, not exhausts" promise for the free-public-relay deployment the profile recommends. All three are straightforward to fix (explicit QUIC transport config, earlier deadline arming, per-source HTTP permits + body timeout). Dependency and configuration findings are low severity.

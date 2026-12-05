# Implementation guide

How the code in this repository is organized, and the rules it keeps. [spec.md](../spec.md) and [specs/](../specs/) are the source of truth: where this guide disagrees with them, the specification wins and the guide gets fixed.

## 1. What is built

Every package in the repository map (§2) is implemented and tested; the root README says how to run them.

- The core crates, and the `pk` room security scheme. Passkeys reach siggy through passkey-derived `pk` rooms only ([specs/passkey-keys.md](../specs/passkey-keys.md)): `siggy-passkey` derives them in Rust, and the TypeScript SDK derives them and runs the browser ceremony.
- End-to-end encryption, the short authentication string, padding and fragmentation.
- The `pow` admission scheme, inline.
- Both bindings: HTTPS + WebSocket and WebTransport.
- The doorbell ([specs/doorbell.md](../specs/doorbell.md)) on the relay ([specs/doorbell-relay.md](../specs/doorbell-relay.md)), over HTTPS + WebSocket, and in both SDKs.
- The standalone host, and the Cloudflare Workers host, run locally.
- The Rust and TypeScript client SDKs, and the example app.

Specified, not built:

- Admit, tickets, and the grant schemes (`bearer`, `x402`, `mpp`, `cashu`, `upstream`). A relay publishes a policy with an empty `grants` list and answers Admit with `not_found`.
- The Fastly host.
- The doorbell on Nostr relays ([specs/doorbell-nostr.md](../specs/doorbell-nostr.md), an outline) and on WebTransport.

## 2. Repository map

| Path | Crate / package | Owns |
|---|---|---|
| `crates/proto` | `siggy-proto` | Canonical CBOR, base64url, and every core wire type (`RoomRef`, `RequestAuth`, `RequestProof`, `Envelope`, `Aad`, `Info`, `AdmissionPolicy`, `Offer`, `Admission`, `ErrorCode`, `RelayEvent`, `Ring`, `DoorbellInfo`), plus `message_id` and the channel inputs. `no_std`, no X25519. |
| `crates/guard` | `siggy-guard` | The ciphertext conformance test (spec App. B). `no_std`. |
| `crates/room` | `siggy-room` | The `RoomScheme` and `ClientRoomScheme` traits, `RoomAuth`, and strict Ed25519. `no_std`. |
| `crates/room-pk` | `siggy-room-pk` | `pk`: `RoomCapability`, `SignedCapability`, and the `PkScheme` verifier. `no_std`. |
| `crates/room-client` | `siggy-room-client` | Client-side `pk` secrets: the room authority, Ed25519 peer keys, the `ClientRoomScheme` implementation and the credential codec. |
| `crates/passkey` | `siggy-passkey` | Passkey-derived keys (specs/passkey-keys.md): `pk` rooms, peer keys and `signaling_secret` from a PRF root, pair and home labels, the fingerprint, bundles minted locally. Derivation only: the application supplies the root. |
| `crates/admission` | `siggy-admission` | The `AdmissionScheme` trait and policy evaluation, inline only. `no_std`. |
| `crates/admission-pow` | `siggy-admission-pow` | `pow` verification, and a solver behind the `solver` feature. `no_std`. |
| `crates/e2e` | `siggy-e2e` | Ephemeral X25519 key pairs, the key schedule (hello and session keys), the AES-256-GCM `Endpoint` (sealing, and the receive steps of spec §10.5: pinning, retired keys, the replay window), the short authentication string, `SignalMessage`, padding buckets, fragmentation, `CredentialBundle`. |
| `crates/binding` | `siggy-binding` | Pure wire codecs for both bindings: `wspost` and `wt`. |
| `crates/relay-core` | `siggy-relay-core` | The relay pipelines (§6) and the host ports, the doorbell's Listen and Ring included. `no_std`. |
| `crates/doorbell` | `siggy-doorbell` | The doorbell as a sans-IO machine: ring keys, the ring's tag and checks, the replay memory, when to listen, ring and attempt, keepalive, renewal, backoff, the schedule's levels and its fallback (specs/doorbell.md). `no_std`. |
| `crates/client` | `siggy-client` | The Rust client SDK: the sans-IO `Session`, the driver, the presence schedule, and the transports behind the `ws` and `webtransport` features. |
| `hosts/standalone` | `siggy-host-standalone` | The standalone relay, binary `siggy-relay`: WebSocket and WebTransport over one in-memory broker, with exact counters. |
| `hosts/cloudflare` | `siggy-host-cloudflare` | The relay on Cloudflare Workers: the front Worker and the channel Durable Objects, in Rust (`wasm32-unknown-unknown`); `wrangler.toml` and its pnpm package for the local runtime and deployment. |
| `dev/vectors` | `siggy-vectors` | The deterministic test-vector generator, writing `vectors/v1/*.json` (§14). |
| `dev/integration` | `siggy-integration-tests` | Client-server tests: the Rust SDK against the in-process standalone relay, negative tests included; and the dependency firewall (§3). |
| `dev/model` | `siggy-rendezvous-model` | A timing model of rendezvous: the presence schedule alone against the schedule with a doorbell (specs/doorbell.md §12). |
| `dev/experiments` | `siggy-experiments` | The security reviews' experiments, as programs to run against a local release relay (dev/experiments/README.md). Measures, not tests. |
| `ts/` | pnpm workspace | `ts/packages/client` (`@siggy/client`, the TypeScript SDK) and `ts/apps/example`. |

## 3. Layers and the dependency firewall

```text
L0  siggy-proto, siggy-guard                             wire types, encoding, the conformance test
L1  siggy-room, siggy-room-pk, siggy-admission,          scheme traits and schemes; pure codecs
    siggy-admission-pow, siggy-binding
L2  siggy-relay-core                                     relay pipelines and host ports
    siggy-e2e, siggy-room-client, siggy-passkey,         client secrets and machines
    siggy-doorbell, siggy-client
L3  hosts/standalone, hosts/cloudflare;                  I/O: sockets, runtimes, host SDKs
    siggy-client's transports (features ws, webtransport)
```

- **Dependencies point down only.** The relay stack and the client stack share only L0 and L1.
- **`no_std` where the crate is protocol.** `siggy-proto`, `siggy-guard`, `siggy-room`, `siggy-room-pk`, `siggy-admission`, `siggy-admission-pow`, `siggy-relay-core` and `siggy-doorbell` are `#![no_std]` with `alloc`. Without std there is no `std::net`, `std::fs` or `std::time`, so the compiler enforces "no I/O, time only through a port".
- **Secrets stay on the client.** Types that hold `signaling_secret`, room or peer private keys, or keys derived from them exist only in `siggy-e2e`, `siggy-room-client`, `siggy-passkey`, `siggy-doorbell` and `siggy-client`. No crate the relay is built from can name them.
- **Relay-core is neutral.** It depends on no binding and on no concrete room security or admission scheme. Hosts translate the wire into logical requests, and choose schemes by configuration.
- **Admission schemes are sans-IO.** A scheme performs no I/O of its own; only Admit, which is not built, may ask its host to call a third party.
- **Targets.** Every crate but the native hosts and tools builds for `wasm32-wasip1` and `wasm32-unknown-unknown` with its default features, as continuous integration checks; the Workers host is built for `wasm32-unknown-unknown`. `siggy-client`'s transports (`ws`, `webtransport`) are native only: browsers use the TypeScript SDK.

**The firewall** (`dev/integration/tests/firewall.rs`, a test, so `cargo test` runs it) checks these rules from `cargo metadata --no-deps`:

- no crate the relay is built from (proto, guard, room, room-pk, admission, admission-pow, binding, relay-core, both hosts) reaches a secret-bearing crate;
- relay-core reaches no binding and no concrete scheme, and the wire types depend on no other crate of the workspace;
- no crate of the relay depends directly on `aes-gcm`, `hkdf` or `x25519-dalek`, and no crate in relay-core's graph on `tokio`, `wtransport`, `getrandom`, `rand` or `serde_json`;
- the client's graph holds no relay.

It sees workspace crates and their direct third-party dependencies. Transitive third-party crates need a resolution, hence the network, and are not checked.

## 4. Protocol, binding and I/O

Three vocabularies, and each crate speaks exactly one of them:

| Level | Vocabulary | Crates | Specification |
|---|---|---|---|
| Protocol | `Op` · `LogicalRequest { op, scheme, auth: RequestAuth, body }` · `RelayEvent::{Subscribed, Deliver, Closing}` · `ErrorCode` | proto, admission, relay-core, doorbell, client | spec.md, doorbell-relay.md |
| Binding | the same values as bytes on one wire: scheme-only paths, `RequestAuth` carriers, frames, status codes | binding | specs/binding-*.md |
| I/O | sockets, runtimes, host SDKs | hosts, transports | specs/host-*.md |

```text
client Session ─LogicalRequest─▶ transport ─binding::encode─▶ wire ─▶ host ─binding::decode─▶ LogicalRequest ─▶ relay-core
client Session ◀─RelayEvent───── transport ◀─binding::decode─ wire ◀─ host ◀─binding::encode─ Subscription / Receipt / Deliver
```

- Relay-core never sees a URL, header or frame. A new binding touches only `siggy-binding` and one host or transport.
- Client and relay call the same encode and decode functions, so they cannot drift apart.
- `RequestProof` bytes are the same in every binding (spec §6.2), so one set of vectors covers both.

## 5. Boundaries

Each rule of the specification has one place in the code that owns it, and a guard that makes a violation fail to compile or fail a test.

| Rule | Boundary | Guard |
|---|---|---|
| Room security is pluggable (spec §3) | `RoomScheme::{claim, verify}` → `RoomAuth`; relay-core's `authorize` | `Authorized<Op>` has private fields, and `authorize`, which verifies before it returns, is its only constructor. Nothing downstream accepts a mere claim. |
| Room identity stays out of URLs (spec §3.2) | the bindings' path builders take only `(op, scheme)` | `RequestAuth` has no URL encoder; tests check the request lines both transports send. |
| Admission is separate from room security (spec §2.2, §7) | `AdmissionScheme` and the policy as data | Relay-core depends only on the trait crate; admission runs inside `authorize`, never instead of it. |
| Connect and Send never wait on third parties (spec §7.1) | `check_inline` is synchronous and has no outbound capability | the type signatures |
| Private, deterministic routing (spec §8) | the `ChannelKey` port, and `Authorized::channel` | `ChannelId` has no public constructor and no `Display`; its `Debug` is redacted; binding types have no channel field. |
| The relay holds no client secret (spec §3, §10) | the crate graph | the firewall (§3) |
| Opaque forwarding (spec §11) | `EnvelopeView` checks structure only, and `Publication` borrows the received bytes | no API decrypts or decodes ciphertext; tests compare published bytes with received bytes. |
| No persistent state (spec §1) | the ports `Clock`, `ChannelKey`, `Publisher`, `Limiter`, `ReplayCache`; no storage port | relay-core is `no_std`. |
| Bounded resources (spec §16, §17) | stateless limits in relay-core; counters behind the `Limiter` port, with a permit released on drop | room gates accept only an authorized request. |
| E2E confidentiality (spec §10) | the session's `Endpoint`; `SignalMessage` is the only thing a session sends | no public API sends raw bytes to the relay; the sealer runs the conformance test on its own output. |
| Client key custody | the `ClientRoomScheme` port | secret types zeroize on drop and redact `Debug`. |
| Client admission | the `AdmissionProvider` port | built in: `pow`; anything else is the application's. |

The relay's ports are synchronous, so relay-core needs no executor and every host can call it from its own runtime.

## 6. Relay pipelines

Relay-core runs the checks of spec §6.3, §7.3 and §11.6, cheapest first, so that a request that fails costs as little as possible (spec §17.1). Every operation first reads the deployment's daily allowance (`unavailable`, doorbell-relay.md §4.5) and refuses a signaller operation on a deployment that serves only the doorbell (`not_found`).

**Authorization** (`authorize`, shared by every operation):

1. the request is for the operation, and `RequestAuth` and its admission credential are within their size limits (`bad_request`, `too_large`);
2. the room security scheme from the path (`not_found`);
3. the timestamp window `now − W ≤ timestamp ≤ now + F` (`clock_skew`);
4. `scheme.claim` (`unauthorized`);
5. the permission (`forbidden`) and the expiry (`unauthorized`);
6. inline admission against the operation's list (spec §7.3);
7. `scheme.verify` (`unauthorized`): only the request proof when the connection's verified credential covers the exact credential bytes (WebTransport sends, binding-webtransport.md §6).

**Connect:** the source gate; authorization with the `connect` list; the room gate for the room and role; the repeat check (spec §9); then the subscription, with `expires_at = min(now + age, RoomAuth.expiry)`, where `age` is the admitting offer's or `Info.max_connection_age`, and at least 30 s.

**Send:** the source gate, before the body is read (`admit_send`); the body size; authorization with the `send` list; the room gate; strict envelope decoding, the sender role and the ciphertext size (spec §11.6); the conformance test (§9); the repeat check; the publish to `channel(room, peer(role))`. A refused Send is never published and never recorded.

**Listen and Ring** (doorbell-relay.md §4.2, §4.3) follow Connect and Send with the doorbell's lists and gates. A Ring is also checked as a canonical `Ring` whose sender role is the authorized one and whose `created_at` is the request's timestamp; its tag is never checked, since its key comes from `signaling_secret`.

**The repeat check** comes last, just before the operation takes effect, so that a refused request is never recorded and a forged one never reaches the cache. A Send or Ring whose publish fails is forgotten again.

Source gates run before authentication; room gates only after it. The crate's tests (`crates/relay-core/src/tests/order.rs`) pin the order: when a request fails several checks, the cheapest decides.

## 7. Limits

| Limit | Default | Where |
|---|---|---|
| Ciphertext | 144 B to 49 152 B | relay-core (spec §11.6) |
| Send body | 49 235 B: the largest envelope at the default ciphertext limit | relay-core (spec §11.1) |
| `RequestAuth`; inline admission credential | 12 KiB; 8 192 B encoded | relay-core |
| Timestamp window | 30 s back (`W`, at most 300), 10 s ahead (`F`, at most `W`) | relay-core (spec §9) |
| Connection age | 60 s by default, at least 30 s; a `pow` Connect offer 30 s; never past the authorization's expiry | relay-core computes it, the host enforces it (spec §15) |
| Listen age | 4 h (`max_listen_age`, at least 300 s) | doorbell-relay.md §5.2 |
| Counters: per source, per room and role, in total; the Listen ceiling; the nonce cache | | the standalone host: host-standalone.md §5.2 and §7 |
| What the Workers host counts | | host-cloudflare.md §3, §4 |

## 8. Deployment recipes

The operator sets the admission policy (spec §7.2). Built today: `pow`, inline.

| Deployment | Policy | Notes |
|---|---|---|
| Public relay, standalone (`--public`) | `pow` 18 bits on Connect (30 s connections) and Listen (one hour), 10 on Send and Ring; conformance test enforced | the RECOMMENDED profile for a free public relay: its counters cap abuse at a fixed cost (spec §17.1, host-standalone.md §5.5) |
| Public relay through a Cloudflare quick tunnel | as above, HTTPS + WebSocket only | 200 concurrent requests; for tests and demos (host-standalone.md §6) |
| Cloudflare Workers, as shipped | `pow` 16 bits on Connect and Listen, 10 on Send and Ring | no per-source counters; on the Free plan the daily allowance is a hard ceiling (host-cloudflare.md §2, §5) |
| Private relay | no admission | standalone or Workers (`POW_BITS = "0"`, `SEND_POW_BITS = "0"`) |

The documents of the grant schemes (`specs/admission-*.md`) describe the paid and API-key recipes they would add.

## 9. The conformance guard

The relay rejects an envelope whose ciphertext is not indistinguishable from random bytes (spec §11.6, App. B). For a correctly encrypted message the chance of a false rejection is at most 2⁻¹²⁸, so a rejection proves non-conformance. It catches plaintext sent by accident and lazy misuse, such as double encoding; a sender set on evading it always can, and no relay needs plaintext either way.

- **Three layers.** Structure, exact: a strict canonical envelope whose only free-form field is the ciphertext. Statistics: a likelihood-ratio test against uniform bytes over three models (`text`, `base64`, `sparse`), rejecting at 132 bits. By construction: a session sends only `SignalMessage`s, the sealer runs the test on its own output, and receivers drop whatever fails AEAD.
- **Modes.** `GuardMode::{Enforce, Observe, Off}`, `Enforce` by default. A rejection is `plaintext_suspected`; the body is never published or logged, only the model, score and length.
- **Not caught, and not claimed:** compressed plaintext, custom obfuscation, encryption under a wrong or published key.

## 10. The client

Both SDKs run the same rules, written twice from the same specification and vectors:

- **A sans-IO session** (spec §13, §14): time, relay events and peer-connection events in; connects, sends and closes out. Greeting, negotiation with its timeout and retransmission, rollover, handover to the data channel, the short authentication string, role contention, the waiting key pair's age.
- **Presence**: continuous, on the presence schedule (specs/presence-schedule.md), or on demand with the doorbell. A waiter on the doorbell alone returns to the schedule at its slowest level after 5 minutes without a healthy doorbell subscription, and back once one is healthy again (doorbell.md §8).
- **Admission**: one `AdmissionProvider`, configured by the application. The SDK reads `Info` or `DoorbellInfo`, fresh each time, only for that provider's parameters, and never tries another scheme.
- **The driver** owns the I/O: the relay transports of one deployment, tried in order (spec §13), the doorbell's transports, timers and the peer connection.

The Rust driver puts the presence schedule inside the session; the TypeScript driver keeps it beside the session. §13 says where else they differ, and why.

## 11. Rules for every package

- **One change, one place.** A change to the protocol changes `spec.md` or a document under `specs/` first, then the code, in the same pull request.
- **Dependencies.** Use the `[workspace.dependencies]` entries (`dep = { workspace = true, features = [...] }`). A dependency carries real weight, or is not added; the pull request says why.
- **Crate attributes.** `#![forbid(unsafe_code)]` everywhere, and `[lints] workspace = true`. The crates of §3's `no_std` list use `#![no_std]` with `extern crate alloc`.
- **No panics on outside input.** No `unwrap` or `expect` outside tests; return typed errors. Decoders check lengths before allocating and reject everything but the canonical encoding.
- **Documentation.** Every public item has a doc comment that cites its specification (`spec §6.3`, `room-pk.md §7`).
- **Tests.** Unit tests live next to the code. Every check a component performs has a negative test. Laws (round trips, strict rejection) are property tests.
- **Secrets.** Secret material never implements `Display`; its `Debug` is redacted, and it zeroizes on drop where practical.
- **Logging.** Never log credentials, `RequestAuth`, ciphertext or channel names.

## 12. Tests

- **Vectors** (`vectors/v1/`, §14), generated by `dev/vectors` and checked by its `up_to_date` test; the TypeScript SDK reproduces every file, and `siggy-passkey` and `dev/vectors/tests/e2e_vectors.rs` read some back in Rust.
- **Unit and property tests** in every crate: codec round trips and strict rejection, the replay window and key pinning, the doorbell machine's rules and a simulation of two machines over a lossy channel (`crates/doorbell/tests`).
- **Relay-core** against a recording publisher and limiter and a settable clock, with a second room security scheme (`x-test`, a `pk` credential behind a prefix) so that dispatch by scheme is exercised.
- **Client-server** (`dev/integration`): the Rust SDK against the in-process standalone relay over both bindings and across them, rooms derived from a passkey included; the firewall.
- **Wire** (`hosts/standalone/tests/wire`): the standalone relay byte for byte; its `remote::` cases also run against the Workers host (`hosts/cloudflare/test-local.sh`).
- **TypeScript**: the SDK's unit, vector and integration tests (`pnpm -r test`), and the example's end-to-end test in headless Chromium against both relays.

## 13. Interface contracts

These are the public APIs the packages build against. Change them with the specification, and keep both SDKs in step.

### `siggy-room` (spec §3)

```rust
pub trait RoomScheme: Send + Sync + core::fmt::Debug {
    fn id(&self) -> &'static str;
    /// Cheap, no cryptography, no clock: relay-core checks the timestamp window and the expiry.
    fn claim(&self, credential: &[u8]) -> Result<RoomAuth, RoomError>;
    /// Request-independent part of verify (pk: the capability signature).
    /// Depends only on the exact credential bytes and the scheme's configuration, never on time,
    /// so hosts may remember a success per connection.
    fn verify_credential(&self, claim: &RoomAuth, credential: &[u8]) -> Result<(), RoomError>;
    /// The request proof under the credential's peer key; also checks claim == credential.
    fn verify_proof(&self, claim: &RoomAuth, credential: &[u8], proof: &[u8], request_proof: &[u8]) -> Result<(), RoomError>;
    /// Provided: verify_credential, then verify_proof (spec §6.3 `scheme.verify`).
    fn verify(&self, claim: &RoomAuth, credential: &[u8], proof: &[u8], request_proof: &[u8]) -> Result<(), RoomError>;
}
pub enum RoomError { Malformed(&'static str), WeakKey, BadSignature, Binding(&'static str) }   // non_exhaustive
```

### `siggy-admission` (spec §7.2, §7.3)

```rust
pub enum List { Connect, Send, Admit }
pub struct InlineCtx<'a> {
    pub op: Op,
    pub request_proof: &'a [u8],     // canonical RequestProof bytes
    pub room: &'a RoomRef,
    pub claim: &'a RoomAuth,
    pub now: UnixTime,
}
pub trait AdmissionScheme: Send + Sync + core::fmt::Debug {
    fn id(&self) -> &'static str;
    fn params(&self) -> Vec<u8>;                                   // Offer.params
    fn check_inline(&self, credential: &[u8], ctx: &InlineCtx<'_>) -> Result<(), AdmissionError>;
}
pub struct PolicyEntry { pub scheme: Arc<dyn AdmissionScheme>, pub max_connection_age: Option<u64> }
pub struct Policy { pub connect: Vec<PolicyEntry>, pub send: Vec<PolicyEntry>, pub admit: Vec<PolicyEntry>, pub ticket_ttl: u64 }
impl Policy {
    /// Ok(age) = the admitting offer's max_connection_age (None = use the Info default).
    pub fn evaluate(&self, list: List, admission: Option<&Admission>, ctx: &InlineCtx<'_>) -> Result<Option<u64>, ErrorCode>;
    pub fn to_wire(&self) -> AdmissionPolicy;
    pub fn offers(&self, list: List) -> Vec<Offer>;
}
```

`evaluate` follows spec §7.3:

- An empty list admits.
- A missing credential, or one whose scheme is not in the list, gives `AdmissionRequired`.
- A credential that fails verification gives `AdmissionRejected`.

### `siggy-admission-pow` (specs/admission-pow.md)

```rust
pub struct PowScheme { pub bits: u8 }           // impl AdmissionScheme; params = canonical [bits]
pub fn verify(request_proof: &[u8], credential: &[u8; 8], bits: u8) -> bool
#[cfg(feature = "solver")] pub fn solve(request_proof: &[u8], bits: u8) -> [u8; 8]
pub fn decode_params(params: &[u8]) -> Result<u8, DecodeError>
```

Only the inline form is needed.

### `siggy-relay-core` (spec §6, §8, §11.6, §12, §15)

```rust
pub trait Clock: Send + Sync { fn now(&self) -> UnixTime; }
pub trait ChannelKey: Send + Sync { fn prf(&self, input: &[u8]) -> [u8; 32]; }
pub struct StaticChannelKey(/* [u8; 32], zeroized */);              // impl ChannelKey via HMAC-SHA256
pub struct Source(pub Vec<u8>);                                      // opaque: host-chosen address/prefix bytes
pub enum Gate<'a> {
    SourceConnect(&'a Source),
    SourcePublish(&'a Source),                  // permit held until the Send completes (hosts count sends in flight)
    RoomConnect(&'a Source, &'a RoomRef, Role), // the authorized role: hosts count slots per room and role (spec §16)
    RoomPublish(&'a Source, &'a RoomRef, usize), // envelope bytes, for byte-rate limits
}
pub trait Limiter: Send + Sync { type Permit: Send; fn admit(&self, gate: Gate<'_>, now: UnixTime) -> Result<Self::Permit, Limited>; }
pub struct NoLimits;                                                  // impl Limiter, Permit = ()
pub struct ReplayKey(/* credential_hash [u8; 32], request_nonce [u8; 16] */); // new(), to_bytes() -> [u8; 48]; Debug redacted
pub enum ReplayRefused { Repeated /* → Unauthorized */, Full /* → RateLimited */ }
/// The nonce cache of spec §9. `insert` is one atomic insert-if-absent; keep the key until `until` (inclusive).
pub trait ReplayCache: Send + Sync {
    fn insert(&self, key: &ReplayKey, until: UnixTime, now: UnixTime) -> Result<(), ReplayRefused>;
    fn remove(&self, key: &ReplayKey);                                // a recorded Send whose publish failed
}
pub struct NoReplayCache;                                             // remembers nothing: hosts without counters
pub struct Publication<'a> { pub channel: &'a ChannelId, pub message_id: &'a str, pub envelope: &'a [u8] }
pub trait Publisher: Send + Sync { type Error: core::fmt::Debug; fn publish(&self, p: &Publication<'_>) -> Result<(), Self::Error>; }
pub struct ChannelId(/* [u8; 32] */);       // Clone + Eq + Hash; Debug redacted; no public constructor
impl ChannelId { pub fn name(&self) -> String }                       // base64url, host-internal use only
pub struct Config {
    pub max_connection_age: u64,     // default 60, ≥ 30
    pub timestamp_window: u64,       // W: default 30, ≤ 300
    pub future_skew: u64,            // F: default 10, ≤ W; accept now − W ≤ timestamp ≤ now + F
    pub max_ciphertext: usize,       // default 49 152
    pub guard: GuardMode,            // Enforce | Observe | Off, default Enforce
}                                    // replay_horizon() = W + F; in_window(ts, now)
pub struct Relay<K, C, P, L, R = NoReplayCache> { /* config, room schemes, policy, key, clock, publisher, limiter, replay */ }
impl<K: ChannelKey, C: Clock, P: Publisher, L: Limiter> Relay<K, C, P, L, NoReplayCache> {
    pub fn new(config: Config, rooms: Vec<Box<dyn RoomScheme>>, policy: Policy, key: K, clock: C, publisher: P, limiter: L) -> Self;
    pub fn try_new(/* same */) -> Result<Self, SetupError>;
}
impl<K, C, P, L, R> Relay<K, C, P, L, R> {
    pub fn with_replay_cache<R2: ReplayCache>(self, replay: R2) -> Relay<K, C, P, L, R2>;
}
impl<K: ChannelKey, C: Clock, P: Publisher, L: Limiter, R: ReplayCache> Relay<K, C, P, L, R> {
    pub fn info(&self) -> Info;
    pub fn offers(&self, op: Op) -> Vec<Offer>;
    pub fn connect(&self, req: &LogicalRequest, src: &Source) -> Result<Subscription<L::Permit>, ErrorCode>;
    pub fn send(&self, req: &LogicalRequest, src: &Source) -> Result<Receipt, ErrorCode>;   // = admit_send + send_admitted(.., None)
    /// Send step 1: the SourcePublish gate, before the body is read.
    pub fn admit_send(&self, src: &Source) -> Result<SendAdmission<L::Permit>, ErrorCode>;
    /// The rest of Send. `session`: the Connect's credential when sends inherit it (WebTransport).
    pub fn send_admitted(&self, admission: SendAdmission<L::Permit>, req: &LogicalRequest, session: Option<&VerifiedCredential>) -> Result<Receipt, ErrorCode>;
}
pub struct Subscription<P> { pub channel: ChannelId, pub room: RoomRef, pub role: Role, pub expires_at: UnixTime, pub permit: P, pub credential: VerifiedCredential }
pub struct SendAdmission<P> { /* src, permit */ }                   // fn source(&self) -> &Source
pub struct VerifiedCredential { /* scheme, exact credential bytes */ } // Clone; Debug redacted; only relay-core creates one
impl VerifiedCredential { pub fn scheme(&self) -> &'static str; pub fn credential(&self) -> &[u8]; }
pub struct Receipt { pub message_id: String }
```

With a `VerifiedCredential` that covers the request's exact scheme and credential bytes, step 7 of §6.3 runs `verify_proof` only; every other check still runs (binding-webtransport.md §6).

The check order is §6's. Error mapping:

| Condition | Code |
|---|---|
| Unknown scheme | `NotFound` |
| Undecodable `RequestAuth` | `BadRequest` |
| Timestamp outside `now − W ≤ timestamp ≤ now + F` | `ClockSkew` |
| Room claim or verify failure; expired authorization; a repeat of a request that succeeded | `Unauthorized` |
| Missing permission; envelope role differs from the authorized role | `Forbidden` |
| Malformed envelope | `BadRequest` |
| Oversized body, `RequestAuth` or ciphertext | `TooLarge` |
| Guard rejection | `PlaintextSuspected` |
| Limiter refusal; replay cache full | `RateLimited` |
| Admission failure | from `Policy::evaluate` |

`expires_at` = min(now + age, `RoomAuth.expiry`), where `age` is the admitting offer's age, or `config.max_connection_age`. Source gates run before authentication; room gates run only after it.

**Repeat check (spec §9).** The replay cache is asked last, after every other check of the operation and just before its effect: after the room gate on Connect, and after the envelope checks and the guard, right before the publish, on Send. A request refused anywhere else is therefore never recorded, and its retry is not a repeat (for example after `admission_required`); a forged request never reaches the cache, so it cannot block a real peer's nonce. `insert` is atomic, so of two concurrent identical requests only one succeeds. A Send whose publish fails is removed again. Entries are kept until `now + W + F`.

### `siggy-binding` (specs/binding-https-ws.md, specs/binding-webtransport.md)

```rust
pub mod wspost {
    pub enum Route { Info, Op { op: Op, scheme: String } }
    pub fn parse_path(path: &str) -> Option<Route>;          // query strings rejected (None) for /v1/r/…
    pub const AUTH_HEADER: &str = "siggy-auth";
    pub const MESSAGE_ID_HEADER: &str = "siggy-message-id";
    pub const SUBPROTOCOL: &str = "siggy.v1";
    pub const AUTH_SUBPROTOCOL_PREFIX: &str = "siggy.auth.";
    pub fn encode_auth(auth: &RequestAuth) -> String;         // base64url(canonical)
    pub fn decode_auth(value: &str) -> Result<RequestAuth, BindingError>;
    pub fn auth_subprotocol(auth: &RequestAuth) -> String;
    /// Parses a Sec-WebSocket-Protocol header. Requires "siggy.v1"; returns the auth if offered.
    pub fn parse_subprotocols(header: &str) -> Result<Option<RequestAuth>, BindingError>;
    pub enum ControlFrame { Subscribed { expires_at: UnixTime }, Ping }
    impl ControlFrame { pub fn to_json(&self) -> String; pub fn from_json(s: &str) -> Result<Self, BindingError>; }
    pub enum ListenFrame { Subscribed { expires_at: UnixTime }, Pong }   // a Listen's relay frames (doorbell-relay.md §7.2)
    /// A JSON object whose `type` is a string the binding does not define: clients ignore it (binding-https-ws.md §5).
    pub fn is_unknown_frame_type(s: &str) -> bool;
    pub fn status(code: ErrorCode) -> u16;                    // for pre-upgrade / HTTP errors
    pub mod cors { /* header names and values */ }
    pub const MAX_AUTH_HEADER: usize = 12 * 1024;
}
pub mod wt {
    pub fn write_varint(out: &mut Vec<u8>, v: u64);
    pub fn read_varint(buf: &[u8]) -> Option<(u64, usize)>;
    pub const FRAME_SUBSCRIBED: u64 = 0x00;
    pub const FRAME_DELIVER: u64 = 0x01;
    pub const FRAME_INFO: u64 = 0x10;
    pub fn encode_frame(kind: u64, value: &[u8]) -> Vec<u8>;
    pub struct FrameReader { /* incremental: push bytes, pop frames, max frame size */ }
    pub struct ConnectReply { pub code: u16 }                 // 0 = success
    pub struct SendRequest { pub timestamp, pub request_nonce, pub proof, pub admission, pub envelope }
    pub struct SendResponse { pub code: u16, pub message_id: Option<String> }
    pub fn encode_subscribed(expires_at: UnixTime) -> Vec<u8>; pub fn decode_subscribed(v: &[u8]) -> Result<UnixTime, BindingError>;
    pub const AUTH_TIMEOUT_SECS: u64 = 10;
    // each type: encode() / decode()
    pub mod transport {   // RECOMMENDED QUIC budgets, binding-webtransport.md §2
        pub const PRE_AUTH_BIDI_STREAMS: u32 = 4;  pub const BIDI_STREAMS: u32 = 20;  pub const UNI_STREAMS: u32 = 4;
        pub const STREAM_WINDOW: u32 = 64 * 1024;  pub const PRE_AUTH_WINDOW: u32 = 64 * 1024;
        pub const CONNECTION_WINDOW: u32 = 1024 * 1024;  pub const SEND_WINDOW: u32 = 1024 * 1024;
        pub const DATAGRAM_BUFFER: usize = 1200;  pub const MAX_CONCURRENT_SENDS: usize = 16;
    }
}
```

### `siggy-proto` envelope (spec §11.1, §11.2, §11.6)

```rust
pub const MIN_CIPHERTEXT: usize = 144;
pub const MAX_CIPHERTEXT: usize = 49_152;
pub const MAX_SAFE_UINT: u64 = (1 << 53) - 1;          // safe-uint (spec §10.3); Value::into_safe_uint
pub const ENVELOPE_OVERHEAD: usize = 83;                 // everything around the ciphertext, at most
pub const MAX_ENVELOPE: usize = 49_235;                  // max_envelope(MAX_CIPHERTEXT)
pub const fn max_envelope(max_ciphertext: usize) -> usize;
pub struct Envelope {                                    // [1, sender_role, sender_ephemeral, receiver_ephemeral / null, sequence, ciphertext]
    pub sender_role: Role,
    pub sender_ephemeral: [u8; 32],
    pub receiver_ephemeral: Option<[u8; 32]>,            // None only for hello
    pub sequence: u64,
    pub ciphertext: Vec<u8>,
}
impl Envelope {
    pub fn encode(&self) -> Vec<u8>;
    pub fn decode(bytes: &[u8], max_ciphertext: usize) -> Result<Self, EnvelopeError>;   // strict (spec §5, §11.6); sequence ≤ 2^53 − 1
    pub fn aad(&self, room: &RoomRef) -> Vec<u8>;          // canonical(AAD) of this header
}
pub struct Aad { pub room: RoomRef, pub sender_role: Role, pub sender_ephemeral: [u8; 32], pub receiver_ephemeral: Option<[u8; 32]>, pub sequence: u64 }
impl Aad { pub fn of(room: &RoomRef, e: &Envelope) -> Self; pub fn encode(&self) -> Vec<u8>; pub fn decode(b: &[u8]) -> Result<Self, DecodeError>; }
pub struct EnvelopeView<'a> { pub sender_role: Role, pub sequence: u64, /* ciphertext(), raw() */ }   // relay: structure only
```

The relay checks structure only: the key fields are opaque 32-byte strings, and `receiver_ephemeral` may be null. A sequence number above 2⁵³ − 1 is malformed, for the relay as for every SDK. `siggy-relay-core`'s `ENVELOPE_OVERHEAD` re-exports the proto constant, and both bindings size their Send limits from `MAX_ENVELOPE`.

### `siggy-e2e` (spec §4.1, §9–§11)

No public constructor takes a caller's key pair or start sequence (spec §10.1). The `insecure-test-vectors` feature adds deterministic constructors (`EphemeralKeyPair::from_secret_bytes`, `Endpoint::with_key_pair`, `Endpoint::new_session_with`, `Endpoint::set_next_sequence`, `Sas::with_random`, `SasKeys::from_parts`), raw `x25519`/`x25519_base`, `SessionSecret::as_bytes`, and the non-mutating `Endpoint::peek` and `Endpoint::inspect_sealed`. It must never be enabled in production: only dev-dependencies and the test-vector generator enable it.

```rust
pub struct SignalingSecret(/* [u8; 32], zeroize */);    // generate(), from_bytes(), as_bytes()
pub struct EphemeralKeyPair { /* x25519 StaticSecret (zeroized), public */ }   // not Clone
impl EphemeralKeyPair { pub fn generate() -> Self; pub fn public(&self) -> &[u8; 32]; }
pub struct KeySchedule { /* master */ }
impl KeySchedule {
    pub fn new(room: &RoomRef, secret: &SignalingSecret) -> Self;
    pub fn master(&self) -> &[u8; 32];
    pub fn hello_keys(&self, sender: Role, sender_ephemeral: &[u8; 32]) -> DirectionKeys;   // key [u8; 32] + nonce_prefix [u8; 4]
    pub fn session_secret(&self, dh: &[u8; 32]) -> SessionSecret;                         // S = HKDF-Extract(master, dh)
    pub fn expand(&self, info: &[u8], out: &mut [u8]);   // HKDF-Expand from master (used by conventions)
    pub fn presence_phase(&self) -> u64;
}
pub struct SessionSecret { /* S, zeroized, not Clone */ }
impl SessionSecret { pub fn direction(&self, sender: Role, th: &[u8; 32]) -> DirectionKeys; }
pub fn session_transcript(room: &RoomRef, e_i: &[u8; 32], e_r: &[u8; 32]) -> Vec<u8>;   // canonical(SessionTranscript)
pub fn transcript_hash(room: &RoomRef, e_i: &[u8; 32], e_r: &[u8; 32]) -> [u8; 32];     // th
pub fn nonce(prefix: &[u8; 4], sequence: u64) -> [u8; 12];

pub enum Path { Relay, DataChannel }
/// Which messages may pin a new peer key (spec §10.5 "New keys"); the session sets it per envelope.
pub enum Pinning { HelloOnly /* initiator; negotiating responder */, HelloOrOffer /* responder not negotiating */ }
pub struct Endpoint { /* own key pair + one counter; pinned key, 64 retired keys, window, reference time; fragments */ }
impl Endpoint {
    pub fn new(room: &RoomRef, secret: &SignalingSecret, role: Role) -> Self;    // fresh key pair, default buckets
    pub fn set_padding(&mut self, padding: Padding);
    pub fn set_max_ciphertext(&mut self, n: usize); pub fn max_ciphertext(&self) -> usize;   // sealing limit, 144..=49 152 (spec §11.5)
    pub fn own_key(&self) -> [u8; 32];
    pub fn pinned(&self) -> Option<[u8; 32]>;
    pub fn is_retired(&self, key: &[u8; 32]) -> bool;
    pub fn reference_time(&self) -> Option<UnixTime>;
    pub fn transcript_hash(&self) -> Option<[u8; 32]>;
    pub fn next_sequence(&self) -> u64;
    pub fn new_session(&mut self);                 // new key pair, sequence 0; receiving state kept but the reference time
    pub fn erase_secret(&mut self);                // after both handovers (spec §10.1)
    pub fn erase(&mut self);                       // end of session: secret, session keys, S
    pub fn take_sas_keys(&mut self) -> Option<SasKeys>;   // th and S of the pinned session; S leaves the endpoint
    /// hello under hello keys, receiver_ephemeral null (spec §10.5).
    pub fn seal_hello(&mut self, sent_at: UnixTime) -> Result<Vec<u8>, SealError>;
    /// Any other type under session keys for the pinned key; fragments above the sealing limit less the tag (spec §11.5).
    pub fn seal(&mut self, msg: &SignalMessage) -> Result<Vec<Vec<u8>>, SealError>;
    /// The receive steps 1–8 of spec §10.5, in order; the receiving state changes only for an accepted envelope.
    /// Opening accepts up to 49 152 bytes of ciphertext on both paths, whatever the sealing limit.
    pub fn open(&mut self, envelope: &[u8], now: UnixTime, path: Path, pinning: Pinning) -> Result<Opened, OpenError>;
}
pub enum PinChange { Unchanged, First, Replaced { retired: [u8; 32] } }
pub struct Opened { pub message: Option<SignalMessage>, pub sender_ephemeral: [u8; 32], pub sequence: u64, pub fragment_id: Option<u64>, pub pin: PinChange }
pub enum OpenError { Malformed, WrongRole, WrongReceiver, NotPinned, RetiredKey, Replay, CannotPin, Throttled, SmallOrder, NoSecret, Decrypt, BadPlaintext, WrongKind, Fragment, Held, Stale, BeforeReference }
pub enum SealError { Exhausted, TooLarge, OutOfRange, Hello, NoPeer, NoKeys, GuardRejected, Encrypt }
pub const RETIRED_KEYS: usize = 64;
pub const HELLO_MAX_SKEW: u64 = 600;
pub const NEW_KEY_AGREEMENTS_PER_SECOND: u32 = 16;   // spec §10.5 "Cost of new keys"
pub const FAILED_KEYS: usize = 8;
pub fn is_canonical_key(key: &[u8; 32]) -> bool;      // bit 255 clear, u < 2^255 − 19 (spec §10.1)

pub struct SasKeys { /* th, S */ }
pub struct Sas { /* role, S, own random value, step digests */ }
impl Sas {
    pub fn new(role: Role, keys: SasKeys) -> Self;       // random value from the OS RNG
    pub fn unavailable(role: Role) -> Self;
    pub fn start(&mut self) -> Result<SignalMessage, SasFailure>;          // initiator: step 0
    pub fn receive(&mut self, step: u8, value: &[u8; 32]) -> SasOutcome;
    pub fn fail(&mut self, reason: SasFailure) -> SasFailure;
    pub fn code(&self) -> Option<SasCode>; pub fn failure(&self) -> Option<SasFailure>;
}
pub enum SasOutcome { Ignored, Send(SignalMessage), SendAndComplete(SignalMessage, SasCode), Complete(SasCode), Failed(SasFailure) }
pub enum SasFailure { OutOfOrder, WrongRole, Conflict, CommitmentMismatch, Timeout, NotStarted, NoKeys }
pub struct SasCode(pub [u8; 5]);                         // Display "04HM ASW9"; parse(&str) -> Option<SasCode>
pub fn sas_commitment(th: &[u8; 32], r_i: &[u8; 32]) -> [u8; 32];

pub enum Padding { Minimum, Buckets(&'static [usize]) }   // default: DEFAULT_BUCKETS = [256, 1024, 4096, 16384, 49136]
pub enum SignalMessage { Hello { sent_at: UnixTime }, Offer(String), Answer(String), Candidates(Vec<Candidate>), Application(Vec<u8>), Handover, Close { code: u64, reason: String }, Fragment { id: u64, index: u64, count: u64, data: Vec<u8> }, Sas { step: u8, value: [u8; 32] } }
impl SignalMessage { pub fn encode(&self) -> Vec<u8>; pub fn encode_with(&self, padding: Padding) -> Vec<u8>; pub fn encode_within(&self, padding: Padding, max_len: usize) -> Vec<u8>;
                     pub fn in_range(&self) -> bool /* every uint ≤ 2^53 − 1 */; pub fn decode(b: &[u8]) -> Result<Self, DecodeError>; }
pub struct Candidate { pub candidate: String, pub sdp_mid: Option<String>, pub sdp_mline_index: Option<u64>, pub username_fragment: Option<String> }
pub struct CredentialBundle { pub room_scheme: String, pub client_credential: Vec<u8>, pub signaling_secret: SignalingSecret, pub relays: Vec<RelayHint> }
pub struct RelayHint { pub binding: u64, pub base_url: String, pub ticket: Option<Vec<u8>> }
impl CredentialBundle { pub fn encode(&self) -> Vec<u8>; pub fn decode(b: &[u8]) -> Result<Self, DecodeError>; pub fn to_text(&self) -> String; pub fn from_text(s: &str) -> Result<Self, DecodeError>; }
```

Receiving (spec §10.5):

- Step 1 also rejects key fields that are not canonical X25519 encodings and a sequence above 2⁵³ − 1 (`Malformed`).
- **New keys.** Under a key that is neither pinned nor retired, only a `hello` pins, or, with `Pinning::HelloOrOffer` at a responder, an `offer`. `HelloOnly` discards a session envelope under a new key before the key agreement (`CannotPin`); `HelloOrOffer` discards any other message after decryption (`CannotPin`). A fragment under a new key is held (`Held`), without pinning or marking, and the fragment that completes an `offer` set pins the key and marks every fragment's sequence number.
- **Cost bounds.** At most `NEW_KEY_AGREEMENTS_PER_SECOND` key agreements with new keys per second, and none with the last `FAILED_KEYS` new keys that failed decryption (`Throttled`). These counters and held fragments are the only state a discarded envelope changes.

### `siggy-room-client` (room-pk.md)

```rust
pub struct SessionKey(/* ed25519 SigningKey */);   // generate(), from_seed([u8; 32]), seed(), public() -> [u8; 32], sign()
pub mod pk {
    pub struct RoomAuthority(/* SigningKey */);     // generate(), from_seed(), room_pk(), room_ref()
    impl RoomAuthority {
        pub fn issue(&self, peer_pk: [u8; 32], role: Role, permissions: Permissions, expiry: UnixTime) -> Vec<u8>;   // random nonce
        pub fn issue_with_nonce(&self, peer_pk: [u8; 32], role: Role, permissions: Permissions, expiry: UnixTime, capability_nonce: [u8; 16]) -> Vec<u8>;
    }
    pub struct PkClientCredential { pub peer_sk: SessionKey, pub capability: Vec<u8> }   // encode/decode, validate
    /// Creates a room with both peers' bundles (convenience for apps and tests).
    pub fn create_room(expiry: UnixTime, relays: Vec<RelayHint>) -> (CredentialBundle /*initiator*/, CredentialBundle /*responder*/);
}
pub struct Ed25519Client { /* scheme id, room, role, key, credential */ }   // impl ClientRoomScheme
impl Ed25519Client {
    pub fn from_bundle(bundle: &CredentialBundle) -> Result<Self, ClientCredentialError>;   // room_scheme "pk"
}
```

### `siggy-passkey` (specs/passkey-keys.md)

```rust
pub const PRF_INPUT: &[u8] = b"siggy/v1/root";    // the ceremony's PRF input (§1); the ceremony is the application's
pub const MAX_LABEL: usize = 256; pub const MAX_GENERATION: u64 = (1 << 53) - 1;
pub struct Root(/* [u8; 32], zeroized */);          // from_bytes(); Debug redacted; no Clone
impl Root {
    pub fn room(&self, label: &str, generation: u64) -> Result<RoomKeys, LabelError>;   // §2
    pub fn fingerprint(&self, app: &str) -> Result<Fingerprint, LabelError>;           // §6; Display "3f2a 9c01 77de 0b45"
}
pub struct RoomKeys { /* room authority, both peer seeds, signaling_secret; zeroized */ }
impl RoomKeys {
    pub fn room_pk(&self) -> [u8; 32]; pub fn room_ref(&self) -> RoomRef; pub fn authority(&self) -> &RoomAuthority;
    pub fn peer_key(&self, role: Role) -> SessionKey; pub fn peer_pk(&self, role: Role) -> [u8; 32];
    pub fn signaling_secret(&self) -> &SignalingSecret;
    // A capability for role with both permissions, minted locally (§3): the caller supplies expiry and nonce.
    pub fn credential(&self, role: Role, expiry: UnixTime, capability_nonce: [u8; 16]) -> PkClientCredential;
    pub fn bundle(&self, role: Role, expiry: UnixTime, capability_nonce: [u8; 16], relays: Vec<RelayHint>) -> CredentialBundle;
}
pub fn pair_room(app: &str, own: &str, other: &str) -> Result<PairRoom, LabelError>;   // label() and own role() (§4)
pub fn home_label(app: &str, device: &str) -> Result<String, LabelError>;
pub enum LabelError { Empty, TooLong, Slash, SameDevice, Generation }                  // non_exhaustive
```

The crate is pure: no clock, no randomness, no WebAuthn. The feature `test-vectors` adds the PRK and the `PasskeyInfo` encodings for `dev/vectors`.

### `siggy-client` (Rust SDK)

- **Modules:** `request` (builds `LogicalRequest`s), `admission` (the `AdmissionProvider` trait and `PowProvider`), `session` (sans-IO rendezvous, core §13), `schedule` (specs/presence-schedule.md), `peer` (the `PeerConnection` trait), `transport` (the `RelayTransport` trait), `transport::ws` behind feature `ws`, `transport::wt` behind feature `webtransport`, and `driver`.
- **Session** (`Session::new(room, role, &secret, config, now_ms)`), sans-IO over an `siggy_e2e::Endpoint`:
  - `SessionConfig` adds `padding: Padding` (default buckets), `sas: bool` (default true: the initiator starts the short authentication string after handover; a responder then expects step 0), `sas_timeout` (30 s from the start of the exchange; for a responder, from both handovers until step 0) and `max_ciphertext` (the relay path's ciphertext limit, default 49 152).
  - New outputs: `Output::SasCode(SasCode)`, `Output::SasFailed(SasFailure)` (`NotStarted` at a responder whose step 0 never came), `Output::RoleContention` (the pinned key replaced `ROLE_CONTENTION_REPLACEMENTS` = 3 times within one `rendezvous_timeout`, counting only replacements by a `hello` within `ROLE_CONTENTION_FRESHNESS` = 60 s of the local clock or by an `offer`; the session closes the relay and backs off for one `rendezvous_timeout`).
  - Waiting: without contact, a new session with a new key pair once the key pair is `WAITING_KEY_LIFETIME` (600 s) old, and a `hello` under it when subscribed (spec §13.2).
  - Time: `handle(now, …)` takes the OS clock and uses it as given, for `hello.sent_at`, hello freshness and every deadline, as the TS SDK does (spec §9, §10.1); there is no monotone clamp. Every time-based transition already due (the authorization's expiry, the rendezvous timeout, the waiting key pair's age, the SAS deadline) is applied before the input (spec §13.2, §18).
  - The session passes `Pinning::HelloOrOffer` to the endpoint only as a responder in greeting. Offer resends include the candidate envelopes sent since the offer (spec §13.3). An abandoned attempt drops its SAS state.
  - Accessors: `own_key()`, `peer_key()`, `keys()`, `backing_off()`, `sas_code()`, `sas_failure()`, `max_ciphertext()`; `set_max_ciphertext(n)` lowers the limit, never above the configured one (`salt()` is gone).
- **Driver:** `Driver::with_transports(session, transports, …)` takes the hints of one deployment in order and falls back to the next after a connection failure (a `TransportError` without a relay code), never after an error code; it keeps the hint that worked (`Driver::hint()`). Sends go one at a time, in order (spec §13.3). After the first successful Connect it reads `Info` once, for at most 2 s before it reports that connection's `Subscribed`, and lowers the session's ciphertext limit to `Info.max_ciphertext` (spec §11.5): nothing is sealed before the limit is known; `ClientBuilder::max_ciphertext(n)` configures it where the relay offers no `Info`. `Driver::wait_sas()`, `Driver::sas()`, `Driver::take_events()` and `ClientBuilder::on_event(…)` expose `Event::{Sas, SasFailed, RoleContention, ClockSkew { offset }}`. A `clock_skew` failure ends with `ClientError::ClockSkew { offset }`, the device clock minus the relay's `Date` where the binding exposes it (positive when the device is ahead, as in the TS SDK; spec §9); nothing adjusts timestamps.
- **Presence:** `Presence::{Continuous, Schedule { max_level }, OnDemand}`. The doorbell machine's `MaxLevel` raises the schedule to its fallback level while a subscription is healthy; `Input::FallbackSchedule(Some(level))`, after 5 minutes without one, gives an on-demand session the schedule at its slowest level (`PresenceSchedule::starting_at_max_level`) until `FallbackSchedule(None)`; `Input::DoorbellNotOffered` returns it to the schedule for good when no relay offers the doorbell (doorbell.md §8, doorbell-relay.md §4.5).
- **Builder:** `ClientBuilder::transports(Vec<…>)` for custom hint lists. From a bundle it uses `deployment_hints`: the first hint with a supported binding and an acceptable `base_url`, then the later hints with the same `base_url`.
- **Transports:**
  - `ws`: `tokio-tungstenite` for Connect, using the `Siggy-Auth` header; `reqwest` for Send. `RelayTransport::relay_time()` reads `Date` from `GET /v1/info`. `WsOptions::allow_plain` accepts `http:` only for a loopback host (spec §4.1). With `WsOptions::auth_in_subprotocol`, a Connect whose admission is a `bearer` credential fails with `TransportError::Refused` before anything is sent (binding-https-ws.md §2); `code()` of that variant is `bad_request`, what the relay would answer.
  - `wt`: `wtransport`; `https:` only; no clock.
  - Both expose the same trait, and both accept a custom root certificate or certificate hash for tests.

### `@siggy/client` (TypeScript SDK)

The package entry point, `ts/packages/client/src/index.ts`, is the whole public API; the `exports` map exposes nothing else. `src/testing.ts` fixes key pairs, start sequences, pins and SAS random values for test vectors (spec §10.1). It is not part of the build (`tsconfig.build.json` excludes it; tests import it from `src`), and the classes register its accessors only in `src/internal/test-hooks.ts`, whose registry is `undefined` in a build: the test runner alone replaces that module (the alias in `vitest.config.ts`). `test/build.test.ts` builds the package and checks that the entry point exposes no hook.

```ts
// e2e (spec §9–§11): one object per peer, its own session plus its receiving state.
class SignalingCrypto {
  constructor(room: RoomRef, secret: SignalingSecret, role: Role, options?: { maxCiphertext?; paddingBuckets? });
  // A fresh X25519 key pair and sequence 0; neither can be chosen by the caller (#25).
  readonly publicKey; readonly pinnedKey; readonly referenceTime; readonly nextSequence; readonly maxCiphertext;
  setMaxCiphertext(n: number): void;                  // sealing limit (spec §11.5); opening accepts 49 152 bytes on both paths
  sealHello(sentAt: UnixTime): Uint8Array;            // hello keys, receiver_ephemeral null
  seal(msg: SignalMessage): Uint8Array;               // other types: session keys for the pinned key; padded to buckets
  sealAll(msg): Uint8Array[];                         // fragments (spec §11.5)
  // Receive steps 1–8 of spec §10.5. pinning (default "hello-only"): which messages may pin a new key (spec §10.5 "New keys");
  // the session passes "hello-or-offer" only as a responder in greeting.
  open(envelope, now: UnixTime, path?: "relay" | "data-channel", pinning?: "hello-only" | "hello-or-offer"): Opened | null;
  newSession(): void; eraseEphemeralSecret(): void; eraseSessionSecret(): void; destroy(): void;
  transcriptHash(): Uint8Array | undefined; sasCommitment(ri): Uint8Array; sasCode(ri, rr): Uint8Array;
}
// OpenError { kind, step }, the names of siggy_e2e::OpenError; an invalid fragment fails at step 6, changing nothing.
type OpenErrorKind = "Malformed" | "WrongRole" | "WrongReceiver" | "NotPinned" | "RetiredKey" | "Replay" | "CannotPin" | "Throttled"
                   | "SmallOrder" | "NoSecret" | "Decrypt" | "BadPlaintext" | "WrongKind" | "Fragment" | "Held" | "Stale" | "BeforeReference";
function isCanonicalKey(key: Uint8Array): boolean;   // step 1: bit 255 clear, u < 2^255 − 19 (spec §10.1)
const NEW_KEY_AGREEMENTS_PER_SECOND = 16; FAILED_KEYS = 8;   // spec §10.5 "Cost of new keys" 
type SignalMessage = { type: "hello"; sentAt } | … | { type: "sas"; step: 0 | 1 | 2; value };
const PADDING_BUCKETS = [256, 1024, 4096, 16384, 49136]; RETIRED_KEYS = 64; HELLO_FRESHNESS = 600;
function renderSasCode(code: Uint8Array): string;     // "04HM ASW9"; parseSasCode(text) reverses it
class SasExchange {                                   // siggy_e2e::Sas: start(), receive(step, value) -> SasOutcome, fail(reason)
  constructor(role: Role, keys: { th; code(ri, rr) } | undefined);   // start() is "ignored" once the exchange started or finished
}
type SasFailure = "out_of_order" | "wrong_role" | "conflict" | "commitment_mismatch" | "timeout" | "not_started" | "no_keys";

// session and driver (spec §13, §14, §10.6)
interface SessionConfig { room; role; secret; clock?; maxCiphertext?; paddingBuckets?; timing?; sas?: boolean /* default true */ }
// SessionEvent adds roleContention { backOffUntil }, sas { code }, sasFailed { reason }; SessionOutput adds pauseRelay { until }.
// Session: WAITING_KEY_LIFETIME = 600 000 ms without contact, then a new session (protocol event abandoned, reason "key-age");
// ROLE_CONTENTION_FRESHNESS = 60 s; a responder with sas enabled reports "not_started"; a repeated handover is discarded;
// offer resends include the candidates sent since; setMaxCiphertext(n) lowers the limit, maxCiphertext reads it.
// Every input first applies the time-based transitions already due (key age, rendezvous timeout, back-off end, SAS deadline).
interface DriverOptions { transport: RelayTransport | RelayRoute[]; sas?; paddingBuckets?; maxCiphertext?; admissionRestartAfter?; … }
// The driver reads Info once after the first Subscribed and lowers the limit to Info.max_ciphertext, holding deliveries
// until it answers, at most INFO_WAIT = 2 000 ms, so nothing but hello is sealed before the limit is known; it catches whatever a
// session call throws from a platform callback (an `error` event), and counts only connections that are not closing.
// DriverEvent adds roleContention, sas, sasFailed, clockSkew { offset /* device minus relay, s */, cause } and the terminal
// expired { reason, at }.
function workerTimers(options?): TimerPort & { inWorker; dispose() };   // presence-schedule.md §6

// transports (spec §4.1, §13, §19.5; binding-https-ws.md §1, §5)
interface WebSocketTransportOptions { allowPlain?: boolean /* default false; http: only for loopback */; … }
// WebSocketTransport.connect rejects a bearer admission credential (it would ride in siggy.auth.) with a bad_request
// SiggyError before anything is sent (binding-https-ws.md §2).
interface RelayTransport { …; probe?(): Promise<{ reachable: boolean; status?: number; date?: number }> }
class HandshakeError extends SiggyError {}            // a failed handshake without a relay code
class InsecureTransportError extends Error { reason: "insecure-context" | "plain-url" | "invalid-url" }
function selectRelays(hints, options?): { hint; transport }[];   // the usable hints of the first deployment

// admission (admission-pow.md §5)
class PowProvider { constructor(options?: { bits?; maxBits? /* 24 */; mode?: "async" | "worker" | "sync"; worker?; solver? }) }
class PowDifficultyError extends Error {}; class PowWorkerSolver { solve(requestProof, bits, signal?) }
// buildRequestAuth takes admissionRestartAfter (15 000 ms) and admissionRestarts (3), then AdmissionTimeoutError.

// passkey-derived keys (specs/passkey-keys.md), matching siggy-passkey: the derivation, pair and home labels and the
// fingerprint from the shared vectors, a bundle minted locally, and the browser ceremony (registration with the prf
// extension and a discoverable credential; evaluation with user verification, its flag checked, and a 32-byte result):
// PasskeyRoot (room, fingerprint), PasskeyRoom (bundle), pairRoom, homeLabel, registerPasskey, passkeyRoot,
// PasskeyError, PasskeyLabelError. ts/packages/client/README.md shows their use.
```

- **Layers** mirror the Rust crates: `proto` (with `ring.ts`, the `Ring` codec, and `doorbell.ts`, `DoorbellInfo`), `doorbell` (`keys.ts`: ring keys, the tag and the checks of doorbell.md §5.3 in order; `replay.ts`; `machine.ts`: the sans-IO doorbell machine, the Rust machine's rules), `transport` (`seam.ts`: capabilities and the `DoorbellTransport` interface, specs/transports.md §6; `relay-doorbell.ts`: Listen and Ring over HTTPS + WebSocket with the browser's `{"type":"ping"}` keepalive), and `session` (`driver.ts`: the session and the doorbell side by side, the presence modes `continuous`, `schedule` and `onDemand`).
- **Where it differs from the Rust client,** and why: the driver, not the session, owns the presence schedule and the doorbell's attempts, as the TS driver always held the schedule; a `RTCPeerConnection`'s ICE state reaches the doorbell once handover is done (`disconnected` is unwell, doorbell.md §6.7), which the Rust SDK cannot see; after a refused Listen and its retry the driver asks `GET /v1/doorbell` (doorbell-relay.md §4.5), since a browser cannot read why a handshake failed (the Rust driver reads the Listen's `404` itself; both then stop listening and ringing on that relay, and a session waiting on demand returns to the schedule); a ring's `created_at` beyond 2^53 − 1 is checked as a big integer (`decodeRingWide`) so that the checks keep their order for every valid encoding.

## 14. Test vectors (`vectors/v1/`)

`siggy-vectors` writes deterministic JSON files. Byte strings are lowercase hex, and each file is an array of cases with a `name`.

| File | Covers |
|---|---|
| `cbor.json` | Values, and encodings that must be rejected |
| `request.json` | `RequestAuth`, `RequestProof`, `pk` proofs |
| `room-pk.json` | Capabilities and signatures |
| `passkey-keys.json` | Passkey-derived keys from fixed roots: PRK, `PasskeyInfo` encodings, seeds, keys and `signaling_secret`; locally minted bundles; pair and home labels; refused names, labels and generations; fingerprints (passkey-keys.md §8). Read back by `siggy-passkey` |
| `e2e.json` | X25519 (with small-order keys), canonical key encodings, `master`, hello keys, `SessionTranscript`/`th`, `S` and session keys, nonces, AAD (null and non-null receiver), padding and size buckets, integers up to 2⁵³ − 1 and beyond, sealed `hello` and session envelopes, every receive-step rejection, pinning under each rule of spec §10.5 "New keys" (the `pinning` field; `held_first` for fragments held under a new key), fragments, the short authentication string (commitment, steps, code, rendering, parsing, rules). Checked independently by `dev/vectors/tests/e2e_vectors.rs` |
| `bundle.json` | Credential bundles |
| `message-id.json` | Message IDs and channel inputs |
| `guard.json` | Guard scores |
| `pow.json` | PoW solutions |
| `binding.json` | `Siggy-Auth` values, control frames, error statuses and bodies, WebTransport frames, and `Info` encodings that decoders refuse |
| `schedule.json` | Presence-schedule phase and slots |
| `doorbell.json` | Ring keys, tags, rings and their checks, the relay's doorbell channels, and the Nostr mapping's derivations (the TS SDK skips these until the Nostr transport is built) |

The TS SDK must reproduce every vector.

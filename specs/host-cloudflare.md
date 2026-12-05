# siggy host profile: Cloudflare Workers with Durable Objects

- **Extends:** siggy core protocol v1 ([spec.md](../spec.md))
- **Implementation:** built (`hosts/cloudflare`): signaling and the doorbell over HTTPS + WebSocket; no Admit, so no tickets.
- **Binding:** HTTPS + WebSocket ([binding-https-ws.md](binding-https-ws.md))

A Worker runs the relay logic. One Durable Object per channel holds that channel's WebSockets and broadcasts envelopes to them. On the Workers Free plan, usage beyond the daily allowances fails instead of being billed. The relay therefore has a hard cost ceiling of zero, which suits free public relays (core §17.1).

## 1. Runtime

```text
Cloudflare Workers              Rust via workers-rs (wasm32-unknown-unknown)
Durable Objects                 SQLite-backed class (required on the Free plan); storage never written
Workers secrets and variables   keys and configuration
```

No database is required.

No KV store is required.

No room state is required.

WebTransport is not available on Workers, so this host serves only the HTTPS + WebSocket binding.

## 2. Secrets and configuration

Secrets:

```text
K_channel
K_ticket, per key_id           ; stable for at least the maximum ticket lifetime
admission scheme secrets       ; as the enabled scheme documents list them
```

Variables:

- the admission policy. As built: `POW_BITS`, `pow` on Connect and on Listen (conferring the Listen age), and `SEND_POW_BITS`, `pow` on Send and on Ring. The host ships requiring `pow`: `wrangler.toml` sets `POW_BITS` to 16 and `SEND_POW_BITS` to 10 (core §21: a host without counters requires at least `pow` on Connect). A private deployment sets them to 0 by hand. The doorbell's lists follow their core counterparts, as on the standalone host (host-standalone.md §7), and `DoorbellInfo.policy` reports them (doorbell-relay.md §5.1, §6). Clients read the offers from `Info` and `DoorbellInfo`. `hosts/cloudflare/README.md` lists every variable;
- static bearer token hashes;
- the operator blocklist: source prefixes, and SHA-256 hashes of `canonical(RoomRef)` (core §17);

## 3. Components

### 3.1 Front Worker

The Worker handles every client request:

- CORS preflight;
- `GET /v1/info`, when offered;
- Admit, including a grant scheme's third-party calls, made as Worker subrequests;
- the Connect upgrade;
- Send.

It runs the relay core: authentication, admission, envelope checks and the conformance test. It derives `channel_id` (core §8).

It then talks to the **channel object** named `base64url(channel_id)`, through a Durable Object binding:

- **Connect:** the Worker builds an internal request carrying the WebSocket upgrade, the connection's role and its `expires_at`, and passes it to the channel object. It never copies client headers into internal requests.
- **Send:** the Worker passes the envelope and its `message_id` to the destination channel's object.

Durable Objects are reachable only through bindings, never directly from the internet. Channel names never leave Cloudflare.

### 3.2 Channel object

The channel object does the following:

- **Accept.** It first arms its alarm for the new `expires_at` (Lifetime, below), so that a failure to arm answers the Worker with nothing held (docs/security/doorbell-and-workers.md #36). It then accepts the WebSocket through the hibernation API (`acceptWebSocket`) and stores `expires_at` as the socket's attachment, and sends the `subscribed` text frame; if either fails, it closes the socket again. The socket is registered for broadcasts before that frame goes out, as core §12.1 requires.
- **Broadcast.** It sends each published envelope as a binary frame to every open socket. It keeps a short in-memory ring of recent `message_id`s for duplicate suppression. The ring is lost when the object is evicted, so suppression is best-effort, like Fanout's.
- **Lifetime.** It keeps one alarm, set to the earliest `expires_at` among its sockets. When the alarm fires, it closes expired sockets with `session_expired`, then re-arms for the next expiry.
- **Client frames.** A `{"type":"ping"}` frame is ignored. Any other client frame closes the connection with `bad_request`. So does a ping beyond the socket's budget: a burst of 4, then one per 15 s, the rate binding-https-ws.md §5 allows, kept in the socket's attachment so that hibernation does not refill it. Every client frame that reaches an object wakes it and is billed as an incoming WebSocket message (§5), so without the budget one admitted connection could spend the daily allowance alone.
- **Limits.** It counts its own sockets and refuses connections beyond its limit with `rate_limited`. A channel holds the connections of one role in one room, so this is exactly the per-role room limit of core §16: 4 by default, for 4 + 4 per room.
- **Replays.** It remembers the `(credential_hash, request_nonce)` of each Connect it accepts, in memory, for `W + F` (core §9), and refuses a repeat with `unauthorized`; the front Worker passes the pair and `W + F` with the subscription. The doorbell object does the same for Listens. At most 256 requests per object are remembered: when all are within their horizon, a new subscription gets `rate_limited`, as the standalone host answers when its cache is full. The memory is lost when the object is evicted or hibernates: a Connect replayed after that, within its timestamp window, is accepted. The check is therefore best effort.

The channel object keeps no storage. Its sockets and their attachments are transient connection state, which the platform holds while the object hibernates.

### 3.3 Doorbell object (optional)

A relay that offers the doorbell ([doorbell-relay.md](doorbell-relay.md)) holds each doorbell channel's Listen sockets in a Durable Object named `base64url(doorbell_id)`, hibernated like the channel object's. It answers browsers' `{"type":"ping"}` through `setWebSocketAutoResponse`, so that a waiting peer's keepalives do not wake it, and it never uses timers. doorbell-relay.md §8.1 specifies it, with what Cloudflare's documentation says about hibernation and billing, and the one point it leaves open: whether automatic responses count as billed requests.

### 3.4 One class per kind of channel

The channel objects are two Durable Object classes (`hosts/cloudflare/src/objects.rs`), bound as `SIGNAL_CHANNELS` and `DOORBELL_CHANNELS`:

- `SignalChannel`: Connect sockets and envelopes (§3.2);
- `DoorbellChannel`: Listen sockets and rings (§3.3), the ring rate, and the automatic `{"type":"pong"}`.

An automatic response belongs to the whole object, set on its state. One class serving both kinds would answer `{"type":"ping"}` on Connect too, which binding-https-ws.md §5 leaves unanswered, or would have to remember across hibernation which kind each instance is. Two classes cost one more binding and migration entry, nothing at run time. The two namespaces are also apart: a doorbell id and a channel id can never name the same object.

The front Worker reaches an object only through its binding, with two internal requests that it builds itself and that never copy a client's header:

```text
GET  https://channel.internal/subscribe   Upgrade: websocket, x-siggy-expires-at, [x-siggy-subprotocol: siggy.v1]
       → 101 with the socket; 429 when the channel holds its limit of sockets
POST https://channel.internal/publish     x-siggy-message-id; the envelope or ring as the body
       → 202 (published, or suppressed as a duplicate); 429 over the ring rate
```

The object answers the 101 itself, `Sec-WebSocket-Protocol: siggy.v1` included when the client offered the `siggy.auth.` subprotocol (binding-https-ws.md §2). A failure to reach an object is `unavailable` (§5): on the Free plan, Durable Object operations fail once the day's allowance is spent, and that is all a Worker sees of it.

Each socket's attachment is its `expires_at` and its ping budget (§3.2). The object keeps one alarm at the earliest `expires_at` and closes expired sockets with `session_expired` when it fires. Counts are exact (the platform's own list of the object's sockets); duplicate suppression (core §9) and the ring rate live in the object's memory and are lost when it hibernates.

## 4. Limits and admission

Channel objects give exact per-role room counts (§3.2). Per-source limits need extra machinery: a Durable Object per source prefix, or a Cloudflare rate-limiting binding where available.

- Sources are keyed by prefix, not by address. For IPv6 that means several prefix lengths, such as /64, /56 and /48, since one client can hold a whole /64.
- Without such machinery, the host applies the core's rule for hosts without counters to sources: it SHOULD require inline admission on Connect (core §16).

**Replays.** The core's nonce cache (core §9) needs memory that sees every request it covers.

- The channel object sees its channel's Connects, and the doorbell object its channel's Listens, and each remembers them (§3.2). Like the `message_id` ring, that memory is lost when the object is evicted or hibernates, so replay detection is best-effort.
- A replayed Send carries the same envelope, which the destination object's `message_id` ring suppresses.
- Admit runs in the Worker, which has no such memory. A replayed Admit yields another ticket for the same peer, which only that peer's credential can use. A paid grant cannot be spent twice (core §7.4).

**Slow requests.** A Worker that waits for a request body uses no CPU time, and Workers are not billed for duration, so a trickled body costs the operator little beyond the request itself.

- A Send or a Ring passes the deployment's allowance and the doorbell-only check before its body is read. The Worker then rejects a `Content-Length` above the limit (the Send body, or 32 bytes for a Ring) before reading, and reads the body as a stream, refusing it as soon as it passes the limit, so a refused body is never buffered ([binding-https-ws.md](binding-https-ws.md) §9).
- The Worker sets no body timeout of its own: the platform's client timeouts bound the wait.
- Unauthenticated requests never reach a channel object.

**What the standalone host does that this host does not.** The security reviews' fixes (docs/security/README.md) gave the standalone host defences against exhaustion before authentication ([host-standalone.md](host-standalone.md) §5). This host shares everything that lives in relay-core and the binding: the timestamp window with its future skew (`TIMESTAMP_WINDOW`, `FUTURE_SKEW`; core §9), integers at most 2⁵³ − 1 in every decoder (core §5, §10.3), strict, canonical Ed25519 keys (room-pk.md §8), the request-size limits, `pow` on Send and Ring (`SEND_POW_BITS`) as on Connect and Listen (`POW_BITS`), the refusal of a `bearer` credential in the `siggy.auth.` subprotocol (binding-https-ws.md §2), and the Ring checks of doorbell-relay.md §4.3. Exact per-role room counts come from the channel objects (§3.2). The rest has no equivalent here:

| Standalone defence (host-standalone.md §5) | On Workers |
|---|---|
| QUIC stream and credit limits, pending-handshake caps, QUIC Retry | none needed: no WebTransport (§1) |
| Global connection ceiling, TCP connections per source, HTTP connection age and response write time | the platform's; the Worker holds no sockets of its own |
| Connections, connects, sends and sends in flight per source; bytes per source and per room | none: no per-source counters (above). Hence `POW_BITS` and `SEND_POW_BITS` for a public deployment (core §16, §21) |
| Send body time | the platform's client timeouts (above) |
| Nonce cache for Connect, Send, Listen and Ring (core §9) | best effort: Connects and Listens per channel object, in memory and lost on eviction or hibernation (§3.2); a replayed Send or Ring is suppressed by its `message_id` for 60 s instead of refused |
| Ping budget on a WebSocket | the same budget per socket, in its attachment (§3.2), for every ping that reaches an object; a doorbell object's exact `{"type":"ping"}` is answered by the platform without waking it (doorbell-relay.md §8.1), and never reaches it |
| Blocklist of address prefixes and rooms (spec §17) | none in the host; Cloudflare's WAF rules can block addresses |
| `--public` preset, startup warnings | set `POW_BITS`, `SEND_POW_BITS` and `GUARD = "enforce"` by hand |

## 5. Cost

Workers Free plan allowances, per day, reset at 00:00 UTC:

| Resource | Allowance |
|---|---|
| Worker requests | 100 000, at most 10 ms of CPU each |
| Durable Object requests | 100 000 |
| Durable Object duration | 13 000 GB-s |

- Incoming WebSocket messages are billed at 20 messages per request.
- Hibernating objects are not billed for duration.
- **Beyond an allowance, further operations fail until the reset.** Abuse can take a free relay offline for the rest of the day, but cannot cost money.
- On the paid plan, overage is billed without a cap, which brings back the exposure described in core §17.1.

Rough capacity on the Free plan:

- A rendezvous costs about 10 Worker requests and 13 Durable Object requests, measured locally (§5.1): about 10 000 rendezvous a day on the Free plan.
- A peer waiting on the presence schedule ([presence-schedule.md](presence-schedule.md)) costs about 270 requests per day.
- A peer waiting on the doorbell holds a hibernated Listen socket: about 6 connections a day at a 4-hour age, plus the schedule at level 6 as its fallback (doorbell-relay.md §8.1).

Per-request verification (Ed25519, PoW, the conformance test) fits well within 10 ms of CPU (§5.1).

### 5.1 Measured locally (2026-12-05)

Under `wrangler dev` (wrangler 4.165.0, workerd 1.20261118.1) on Linux, counted from the local runtime's request log and the channel objects' events (`LOG_OBJECT_EVENTS`, `hosts/cloudflare/test-local.sh`). The local runtime bills nothing; these are the counts a deployment would be billed for, by the rules above, as far as those rules are stated (§9 lists what is not).

**Requests per rendezvous.**

| Run | Worker requests | Durable Object requests |
|---|---|---|
| Two browsers, signaller only (the example's e2e test: three rendezvous, one of them a host that closes its tab and comes back) | 30 in all, 10 per rendezvous: 7 Connect, 17 Send, 6 CORS preflights (one per new browser context and path; cached for an hour after) | 24 internal requests (one per Connect and Send), and per Connect one alarm at its expiry and one close event: about 12.7 per rendezvous |
| Rust client, doorbell: the waiter's own first attempt, 45 s on the doorbell alone, the second peer's start, ring and handover (one rendezvous) | 17: 3 Connect, 2 Listen, 3 Ring, 9 Send | 17 internal requests, then an alarm per Connect and per Listen at its expiry |

So about 10 Worker requests and 13 Durable Object requests per signaller rendezvous: about 10 000 rendezvous a day on the Free plan, bounded by Worker requests, or 7 800 by Durable Object requests. A Connect's alarm fires at its `expires_at` even when the client closed earlier (the object does not delete it, which would be a storage write).

**Per Listen and per day of waiting.** A Listen is one Worker request and one Durable Object request when it opens, one alarm when it expires, and one close event when the client renews before that. Held, it costs nothing locally: during the 45 s the Rust client waited, with a WebSocket Ping frame at 30 s, its doorbell object logged no event, and the ring woke it: it started again holding the socket (hibernated, then woken) and delivered the ring. A browser's `{"type":"ping"}` never reached the object either: the platform's automatic response answered it (the wire case of the browser keepalive; only the client's invalid `{"type":"pong"}` reached the object, which closed the socket). A waiting peer at the defaults (4-hour Listens) therefore costs 6 Worker requests and at most 18 Durable Object requests a day, plus its schedule at level 6, plus, if automatic responses are billed (unsettled, doorbell-relay.md §8.1), at most 144 for a browser.

**Processor time per request** of the relay pipeline (`hosts/cloudflare/examples/cpu.rs`: relay-core as the Worker runs it, without the JavaScript glue, the runtime's parsing and the call to the object), as wasm32-wasip1 in V8 (Node 24, the engine of Workers), three runs:

| Operation | µs per request |
|---|---|
| Connect, `pk` (CBOR, two Ed25519 verifications, channel HMAC); with `pow` the same | 211 to 222 (one run 381) |
| Send, `pk`, 144 B / 1 KiB / 16 KiB / 48 KiB ciphertext, with the conformance test | 215 to 314 / 223 to 451 / 310 to 320 / 500 to 525 |
| Listen, `pk` (with `pow` the same); Ring, `pk` | 209 to 430 |

Natively on the same machine each is about 2.5 times faster (Connect 83 µs, Send 48 KiB 145 µs). The worst case, a Send of 48 KiB, is about 0.5 ms: about 20 times inside the Free plan's 10 ms. A deployment's dashboard settles it (§9).

**Size.** The Worker is 1 109 949 bytes of WebAssembly (305 601 gzipped) and 30 800 bytes of generated JavaScript (7 383 gzipped), built without `wasm-opt`. The Free plan allows 64 MiB uncompressed and states no compressed limit (Workers, *Limits*, developers.cloudflare.com/workers/platform/limits/, modified 2026-11-25).

## 6. Implementation notes

- **Rust, all of it.** `hosts/cloudflare` (`siggy-host-cloudflare`) is the Worker and both Durable Object classes, built for `wasm32-unknown-unknown` with Cloudflare's `worker` crate 0.9.0 (workers-rs) and `worker-build` 0.9.0, which generates the only JavaScript: wasm-bindgen's glue and a shim that exports the classes. relay-core runs in the Worker as it is.
- **Whether workers-rs reaches the hibernation interface, answered (2026-12-05): it reaches all of it that the host needs; nothing was added.** In `worker` 0.9.0 (crates.io, 2026-11-11; docs.rs, read 2026-12-05):
  - `State::accept_web_socket` and `accept_websocket_with_tags` (`acceptWebSocket`), `get_websockets` and `get_websockets_with_tag`, `get_tags`;
  - `WebSocket::serialize_attachment` and `deserialize_attachment` (attachments: at most 16 384 bytes serialized, Durable Objects, *Use WebSockets*, modified 2026-11-18);
  - `State::set_websocket_auto_response` with `WebSocketRequestResponsePair::new(request, response)`, and `get_websocket_auto_response`;
  - `Storage::set_alarm`, `get_alarm`, `delete_alarm`, and the `alarm` handler;
  - the hibernation handlers `websocket_message`, `websocket_close` and `websocket_error` of the `DurableObject` trait, which the `#[durable_object]` macro exports as `webSocketMessage`, `webSocketClose` and `webSocketError` (`worker-macros/src/durable_object.rs`, workers-rs main branch, read 2026-12-05).

  Not bound by `worker` 0.9.0, and not needed: `getWebSocketAutoResponseTimestamp` and `set`/`getHibernatableWebSocketEventTimeout` (Durable Objects, *Durable Object State*, modified 2026-09-30). Should they be needed, `State::as_raw` hands out the underlying `DurableObjectState` for a binding written in Rust with wasm-bindgen.

  One trap: `Storage::set_alarm` takes `impl Into<ScheduledTime>`, and a bare integer converts as an offset from now, not a time. The host passes a `Date`. The fallback S22 named, a channel object in TypeScript, is not used.
- **Hibernation, seen locally.** Under `wrangler dev` (wrangler 4.165.0, workerd 1.20261118.1) an object that holds only idle sockets is evicted, and the next event starts it again with its sockets and their attachments: the Rust client's Listen, held 45 s with a Ping frame at 30 s, was rung through an object that started holding that one socket, and delivered (§5.1; `hosts/cloudflare/test-local.sh` with `LOG_OBJECT_EVENTS`).
- **Build target.** The relay core, room security and admission crates build for `wasm32-unknown-unknown` as well as `wasm32-wasip1`.
- **Logging.** Workers Logs, Tail Workers, Logpush and any WAF or firewall logging MUST NOT include the `Siggy-Auth`, `Sec-WebSocket-Protocol` or `Cookie` request headers, native grant headers, or request bodies (core §3.2, [binding-https-ws.md](binding-https-ws.md) §2). Envelopes are never kept beyond delivery (core §19). `wrangler.toml` turns Workers Logs off; the host logs only configuration errors and, when asked (`LOG_OBJECT_EVENTS`), the channel objects' events as counts. `wrangler tail` and Tail Workers receive each request's headers: the platform redacts by default those whose name contains `auth`, `key`, `secret`, `token` or `jwt`, and cookies, so `Siggy-Auth` is redacted, but not `Sec-WebSocket-Protocol`, which carries a browser's credential in the `siggy.auth.` subprotocol, and `getUnredacted()` returns them all (Workers, *Tail Handler*, modified 2026-06-15). An operator who tails a deployment sees browsers' credentials, which can be replayed within the timestamp window wherever the repeat check has forgotten them (§3.2).
- **Local development.** `wrangler dev` runs the Worker and its Durable Objects locally, with no account. `hosts/cloudflare/README.md` has the commands; `hosts/cloudflare/test-local.sh` runs the host-independent wire cases and the Rust client's doorbell rendezvous against it, and `SIGGY_E2E_RELAY=cloudflare` the example's two-browser test.

## 7. Deployment recipe (informative)

```text
cd hosts/cloudflare
pnpm exec wrangler deploy
head -c 32 /dev/urandom | od -An -tx1 | tr -d ' \n' | pnpm exec wrangler secret put K_CHANNEL
    → https://siggy.<account>.workers.dev       (or a custom domain)
```

`hosts/cloudflare/README.md` lists the tools and every variable. This build offers no Admit, so it needs no `K_ticket`.

Bundles carry `[0, "https://siggy.<account>.workers.dev", null]`.

**Future optimization.** On this host, allowing Send over the WebSocket would make sends about 20 times cheaper, because incoming WebSocket messages are billed at 20:1. It would need an extension to the HTTPS + WebSocket binding, for example a binary frame carrying a `SendRequest` as on the WebTransport binding. It is not specified.

## 8. Behind a Cloudflare payment proxy (informative)

Cloudflare publishes proxy templates for x402 and for MPP. Each sits in front of an origin and requires payment, for configured path patterns (`PROTECTED_PATTERNS`), before a request reaches the origin. A relay deployed behind one delegates admission to the proxy.

- The proxy Worker fronts the siggy Worker. The siggy Worker is reachable only through the proxy: it has no public route or `workers.dev` subdomain, or it uses a gateway secret.
- siggy's policy uses the `upstream` admission scheme ([admission-upstream.md](admission-upstream.md)) for what the proxy prices.

| Variant | Priced by the proxy | siggy policy | Clients |
|---|---|---|---|
| Per session (RECOMMENDED) | `/v1/r/*/admit` | `grants`: `upstream`; `connect`, `send`: `ticket` | browsers and native |
| Per request | `/v1/r/*/admit`, `/connect`, `/send` | every list: `upstream` | native only |

**Per session.**

- The client pays on Admit through the proxy's own 402 flow. Admit is an ordinary `fetch`, so existing x402 and MPP client libraries work unchanged.
- The client receives a ticket for Connect and Send.
- Connect and Send pass the proxy unpriced. siggy checks the ticket with one MAC.

**Per request.**

- Every Connect and Send is a paid request, and no unpaid request reaches siggy.
- Browsers cannot attach payment headers to a WebSocket upgrade, so this variant is for native clients only.
- Each signaling message becomes a payment. On on-chain rails that means seconds of settlement and a fee per message.

**MPP session cookie.** The MPP proxy issues a one-hour session cookie after payment, and later requests that carry it pass without paying again.

- A browser sends that cookie on the WebSocket upgrade only when the relay is on the same site as the app.
- Across sites, third-party cookie restrictions apply.
- siggy itself never uses cookies, and ignores this one ([binding-https-ws.md](binding-https-ws.md) §8).
- The cookie is set on the relay's host name, which the binding advises keeping cookie-free. The per-session variant needs no cookie.

**Risk.**

- An unpaid request stops at the proxy with a 402, and siggy never runs for it. The proxy is still a Worker in the operator's account, so that request counts toward the Workers allowance: toward the daily cap on the Free plan, and billed at the Workers rate on the paid plan. That is the cheapest possible point at which to reject it.
- In the per-session variant, unpriced Connect and Send requests also reach siggy. A request without a valid ticket is rejected after one MAC check.

**Compatibility.** A payment proxy gives no free, permissionless tier. `pow`, and any other anonymous admission, needs traffic that the proxy does not price. Offering both brings back unpaid requests.

**To verify in a spike.** Whether the templates:

- forward WebSocket upgrades;
- can target a service binding;
- let unlisted routes through unpriced (documented for x402).

## 9. What only a real deployment settles

The local runtime runs the same code, but bills nothing, enforces no allowance and measures no processor time per request. With a deployment and its dashboard (which needs a Cloudflare account), these remain to read:

**First deployment (2026-12-05).** A Workers Free deployment of the tree as of that day, before the repository was published, on a custom domain, with `POW_BITS = 16`, `SEND_POW_BITS = 10`, the doorbell on and every other variable at its default. The checks read its offers and solve its `pow` (`hosts/cloudflare/README.md`, *Check a deployment*). Settled from outside so far:

- `Info` offers `pow` at 16 bits on Connect and 10 on Send, `DoorbellInfo` the same on Listen and Ring. A query string on either is ignored, as the binding intends (binding-https-ws.md §1).
- The wire cases that need no signed request pass against it: `info`, `doorbell_info`, `missing_and_duplicate_auth`, `auth_in_query_string_rejected`, `unknown_paths_schemes_and_admit`, `cors_preflight`.
- Every signed request from the checking machine was refused with `clock_skew`: its clock ran 246 s behind the platform's `Date`. The other wire cases, the doorbell rendezvous and the browsers' test wait for a run from a synchronized clock.
- On the checking machine, with no relay: solving 16 bits takes 3.0 ms natively (median of 64 solves; 0.08 to 11.7 ms) and 18 to 29 ms in Chromium, in the SDK's worker (medians of 20 solves in four runs; 10 to 127 ms).

- [ ] The e2e test of two browsers (`SIGGY_E2E_RELAY=https://…`) and the wire cases (`SIGGY_WIRE_RELAY=https://…`) pass against it.
- [ ] Processor time per request in the dashboard (Workers metrics, CPU time percentiles) against the 10 ms of the Free plan, for Connect, Send at 48 KiB, Listen and Ring; and the Worker's startup time against its 1 s limit.
- [ ] Requests per rendezvous and per Listen in the dashboard (Workers requests, Durable Objects requests), against §5's counts from the local run.
- [ ] Whether an automatically answered `{"type":"ping"}` is billed as an incoming WebSocket message (doorbell-relay.md §8.1): a browser Listen held an hour with its 30 s keepalive, and the Durable Objects request count before and after.
- [ ] Whether protocol Ping frames keep a hibernated socket without a wake or a billed request (the documentation says so): a native Listen held an hour.
- [ ] How long Cloudflare keeps an idle WebSocket (not stated in its documentation): a Listen with keepalives off, timed until it closes.
- [ ] Duration (GB-s) while listeners hibernate: an hour with a few Listens and nothing else, read in the dashboard; expected zero.
- [ ] Over the allowance: what a client sees from the Worker (error 1027, no siggy body) and from a Durable Object whose allowance is spent (the Worker's `unavailable`). On a deployment of one's own, by spending the allowance on purpose, or by reading the daily counts near the limit.
- [ ] Alarms: that one alarm per object closes expired sockets on time, and whether `setAlarm` counts as a row written in the Free plan's SQLite storage allowance.
- [ ] The Worker's size as deployed (`wrangler deploy` prints it), with and without `wasm-opt`.

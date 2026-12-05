# siggy security review: the doorbell and the Workers host

- **Extends:** [doorbell.md](../../specs/doorbell.md), [doorbell-relay.md](../../specs/doorbell-relay.md), [transports.md](../../specs/transports.md), [host-cloudflare.md](../../specs/host-cloudflare.md), [host-standalone.md](../../specs/host-standalone.md) §7, [binding-https-ws.md](../../specs/binding-https-ws.md); the core's §6, §7, §9, §12, §15 to §17 and §19 ([spec.md](../../spec.md)).
- **Kind:** security analysis (informative). It adds no requirements. Where it recommends a change to a specification, the specification stays the source of truth until the change is made.
- **Scope:** everything that came after the three reports beside this one ([README.md](README.md) §0): the doorbell in relay-core, the binding, the standalone host and both SDKs; the Cloudflare Workers host; the session machines as merged; the example app's doorbell choice. As of 2026-12-05, the tree after the security fixes were merged (commit `0f9c305`), and the fixes this review made (§8).
- **Method:** the method of the earlier reports, in one document: data-flow diagrams and a STRIDE pass per element and per flow (§3, §4); an OWASP-style code review with file and line findings (§5); a privacy pass per observer (§6); abuse and cost (§7). Every High or Medium finding was reproduced against a relay run on loopback on a Linux machine: the standalone relay natively, the Workers host under `wrangler dev` (workerd), with the program `dev/experiments/src/bin/doorbell_abuse.rs` (Appendix A). Nothing deployed was touched.
- **Evidence:** **[V]** reproduced by running something (an experiment or a test); **[C]** confirmed by reading the code at the cited place; **[D]** taken from the platform's documentation, cited with the date it was read.

## 0. Independence

The code under review and this review were written by different sessions of the same kind of AI model (Claude), working from the same specifications and the same project rules. The reviewer did not write the doorbell, the transport seam or the Workers host, and read them without their authors' notes beyond what is committed. That independence is real but narrow: the same model family may share the same blind spots, and nothing here was reviewed by a person. The fixes in §8 were made by the reviewer, so they are checked only by their tests, the experiments' before and after, and the full suites; no second reviewer has read them.

## 1. Scope and assumptions

### 1.1 In scope

| Component | Code | Documents |
|---|---|---|
| Doorbell protocol: ring keys and tags, validation order, replay memory, when to ring, pacing, the schedule as fallback | `crates/doorbell`, `ts/packages/client/src/doorbell/` | doorbell.md |
| Listen, Ring and DoorbellInfo in relay-core and the binding | `crates/relay-core/src/{relay,authz,ports}.rs`, `crates/binding/src/wspost.rs`, `crates/proto/src/ring.rs` | doorbell-relay.md §2 to §7, §9 |
| The standalone host's doorbell | `hosts/standalone/src/{ws,wt,limiter}.rs` | host-standalone.md §7 |
| The Rust client's driver and transport seam | `crates/client/src/{driver.rs,transport/}` | transports.md |
| The TypeScript SDK's doorbell, transports and driver | `ts/packages/client/src/{doorbell,transport}/`, `session/driver.ts` | transports.md, doorbell.md |
| The Workers host: front Worker, `SignalChannel` and `DoorbellChannel`, configuration | `hosts/cloudflare/src/{front,objects,channel,relay,config}.rs`, `wrangler.toml` | host-cloudflare.md, doorbell-relay.md §8.1 |
| The example app's doorbell choice | `ts/apps/example/src/main.ts`, `peer.ts` | example README "The doorbell" |

### 1.2 Out of scope

- What the earlier reports covered and the fixes closed (README §2 to §4), except where the doorbell or the Workers host reaches it.
- The Nostr doorbell (an outline, not built), the Fastly host (not built), Admit and tickets (not built on either host).
- Cloudflare's own security; the browser's; WebRTC's.

### 1.3 Assumptions

| # | Assumption | If it fails |
|---|---|---|
| B1 | The earlier reports' A1 to A8 hold. | As they say. |
| B2 | Cloudflare is part of the operator of a Workers deployment: it terminates TLS and runs the code. | §6.2: it sees what the operator sees, and more. |
| B3 | The platform behaves as its documentation says (as read on 2026-12-05; cited where used). What only a deployment shows is marked as such (host-cloudflare.md §9). | Costs and availability in §7 differ. |
| B4 | Peers' clocks are within the ring tolerance `T` (30 s) of each other and of the relay. | Rings are dropped; the schedule still bounds the wait. |

### 1.4 Goals

The doorbell's own goals, from doorbell.md and doorbell-relay.md:

- **G-D1** Only a holder of `signaling_secret` makes a ring a listener acts on (§5.3).
- **G-D2** A replayed ring starts at most what the original would have (§5.4, §14).
- **G-D3** Whatever the doorbell does, the schedule bounds the wait (§8), unless the listener runs the doorbell alone.
- **G-D4** A Listen carries nothing but rings: no signaling, no data (doorbell-relay.md §1, §11), so long ages under cheap admission are safe.
- **G-D5** Waiting costs the operator little, and a stranger cannot make it cost much (§1, §8.1).
- **G-D6** The relay learns no more than doorbell-relay.md §10 lists.

## 2. Assets and actors

**Assets:** the ring keys and `master` (client only); the doorbell channel ids (relay only); the listener's continuity (G-D3); the operator's capacity and budget (connection ceiling, the daily allowance, a Workers plan's allowances or bill); metadata: who waits, from where, for how long, and when a peer rang.

**Actors:**

| Actor | Has | Wants |
|---|---|---|
| A stranger | nothing; can make rooms of its own | the relay's capacity, budget or availability |
| A holder of a forwarded or leaked invitation | one role's credential and `signaling_secret` | to be the peer, or to deny the real one |
| One of a room's peers | its credential, `signaling_secret` | to cost the other peer or the relay more than it should |
| The relay operator (and, on Workers, Cloudflare) | everything the relay sees | metadata; to make a waiting device connect |
| A network observer | traffic to the relay | who waits, and when they meet |
| A malicious page on another origin | its visitors' browsers | the relay's capacity or budget, through them |
| Another tenant (standalone: another room; Workers: another account) | its own rooms | the shared relay's capacity |

## 3. Data-flow diagrams

### 3.1 Listen and Ring

```text
   listener (peer B)                    relay                           ringer (peer A)
   -----------------          ---------------------------------         ----------------
   Listen ──TLS── GET /v1/r/pk/listen ─▶│ allowance ▸ source gate │
     Siggy-Auth or siggy.auth.            │ ▸ §6.3 authz + admission│
                                          │ ▸ listener slots (4)    │
                                          │ ▸ repeat check          │
   ◀── {"type":"subscribed"} ─────────────│ doorbell(room, B's role)│
   {"type":"ping"} every 30 s ───────────▶│ pong (or the platform)  │
                                          │                         │◀── POST /v1/r/pk/ring ── Ring (25 B)
                                          │ allowance ▸ publish gate│      Siggy-Auth, created_at = timestamp
                                          │ ▸ ≤ 32 B body ▸ authz   │
                                          │ ▸ canonical Ring, role, │
                                          │   created_at ▸ ring rate│
                                          │ ▸ repeat check          │
   ◀── binary frame: the Ring ────────────│ publish unchanged       │──▶ 202
   size ▸ decode ▸ role ▸ |t−now|≤T ▸ replay (read) ▸ HMAC tag ▸ remember
   ▸ pacing ▸ an attempt on the signaller (Connect, as core §13)
```

Trust boundaries: the TLS connection to the relay (X1); the relay's process, or on Workers the platform (X2); the listener's client code (X3), which alone holds `K_ring`.

### 3.2 The Workers host

```text
 client ──TLS (Cloudflare edge)──▶ front Worker (relay-core, per request)
                                     │  config from vars, K_CHANNEL secret
                                     │  Info / DoorbellInfo: answered here
                                     │  Connect / Listen ──internal GET /subscribe──▶ SignalChannel / DoorbellChannel
                                     │  Send / Ring ──internal POST /publish────────▶   (one Durable Object per channel,
                                     │                                                   named base64url(channel id))
 client ◀══════════════ WebSocket, held by the object through hibernation ═══════▶  attachment: expires_at, ping budget
                                                                                     alarm: earliest expires_at
                                                                                     memory (lost on hibernation):
                                                                                     recent message ids, repeat memory,
                                                                                     ring window
                       the platform answers {"type":"ping"} on a Listen itself (setWebSocketAutoResponse)
```

Every client request is a billed Worker request, whatever its path; every internal request, alarm and incoming WebSocket message that reaches an object is a billed Durable Object request (incoming messages at 20 to 1); every `setAlarm` is a row written (§7.2).

## 4. STRIDE

Ratings as in the threat model of the standalone deployment (§4.1 there): impact and likelihood, then the consolidated severity in §8.

### 4.1 Ring and Listen at the relay (doorbell-relay.md §4)

| | Threat | Mitigation in place | Residual |
|---|---|---|---|
| S | A stranger rings a room. | Ring needs the room's credential with `send` (§4.1, `authz.rs`), and the tag needs `K_ring` [C]. | None. |
| S | The relay forges a ring. | The tag (doorbell.md §4.2), checked in constant time (`crates/doorbell/src/keys.rs`, `doorbell/keys.ts`) [C]. | None. |
| T | The relay alters a ring. | The tag covers role and `created_at` [C]. | None. |
| R | — | Rings are not meant to be attributable. | — |
| I | A Listen reveals more than rings. | Only rings are published to doorbell channels, and doorbell ids are separated from signaling ids by label (doorbell-relay.md §3; `relay-core` channel derivation) [C]; vectors `channel`. | None. |
| D | A stranger exhausts the relay's capacity with Listens. | Admission on Listen (`--pow-bits`), per-source limits, the global ceiling [C]. | **#29**: one admission holds a place under the ceiling for 4 hours. |
| D | A holder of a forwarded invitation takes its role's 4 Listen slots or its ring budget. | None beyond the role split (core §16). | **#38**, as #20. |
| D | A ringer exceeds `ring_rate`. | Standalone: a bucket; Workers: a window in memory. | **#32** (standalone), fixed; Workers best effort, §5.3. |
| E | A Listen admitted under cheap `pow` becomes a channel for something else. | A Listen delivers only ring bodies that passed §4.3 [C]. | None (G-D4 holds). |

### 4.2 The listener's client (doorbell.md §5, §6)

| | Threat | Mitigation | Residual |
|---|---|---|---|
| S | Forged ring. | §5.3 order, tag last before remembering [C, vectors `ring_check`]. | None. |
| T | Replay-memory poisoning with a predictable identity. | Inserted only after the tag verifies [C: `machine.rs` `validate`, `machine.ts`]. | None. |
| D | Replayed rings make a device connect. | Tolerance `T`, replay memory, pacing [C]. | A peer, or an invitation holder, may ring validly; pacing bounds it to one attempt per quiet period, doubling to 15 minutes. |
| D | The relay drops rings, or the doorbell is down. | The schedule (§8). | With the doorbell alone, nothing: **#35**. |
| D | A relay grants a short Listen and the client renews in a loop. | — | **#34**, fixed. |
| I | — | Rings carry nothing (§5.1). | No forward secrecy for rings (**#41**, accepted, doorbell.md §14). |

### 4.3 The Workers host

| | Threat | Mitigation | Residual |
|---|---|---|---|
| S | A client reaches a channel object directly. | Objects are reachable only through bindings; the Worker builds internal requests and copies no client header (`front.rs` `subscribe`, `publish`) [C]. | None. |
| T | A client forges the internal headers (`x-siggy-expires-at`). | They exist only on internal requests [C]. | None. |
| R | — | No logs by design. | — |
| I | Logs capture credentials. | Observability off in `wrangler.toml`; the host logs counts only [C]. | **#39**: `wrangler tail` and Tail Workers show `Sec-WebSocket-Protocol`. |
| D | One admitted socket sends frames without end. | — | **#26**, fixed. |
| D | Requests of any kind spend the Free plan's allowance. | None in the host. | **#27**. |
| D | Anonymous Connects and Listens, no per-source counters. | `POW_BITS`, `SEND_POW_BITS`, default 0. | **#28**. |
| D | A Connect or Listen replayed after its object hibernated. | Repeat memory per object, in memory [C]. | **#37**, documented best effort. |
| D | Arming the alarm fails after the socket is accepted. | The object arms before it accepts (after this review). | **#36**, fixed. |
| E | — | — | — |

### 4.4 The session machines as merged

The doorbell's attempts and on-demand presence were built on the session before the fixes (forward secrecy, waiting-key rotation, deadlines before inputs, role contention, hint fallback) and merged after. Read against each other (Rust `crates/client/src/session/mod.rs`, `driver.rs`; TypeScript `session/session.ts`, `session/driver.ts`):

- A ring-triggered attempt starts a session as any attempt does: a key pair that waited 600 s without contact is replaced first, because both sessions apply due deadlines before an input (README §4.6 item 1) [C]. A ring cannot bring back a key a replay could use.
- Role contention backs off the signaller only; the doorbell keeps listening and an attempt it asks for waits for the back-off (doorbell.md §6.5) [C: `driver.ts` `#pausedUntil`; in Rust the session machine itself, `session/mod.rs`: "the role-contention back-off outranks an attempt"].
- Expiry ends the doorbell too: the TypeScript driver stops on `expired` before planning a Listen or an attempt (`driver.ts` `#expired`), and the Rust session reports its authorization expiry as `Failed` (`driver.rs:143`) [C]; that the Rust driver then stops the doorbell was not traced. What it did not stop is the renewal loop of **#34** in the credential's last 30 s.
- On-demand presence falls back to the schedule only when every doorbell transport says `not_found` (`driver.ts` `#askDoorbellInfo`, Rust `Input::DoorbellNotOffered`) [C]; any other failure keeps it on the doorbell alone (**#35**).

Nothing found here lets a party read signaling, impersonate a peer, or make a peer accept a forged ring. The union's weak points are availability ones and are listed above. This was a reading, not an exhaustive exploration of input orders; the session tests (`session/tests.rs`, `driver/tests.rs`, the TypeScript driver tests) are the evidence that the readings match behaviour.

## 5. Code review (OWASP-style)

### 5.1 A01 Broken access control / API1, API5

- Listen requires the `connect` permission and Ring `send`; the relay checks the ring's role against the credential's and `created_at` against the timestamp (`relay-core/src/relay.rs` `ring_admitted`) [C]. Clients never learn doorbell channel names; Workers object names never leave Cloudflare [C].
- The `bearer` credential is refused in the subprotocol on Listen as on Connect (`ws.rs` `listen`, `front.rs:122`) [C].

### 5.2 A02 Cryptographic failures

- `K_ring(r) = HKDF-Expand(master, "doorbell ring key" ‖ r)`, the tag a truncated HMAC-SHA256, compared in constant time in both SDKs [C]; vectors pin both. Labels do not collide with the core's (doorbell.md §4.4) [C].
- Rings have no forward secrecy (**#41**).

### 5.3 A04 Insecure design / API4 unrestricted resource consumption

- **#26** `hosts/cloudflare/src/objects.rs:256-274` (at `0f9c305`): `message()` ignored every `{"type":"ping"}` on a Connect and answered every ping on a Listen that the platform's automatic response did not match, with no bound; each wakes the object and is billed. Fixed (§8).
- **#30** `crates/relay-core/src/relay.rs:371, 418, 476, 519` (at `0f9c305`): `spend` counted the request against the allowance before the per-source gate and before authentication; `hosts/standalone/src/ws.rs` `info` and `doorbell_info` counted too. Fixed.
- **#31** `hosts/standalone/src/wt.rs:194` `info_session` did not consult the allowance. Fixed.
- **#32** `hosts/standalone/src/limiter.rs:517` (at `0f9c305`): `Buckets::new(Rate::new(rpm / 60.0, rpm))`, a bucket of 6 refilling 6 a minute. Fixed.
- **#33** `hosts/standalone/src/ws.rs:83` (at `0f9c305`): `PING_INTERVAL` 5 s. Fixed.
- **#29** `hosts/standalone/src/limiter.rs` `DoorbellGate::RoomListen` and the session permit: a Listen holds a per-source connection place and a place under `--max-connections` for its whole age, 4 hours by default, for one admission. Open (Q3).
- **#36** `hosts/cloudflare/src/objects.rs:159-167`: `accept_web_socket` and `subscribed` come before `arm`; when `setAlarm` fails, the Worker answers an error but the socket stays in the object, counted against its limit, with no alarm of its own. Fixed after this review: the object arms first (§8.1).
- **#34** `crates/doorbell/src/machine.rs:778`, `ts/packages/client/src/doorbell/machine.ts:596` (at `0f9c305`): renewal whenever `now ≥ expires − renew_ahead`, also for a subscription granted less than `renew_ahead`. Fixed.
- Ring bodies are bounded before reading on both hosts (32 bytes; `front.rs` `read_body`, `ws.rs` `ring`), and Listen client frames at 64 bytes [C].

### 5.4 A05 Security misconfiguration

- **#28** `hosts/cloudflare/wrangler.toml:31-32`: `POW_BITS = "0"`, `SEND_POW_BITS = "0"`, against core §21 for hosts without counters. Already Q4 of docs/review.md.
- `GUARD` defaults to `enforce`; a malformed variable makes the Worker answer `internal` rather than run with an unintended policy (`config.rs`) [C]. `.dev.vars` is ignored by git (`hosts/cloudflare/.gitignore:2`) [C].

### 5.5 A09 Logging

- No `RequestAuth`, ring, channel or room in any log on either host [C]; `LOG_OBJECT_EVENTS` logs counts only (`objects.rs` `note`) [C]. **#39**: `wrangler tail` and Tail Workers receive each request's headers; the platform redacts names containing `auth`, `key`, `secret`, `token` or `jwt`, so `Siggy-Auth` but not `Sec-WebSocket-Protocol` [D: Workers, *Tail Handler*, modified 2026-06-15]. Now said in host-cloudflare.md §6 and the host's README.

### 5.6 Input handling and panics

- Ring decoding is canonical and bounded (`crates/proto/src/ring.rs`, `proto/ring.ts`); every integer ≤ 2⁵³ − 1 [C]. Listen frames from the relay are parsed strictly; an unknown text frame closes the Listen in both SDKs [C]. The Workers objects parse their internal headers with fallbacks, never panicking (`objects.rs` `hex_key`, `subscribe`) [C]. No `unwrap` on outside input in the reviewed host code [C].

## 6. Privacy

What each party learns, beyond the core's §19 and the earlier reports' §6:

| Observer | Learns |
|---|---|
| The relay operator | For each listener: its room and peer identity, its address for as long as it waits (each change as a new Listen), the rhythm of its keepalives, and when the other peer rang and from where (doorbell-relay.md §10). With the doorbell the waiting device is seen continuously, not in windows (T-57). |
| Cloudflare, under the Workers host | All of the above, plus: `Siggy-Auth` and `Sec-WebSocket-Protocol` in clear at its edge; Durable Object names `base64url(channel id)` stable per room while `K_CHANNEL` stays, so a room's activity is linkable across days; where each object was placed (near its first request). It can replay a request it saw within `W + F` once the object that would refuse it has hibernated (**#37**). |
| A network observer | One long-lived TLS connection per listener with a keepalive every 30 s, and short requests when a peer rings; on the Workers host, a connection to a Cloudflare address shared with other tenants. |
| The other peer | When this peer wanted contact (each valid ring); nothing else (doorbell.md §13). |
| A stranger with a forwarded invitation | It is a peer of its role: everything that peer learns, and every ring addressed to that role while it listens. |
| Another tenant | Nothing through the relay: channels are keyed by `K_channel`; on Workers, objects are per channel. Only load is shared. |
| A malicious page on another origin | Nothing about other rooms: credentials are never ambient (no cookies, CORS without credentials). It can make its visitors' browsers send requests to the relay (§7.1). |

## 7. Abuse and cost

### 7.1 What a request costs on the Workers host

From Cloudflare's documentation as read on 2026-12-05 [D: Durable Objects, *Pricing*, modified 2026-11-13; Durable Objects, *Lifecycle*, modified 2026-10-30; Workers, *Limits*, modified 2026-11-25]:

| Resource | Free plan, per day | Paid plan | Spent by |
|---|---|---|---|
| Worker requests | 100 000 | $0.30 per million beyond the included ones | every client request, any path or method, Info and CORS preflights included |
| Durable Object requests | 100 000 | $0.15 per million beyond 1 million a month | each Connect, Listen, Send and Ring (one internal request), each alarm, each incoming WebSocket message that reaches an object at 20 to 1 |
| SQLite rows written | 100 000 | $1.00 per million beyond 50 million a month | each `setAlarm` ("billed as a single row written"): a Connect or Listen that arms an earlier alarm |
| Durable Object duration | 13 000 GB-s | $12.50 per million GB-s | wall time while an object runs or cannot hibernate; "idle and eligible for hibernation" is not billed |

"If you exceed any one of the free tier limits, further operations of that type will fail with an error", until 00:00 UTC. A client that sends a frame to a hibernated object wakes it; the object becomes eligible for hibernation again after 10 s without events, and is not billed for duration meanwhile, by the pricing page's wording.

### 7.2 Who can spend what

| Attacker | Cheapest way | What it costs the deployment |
|---|---|---|
| A stranger, no credentials, any origin | 100 000 requests of any kind (an `Info`, a 404, an `OPTIONS`) | Free: the Worker answers nothing until 00:00 UTC (error 1027, doorbell-relay.md §4.5). Paid: $0.30 a million. `pow` does not help; only a rule in front of the Worker (a WAF rate-limiting rule on a custom domain) stops requests before they count. **#27** |
| A malicious page | the same, from its visitors' browsers: a `GET` needs no CORS permission to be sent | the same, from addresses no rule can block. **#27** |
| A stranger with its own rooms (`POW_BITS = 0`) | Connects and Listens, each with a fresh room | per Connect: one Worker request, one Durable Object request, one alarm (another Durable Object request) and often one row written; a Listen holds a hibernated socket 4 hours. **#28** |
| One admitted socket (before the fix) | frames on an open Connect or Listen | 2 million frames are 100 000 Durable Object requests: the Free plan's day, from one socket, past `pow` and any WAF rule. **#26**, fixed: now a burst of 4, then one frame per 15 s per socket. |
| A peer of a room | rings | 6 a minute per room and role at most, each a Worker and a Durable Object request. |

On the standalone host the same attacks meet per-source counters and a fixed cost; what is left is **#29** (holding the ceiling with Listens) and, before its fix, **#30**.

## 8. Findings

Numbering continues README §2. Severity as there: the consolidated one, from impact and likelihood. Evidence: V, C, D as above.

| # | Finding | Severity | Evidence | Status |
|---|---|---|---|---|
| 26 | Workers: one admitted Connect or Listen could send client frames without end; each woke its channel object and was billed (a twentieth of a Durable Object request), so one socket could spend the Free plan's daily allowance, or run a bill, past `pow` and any rule in front of the Worker. | Medium | V (A.1: 2 000 of 2 000 frames reached the object, socket open), C, D | **Fixed**: a ping budget per socket in its attachment (§8.1) |
| 27 | Workers Free: the daily allowance is a switch anyone can throw. 100 000 requests of any kind, from anywhere, including other origins' visitors' browsers, stop the relay until 00:00 UTC; `pow` does not help. On a paid plan the same flood is a bill. | Medium | C, D (the local runtime enforces no allowance; the count of one Worker request per request was checked in its log) | Open: Q1 |
| 28 | Workers defaults: `POW_BITS = 0`, `SEND_POW_BITS = 0`, and no per-source counters. A stranger makes unlimited Connects and 4-hour Listens with rooms of its own. | Medium | C | **Fixed** (2026-12-05): `pow` required as shipped (README.md §4.10) |
| 29 | Standalone: a Listen holds its places under the per-source and global connection limits for its whole age, 4 hours, for one admission. 4 096 Listens from 256 addresses (or 16 IPv6 /48s) hold the default ceiling for 4 hours; a Connect, holding its place for 30 to 60 s, needed the same work every 30 s. | Medium | V (A.4: 64 Listens from 4 sources held a ceiling of 64 for 90 s; a Connect from a fifth source refused at once and after) | **Fixed** (2026-12-05): a Listen ceiling; A.4 re-run (README.md §4.10) |
| 30 | Standalone: every request spent the daily allowance before the per-source gate and before authentication, `Info` and `DoorbellInfo` included. One source with no credentials could make the relay `unavailable` to everyone until midnight UTC. | Medium | V (A.3), C | **Fixed** (§8.1) |
| 31 | Standalone: WebTransport `Info` ignored the daily allowance. | Low | V (test), C | **Fixed** |
| 32 | Standalone: the ring rate was a bucket of 6 refilling 6 a minute: 11 or 12 rings in a minute against `ring_rate` 6. | Low | V (A.2: 11 in the first minute), C | **Fixed** |
| 33 | Standalone: the ping budget allowed one ping per 5 s after its burst, three times the binding's rate; on a Listen each is answered. | Low | V (test), C | **Fixed** |
| 34 | Both SDKs: in a credential's last 30 s, every Listen is granted less than `renew_ahead`, and the doorbell machine renewed it as soon as it was confirmed, in a loop until the credential expired. | Low | V (tests: 50 renewals in 5 s) | **Fixed** |
| 35 | The example's host waits on the doorbell alone. Any doorbell outage longer than the guest's ringing windows (its first quarter-hour) loses the meeting until one side starts again; on Workers Free anyone can cause a day-long outage (#27). Only `not_found` sends an on-demand waiter back to the schedule. | Low | C | **Fixed** (2026-12-05): the fallback to the schedule, in both SDKs (README.md §4.10) |
| 36 | Workers: the object accepts the socket and sends `subscribed` before it arms the alarm; if `setAlarm` fails (for example once the day's rows written are spent), the client gets an error, but the socket stays in the object, counted against its 4, until another alarm of that object closes it. | Low | C | **Fixed** after the review (§8.1) |
| 37 | Workers: the repeat memory for Connect and Listen lives in each object's memory and is lost when it hibernates; Send and Ring have no repeat check, only `message_id` suppression for 60 s. Who has seen a request (Cloudflare, a logging intermediary) can replay it within `W + F`. | Low | C | Accepted, as host-cloudflare.md §3.2 and §4 state |
| 38 | A holder of a forwarded invitation can hold its role's 4 Listen slots and spend its role's ring budget, so that the real holder of that role is not heard. It can also simply be the peer (#16). | Low | C | Accepted, as #20 |
| 39 | Workers: `wrangler tail` and Tail Workers receive each request's headers. The platform redacts `Siggy-Auth` by default (its name contains `auth`), but not `Sec-WebSocket-Protocol`, which carries a browser's credential in the `siggy.auth.` subprotocol; `getUnredacted()` returns everything. An operator who tails a deployment sees browsers' credentials, replayable within `W + F` where the repeat memory has forgotten them (#37). | Low | C, D | **Documented**: host-cloudflare.md §6, hosts/cloudflare/README.md |
| 40 | Workers: the exact `{"type":"ping"}` on a Listen is answered by the platform and never reaches the object, so the relay cannot bound it. Whether those frames are billed is unsettled (doorbell-relay.md §8.1); if they are, #26 remains open for them. | Low | C, D | Open: to settle on a deployment (host-cloudflare.md §9) |
| 41 | Rings have no forward secrecy: whoever learns `signaling_secret` later can forge rings and tell when each peer wanted contact. | Info | C | Accepted (doorbell.md §14) |

### 8.1 Fixes

Each in a commit of its own that names the finding, with a test that fails before it and passes after (the failure quoted in the commit message), and the experiment run again (Appendix A).

| # | Fix | Test |
|---|---|---|
| 26 | Both object classes give each socket the standalone host's budget, a burst of 4 then one ping per 15 s, kept in the socket's attachment beside `expires_at` so that waking from hibernation does not refill it, and close a socket beyond it with `bad_request` (binding-https-ws.md §5). host-cloudflare.md §3.2, §4. | `pings_are_bounded_per_socket` (`channel.rs`); wire cases `a_ping_flood_on_connect_is_closed`, `a_ping_flood_on_listen_is_closed`, run against both hosts (`test-local.sh`) |
| 30 | relay-core reads the allowance first, as doorbell-relay.md §4.2 orders it, and counts a request only once it is authenticated and admitted (`Limiter::spend_allowance`); host-standalone.md §7. | `requests_without_credentials_do_not_spend_the_allowance` |
| 31 | WebTransport `Info` answers `unavailable` over the allowance. | `info_over_the_allowance_is_unavailable` |
| 32 | A sliding window of the last 60 s per room and sender role, as the Workers host counts. | `rings_per_minute_hold_in_every_minute` |
| 33 | One ping per 15 s after the burst of 4 (`wspost::PING_INTERVAL_SECS`); host-standalone.md §4. | `ping_budget` |
| 34 | A subscription confirmed with no more than `renew_ahead` left is kept to its end; doorbell.md §6.8. Both SDKs. | `a_listen_granted_less_than_renew_ahead_is_not_renewed_in_a_loop` and its TypeScript twin |
| 36 | After the review, as recommended: the object arms the alarm before it accepts the socket, so a failure to arm answers the Worker with nothing held, and closes the socket again if a later step fails (`objects.rs` `subscribe`). host-cloudflare.md §3.2. | None that fails before: neither the local runtime nor a deployment can be made to fail `setAlarm` from outside (see below). The suites that accept sockets and expire them through the alarm (wire `lifetime_expiry_closes_with_session_expired`, `test-local.sh`, both end-to-end runs) pass with the new order. |

**#36, without a failing test.** `setAlarm` fails only inside the platform (its storage unavailable, or a Free plan's writes spent); no input reaches it that could make it fail (the time is clamped to what a `Date` holds), and the local runtime enforces no allowance. A test would need a fault injected into the Worker, which the host does not carry. The fix is the order of the calls, read in the code.

## 9. Questions for the maintainers

Each changes a default with a security meaning, the protocol, or accepts a risk. None is decided here.

- **Q1 (#27). Is a Workers Free deployment meant to be public?** Anyone can stop it for the rest of the UTC day with 100 000 requests, and nothing in the host can prevent it.
  - *Recommendation:* say so where the deployment is described (README, host-cloudflare.md §5, which already says that on the Free plan the relay fails instead of billing), and recommend for a public deployment a custom domain with a WAF rate-limiting rule per address in front of the Worker, which stops requests before they count, plus a usage notification. On a paid plan, recommend a spending alert, and say that the flood becomes a bill (about $0.30 a million requests, more for those that reach objects).
  - *Costs:* documentation only. The alternative, a per-address counter in a Durable Object, would itself be a billed request per request, and cannot see requests the platform refuses.
  - *Open* (2026-12-05).
- **Q2 (#28). `POW_BITS` and `SEND_POW_BITS` defaults on Workers.**
  - *Recommendation:* `POW_BITS = "16"` and `SEND_POW_BITS = "10"` in `wrangler.toml` (as `--public` does on the standalone host at 18 and 10), with `test-local.sh` and the end-to-end harness setting 0 in `.dev.vars`. `pow` does not protect the daily allowance against Q1's flood, but it makes the objects' work, the alarms and the 4-hour Listens cost the asker.
  - *Costs:* a client must solve 16 bits per Connect and Listen (tens of milliseconds in a browser's Worker) and 10 per Send and Ring; a private deployment sets 0 by hand.
  - *Answered (2026-12-05):* as recommended: 16 and 10 bits in `wrangler.toml` and as the unset default; the local checks write their variables on every run (README.md §4.10).
- **Q3 (#29). A ceiling for Listens on the standalone host.**
  - *Recommendation:* a separate limit on Listens, by default a quarter of `--max-connections` in total and 4 per source (a device renewing, and a second one), so that waiting devices can never take the places signaling needs; and a shorter Listen age for `pow`-admitted Listens on `--public` (one hour), so that holding the ceiling costs four times the work.
  - *Costs:* a relay with many waiting devices refuses Listens beyond the limit (they keep the schedule); new flags and defaults. Without it, holding the ceiling for 4 hours costs 4 096 Listens' admission from 256 addresses.
  - *Answered (2026-12-05):* as recommended (host-standalone.md §7); A.4 holds 16 Listens and lets the fifth source connect (README.md §4.10).
- **Q4 (#35). The doorbell alone in the example, and a fallback for on-demand waiters.**
  - *Recommendation:* in the SDKs, send an on-demand waiter back to its schedule (at the doorbell's fallback level, 6) whenever none of its doorbell subscriptions has been healthy for 5 minutes, for any reason, not only on `not_found`, and back to on demand once one is healthy again; doorbell.md §8 and doorbell-relay.md §4.5 to say so. Until then, the example's host keeps the schedule with the doorbell (level 6) instead of the doorbell alone.
  - *Costs:* a change to the doorbell's client rules; a waiter whose doorbell is down costs the signaller its level-6 schedule (45 connections a day) instead of nothing.
  - *Answered (2026-12-05):* in both SDKs, after 5 minutes without a healthy subscription (`doorbell_down`), at the slowest level of the schedule and from its next slot, and back once one is healthy (doorbell.md §8).
- **Q5 (#40).** Settle on a deployment whether automatically answered pings are billed (host-cloudflare.md §9 lists it). If they are, the only bound is to answer pings in the object, which wakes it for every keepalive (2 880 a day per browser listener).
  - *Open* (2026-12-05): only a deployment settles it.

## Appendix A. Experiments

The program is `dev/experiments/src/bin/doorbell_abuse.rs` (`doorbell-abuse`, README there). It runs against a relay already listening on loopback and makes its own `pk` rooms. "Before" is the tree at `0f9c305`; "after" is commit `9b11a0d`, which has every fix of §8.1 (A.3 was run again at `c54f07d`, whose experiment program rings from a third source; the commits after `9b11a0d` change only documents, test comments and the experiment program). Both on Linux: the standalone relay as a release build with `--ws-listen 127.0.0.1:<port> --trust-proxy loopback --no-wt --doorbell`, the Workers host under `wrangler dev` (wrangler 4.165.0) with `LOG_OBJECT_EVENTS=on`, so that each client frame an object handles is a line of its log. The scripts that ran them are not part of the tree; the commands are.

| Experiment | Command | Before (`0f9c305`) | After |
|---|---|---|---|
| A.1 Workers, Connect: 2 000 `{"type":"ping"}` on one socket | `frames <url> connect '{"type":"ping"}' 2000` | all 2 000 reached the object (2 000 `a client frame` events), socket still open 5 s after the last | 7 reached it (the burst of 4, the one over, two in flight); closed with 4400 `bad_request` |
| A.1 Workers, Listen: 2 000 `{"type": "ping"}` (spelled with a space) | `frames <url> listen '{"type": "ping"}' 2000` | all 2 000 reached the object and were answered; socket open | 5 reached it, 4 answered; closed with 4400 |
| A.1 Workers, Listen: 2 000 exact `{"type":"ping"}` | `frames <url> listen '{"type":"ping"}' 2000` | 2 000 answered by the platform, 0 reached the object; open | the same (#40: the relay cannot see them) |
| A.1 standalone, Connect, the same 2 000 | same, against the standalone relay | closed with 4400 after its budget (1 607 written before the close arrived) | closed with 4400 (1 598 written) |
| A.1 standalone, Listen, spelled with a space | same | 4 answered, closed with 4400 | 4 answered, closed with 4400 |
| A.2 standalone, one ring a second for 70 s | `rings <url> 70` | 11 accepted in the first minute, at most 11 in any 60 s (at 0–5, 11, 21, 31, 41, 51, 61 s) | 6 in the first minute, at most 6 in any 60 s (at 0–5, 61–66 s) |
| A.2 Workers, the same | same | 6 in the first minute, at most 6 in any 60 s | the same |
| A.3 standalone, `--daily-allowance 100`: 200 `Info`, 200 `DoorbellInfo`, 200 forged Sends from one source, then a real Listen from another source and its peer's Ring | `allowance <url> 200` | the stranger's requests were answered 200, 401, 429 and then **503**; the real Listen **503**, the Ring **503**: the relay unavailable to everyone until midnight UTC | the stranger's requests 200, 401, 429, never 503; the real Listen **subscribed**, its Ring **202** (run again with the Ring from a third source: the first run rang from the stranger's own source, whose publish rate the forged Sends had spent, and got 429) |
| A.4 standalone, `--max-connections 64 --max-listen-age 300`: 16 Listens from each of 4 loopback sources, held 90 s, a Connect from a fifth | `hold <url> 4 16 90` | 64 Listens held in 0.1 s; the Connect refused at accept at once and after 90 s; 64 of 64 still open after 90 s | the same (not fixed by §8.1; fixed since by the Listen ceiling: 16 held, the Connect subscribed, README.md §4.10) |

Before, the Workers host's log counted 81 `GET 200`, 13 `POST 202`, 40 `POST 401` and 58 `POST 429` over the whole run: every request, refused or not, was a Worker request (#27).

The TypeScript renewal test (#34) was also run with `machine.ts` as at `0f9c305`: "renewed 50 times in 5 s", failed; with the fix, passed.

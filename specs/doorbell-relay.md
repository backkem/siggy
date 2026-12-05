# siggy extension: the doorbell on the relay

- **Extends:** siggy core protocol v1 ([spec.md](../spec.md)): §6 (request authentication), §7 (admission), §8 (channels), §12 (relay API), §15 (connection lifetime), §16 (limits), §19 (what the operator sees)
- **Carries:** the doorbell protocol ([doorbell.md](doorbell.md)) as a transport ([transports.md](transports.md))
- **Kind:** relay extension (optional)
- **Version:** 1
- **Status:** complete for the HTTPS + WebSocket binding and the Cloudflare and standalone hosts. A WebTransport mapping is not specified in this version (§7.5).

A relay that offers the doorbell lets a waiting peer hold one long, cheap connection that delivers rings and nothing else, and lets the other peer ring it. It adds three logical operations to the core's four (core §12.1): **Listen**, **Ring** and **DoorbellInfo**. The signaller's operations, channels and wire do not change.

## 1. Why this is cheap to offer

A Listen connection can receive only rings: fixed-size messages of 25 bytes, published only by a peer of the same room, at a bounded rate (§9). It cannot carry signaling, files or anything else worth abusing. A relay can therefore admit it cheaply for hours, where a signaller connection gets a minute (core §15). On a host that holds idle sockets without charge, such as Cloudflare's hibernated WebSockets (§8.1), an hour of waiting costs the operator about what one signaller connection does.

## 2. Model

- **Authentication** is the core's: every Listen and Ring is a request authenticated by the room security scheme (core §6), and admitted by the relay's policy (§5). The relay knows the room and the peer from the credential, as for Connect and Send. The relay's doorbell therefore does not rotate keys or transports (doorbell.md §4.3): rotation would hide nothing from a relay that authenticates the room.
- **Rings carry a tag.** A ring is the doorbell's `Ring` (doorbell.md §5.1): a version, the sender's role, `created_at` and a 16-byte tag that the receiving peer verifies with a key the relay does not have. The relay checks everything but the tag (§4.3).

  The alternative was an empty ring, authenticated to the relay by the room security scheme and trusted by the listener because the relay delivered it. It was not chosen:
  - with an empty ring, the relay operator, or anyone who controls the relay's host or its TLS termination, could ring a waiting device at will and make it connect to the signaller, and pay its admission, at moments of their choosing. Pacing (doorbell.md §6.6) would bound the cost, but every ring would still have to be believed;
  - a tagged ring has one validity rule on every transport, so a client checks rings from the relay and from any other transport with the same code (doorbell.md §5.3);
  - the cost is 16 bytes per ring that the relay cannot inspect. That is a covert channel of at most 128 bits per ring, at most 6 rings a minute per room and role (§9): worthless for abuse. `created_at` carries nothing extra, because the relay requires it to equal the request's own timestamp (§4.3).
- **Nothing is stored.** A ring published while nobody listens is lost, like an envelope (core §13).

## 3. Doorbell channels

The relay derives a doorbell channel per room and receiving role, from the same `K_channel` as the signaller's channels (core §8) but with a label of its own:

```text
doorbell_id =
    HMAC-SHA256(
        K_channel,
        "siggy-doorbell-v1" ‖ canonical([room: RoomRef, receiver_role: role])
    )
```

A doorbell channel never equals a signaling channel of any room, so a ring is never delivered to a Connect and an envelope never to a Listen. Hosts that need a textual name use `base64url(doorbell_id)`. As for signaling channels, clients never learn doorbell channel names, and the relay derives one only after authenticating and admitting the request.

## 4. Logical operations

### 4.1 Request proofs

Listen and Ring are authenticated exactly as the core's operations (core §6), with these values in `RequestProof`:

| Operation | method | canonical_path | body | permission |
|---|---|---|---|---|
| Listen | `"GET"` | `"/v1/r/{scheme}/listen"` | empty | `connect` |
| Ring | `"POST"` | `"/v1/r/{scheme}/ring"` | the canonical `Ring` | `send` |

The checks of core §6.3 apply unchanged, in the same order, with Listen in the place of Connect and Ring in the place of Send.

So do the rules around them: the timestamp window `now − W ≤ timestamp ≤ now + F` (core §9), and the repeat check of core §9. A host with counters remembers an accepted Listen or Ring's `(credential_hash, request_nonce)` for `W + F` seconds, as it does a Connect's or a Send's, and refuses a repeat with `unauthorized`; it records the request last, after every other check, just before the subscription is handed over or the ring is published. Every unsigned integer a relay decodes is at most 2⁵³ − 1 (core §10.3); a ring's `created_at`, which equals the request's timestamp, is too.

### 4.2 Listen

**Listen** `(scheme, RequestAuth)` subscribes the connection to `doorbell(room, role)`, where `room` and `role` come from the request's room authorization, and yields:

```text
Subscribed(expires_at)      ; once, after the subscription is active
Ring(ring)*                 ; rings published to the channel, unchanged
Pong*                       ; answers to the client's keepalives (§7.3)
                            ; the stream ends with an error code (core §12.2)
```

`Subscribed` MUST NOT be sent before the subscription is active. Any ring published after a client receives `Subscribed` reaches that client, unless the connection ends first. The relay closes the connection at `expires_at` (§5.2) with `session_expired`.

The relay checks a Listen in this order, cheapest first: whether it serves the doorbell (`not_found`), its allowance (§4.5), the per-source connection rate as for a Connect, then core §6.3 with the `listen` list of §5.1, then the listeners of the doorbell channel (§9), and last the repeat check (§4.1), where the host has one. A Listen counts as a Connect against the per-source limits of core §16 and against nothing of the room's signaling connections, so a peer that listens never takes a slot its own signaling needs.

### 4.3 Ring

**Ring** `(scheme, RequestAuth, ring)` returns `Accepted` or an error code. The relay:

1. checks that it serves the doorbell (`not_found`), its allowance (§4.5), and the per-source publish rate as for a Send (`rate_limited`), all before it reads the body; then reads at most 32 bytes of body, within the time a host gives a Send's body, and a longer body fails with `too_large`;
2. authenticates and admits the request (core §6.3, with the `ring` list of §5.1);
3. checks that the body is the canonical encoding of a `Ring` (doorbell.md §5.1) with `version` 1, else `bad_request`;
4. checks that `sender_role` equals the authorized role, else `forbidden`;
5. checks that `created_at` equals `RequestAuth.timestamp`, else `bad_request`;
6. applies its ring rate limit (§9), else `rate_limited`;
7. applies the repeat check (§4.1), where the host has one;
8. publishes the unchanged body to `doorbell(room, peer(role))`.

The relay never verifies the tag: it cannot, as `K_ring` comes from `signaling_secret` (doorbell.md §4.1). It MAY drop a ring identical to one it published to the same channel in the last 60 seconds (best-effort duplicate suppression, as core §9).

### 4.4 DoorbellInfo

**DoorbellInfo** `()` returns `DoorbellInfo` (§6). A relay that offers the doorbell MUST offer it; a relay that does not answers `not_found`.

### 4.5 Over its allowance (forward compatibility)

A relay that cannot serve because of the relay as a whole (shutting down, overloaded, or over its allowance) answers every operation, the doorbell's included, with `unavailable` (core §12.2). `rate_limited` is a limit on this source or room (§9, core §16). A client can therefore tell "this relay is over its allowance" from every other refusal.

Where the platform refuses before the relay runs, no answer comes from siggy at all. On Cloudflare, "When a Worker exceeds this limit [the Workers Free plan's 100 000 requests a day], Cloudflare returns Error 1027" (Workers, *Limits*, developers.cloudflare.com/workers/platform/limits/, modified 2026-11-25); the limit resets at midnight UTC. A client treats a failure that carries no answer from siggy like `unavailable`. A browser, which cannot read why a WebSocket handshake failed, fetches `GET /v1/doorbell` (§7.4) after a failed Listen and its retry: an answer from siggy means the relay is up and the failure was its own. A `404` there means the deployment does not serve the doorbell (§4.4, §6): the client stops listening and ringing on it, and a listener that ran the doorbell alone (doorbell.md §8) returns to the presence schedule at once and for good, at its normal maximum level, since nothing else would bring the peers together. Any other failure that leaves it without a healthy subscription for 5 minutes sends it back to the schedule at its slowest level until the doorbell is healthy again (doorbell.md §8).

With one configured relay, a client that meets `unavailable` keeps its schedule (doorbell.md §8) and tries again at its next window. Choosing among several relays is configuration today (core §13) and is left to a later document.

## 5. Admission and connection age

### 5.1 Policy

The doorbell's admission policy is separate from the core's, so that an operator can admit a Listen for hours under the same cheap scheme that admits a Connect for a minute:

```cddl
DoorbellPolicy = [
  listen: [* Offer],      ; inline alternatives for Listen; empty = none required
  ring:   [* Offer],      ; inline alternatives for Ring; empty = none required
]
```

Offers, inline admission and their errors follow core §7.2 and §7.3, with these rules:

- Both lists MUST contain only schemes that verify locally (core §7.7).
- In `listen`, an offer's `max_connection_age` is the longest a Listen admitted through it may last; null means `DoorbellInfo.max_listen_age`. This holds for the `ticket` scheme too: a ticket admits a Listen if its `ops` has the connect bit, but its own `max_connection_age`, minted for signaling, does not apply.
- In `ring`, `max_connection_age` MUST be null. A ticket admits a Ring if its `ops` has the send bit.
- Admit (core §7.4) is unchanged: a ticket it grants serves Listen and Ring as above.

A client that may have to present admission reads the offers of `DoorbellInfo.policy` before a Listen or a Ring, as it reads `Info` before a Connect (core §7.2): fresh each time, never cached (§6). Both SDKs do, when their admission provider wants offers.

### 5.2 Age

```text
expires_at = min(connect_time + age, RoomAuth.expiry, ticket.expires_at)
```

- `age` is the admitting offer's value, or `DoorbellInfo.max_listen_age` (§5.1).
- `max_listen_age` is RECOMMENDED to be 14 400 seconds (4 hours). It MUST be at least 300 seconds. The model of doorbell.md §12 shows why longer gains little: at 4 hours a waiting peer opens 6 Listen connections a day, fewer than the reconnects that outages and sleep cause anyway.
- Every Listen age MUST be at least 300 seconds. A relay that would grant less does not offer the doorbell.
- A listener renews before `expires_at` (doorbell.md §6.8): it opens a new Listen, then closes the old one once the new one is `Subscribed`. Each Listen is admitted separately.

Operators choose ages per admission strategy, as for Connect (core §15). Because a Listen delivers only rings, anonymous admission such as `pow` MAY get hours here; the core's advice to give `pow` the shortest ages applies to Connect, whose connections carry envelopes.

## 6. DoorbellInfo

```cddl
DoorbellInfo = [
  context:        "siggy-doorbell-info",
  version:        1,
  protocols:      [+ tstr],         ; what this deployment serves: "doorbell", and "signaller" if it also does
  max_listen_age: uint,             ; seconds; at least 300 (§5.2)
  ring_rate:      uint,             ; rings per minute per room and sender role (§9); 0 = not enforced
  policy:         DoorbellPolicy,   ; §5.1
]
```

It follows the core's rules for `Info` (core §12.3): unsigned, served without admission, cheap, not cached by clients. The core's `Info` is unchanged; a client that does not use the doorbell never reads `DoorbellInfo`.

**Forward compatibility: what a deployment serves.** A deployment may serve the signaller, the doorbell, or both. `protocols` lists them, each at most once, in the order `"signaller"`, `"doorbell"`; clients ignore names they do not know. A deployment that does not answer `DoorbellInfo` serves only the signaller. A deployment that serves only the doorbell answers `not_found` to Connect, Send and Admit.

## 7. HTTPS + WebSocket binding

This section maps the operations onto the HTTPS + WebSocket binding ([binding-https-ws.md](binding-https-ws.md)). Everything that binding says about authentication carriers, errors, CORS and logging applies unchanged.

### 7.1 Paths

```text
GET  /v1/doorbell                    ; DoorbellInfo
GET  /v1/r/{scheme}/listen           ; upgraded to WebSocket
POST /v1/r/{scheme}/ring
```

URLs carry nothing else (core §3.2): a query string on Listen or Ring is `bad_request`, and one on `GET /v1/doorbell` is ignored, as on `GET /v1/info` (binding-https-ws.md §1). `RequestAuth` travels in `Siggy-Auth` or, for a browser's Listen, in the `siggy.auth.` subprotocol (binding-https-ws.md §2).

### 7.2 Listen

A failed authentication or admission is answered with its HTTP status before the upgrade, as for Connect (binding-https-ws.md §5).

Relay-to-client frames:

- **Text frame** `{"type":"subscribed","expires_at":<unix-time>}`: `Subscribed`, as on Connect.
- **Binary frame**: one ring, byte for byte (25 bytes until 2106).
- **Text frame** `{"type":"pong"}`: the answer to a client's `{"type":"ping"}` (§7.3).

Clients ignore a text frame of a type they do not recognize, as on Connect (binding-https-ws.md §5).

Client-to-relay frames:

- **Text frame** `{"type":"ping"}`, at most once every 15 seconds.
- WebSocket Ping frames (RFC 6455 §5.5.2), which the relay answers with Pong frames as RFC 6455 requires.

Any other client frame closes the connection with `bad_request`. The relay closes the connection with the close codes of core §12.2.

### 7.3 Keepalive

A listener must find out within seconds that its connection died (doorbell.md §6.8), and proxies close idle connections:

- **Native clients** SHOULD keep a Listen alive with WebSocket Ping frames every 30 s, and treat a Pong missing after 10 s as a dead connection.
- **Browsers** cannot send Ping frames, and do not show Pong frames to the page. A browser client sends the text frame `{"type":"ping"}` every 30 s, and treats a `{"type":"pong"}` missing after 10 s as a dead connection.
- **The relay** MUST answer every `{"type":"ping"}` on a Listen with exactly the text frame `{"type":"pong"}`, and every Ping frame with a Pong frame. It need not send keepalives of its own; a host that is billed when it wakes SHOULD NOT (§8.1).

These answers exist on Listen only. On Connect, `{"type":"ping"}` stays unanswered, as binding-https-ws.md §5 says: a signaller connection lasts a minute and needs no keepalive.

### 7.4 Ring

```text
POST /v1/r/{scheme}/ring
Content-Type: application/cbor
Siggy-Auth: …
```

The body is the canonical `Ring`. Success: `202` with an empty body. Errors: as binding-https-ws.md §7, with the codes of §4.3.

`GET /v1/doorbell` returns `200`, `Content-Type: application/cbor`, a canonical `DoorbellInfo`, `Cache-Control: no-store`; or `404` where the doorbell is not offered.

Limits, in addition to binding-https-ws.md §9:

| Item | Limit |
|---|---|
| Ring body | 32 bytes |
| Listen client text frame | 64 bytes |

### 7.5 WebTransport

Not specified in this version. A relay that serves both bindings (host-standalone.md §4) serves the doorbell on its HTTPS + WebSocket listener, which every client platform can reach.

## 8. Hosts

### 8.1 Cloudflare Workers

On the Workers host ([host-cloudflare.md](host-cloudflare.md)) the front Worker authenticates, admits and checks Listen and Ring as for Connect and Send, and hands them to a **doorbell object**: the Durable Object named `base64url(doorbell_id)`, of a class of its own, `DoorbellChannel` (host-cloudflare.md §3.4: an automatic response belongs to the whole object, and Connect leaves pings unanswered).

- **Listen.** The object accepts the WebSocket through the hibernation API (`acceptWebSocket`), stores `expires_at` as the socket's attachment, and sends `subscribed`. It keeps one alarm at the earliest `expires_at` of its sockets, as the channel object does; it uses no `setTimeout` or `setInterval`, which would keep it from hibernating.
- **Keepalive without waking.** The object sets `setWebSocketAutoResponse` with the request `{"type":"ping"}` and the response `{"type":"pong"}`, so that the platform answers browsers' keepalives without waking it. Protocol Ping frames from native clients are answered by the platform too.
- **Ring.** The Worker passes the ring to the destination's doorbell object, which sends it as a binary frame to each of its sockets and goes back to hibernation.

What Cloudflare's documentation says, as read on 2026-12-05:

| Statement | Source |
|---|---|
| "Incoming ping frames receive automatic pong responses"; "Ping/pong handling does not interrupt hibernation"; "This behavior keeps connections alive without waking the Durable Object." | Durable Objects, *Use WebSockets* (developers.cloudflare.com/durable-objects/best-practices/websockets/), modified 2026-11-18 |
| "Events such as alarms, incoming requests, and scheduled callbacks prevent hibernation. This includes `setTimeout` and `setInterval` usage." | the same page |
| `setWebSocketAutoResponse`: "the auto-response will be returned without waking WebSockets in hibernation and incurring billable duration charges." Request and response are limited to 2 048 characters each. At most 32 768 hibernatable WebSockets per object. | Durable Objects, *Durable Object State* API (developers.cloudflare.com/durable-objects/api/state/), modified 2026-09-30 |
| "There is no charge for outgoing WebSocket messages, nor for incoming WebSocket protocol pings"; "a 20:1 ratio is applied to incoming WebSocket messages"; auto-response messages "will not incur additional wall-clock time, and so they will not be charged"; "A request is needed to create a WebSocket connection." | Durable Objects, *Pricing* (developers.cloudflare.com/durable-objects/platform/pricing/), modified 2026-11-13 |
| "Cloudflare will close a WebSocket connection when no data is transmitted in either direction for a period of time" (no period stated); when Cloudflare releases new code, it "may restart servers, which terminates WebSockets connections." | Cloudflare network, *WebSockets* (developers.cloudflare.com/network/websockets/), modified 2026-08-14 |

**Unsettled:** the pricing page's sentence on auto-responses sits in its note on duration. Whether an auto-answered `{"type":"ping"}` still counts as an incoming message, billed as a twentieth of a request, is not settled by the documentation. Only a real deployment can settle it, from the dashboard's request counts: the local runtime bills nothing (host-cloudflare.md §9). Locally, an auto-answered ping never reaches the object (host-cloudflare.md §5.1). If it does count, a browser listener with a 30-second keepalive costs at most 2 880 / 20 = 144 requests a day; native listeners, whose Ping frames are not charged, cost none.

Cost per waiting peer and day at the defaults, from the statements above: 6 Listen connections (one Worker request and one Durable Object request each, and one alarm wake each), keepalives as just said, and no duration while hibernated. Each ring is one Worker request and one Durable Object request. Today a peer waiting on the presence schedule costs about 270 requests a day (host-cloudflare.md §5); with the doorbell its schedule runs at level 6 (doorbell.md §8), which halves that part.

The idle timeout Cloudflare applies is not stated; the 30-second keepalive (doorbell.md §9) is chosen to stay well inside the minute or more that proxies commonly allow. Only a real deployment shows it (host-cloudflare.md §9); the local runtime does not.

### 8.2 Standalone

The standalone host ([host-standalone.md](host-standalone.md)) keeps doorbell channels in the same in-memory broker as signaling channels, under their own ids. Listen connections count against the per-source connection limit (core §16). The relay MAY send WebSocket Ping frames of its own. Its options and counters are in host-standalone.md §7.

Behind a Cloudflare quick tunnel, which is limited to 200 concurrent requests that likely include held WebSockets (host-standalone.md §6), every waiting peer holds one of them for hours. A quick tunnel therefore suits a few listeners, not a public doorbell.

### 8.3 Fastly

Not specified in this version.

## 9. Limits

A relay that offers the doorbell enforces, in addition to core §16:

| Limit | Value | Hosts |
|---|---|---|
| Ring body | 32 bytes | all |
| Listen age | at least 300 s; `max_listen_age` RECOMMENDED 4 h | all |
| Simultaneous Listen connections per doorbell channel | 4 (a renewal overlapping, and a second device of the role) | hosts with counters; exact on Cloudflare (the doorbell object counts its sockets) |
| Rings per minute per room and sender role (`ring_rate`) | 6 | hosts with counters; on Cloudflare, counted by the destination's doorbell object while it is in memory (best effort) |
| Client keepalive frames | one `{"type":"ping"}` per 15 s | hosts that see the pings; not on Cloudflare, where the platform answers an exact `{"type":"ping"}` on a Listen without the object (§8.1) |

A correct ringer sends at most two rings per attempt, and at most one per presence window in its first quarter-hour of waiting (doorbell.md §6.3), so 6 a minute leaves room for two devices of one role.

A host without counters SHOULD require inline admission for Listen and Ring, as core §16 says for Connect.

## 10. What the operator sees

In addition to core §19, the operator of a relay that offers the doorbell sees:

```text
for each listening peer: its room, peer identity and role, from its credential
its source address, for as long as it listens, and each change of address as a new Listen
when it started and stopped waiting, and the rhythm of its keepalives
when a peer rang, and from which address
```

and cannot see what it cannot see without the doorbell: `signaling_secret`, the ring keys, anything about the signaling.

**The waiting device, made continuous.** On the schedule alone, the relay sees a waiting peer in short windows on a rhythm ([threat model](../docs/security/threat-model-standalone.md) T-57). With the doorbell it sees the peer the whole time it waits. It also sees, from the ring requests, when the other peer arrived. What is done about it:

- Listening is optional, per room and per application. It is meant for devices whose owner wants them reachable (an always-on machine), on a relay whose operator they accept: in the configuration siggy is built for, the owner runs the relay.
- The relay never logs `RequestAuth` (core §3.2). Operators SHOULD NOT log Listen connections beyond aggregate counts. This cannot be enforced, and a client cannot tell.
- Rooms that change with time (passkey-derived rooms with a period in their label, passkey-keys.md §7) limit how far back the operator can link a device.
- Not done: hiding the room from the relay while it waits, which would need anonymous credentials or blind tickets (not specified).

A network observer sees one long-lived TLS connection to the relay with a keepalive every 30 seconds, and short requests when a peer rings: less periodic than the schedule's windows.

## 11. Security considerations

- **Rings only.** A Listen delivers nothing but bytes that passed §4.3: 25 bytes, from a peer of the room, at a bounded rate. Its abuse value is nil, which is what allows long ages under cheap admission (§1, §5.2).
- **The relay cannot make a peer believe a ring.** It cannot compute the tag (doorbell.md §14). It can drop rings, delay them, or replay recorded ones; the receiver's tolerance and replay memory drop replays (doorbell.md §5.4), and the schedule bounds what dropping costs (doorbell.md §8).
- **Filling a doorbell channel.** Only holders of the room's credentials can Listen on it, so exhausting its 4 slots needs the room's own credentials.
- **Cost of rejection** (core §17.1) applies to Listen and Ring as to Connect and Send: cheap checks first, admission before signature verification where the policy requires it, small error responses.
- **Duplicate suppression** at the relay is best-effort; receivers suppress duplicates themselves.

## 12. Test vectors

`vectors/v1/doorbell.json` (doorbell.md §15):

- `channel`: `doorbell_id` for several rooms and both receiving roles, with the test `K_channel` of `message-id.json`;
- `ring` and `ring_invalid`: the bodies a relay accepts, and those it rejects at §4.3 steps 1 and 3.

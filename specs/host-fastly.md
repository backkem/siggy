# siggy host profile: Fastly Compute with Fanout

- **Extends:** siggy core protocol v1 ([spec.md](../spec.md))
- **Implementation:** specified, not built.
- **Binding:** HTTPS + WebSocket ([binding-https-ws.md](binding-https-ws.md))

## 1. Runtime

```text
Fastly Compute
Rust
Fanout
Fastly Secret Store
Fastly Config Store
```

No database is required.

No KV store is required.

No room state is required.

Compute keeps no memory between requests, so this host has **no counters** (core §16).

## 2. Secrets and configuration

Secret Store:

```text
K_channel
K_ticket, per key_id           ; stable for at least the maximum ticket lifetime
Fastly Publishing API token
admission scheme secrets       ; as the enabled scheme documents list them
```

Config Store:

```text
admission policy               ; core §7.2
static bearer token hashes     ; admission-bearer.md, static backend
operator blocklist             ; source prefixes and SHA-256 hashes of canonical(RoomRef) (core §17)
```

The Fastly Publishing API credential and every admission secret SHALL remain in Secret Store and SHALL never be exposed to clients.

Every third party used by an admission scheme SHALL be reached through a declared Fastly backend: validator, facilitator, payment API or redeemer.

## 3. Request flow

1. `OPTIONS` requests get the CORS preflight response. `GET /v1/info` returns `Info`.
2. `POST …/admit` is handled entirely in Compute: authentication, grant verification through backends, and ticket issuance.
3. `GET /v1/r/{scheme}/connect` with a WebSocket upgrade and no valid `Grip-Sig`:
   - `RequestAuth` is read from `Siggy-Auth` or from the `siggy.auth.` subprotocol ([binding-https-ws.md](binding-https-ws.md) §2).
   - The request is authenticated and admitted.
   - On success, it is handed off to Fanout with `handoff_fanout` targeting this service.
   - On failure, the relay answers with a plain HTTP error. Unauthenticated upgrades therefore never consume Fanout connections.
4. The Fanout callback (WebSocket-over-HTTP, with a valid `Grip-Sig`):
   - **`OPEN`:**
     - Re-authenticate from the forwarded handshake headers. Admission is not re-applied.
     - Response headers:
       - `Sec-WebSocket-Protocol: siggy.v1`;
       - `Sec-WebSocket-Extensions: grip`;
       - `Keep-Alive-Interval`;
       - `Set-Meta-Siggy-Exp: <expires_at>`.
     - Response events: a `subscribe` control message for the connection's channel, then the `subscribed` text frame.
   - **Later callbacks:**
     - Past `Meta-Siggy-Exp`, close with `session_expired`.
     - A client `{"type":"ping"}` frame is acknowledged with nothing.
     - Any other client frame closes with `bad_request`.
5. `POST …/send` is handled in Compute. The relay publishes through the Fastly Publishing API, with `message_id` as the item `id` and the envelope as `ws-message` `content-bin`. Send is never handed off.

`Grip-Sig` is an ES256 JWT whose issuer is `fastly:<service-id>`, verified against Fastly's published key. An invalid token is treated as absent.

The `OPEN` response MUST carry `Sec-WebSocket-Extensions: grip`. Without it, control messages would reach the client as text, revealing the channel name.

Fastly logging endpoints MUST NOT include the `Siggy-Auth`, `Sec-WebSocket-Protocol` or `Cookie` request headers, native grant headers, or request bodies (core §3.2, [binding-https-ws.md](binding-https-ws.md) §2). The same holds for any service the operator puts in front of this one. Relay URLs carry only the room security scheme, so URL logging is safe. Envelopes are never kept beyond delivery (core §19).

## 4. Connection lifetime

The relay enforces core §15 through WebSocket-over-HTTP:

- `Keep-Alive-Interval` makes Fanout call back periodically.
- `Set-Meta-Siggy-Exp` stores `expires_at` with the connection.
- Any callback past `expires_at` closes the connection.

Client pings ([binding-https-ws.md](binding-https-ws.md) §5) also trigger callbacks. A connection may therefore outlive `expires_at` by up to one keep-alive interval. With PoW connection ages near 30 seconds, that overshoot is proportionally large. Operators choose between a shorter `Keep-Alive-Interval`, which means more callbacks, and accepting the overshoot.

Long polling MAY be offered as an alternative transport using `Grip-Timeout`, which provides a hard server-controlled lifetime per request.

## 5. Limits and admission

This host applies the stateless limits of core §16:

- It SHOULD require inline admission for Connect: `pow`, `ticket`, or a static `bearer` list.
- It MAY use the operator blocklist.

Without counters, some of the core's protections do not apply here:

- **Role slots.** The per-role room limit (core §16) is not enforced. A second holder of a role can open as many connections as admission lets it.
- **Replays.** There is no nonce cache (core §9). An identical request is accepted again until its timestamp leaves the window, at most `W + F` after it was made. A replayed Send carries the same envelope and `message_id`. Fanout may suppress it, and receivers drop it in any case (core §9).
- **Verification on demand.** Send has no admission by default, and anyone can create a room. Its signature checks, which run on every request and are billed per request, are therefore available on demand. Operators MAY list a ticket or low-difficulty `pow` for Send (admission-pow.md §5).

**Slow requests.** A Compute instance that waits for a trickled body is held until the platform's limits end the request.

- The relay rejects a `Content-Length` above the binding's limit before reading, and reads no more than the limit ([binding-https-ws.md](binding-https-ws.md) §9).
- It applies the binding's 10-second body timeout where the platform lets it bound the read. Otherwise the platform's own client timeouts bound it.
- Unauthenticated upgrades never reach Fanout (§3).

Fastly Edge Rate Limiting is a separately licensed product, and this profile does not assume it.

**Cost exposure.** Compute bills every request that reaches the service: rejected requests, CORS preflights and unknown paths included. Nothing in this profile caps that (core §17.1). The profile suits operators who charge for use through grants, or who have a budget for abuse. The platform's DDoS protection covers volumetric floods, not a steady stream of cheap requests. Operators MAY leave `Info` off to reduce the surface a little.

Grant schemes work unchanged, since Admit runs in Compute and reaches third parties through backends. Settlement latency counts against the request's wall time.

**Known limitation.** A party that creates its own room can open many connections to one channel. Each envelope it publishes is then delivered once per connection, and Fanout delivery is billed to the operator. Admission and the connection age bound the cost of this, but do not prevent it.

## 6. Local development

`fastly compute serve` with `[local_server.pushpin] enable = true` runs Viceroy with a local Pushpin. The local Publishing API is at `http://localhost:5561/publish/`.

Local `Grip-Sig` tokens use Viceroy's development key. Release builds MUST NOT accept them.

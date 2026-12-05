# siggy: Permissionless E2E WebRTC Signaling Relay

Core protocol, version 1.

This document holds the protocol that does not depend on a host, transport, room security scheme or admission scheme. Those are extensions, each specified in its own document under [`specs/`](specs/) (§2.1).

## Conventions

- The key words MUST, MUST NOT, SHALL, SHALL NOT, SHOULD, SHOULD NOT and MAY are to be interpreted as described in BCP 14 (RFC 2119, RFC 8174) when, and only when, they appear in all capitals.
- "The relay" is the signaling service, whichever host runs it and whichever binding it speaks.
- "The signaller" is the protocol of this document: signed requests, sealed envelopes and handover, as distinct from the doorbell ([specs/doorbell.md](specs/doorbell.md)). A deployment that serves it lists `"signaller"` in `DoorbellInfo.protocols` ([specs/doorbell-relay.md](specs/doorbell-relay.md) §6).
- `‖` is byte concatenation.
- A quoted string such as `"siggy-req"` used as bytes means its ASCII bytes, without terminator or length prefix.
- `u8(x)` is one byte. `u64be(x)` is eight bytes, big-endian.
- `base64url` is RFC 4648 §5 without padding. Decoders MUST reject padding, whitespace, characters outside the alphabet, and non-zero trailing bits, so every value has exactly one encoding.
- Times are unsigned integer seconds since the Unix epoch.
- Roles: `initiator` = 0, `responder` = 1. `peer(role)` is the other role.
- Wire structures are defined in CDDL (RFC 8610). Appendix A collects them.

Extension documents follow the same conventions.

---

# 1. Principles

The service SHALL:

- Support permissionless rooms that need no accounts, registration, room database, or pre-registered keys (the `pk` room security scheme).
- Allow any client or application backend to create such rooms entirely offline.
- Cryptographically isolate rooms.
- Keep room identifiers and credentials out of relay URLs.
- Never require the relay operator to know signaling plaintext.
- Keep SDP, ICE candidates, and subsequent signaling end-to-end encrypted, with forward secrecy.
- Keep the relay stateless except for transient connection state.
- Derive internal relay channels deterministically from authenticated room identity.
- Close relay signaling once the WebRTC connection can carry its own signaling.
- Bound resource consumption for anonymous clients.
- Make room security and admission pluggable, with stateless verification at the relay.
- Use ordinary HTTPS/WebSocket or WebTransport externally.
- Provide no TURN service.

The default room security scheme uses a **self-certifying room namespace**. ZK is not required.

---

# 2. Architecture

```text
Peer A                         Relay                          Peer B
  |                              |                              |
  |---- authenticated connect -->|<---- authenticated connect --|
  |                              |                              |
  |---- encrypted offer -------->|----------------------------->|
  |<--- encrypted answer --------|<-----------------------------|
  |<-------- encrypted ICE ----->|<---------------------------->|
  |                              |                              |
  |========== WebRTC established directly =====================|
  |                              |                              |
  |========== signaling handover over RTCDataChannel ==========|
  |                              |                              |
  X        relay closed          X         relay closed         X
```

The relay provides:

1. Request authentication, according to the room security scheme.
2. Admission, according to operator policy.
3. Deterministic room routing.
4. Temporary message relay.
5. Connection lifecycle enforcement.

The relay does not provide room persistence or signaling confidentiality.

## 2.1 Document map

| Document | Kind | Contents |
|---|---|---|
| `spec.md` (this document) | core | Room security and admission frameworks, encoding, request authentication, channels, E2E encryption, envelopes, logical relay API, rendezvous, handover, limits, security and privacy considerations |
| [`specs/room-pk.md`](specs/room-pk.md) | room security scheme | `pk`: self-certifying Ed25519 rooms and capabilities (mandatory) |
| [`specs/binding-https-ws.md`](specs/binding-https-ws.md) | binding | HTTPS + WebSocket (binding id 0) |
| [`specs/binding-webtransport.md`](specs/binding-webtransport.md) | binding | WebTransport (binding id 1) |
| [`specs/host-fastly.md`](specs/host-fastly.md) | host profile | Fastly Compute with Fanout |
| [`specs/host-cloudflare.md`](specs/host-cloudflare.md) | host profile | Cloudflare Workers with Durable Objects; a zero-cost ceiling on the Free plan |
| [`specs/host-standalone.md`](specs/host-standalone.md) | host profile | Standalone relay: WebTransport, HTTPS + WebSocket, or both; deployment recipes including a Cloudflare tunnel |
| [`specs/presence-schedule.md`](specs/presence-schedule.md) | client convention | Presence schedule: how peers that are online at different times meet without an agreed time (optional) |
| [`specs/passkey-keys.md`](specs/passkey-keys.md) | client convention | Passkey-derived keys: every `pk` key and secret derived from one passkey through WebAuthn PRF; the only way passkeys reach siggy (optional) |
| [`specs/transports.md`](specs/transports.md) | architecture | Transports: what carries a protocol (subscribe, publish, nothing buffered) and what it declares; the bindings described as transports |
| [`specs/doorbell.md`](specs/doorbell.md) | client protocol | The doorbell: a ring with no payload that brings a waiting peer to the signaller at once; the presence schedule as its fallback (optional) |
| [`specs/doorbell-relay.md`](specs/doorbell-relay.md) | relay extension | The doorbell on the relay: Listen and Ring, doorbell channels, long Listen ages, their admission and limits (optional) |
| [`specs/doorbell-nostr.md`](specs/doorbell-nostr.md) | transport mapping | The doorbell on Nostr relays (outline) |
| [`specs/admission-pow.md`](specs/admission-pow.md) | admission scheme | `pow`: proof of work, pure anti-spam |
| [`specs/admission-bearer.md`](specs/admission-bearer.md) | admission scheme | `bearer`: API keys, from a static list or a downstream validator |
| [`specs/admission-x402.md`](specs/admission-x402.md) | admission scheme | `x402`: HTTP 402 stablecoin payments |
| [`specs/admission-mpp.md`](specs/admission-mpp.md) | admission scheme | `mpp`: Machine Payments Protocol (cards via Stripe, stablecoins) |
| [`specs/admission-cashu.md`](specs/admission-cashu.md) | admission scheme | `cashu`: Cashu ecash, NUT-24 |
| [`specs/admission-upstream.md`](specs/admission-upstream.md) | admission scheme | `upstream`: admitted by a gateway in front of the relay, such as a payment proxy |

The core never depends on a particular binding, host, room security scheme or admission scheme. An extension may only add requirements. It cannot relax a requirement of this document.

## 2.2 Three independent layers

| Layer | Question it answers | Mechanism | Varies by relay |
|---|---|---|---|
| Room security | May this peer use this room, and which room is it? | Pluggable schemes (§3); `pk` is mandatory | only in which extra schemes are offered |
| Admission | Will this relay spend resources on this request? | Pluggable schemes and tickets (§7) | yes |
| Signaling confidentiality | Who can read signaling? | End-to-end encryption between peers (§10) | no |

No layer relies on another for its guarantees. Admission never weakens room security, and room security never depends on admission.

---

# 3. Room security

## 3.1 Model

A **room security scheme** decides who may use which room. It defines:

- what a room's identity is;
- what credential a client presents with each request;
- how the relay verifies that credential.

A scheme is identified by a short lowercase string (`[a-z0-9-]{1,16}`), and specified in its own document (§3.4). Every relay SHALL implement `pk`.

Verifying a request yields a **room authorization**:

```text
RoomAuth {
    room_id       bytes; the room's identity within the scheme
    peer_id       bytes; the requesting peer's identity within the room
    role          initiator | responder
    permissions   connect and/or send
    expiry        the authorization is valid while now < expiry
}
```

A scheme verifies in two steps:

- **Claim:** parse the credential and return the `RoomAuth` it claims. This is cheap and involves no cryptography.
- **Verify:** confirm the claim cryptographically.

The split lets the relay run cheap checks before costly ones (§6.3).

A room is referenced across the protocol by its scheme and identity:

```cddl
RoomRef = [
  scheme:  tstr,
  room_id: bstr,
]
```

Channels (§8), message IDs (§9), key derivation (§10.2), associated data (§11.2) and tickets (§7.5) all use `canonical(RoomRef)`. Rooms of different schemes therefore never collide.

## 3.2 Room identity stays out of URLs

Relay URLs name the room security scheme, never the room. The scheme identifier takes the room's place in the path, for example `/v1/r/pk/connect`. The relay learns which room a request is for from the authenticated credential.

Room identifiers, credentials, proofs and admission credentials MUST NOT appear in any relay URL. Bindings carry them in headers or in-band (§12.4).

URLs end up in access logs, CDN logs, analytics and browser history. Headers and message bodies usually do not. Operators MUST NOT log `RequestAuth` values (§6.1).

## 3.3 Requirements for room security schemes

A scheme document SHALL specify:

1. The scheme identifier, which is also its path segment.
2. How `room_id` and `peer_id` are defined.
3. The request credential and proof formats, and how the proof authenticates `canonical(RequestProof)` (§6.2).
4. The claim and verify steps, producing a `RoomAuth`.
5. The client credential that a credential bundle carries (§4.1).
6. How rooms are created, and whether creation is permissionless.
7. Security considerations: room isolation, forgery, key compromise.
8. Test vectors.

Every scheme:

- MUST verify locally and statelessly: no relay-side room database and no network calls. Connect and Send never wait on third parties.
- MUST authenticate `canonical(RequestProof)`. This binds the operation, time, nonce, body and the transmitted credential.
- MUST derive `room_id` only from authenticated material. A client MUST NOT be able to obtain an authorization for a room without that room's own authorization material.
- MUST NOT require the relay to learn `signaling_secret` or any client private key.

## 3.4 Scheme registry

| Identifier | Summary | Document | Status |
|---|---|---|---|
| `pk` | Self-certifying rooms: Ed25519 room keys, peer capabilities, signed requests | [specs/room-pk.md](specs/room-pk.md) | mandatory to implement |

New identifiers are added by writing a document that meets §3.3.

---

# 4. Rooms and credentials

A room is created outside the relay, in a scheme-specific way. With `pk` it is created entirely offline.

The room creator also generates:

```text
signaling_secret = random(32 bytes)
```

Both peers receive it (§10).

Credential distribution is outside this protocol.

## 4.1 Credential bundle

Implementations that pass a peer's credentials as one value SHALL use:

```cddl
CredentialBundle = [
  context:           "siggy-bundle",
  version:           1,
  room_scheme:       tstr,
  client_credential: bstr,           ; scheme-defined: what the peer needs to authenticate requests
  signaling_secret:  bstr .size 32,
  relays:            [* RelayHint],
]

RelayHint = [
  binding:  uint,                          ; binding id (§2.1): 0 HTTPS + WebSocket, 1 WebTransport
  base_url: tstr,                          ; e.g. "https://relay.example"
  ticket:   bstr .cbor SignedTicket / null, ; pre-obtained admission ticket for this relay (§7.5)
]
```

The textual form is `base64url(canonical(CredentialBundle))`.

A client MUST validate `client_credential` as its scheme specifies before using a bundle.

`base_url` MUST be an `https:` URL. A client MUST refuse a hint with any other scheme, except that it MAY accept `http:` for a loopback host (`localhost`, `127.0.0.0/8`, `::1`) during development.

A bundle is secret. It MUST NOT be logged, and MUST NOT appear in a URL path or query.

A browser-only implementation MAY pass Peer B's bundle in an invitation URL fragment. The URL carries no room identifier in its path either:

```text
https://app.example/join#<credential-bundle>
```

The URL fragment MUST NOT be transmitted to the relay.

An application backend MAY instead provision these credentials through its existing application protocol.

**Invitations.** An invitation URL is a capability URL: whoever holds it can join as that peer until its capability expires. The relay keeps no state, so it can neither revoke an invitation nor enforce single use. Applications that send invitations:

- SHOULD give invitation capabilities short lifetimes. 24 hours is RECOMMENDED.
- SHOULD join only after a user action on the invitation page, not on page load. Link previews and prefetchers then do not use up the invitation or reveal its holder's address.
- SHOULD show the short authentication string (§10.6) once it appears after handover, so that users can check, over another channel, that they reached each other.
- MAY re-key after the first handover: one peer sends the other a bundle for a fresh room over the data channel, and both discard the invitation's room. The invitation is then effectively single use.
- SHOULD serve invitation pages without third-party script. Any script on the page can read the fragment.
- SHOULD tell the user that anyone with the link can join until it expires.

Removing the fragment from the address bar (for example with `history.replaceState`) keeps it out of screenshots and the session history. It does not remove the visit that global browser history has already recorded, which history sync may carry to other devices. Browser extensions with access to tab URLs see the fragment, and the link stays in whatever channel carried it.

---

# 5. Canonical encoding

Every structure in this protocol is CBOR (RFC 8949) in core deterministic encoding (RFC 8949 §4.2.1):

- integers and lengths use their shortest form;
- all lengths are definite.

Structures use only unsigned integers, byte strings, text strings (valid UTF-8), arrays and `null`. No maps, tags, floating-point values or negative integers appear.

Decoders MUST reject any input that is not the canonical encoding of a valid value of the expected structure. That includes:

- a wrong type;
- a wrong array length;
- a fixed-size byte string of the wrong length;
- a non-shortest integer or length;
- an indefinite length;
- invalid UTF-8;
- trailing bytes.

A decoder can check this by re-encoding the decoded value and comparing bytes.

Every signed or MAC'd structure starts with a context string. A signature over one structure type therefore never verifies as another, even when one key signs both.

No JSON serialization SHALL be signed. Admission schemes may carry payloads in their upstream protocol's native encoding (for example JSON), inside byte strings. The relay never signs or MACs those payloads.

---

# 6. Request authentication

## 6.1 Request parameters

Every request names its room security scheme in the path, and carries:

```cddl
RequestAuth = [
  credential:    bstr,               ; scheme-defined room credential (pk: SignedCapability)
  timestamp:     unix-time,
  request_nonce: bstr .size 16,      ; random, fresh per request
  proof:         bstr,               ; scheme-defined proof over canonical(RequestProof) (pk: Ed25519 signature)
  admission:     Admission / null,   ; §7.3
]
```

Bindings carry `canonical(RequestAuth)` outside URLs (§3.2, §12.4).

## 6.2 Request proof

The authenticated request is:

```cddl
RequestProof = [
  context:         "siggy-req",
  version:         1,
  method:          "GET" / "POST",
  canonical_path:  tstr,
  timestamp:       unix-time,
  request_nonce:   bstr .size 16,
  body_hash:       sha256,          ; SHA-256(body)
  credential_hash: sha256,          ; SHA-256(RequestAuth.credential)
]
```

`method` and `canonical_path` name the logical operation. They are the same bytes in every binding:

| Operation | method | canonical_path | body |
|---|---|---|---|
| Admit | `"POST"` | `"/v1/r/{scheme}/admit"` | canonical `AdmitRequest` (§7.4) |
| Connect | `"GET"` | `"/v1/r/{scheme}/connect"` | empty |
| Send | `"POST"` | `"/v1/r/{scheme}/send"` | the envelope |

`{scheme}` is the room security scheme identifier. The path has no query string and no trailing slash.

The path names no room. The room is bound through `credential_hash`: the proof covers the exact credential that names it. The same hash stops a proof from being paired with a different credential for the same peer.

The inline `admission` credential is not covered by the proof. Schemes that need binding bind themselves (§7.3).

## 6.3 Verification

The relay performs:

```text
resolve the room security scheme from the path          ; unknown or not offered: not_found
decode RequestAuth strictly (§5)
assert now - W <= timestamp <= now + F                  ; §9; otherwise clock_skew

claim := scheme.claim(RequestAuth.credential)           ; cheap, no cryptography
assert the operation is permitted by claim.permissions:
    Connect needs connect; Send needs send; Admit needs either
assert now < claim.expiry

evaluate inline admission for the operation             ; §7.3, local only, may use the claim

scheme.verify(RequestProof, RequestAuth)                ; confirms the claim

hosts with counters: assert (credential_hash, request_nonce) is not remembered
                                                        ; §9; otherwise unauthorized
```

A host with counters records the pair only once the operation succeeds (§9).

On success, the request is authorized for the claim's `RoomAuth` and the room `[scheme, claim.room_id]`.

Implementations SHOULD run the checks in the order listed, cheapest first. The order does not change the result. A relay MUST complete `scheme.verify` before any admission step that involves a third party (§7.4).

---

# 7. Admission

## 7.1 Model

Admission decides whether the relay spends resources on an authenticated request. It is operator policy: relays may differ, and a room works on any relay whose policy its peers satisfy.

Admission never replaces room security. Every request passes §6 whatever its admission credential. A credential can only add a requirement.

An **admission scheme** is an extension, identified by a short lowercase string and specified in its own document (§7.7). A scheme can be used in two ways:

- **Inline:** the credential travels in `RequestAuth.admission` on an Admit, Connect or Send request, and is verified on the spot. Inline verification is **local**. The relay never waits on a third party to accept a Connect or a Send.
- **Grant:** the credential is presented once to **Admit**, which may consult third parties (validators, payment facilitators, mints). On success, Admit returns a relay-signed **ticket**. The ticket is then used inline, through the core `ticket` scheme (§7.5).

Tickets keep third-party calls to one per session rather than one per message.

## 7.2 Policy and offers

A relay's policy is operator configuration. Clients are normally configured with one admission strategy, built into the application or chosen by the user, and do not negotiate. A relay MAY publish its policy in `Info` (§12.3), so that a client can pick up the parameters its strategy needs, such as the current PoW difficulty or a fresh payment challenge, and so that tools can display it:

```cddl
AdmissionPolicy = [
  connect:    [* Offer],   ; inline alternatives for Connect; empty = none required
  send:       [* Offer],   ; inline alternatives for Send; empty = none required
  admit:      [* Offer],   ; inline alternatives for the Admit request itself; empty = none required
  grants:     [* Offer],   ; alternatives Admit exchanges for a ticket; empty = Admit not offered
  ticket_ttl: uint,        ; seconds; the maximum lifetime of a granted ticket
]

Offer = [
  scheme:             tstr,          ; admission scheme identifier (§7.7)
  params:             bstr,          ; scheme-specific; defined by the scheme's document
  max_connection_age: uint / null,   ; seconds; see below
]
```

- Each list states alternatives, in the relay's order of preference. A request satisfies a list by meeting any one offer in it.
- A scheme appears at most once per list.
- `params` MAY be minted per `Info` response, for example a stateless challenge with a short expiry. Schemes that do so define how the relay verifies them later without state.
- The `connect`, `send` and `admit` lists MUST contain only schemes that verify locally (§7.7).
- `max_connection_age` lets connection lifetime depend on the admission strategy (§15):
  - in `connect`: the longest a connection admitted through this offer may last. Null means `Info.max_connection_age`; for the `ticket` scheme, null means the ticket's own value;
  - in `grants`: the `max_connection_age` written into tickets this grant produces. Null means `Info.max_connection_age`;
  - in `send` and `admit`: MUST be null.
- An admission scheme identifier is a short lowercase string, `[a-z0-9-]{1,16}`, as a room security scheme identifier is (§3.1).
- Decoders reject a policy that breaks these rules, like any other invalid value (§5): an identifier outside that syntax, a scheme twice in one list, or a non-null `max_connection_age` in `send` or `admit`.

## 7.3 Inline admission

A request carries at most one inline credential, in `RequestAuth.admission`:

```cddl
Admission = [
  scheme:     tstr,
  credential: bstr,        ; scheme-specific
]
```

The encoded `Admission` MUST NOT exceed 8192 bytes.

For the operation's list in the policy:

- **Empty list:** no admission is required, and the relay ignores any credential.
- **Non-empty list:**
  - A missing credential, or one whose scheme is not in the list, fails with `admission_required`.
  - A credential that fails verification fails with `admission_rejected`.

Inline verification MUST NOT involve network I/O or any third party.

The request proof does not cover the inline credential. A scheme that must be bound to the request binds itself:

- a `pow` solution is computed over the RequestProof;
- a ticket is bound to a room and optionally a peer, so using it requires that peer's room credential.

## 7.4 Admit

Admit exchanges a grant credential for a ticket.

```cddl
AdmitRequest = [
  context: "siggy-admit",
  version: 1,
  scope:   0 / 1,             ; 0 = this peer, 1 = the whole room
  grant:   Admission / null,  ; null: the binding carries it natively, or the client wants the offers
]

AdmitResponse = [
  ticket:     bstr .cbor SignedTicket,
  expires_at: unix-time,
]
```

The request body is `canonical(AdmitRequest)`. `body_hash` covers it, so a grant credential in the body is bound to the authenticated request.

The relay:

1. Authenticates the request (§6), including the policy's `admit` list.
2. Checks that `grant.scheme` is in the policy's `grants` list. A missing grant, or a scheme not in the list, fails with `admission_required`.
3. Verifies the grant as its scheme's document specifies.
   - Local pre-checks SHOULD run before any third-party call.
   - A rejected credential fails with `admission_rejected`.
   - An unreachable or failing third party fails with `admission_unavailable`. Relays fail closed.
4. Issues a ticket (§7.5) for the caller's room:
   - `scope` 0: bound to the caller's `peer_id`, with `ops` = the caller's permissions.
   - `scope` 1: `peer_id` null and `ops` = 3. A relay MAY refuse scope 1 with `forbidden`.
   - `expires_at` = now + min(`ticket_ttl`, any limit the scheme returns).
   - `max_connection_age` = the grant offer's value.

A binding MAY let a client carry the grant in the upstream protocol's native form, for example a payment header. In that case `grant` is null, and the scheme's document defines the mapping.

**Single use without state.** The relay keeps no record of spent credentials. A grant scheme whose credential must be spent once MUST obtain single-use enforcement from the third party that settles or consumes it: a payment rail, facilitator, mint or validator. Credentials that are meant to be reusable, such as API keys, need no such enforcement.

Relays SHOULD bound the time an Admit may take. Settlement can take several seconds.

## 7.5 Tickets

```cddl
TicketBody = [
  context:    "siggy-ticket",
  version:    1,
  key_id:     uint,              ; selects K_ticket
  room:       RoomRef,
  peer_id:    bstr / null,       ; null = any peer of the room
  ops:        uint .le 3,        ; bit 0 connect, bit 1 send
  expires_at: unix-time,
  max_connection_age: uint / null,   ; connection age this ticket confers (§15); null = Info default
  grant:      tstr,              ; the admission scheme that produced it
  subject:    tstr / null,       ; scheme-provided label (customer, payer), for logs
]

SignedTicket = [
  body: bstr .cbor TicketBody,
  mac:  bstr .size 32,
]
```

```text
mac = HMAC-SHA256(K_ticket[key_id], body)
```

`K_ticket` is a relay secret of at least 32 random bytes, distinct from `K_channel`. `key_id` allows rotation. A relay that offers paid or metered grants MUST keep each `K_ticket` for at least the maximum ticket lifetime, so a restart does not void tickets people paid for.

**The `ticket` scheme** is an inline admission scheme defined here. Its offer `params` is an empty byte string, and its credential is a `SignedTicket`. The relay verifies:

```text
key_id is known
mac matches (constant-time comparison)
now < expires_at
room == [scheme, claim.room_id] of the request
peer_id is null or equals claim.peer_id
the operation's bit is set in ops     ; Admit accepts a ticket with any bit
```

The claim is confirmed by `scheme.verify` before the request is accepted (§6.3).

Properties:

- Tickets are opaque to clients. They are not secret, because using one requires the peer's room credential, but clients SHOULD NOT publish them.
- A ticket may be used any number of times until it expires. On hosts without counters it does not limit concurrency.
- A ticket is valid only at the relay that issued it.
- An application backend that creates rooms holds every peer's client credential. It can call Admit on the peers' behalf and deliver the tickets in `RelayHint.ticket` (§4.1). API keys and payment credentials then stay on the backend and never reach browsers.

## 7.6 Requirements for admission schemes

A scheme document SHALL specify:

1. The scheme identifier.
2. Whether the scheme is usable inline, as a grant, or both.
3. The offer `params` format.
4. The credential format.
5. The verification procedure, split into local checks and third-party steps.
6. How single use is enforced without relay state, or why it is not needed.
7. Any mapping to an upstream protocol's native HTTP headers (optional).
8. Relay configuration and secrets.
9. Security considerations.
10. Test vectors.

Every scheme implementation:

- MUST NOT log or store credentials. Tokens, payment payloads and ecash are secrets or money.
- MUST NOT perform third-party steps inline.
- SHOULD perform cheap local checks before any third-party step.
- MUST fail closed when a third party is unavailable.

## 7.7 Scheme registry

| Identifier | Inline | Grant | Third parties | Document |
|---|---|---|---|---|
| `ticket` | yes | – | none | §7.5 |
| `pow` | yes | yes | none | [specs/admission-pow.md](specs/admission-pow.md) |
| `bearer` | static list only | yes | validator (validator backend) | [specs/admission-bearer.md](specs/admission-bearer.md) |
| `x402` | – | yes | x402 facilitator | [specs/admission-x402.md](specs/admission-x402.md) |
| `mpp` | – | yes | payment method (Stripe, Tempo, …) | [specs/admission-mpp.md](specs/admission-mpp.md) |
| `cashu` | – | yes | Cashu mint, through an operator redeemer | [specs/admission-cashu.md](specs/admission-cashu.md) |
| `upstream` | yes | yes | a gateway in front of the relay (trusted path, not a network call) | [specs/admission-upstream.md](specs/admission-upstream.md) |

`l402` and `fedimint` are reserved for future documents. New identifiers are added by writing a document that meets §7.6.

---

# 8. Internal channel derivation

The relay stores one private secret of at least 32 random bytes:

```text
K_channel
```

For each room and receiving role:

```text
channel_id =
    HMAC-SHA256(
        K_channel,
        "webrtc-signal-v1" ‖ canonical([room: RoomRef, receiver_role: role])
    )
```

Hosts that need a textual channel name (for example Fanout) use `base64url(channel_id)`.

This produces two internal channels:

```text
channel(room, initiator)
channel(room, responder)
```

Clients never learn channel names.

The mapping is:

- deterministic,
- private to the service,
- independent of application state,
- collision resistant, across rooms and across room security schemes,
- impossible for clients to select directly.

The relay derives the channel only after successful request authentication and admission (§6.3).

---

# 9. Replay handling

The relay keeps no durable state. It bounds the replay of requests in time, and hosts with counters also reject exact repeats. Receivers reject replayed envelopes on their own.

Requests include:

```text
timestamp
request_nonce
body hash
```

The relay SHALL accept a request only if its timestamp lies in the window:

```text
now − W ≤ timestamp ≤ now + F
```

- `W` bounds a request's age. The RECOMMENDED value is 30 seconds, and `W` MUST NOT exceed 300 seconds.
- `F` allows for client clocks that run ahead. The RECOMMENDED value is 10 seconds, and `F` MUST NOT exceed `W`.

A request therefore stays acceptable for at most `W + F` seconds.

Hosts that keep transient counters (§16) SHOULD also reject exact repeats:

- they remember the `(credential_hash, request_nonce)` pair of each request that succeeds, for `W + F` seconds;
- they reject a request whose pair they remember with `unauthorized` (§6.3);
- they MUST NOT record a refused request. A client may retry a refused request unchanged, for example after `admission_required` with a payment attached, and the retry must not count as a repeat.

Like the counters, this cache is transient, and it holds nothing but a hash and a nonce per request. On hosts without counters, an identical request can be replayed within the window.

**Across relays.** `RequestProof` (§6.2) names the operation, not the relay. A relay operator, or a TLS terminator in front of a relay, can therefore replay a request it received to another relay deployment within `W + F`. That deployment's cache has not seen the request, so the replay gives at most:

- a subscription as the same peer, until the connection's `expires_at` (§15), which delivers ciphertext that the peers publish there, if they use that deployment at all (§13);
- one publish of the same envelope, which reaches the receiver only if it uses that deployment, and which the receiver then treats as any repeat: its replay window drops it (§10.5).

Both act only in the room, and with the role, that the credential already authorizes, and neither reveals anything that end-to-end encryption protects (§10). This is accepted. Binding the proof to a relay would need a relay identity that every binding, host and bundle agrees on, for example behind a CDN or a tunnel, and would gain little: the replaying party already sees the request and the traffic it carries, and the bounds on the request's age (`W + F`) and on the connection's age still hold.

Clients use the operating system's clock, which the OS normally keeps synchronized. The protocol provides no clock synchronization of its own. A client whose request fails with `clock_skew` SHOULD tell the user that the device clock is wrong.

A binding MAY expose the relay's `Date` to clients. The HTTPS + WebSocket binding does, on its HTTP responses such as `Info`; WebTransport carries none. Where it is available, a client can also tell the user how far off its clock is. A client that reports this offset reports the device clock minus the relay's `Date`, in seconds, so a positive offset means the device is ahead. This is a diagnostic only: clients MUST NOT use it to adjust their timestamps or any other time.

Messages SHALL have deterministic message IDs derived from their authenticated envelope:

```text
message_id = base64url(SHA-256("siggy-msg" ‖ canonical(RoomRef) ‖ envelope)[0..16])      ; 22 characters
```

Retransmitted envelopes (§13) are identical, so they have identical IDs. Hosts SHOULD use `message_id` for short-term duplicate suppression.

Receivers SHALL independently reject duplicate or stale envelopes. They keep a sliding window per `(sender_role, sender_ephemeral)`:

- the window covers at least the 64 highest sequence numbers seen;
- accept if `sequence` is above the highest seen, or inside the window and not yet seen;
- otherwise reject, before decryption;
- mark a sequence number as seen only once the envelope is accepted (§10.5).

Receivers SHALL also keep the last 64 retired peer keys (§10.1) and reject envelopes whose `sender_ephemeral` is one of them. A superseded session of the peer therefore cannot be brought back into the current attempt, even when the relay replays its envelopes. A `hello` also carries its send time, which bounds how old a replayed one can be (§10.1).

---

# 10. End-to-end signaling encryption

The relay SHALL never receive the signaling encryption secret, or any peer's ephemeral secret.

Each room has:

```text
signaling_secret = random(32 bytes)
```

Each signaling session of a peer also has its own ephemeral X25519 key pair (RFC 7748). Envelopes are sealed under one of two kinds of keys:

- **Hello keys** derive from `signaling_secret` and the sender's ephemeral public key. They seal only `hello`, which a peer sends before it knows the other peer's key. A `hello` carries only its send time and padding.
- **Session keys** derive from `signaling_secret` and an X25519 exchange between the two peers' ephemeral keys. They seal every other message.

Both kinds need `signaling_secret`, so only its holders can produce an envelope that a peer accepts. Session keys also need one of the two ephemeral secrets. Once both peers have erased their ephemeral secrets and session keys, `signaling_secret` alone no longer decrypts the session (§18).

## 10.1 Ephemeral keys

Each peer generates a fresh X25519 key pair whenever it starts a signaling session. That includes every process start and page load, every attempt it gives up (§13.2), every 600 seconds of waiting without contact (§13.2), and any reconnection that does not carry the session's state forward. A rollover (§13.4) carries it forward.

- The secret is 32 bytes from a cryptographically secure random source. The public key is `X25519(secret, 9)` (RFC 7748 §6.1), in its canonical encoding: little-endian, bit 255 clear, and `u < 2²⁵⁵ − 19`. X25519 itself always produces that encoding.
- A peer MUST NOT reuse a key pair across sessions, and MUST NOT persist the key pair or the session's sequence number (§10.3).
- Implementations MUST NOT let applications supply the key pair. Only test builds may fix it, for test vectors.

The public key travels in every envelope as `sender_ephemeral` (§11.1). Envelopes other than `hello` also carry the receiver's public key, as `receiver_ephemeral`. Keys are compared as byte strings. X25519 ignores bit 255 and reduces `u` modulo `2²⁵⁵ − 19` (RFC 7748 §5), so a non-canonical encoding would give the same `dh` as a canonical key while comparing as a different key. Receivers therefore discard envelopes whose key fields are not canonical (§10.5 step 1). Every key a session uses depends on its fresh key pair, so:

- a peer that reloads an invitation never reuses an AES-GCM nonce (§10.3). Nonce reuse leaks the XOR of plaintexts and the GHASH authentication key;
- an envelope sealed to a receiver's key is of no use once that receiver's session has ended.

**Receiving state.** About the other peer, a peer keeps the pinned peer key, the last 64 retired peer keys, one replay window per peer key (§9), and the pinned key's reference time (below). None of this is secret. All of it but the reference time carries over when the peer starts a new session of its own.

**Pinning.** The first envelope from the other peer that is accepted (§10.5) pins that peer's key. Under a key that is neither pinned nor retired, only a `hello` can be accepted, or, at a responder that is not negotiating, an `offer` (§10.5). A later envelope accepted under a different key means the peer restarted, or that a second party holds its role (§13.2). The receiver then:

- retires the pinned key, keeping the last 64 retired keys, and SHOULD erase the session keys and `S` it derived for that key;
- pins the new key;
- abandons its current attempt and returns to greeting (§13.2). It keeps its own key pair.

Only the relay path changes the pin. On the signaling data channel (§14), a receiver accepts nothing but the pinned key.

**Hello freshness.** A `hello` carries `sent_at`, the sender's operating-system clock when it sealed the `hello` (§11.3).

- A receiver MUST discard a `hello` whose `sent_at` differs from its own clock by more than 600 seconds, in either direction.
- For the pinned key, a receiver keeps a reference time: the `sent_at` of the first `hello` it accepted under that key during its own current session. It SHOULD discard a `hello` under any other key whose `sent_at` is earlier than the reference.

A real restart comes later on the same device's clock, and a recording comes earlier. A replayed `hello` therefore cannot be old, and cannot displace a pinned key whose reference time is later.

The bound of 600 seconds is the largest `W + F` that §9 allows. A peer whose requests the relay accepts has a clock between `W` behind and `F` ahead of the relay's, so the clocks of two peers of one relay differ by at most `W + F`: 40 seconds at the RECOMMENDED values. A request that reaches the relay long after it was signed can pass from a clock that is further ahead, up to about `2W + F`, but such a peer fails its prompt requests with `clock_skew`, so it cannot stay connected.

If a device's clock steps backwards across a restart, its new `hello`s are discarded until its clock passes the reference. A new session of the receiver's own starts without a reference. A receiver in contact starts one within its `rendezvous_timeout`, and a waiting receiver within 600 seconds (§13.2), so this lasts at most 600 seconds at the RECOMMENDED `rendezvous_timeout`.

**Erasure.** A session ends when the peer starts a new one (§13.2), when it sends or receives `close`, when the application stops it, or, after handover, when the signaling data channel or the peer connection closes.

- A peer MUST erase its ephemeral secret no later than the end of its session. It MAY erase it as soon as it has both sent and received `handover` (§14), because the other peer's key can no longer change. Before that it still needs the secret: a peer that sees the other restart keeps its own key pair (§13.2), and derives session keys for the other peer's new key.
- A peer MUST erase its session keys, and each `dh` they come from (§10.2), no later than the end of its session. The session includes the data-channel phase (§14).
- A peer keeps `S` only until its short authentication string completes or fails (§10.6), and erases it then, together with `r_i` and `r_r`. It MUST erase `S` no later than the end of its session.
- Where the platform manages memory, as in JavaScript, erasure is best effort. Implementations drop every reference, and hold keys as non-extractable platform keys where the platform offers them.

## 10.2 Key schedule

The room's master key:

```text
master =
    HKDF-SHA256(                        ; RFC 5869 Extract, then Expand
        salt = canonical(RoomRef),
        IKM  = signaling_secret,
        info = "webrtc-signaling-v1",
        L    = 32
    )
```

Each direction has a label, after the sender's role:

```text
label = "initiator-to-responder"   if the sender is the initiator
        "responder-to-initiator"   if the sender is the responder
```

**Hello keys**, for an envelope whose `receiver_ephemeral` is null, from the sender's ephemeral public key `e_s`:

```text
K = HKDF-Expand(PRK = master, info = label ‖ " hello key"   ‖ e_s, L = 32)
P = HKDF-Expand(PRK = master, info = label ‖ " hello nonce" ‖ e_s, L = 4)
```

**Session keys**, for every other envelope, between the initiator's ephemeral public key `e_i` and the responder's `e_r`:

```text
dh = X25519(own ephemeral secret, the other peer's ephemeral public key)     ; RFC 7748 §6.1
th = SHA-256(canonical(SessionTranscript))
S  = HKDF-Extract(salt = master, IKM = dh)
K  = HKDF-Expand(PRK = S, info = label ‖ " key"   ‖ th, L = 32)
P  = HKDF-Expand(PRK = S, info = label ‖ " nonce" ‖ th, L = 4)
```

```cddl
SessionTranscript = [
  context:             "siggy-session",
  version:             1,
  room:                RoomRef,
  initiator_ephemeral: bstr .size 32,   ; e_i
  responder_ephemeral: bstr .size 32,   ; e_r
]
```

- Both peers compute the same `dh`, `th` and `S`. The label separates the two directions.
- If `dh` is all zero, the other key has small order (RFC 7748 §6.1). A peer MUST NOT use such a key: it neither seals to it nor accepts envelopes from it (§10.5).
- A receiver derives `K` and `P` from the envelope header. Hello keys come from `sender_role` and `sender_ephemeral`. Session keys come from `sender_role`, the receiver's own key pair, and `sender_ephemeral`. `receiver_ephemeral` names the receiver's own key, so the header selects exactly one key, and there is no trial decryption.

## 10.3 Sequence numbers and nonces

Each sender keeps one sequence number per session. It starts at 0 and increases by 1 for every envelope the session seals, whatever its key, type or path. A sequence number is a `safe-uint`:

```cddl
safe-uint = uint .le 9007199254740991     ; 2^53 − 1
```

2⁵³ − 1 is the largest integer that JavaScript represents exactly. Every unsigned integer in `Envelope` and `SignalMessage` is a `safe-uint` (§11), and decoders reject larger values. A sender MUST end its session before its sequence number would pass 2⁵³ − 1.

```text
nonce = P ‖ u64be(sequence)            ; 12 bytes; P of the key that seals the envelope
```

A retransmission (§13) resends the identical envelope and does not consume a sequence number.

No key seals two different envelopes under one nonce:

- Every key belongs to one sender session. Hello keys take the sender's ephemeral public key in `info`, and session keys take it in `th`. Fresh key pairs (§10.1) therefore give independent keys to different sessions, to different peer keys, to the two directions and to the two kinds.
- Within a session, every envelope takes a new sequence number from the one counter, so its nonce is new under whichever key seals it. That holds while a sender seals both `hello` and session envelopes, and when it seals to several peer keys in turn because the other peer restarted.
- A retransmission repeats a nonce only with the identical plaintext and AAD, so it reveals nothing new.

## 10.4 AEAD

Version 1 uses AES-256-GCM with a 16-byte tag. AES-256-GCM is chosen for browser compatibility. Other algorithms require a new protocol version.

```text
ciphertext = AES-256-GCM-Encrypt(
                 key       = K,                          ; hello or session key (§10.2)
                 nonce     = nonce,
                 plaintext = canonical(SignalMessage),
                 aad       = canonical(AAD))             ; §11.2
```

## 10.5 Sending and receiving

**Sending.**

- A `hello` is sealed under the sender's hello keys, with `receiver_ephemeral` null, and with `sent_at` set to the sender's clock (§10.1). It travels only on the relay path.
- Every other type is sealed under the session keys for the pinned peer key, with `receiver_ephemeral` set to that key.
- A peer MUST NOT send any type but `hello` before it has pinned a peer key. It MUST NOT seal a `hello` under session keys, or any other type under hello keys.
- The initiator pins the responder's key from the responder's `hello`, before it offers (§13.2). The responder pins the initiator's key from the initiator's `hello`, or from the offer's header when that `hello` was lost.
- Every envelope takes the next sequence number of the sender's session (§10.3).
- The sender's key fields are canonical X25519 encodings (§10.1).

**New keys.** A `sender_ephemeral` that is neither the pinned key nor a retired one is a *new* key. Only two messages can pin a new key:

- a `hello`;
- an `offer`, at a responder that is not negotiating (§13.2). This covers an initiator whose `hello` was lost.

Any other message under a new key is discarded after decryption, without pinning the key, marking its sequence number or acting on it. The initiator never pins a key from a session envelope: a responder that starts a session greets first (§13.1), and only then answers an offer sealed to its new key. The initiator, and a responder that is negotiating, therefore discard a session envelope under a new key before computing any key agreement for it (step 4).

A `fragment` under a new key, at a responder that is not negotiating, is held without being accepted: the receiver keeps it in its set (§11.5) without pinning the key or marking the sequence number. The fragment that completes the set is accepted if the set reassembles into an `offer`, and discarded otherwise. An offer too large for one envelope can therefore still pin a key.

**Receiving.** A receiver processes each envelope, from either path, in this order. It silently discards the envelope at the first check that fails.

1. **Structure.** The envelope decodes strictly (§5), and `sender_role` is the other peer's role. Without the role check, an envelope reflected back to its sender would open under the sender's own hello keys. `sender_ephemeral`, and a non-null `receiver_ephemeral`, are canonical X25519 encodings (§10.1): bit 255 is clear, and the little-endian value is below `2²⁵⁵ − 19`. `sequence` is at most 2⁵³ − 1 (§10.3).
2. **Receiver key.** A non-null `receiver_ephemeral` equals the receiver's own current public key. This check comes before any other work. It discards envelopes sealed to an earlier session of the receiver, and those sealed to another holder of its role. On the data channel, `receiver_ephemeral` is not null, and `sender_ephemeral` is the pinned key.
3. **Replay.** `sender_ephemeral` is not a retired peer key, and the replay window for `(sender_role, sender_ephemeral)` admits `sequence` (§9).
4. **Keys.** A null `receiver_ephemeral` selects the hello keys for `sender_role` and `sender_ephemeral`. A non-null one selects the session keys for the receiver's own key pair and `sender_ephemeral` (§10.2). Under a new key, only a responder that is not negotiating computes them; any other receiver discards the envelope here (see New keys above). An all-zero `dh` fails this check.
5. **Decryption** under those keys (§10.4), with the AAD built from the header (§11.2).
6. **Kind.** The plaintext is a valid `SignalMessage` (§11.3), whose integers are at most 2⁵³ − 1. A `hello` came under hello keys, and every other type under session keys. Under a new key, a session envelope is an `offer`, or a `fragment` that is held (see New keys above).
7. **Freshness**, for a `hello` (§10.1). Its `sent_at` is within 600 seconds of the receiver's clock. Under a key other than the pinned one, it SHOULD also not be earlier than the pinned key's reference time.
8. **Acceptance.** Before it pins a new key from a `hello`, the receiver computes `dh` with that key, and discards the `hello` if `dh` is all zero. Then it marks `sequence` as seen, applies pinning (§10.1), and acts on the message in the resulting state (§10.6, §11.5, §13, §14). A completed fragment set marks the sequence numbers of all its fragments.

Duplicates stop at step 3. §13 recognizes them by their bytes, to trigger resends.

**Cost of new keys.** At a responder that is not negotiating, step 4 computes an X25519 key agreement for every session envelope under a new key, before anything authenticates the envelope. Anyone who can make the relay deliver to the responder can force this: the relay itself, and any holder of the initiator's room credential, who learns the responder's public key from its `hello`s. Such a responder SHOULD bound the rate of these key agreements, by default to 16 per second, and discard the excess at step 4. It MAY also remember a few recent new keys whose envelopes failed decryption, and discard further session envelopes under them at step 4. Every other key agreement is either cached, for the pinned key, or follows the decryption of a `hello`, which needs `signaling_secret`.

Apart from these bounds and held fragments, a discarded envelope changes nothing.

## 10.6 Short authentication string

Once a session has handed over (§14), its two peers can compute a short authentication string (SAS) and show it to their users. It takes three `sas` messages over the signaling data channel, sealed under session keys like any other message there:

```cddl
sas = [8, [step: 0 / 1 / 2, value: bstr .size 32], padding]

SasCommitment = [
  context: "siggy-sas-commit",
  version: 1,
  th:      bstr .size 32,       ; the session's transcript hash (§10.2)
  r_i:     bstr .size 32,       ; the initiator's random value
]
```

1. Once it has both sent and received `handover`, the initiator draws `r_i = random(32 bytes)`, and sends step 0 with `value = SHA-256(canonical(SasCommitment))`, the commitment `c`.
2. On step 0, the responder draws `r_r = random(32 bytes)`, and sends step 1 with `value = r_r`.
3. On step 1, the initiator sends step 2 with `value = r_i`.
4. On step 2, the responder checks that `SHA-256(canonical(SasCommitment))` with the received `r_i` equals `c`.

Both peers then compute the 5-byte code:

```text
code = HKDF-Expand(PRK = S, info = "siggy-sas" ‖ th ‖ r_i ‖ r_r, L = 5)      ; 40 bits
```

The initiator has the code once it sends step 2, and the responder once its check succeeds.

**Rules.**

- Running the exchange is optional. The initiator MAY start it. SDKs SHOULD start it by default after every handover. A responder MUST answer a valid step 0.
- The random values come from a cryptographically secure random source, fresh for each session.
- Each step happens at most once per session, in the order above. Steps 0 and 2 come from the initiator, and step 1 from the responder. The responder accepts step 0 only once it has both sent and received `handover`; on the ordered data channel, a step 0 from an honest initiator always arrives after that.
- The SAS fails for the session when a step repeats with a different value, arrives out of order, comes from the wrong role, or, for step 2, does not match the commitment. A step that repeats with the same value is ignored. A peer whose SAS failed reports the failure to the application, never shows a code for that session, and ignores any later `sas` message of the session. A failure can still arrive after the code appeared, when a completed step repeats with a different value. The application then withdraws the code and warns the user.
- Steps are never retransmitted: the data channel is reliable and ordered.
- Until the SAS completes, the application shows no code. An SDK MAY report a failure when the exchange has not completed within a time of its choosing.
- A responder whose SDK runs the exchange, as SDKs do by default, expects step 0. If step 0 has not arrived within that time after the responder has both sent and received `handover`, the SDK reports a failure of its own kind, `not_started`, so the application can tell its user that no code will appear. Otherwise a party holding the initiator's credentials and `signaling_secret` could avoid the comparison by never starting it, leaving the responder's user waiting for a code. 30 seconds is a suitable time.
- A peer keeps `S` until its SAS completes or fails (§10.1).

**Rendering.** The code is shown as 8 characters of Crockford's base32. Its 40 bits, most significant bit of the first byte first, form eight 5-bit values. Each value `v` selects character `v`, counting from 0, of:

```text
0123456789ABCDEFGHJKMNPQRSTVWXYZ
```

The characters are shown in two groups of four. For example, `code = h'0123456789'` is shown as `04HM ASW9`. Applications that let users type a code decode it as Crockford's base32 does: ignoring case, spaces and hyphens, and reading `O` as `0` and `I` or `L` as `1`.

**What it shows.** Two peers that show the same code share one session: the same two ephemeral keys, in the same room, under the same `signaling_secret`, with the same random values. Users compare the codes over another channel, in person or on a call. The comparison catches an impostor that holds one peer's credentials, for example someone who opened a forwarded invitation first. The honest peer's session with the impostor has a code of its own, and the other honest peer shows a different code or none.

**Against a man in the middle.** An attacker that holds `signaling_secret` and carries both peers' traffic, such as a relay operator that obtained an invitation, can run one session with each peer. It then takes part in two exchanges: as the responder towards the honest initiator, and as the initiator towards the honest responder. In each, the attacker must fix its own contribution before the honest peer's fresh value is revealed:

- Towards the initiator, the attacker sends its `r_r` after the initiator has committed to `r_i`, and learns `r_i` only afterwards.
- Towards the responder, the attacker commits to its `r_i` before the responder draws `r_r`.

When the attacker's contribution to a session is fixed, that session's code is still a uniformly random 40-bit value to it. The two codes therefore match with probability 2⁻⁴⁰, however the attacker orders the two exchanges.

- Searching for matching keys, as without the commitment, does not help: the random values enter after the keys are fixed.
- `th` in the commitment binds it to its session, so the attacker cannot pass one session's commitment on to the other.
- The attacker cannot retry within a session, because each step happens once. A retry takes a new session, which users see as a reconnect with a new code.

Users therefore compare the code only after it has appeared on both sides. If the connection is re-established, the code is new, and users compare again.

The code is not secret. Users may read it aloud.

---

# 11. Encrypted envelope

## 11.1 Envelope

The relay forwards only opaque envelopes:

```cddl
Envelope = [
  version:            1,
  sender_role:        role,
  sender_ephemeral:   bstr .size 32,          ; the sender's X25519 public key for this session (§10.1)
  receiver_ephemeral: bstr .size 32 / null,   ; the receiver's key it is sealed to; null only for hello (§10.5)
  sequence:           safe-uint,              ; §10.3
  ciphertext:         bstr .size (144..49152),
]
```

At the maximum ciphertext, an encoded envelope is at most 49 235 bytes.

The relay reads the cleartext header fields (§11.6) and forwards the envelope bytes unchanged.

## 11.2 Associated authenticated data

```cddl
AAD = [
  context:            "siggy-aad",
  version:            1,
  room:               RoomRef,
  sender_role:        role,
  sender_ephemeral:   bstr .size 32,
  receiver_ephemeral: bstr .size 32 / null,
  sequence:           safe-uint,
]
```

The AAD covers every header field of the envelope, and adds the room. A relay that alters any of them makes the envelope fail authentication.

## 11.3 Plaintext

```cddl
SignalMessage = hello / offer / answer / candidates / application / handover / close / fragment / sas

hello       = [0, sent_at: safe-uint, padding]                ; unix-time: the sender's clock when sealed (§10.1)
offer       = [1, sdp: tstr, padding]
answer      = [2, sdp: tstr, padding]
candidates  = [3, [* Candidate], padding]
application = [4, data: bstr, padding]
handover    = [5, null, padding]
close       = [6, [code: safe-uint, reason: tstr], padding]   ; code 0 = normal
fragment    = [7, [fragment_id: safe-uint, index: safe-uint, count: 2..16, data: bstr], padding]
sas         = [8, [step: 0 / 1 / 2, value: bstr .size 32], padding]    ; §10.6

Candidate = [
  candidate:         tstr,          ; "" marks end-of-candidates
  sdp_mid:           tstr / null,
  sdp_mline_index:   safe-uint / null,
  username_fragment: tstr / null,
]

padding = bstr
```

| Type | Name | Sent by | Path |
|---|---|---|---|
| 0 | `hello` | both (§13); the only type under hello keys (§10.5) | relay |
| 1 | `offer` | initiator before handover; either peer after | relay, then data channel |
| 2 | `answer` | responder before handover; either peer after | relay, then data channel |
| 3 | `candidates` | both | relay, then data channel |
| 4 | `application` | both | either |
| 5 | `handover` | both, once (§14) | data channel |
| 6 | `close` | both | either |
| 7 | `fragment` | both (§11.5) | either |
| 8 | `sas` | after handover: the initiator (steps 0 and 2) and the responder (step 1), once each (§10.6) | data channel |

For example, in CBOR diagnostic notation:

```text
[1, "v=0\r\no=- 4611731400430051336 2 IN IP4 127.0.0.1\r\n…", h'00…00']
```

The SDP is inside `ciphertext`.

The relay cannot inspect it.

ICE candidates SHALL be encrypted identically.

Receivers MUST discard a message whose type is unknown or not allowed on the path it arrived on.

Every unsigned integer in `Envelope` and `SignalMessage` is a `safe-uint`, at most 2⁵³ − 1 (§10.3): `sequence`, `sent_at`, the close code, the fragment fields, `sdp_mline_index` and the SAS step. Decoders MUST reject larger values, like any other structure that does not match (§5), so that every SDK, JavaScript ones included, accepts and rejects the same envelopes.

## 11.4 Padding

The encoded `SignalMessage` MUST be at least 128 bytes long. Senders fill `padding` with zero bytes to reach it. Senders MAY pad further to hide lengths. Receivers MUST ignore the content of `padding`.

The minimum has two purposes. It hides the size difference between small message types. It also guarantees the relay's conformance test (§11.6) enough bytes to recognize an unencrypted message.

It follows that every valid ciphertext is at least 144 bytes long.

**Size buckets.** By default, SDKs SHOULD pad every encoded `SignalMessage`, fragments included, to the smallest of these sizes that fits:

```text
256, 1 024, 4 096, 16 384, 49 136 bytes
```

- The length prefix of `padding` grows by one byte at 24 and at 256 bytes of padding, so an exact size is sometimes out of reach. The sender then pads to one byte less.
- Applications MAY choose other sizes, or none beyond the minimum.

Buckets hide most of the size differences between messages, such as between an offer and a batch of candidates. They do not hide message types: a `hello` is recognizable by its null `receiver_ephemeral`, and the order and timing of messages stay visible (§19.1).

## 11.5 Fragmentation

The maximum ciphertext is 49 152 bytes, so the maximum encoded `SignalMessage` is 49 136 bytes. A deployment may set a lower limit (§11.6), which clients learn from `Info.max_ciphertext` (§12.3) where the relay offers it, or else from their configuration.

- On the relay path, a sender respects the deployment's limit: an encoded `SignalMessage`, padding included, is at most that limit less the 16-byte tag.
- On the signaling data channel (§14), the limit is always 49 152 bytes. Receivers accept envelopes there up to it, whatever their relay's limit, because the other peer may use another limit.

A message whose canonical encoding `M` is larger than one envelope can carry SHALL be sent as fragments:

- split `M` into `count` consecutive chunks, with `2 ≤ count ≤ 16`;
- send each chunk as a `fragment` message in its own envelope;
- `fragment_id` is the sequence number of the envelope carrying `index` 0.

Receivers reassemble by `(sender_ephemeral, fragment_id)`, then decode `M` as a `SignalMessage`. Every fragment travels under session keys (§10.5). Receivers MUST reject:

- `index ≥ count`;
- a `count` that differs within one set;
- a reassembled message that is itself a `fragment`, `hello` or `handover`.

Duplicates are ignored. Incomplete sets are discarded after 30 seconds, and when their sender's key is retired (§10.1). Fragments under a key that is not pinned yet are held without being accepted, until their set completes (§10.5).

## 11.6 Relay envelope checks

The relay MUST reject a send whose body:

- is not the canonical encoding of `Envelope`, meaning exact field count and types, version 1, 32-byte key fields (`receiver_ephemeral` may be null), and no trailing bytes;
- has `sender_role` different from the authorized role;
- has a ciphertext shorter than 144 bytes, or longer than 49 152 bytes or the deployment's lower limit.

Besides `ciphertext`, the envelope carries two fixed-size 32-byte key fields and small integers. They cannot carry an accidental plaintext message, which is at least 128 bytes long (§11.4). `ciphertext` is therefore the only place an unencrypted message could hide, and the conformance test targets it alone. A sender that leaks on purpose can still put 64 chosen bytes per envelope in the key fields, just as it can disguise plaintext in `ciphertext`.

The relay SHOULD also reject a ciphertext that is distinguishable from random bytes. It may use the reference test in Appendix B, or any test whose false-positive probability on uniformly random input is at most 2⁻¹²⁸.

A correctly encrypted envelope is then rejected no more often than an attacker guesses a GCM tag, so a rejection shows the sender did not follow §10.

The relay computes byte statistics only. It never decrypts, decodes or alters ciphertext. It MUST NOT log, store or forward the ciphertext of a rejected envelope.

The test targets accidental plaintext and encoding bugs. A sender that deliberately disguises plaintext can pass it.

Receivers MUST discard envelopes that fail authentication.

---

# 12. Relay API

## 12.1 Logical operations

The relay offers four logical operations. Bindings map them onto a wire (§12.4).

**Info** `()` returns `Info` (§12.3). It is optional: relays MAY omit it, and clients MUST work without it.

**Admit** `(scheme, RequestAuth, AdmitRequest)` returns `AdmitResponse` or an error code (§7.4).

**Connect** `(scheme, RequestAuth)` subscribes the connection to

```text
channel(room, role)
```

and yields an event stream:

```text
Subscribed(expires_at)      ; once, after the subscription is active
Deliver(envelope)*          ; envelopes published to the channel, unchanged
                            ; the stream ends with an error code (§12.2)
```

`Subscribed` MUST NOT be sent before the subscription is active. Any envelope published after a client receives `Subscribed` reaches that client, unless the connection ends first.

**Send** `(scheme, RequestAuth, envelope)` returns `Accepted(message_id)` or an error code.

Destination is inferred:

```text
initiator -> responder
responder -> initiator
```

The relay publishes the unchanged envelope to `channel(room, peer(role))`.

`room` and `role` come from the request's room authorization (§6.3). The client cannot request an arbitrary channel.

Extensions may add logical operations that use the same request authentication (§6) and admission (§7). The doorbell extension ([specs/doorbell-relay.md](specs/doorbell-relay.md)) adds Listen and Ring, on channels of their own, and `DoorbellInfo`, its counterpart of Info. The four operations above, and their wire, do not change.

## 12.2 Error codes

| Code | Meaning | HTTP | Close code |
|---|---|---|---|
| `bad_request` | malformed request, envelope or binding framing | 400 | 4400 |
| `unauthorized` | the room credential or proof failed verification, the authorization expired, or the request repeats one that succeeded (§9) | 401 | 4401 |
| `clock_skew` | timestamp outside the window | 401 | 4408 |
| `admission_required` | no acceptable admission credential for the operation | 402 | 4402 |
| `admission_rejected` | the admission credential failed verification | 402 | 4412 |
| `forbidden` | permission missing, envelope role mismatch, ticket scope refused | 403 | 4403 |
| `not_found` | unknown path or room security scheme, or Admit not offered | 404 | 4404 |
| `too_large` | body, credential or ciphertext over the limit | 413 | 4413 |
| `plaintext_suspected` | ciphertext failed the conformance test (§11.6) | 422 | 4422 |
| `rate_limited` | a host limit was exceeded (§16) | 429 | 4429 |
| `internal` | relay failure | 500 | 4500 |
| `admission_unavailable` | a third party needed by Admit is unreachable or failing | 502 | 4502 |
| `unavailable` | relay shutting down, overloaded or over its allowance | 503 | 4503 |
| `session_expired` | connection reached `expires_at` (§15) | – | 4001 |
| `slow_consumer` | client not reading deliveries | – | 4002 |

`unavailable` is the only code that blames the relay rather than the request: the same request may succeed later. A refusal by the hosting platform before the relay runs carries no code at all (specs/doorbell-relay.md §4.5).

Bindings use the HTTP status where the wire is HTTP, and the close code for connection closes and binding-level status fields. A normal close is 1000 (WebSocket) or 0 (WebTransport).

Where a binding can return a body with `admission_required` or `admission_rejected`, it returns:

```cddl
AdmissionChallenge = [
  code:   uint,         ; close code: 4402 or 4412
  offers: [* Offer],    ; the policy list for the failed operation, or the grants list for Admit
]
```

## 12.3 Info

```cddl
Info = [
  context:            "siggy-info",
  version:            1,
  room_schemes:       [+ tstr],        ; room security schemes offered; always includes "pk"
  max_ciphertext:     uint,            ; at most 49152
  max_connection_age: uint,            ; seconds; the default connection age (§15)
  admission:          AdmissionPolicy, ; §7.2
]
```

Decoders reject an `Info` that is not a valid value (§5): a room scheme identifier outside `[a-z0-9-]{1,16}` (§3.1), one listed twice, a list without `"pk"`, a `max_ciphertext` above 49 152, or a policy that breaks §7.2.

`Info` is not signed. It relies on TLS. Clients MUST NOT cache it, because it may carry freshly minted offers.

`Info` is optional. A relay that omits it answers `not_found`. Clients get what they need elsewhere:

- their admission parameters from configuration (the application, or whoever built the bundle), and from the offers returned with admission errors where the binding can carry them (§12.2).

A relay that offers `Info` serves it without admission, because a client may need its strategy's parameters before it can be admitted at all. Tools also read it for diagnostics.

Because anyone can call it, `Info` MUST be cheap to serve:

- no signature verification and no third-party calls;
- any offer minted per response is stateless and cheap, for example a challenge bound by an HMAC.

Hosts MAY cache `Info`. Hosts with counters apply their per-source limits to `Info` like any other request.

## 12.4 Requirements for bindings

A binding document SHALL specify:

1. Its binding id.
2. How the path's scheme segment and `RequestAuth` are carried for each operation. `RequestAuth` MUST NOT be carried in a URL.
3. The wire form of Info, Admit, Connect (including the `Subscribed` and `Deliver` events) and Send.
4. How the error codes of §12.2 appear on its wire, including `AdmissionChallenge` where the wire can carry it.
5. How clients learn why a request failed where the platform hides the status (for example a browser WebSocket handshake).
6. Size limits for its framing.

A binding MUST NOT reveal channel names to clients.

---

# 13. Rendezvous

WebRTC needs both peers online at the same time, and the relay buffers nothing. An envelope published while the other peer is not subscribed is lost.

This section defines how two connected peers find each other and negotiate. When to be connected is up to the clients. Peers that are online at different times can follow the presence schedule convention ([specs/presence-schedule.md](specs/presence-schedule.md)), which makes their connections overlap without an agreed time. With the doorbell ([specs/doorbell.md](specs/doorbell.md)), a waiting peer is told to connect the moment the other arrives, and the schedule becomes its fallback.

Both peers MUST use the same relay deployment. A deployment that serves several bindings shares one channel namespace across them, so peers on different bindings of the same deployment meet.

- Each client uses the first `RelayHint` whose binding it supports.
- Bundle creators therefore list one deployment's hints first, covering a binding that each peer supports. HTTPS + WebSocket works in every browser.
- Hints for other deployments come after, and help only if neither peer can use the first.
- The bundles of a room's two peers SHOULD list the same hints in the same order.

**Hint fallback.** A client that fails to connect through a hint tries the next hint of the same deployment whose binding it supports.

- A connection failure is a failure to reach the relay, or to complete the binding's handshake, without an error code from the relay (§12.2). An example is a network that blocks UDP, so that WebTransport cannot connect.
- An error code is not a connection failure. After `unauthorized`, `clock_skew` or an admission error, the client does not try another hint, because every hint of the deployment would give the same answer. Where the platform hides error codes, the binding says how a client tells the two cases apart.
- Hints with the same `base_url`, compared without one trailing slash, belong to the same deployment. Bundle creators SHOULD give one deployment's hints the same `base_url`. A client does not fall back to another deployment's hint, where the other peer would not be.
- A client MAY try the hint that worked first on its later connections.

Before each connection, a client obtains any admission it needs (§7).

## 13.1 Greeting

- Each time a peer receives `Subscribed` while not negotiating, it sends a `hello` (§10.5). It does the same when it starts a new session while subscribed (§13.2). It sends the identical envelope once more 2 seconds later, if it is then still in the same session and still not negotiating.
- When the initiator accepts (§10.5) a `hello` of the responder while not negotiating, it starts negotiation (§13.2). It does so whether the `hello` pins the responder's key, replaces the pinned key (§10.1), or comes under the key already pinned, as after the initiator's own timeout. A duplicate, which the replay window rejects, does not start negotiation.
- When the responder receives an initiator `hello` while not negotiating, it replies with a new `hello` envelope, at most once per second. This includes a duplicate that the replay window rejects (§9): a lost reply is repaired by the initiator's resend. The reply is always a new envelope, because the initiator ignores duplicates while it greets.
- Any other `hello` only triggers the resends of §13.3.

Receivers recognize duplicates by comparing envelope bytes, since the replay window drops them before decryption.

Of two connected peers, the one that subscribes second sends its `hello` while the first is already subscribed. A single delivered message therefore starts the rendezvous.

A peer MUST NOT send any envelope before its own `Subscribed`.

## 13.2 Negotiation

An **attempt** begins when a peer greets, at the start of its session or after it abandons an attempt. A peer is **negotiating** from the moment it creates the attempt's `RTCPeerConnection` until it abandons the attempt.

Initiator:

```text
on accepting a responder hello while not negotiating (§13.1):
    create RTCPeerConnection and the signaling data channel (§14)
    createOffer()
    seal the offer to the responder's pinned key (§10.5)
    send
on answer:
    setRemoteDescription()
```

Responder:

```text
on accepting an offer while not negotiating:
    ; if no hello pinned the initiator's key, the offer's header did (§10.5)
    create RTCPeerConnection and the signaling data channel (§14)
    setRemoteDescription()
    createAnswer()
    seal the answer to the initiator's pinned key (§10.5)
    send
```

Both peers then exchange encrypted trickle ICE candidates. Senders SHOULD coalesce candidates gathered within about 50 ms into one `candidates` message.

Negotiation SHOULD reach handover within `rendezvous_timeout`, RECOMMENDED 60 seconds after first contact: the first envelope accepted from the other peer in the current attempt. A peer that gives up abandons the attempt, and starts a new session with a new ephemeral key pair (§10.1). If it is still subscribed, it sends `hello` under the new key at once (§13.1). That `hello` tells the other peer to return to greeting as well.

**Waiting.** A peer that has had no contact in its current attempt MUST start a new session, with a new key pair, once its key pair is older than 600 seconds. If it is subscribed, it sends `hello` under the new key at once (§13.1). Its receiving state carries over as usual (§10.1). This bounds how long envelopes sealed to a waiting peer's key stay usable, recorded ones included (§18), and how long a waiting peer keeps a reference time (§10.1). A peer whose attempt has contact starts its next session at the latest when `rendezvous_timeout` ends that attempt.

A peer that sees the other peer restart (§10.1) abandons its attempt and returns to greeting, but keeps its own key pair. Only a peer's own timeout, or the age of a waiting key pair, gives it a new key pair, and neither happens because the other peer restarted, so two peers never keep restarting each other. The envelope that revealed the restart is then handled in greeting: a responder `hello` starts the initiator's next attempt at once, and the responder replies to an initiator `hello` or answers an offer.

**Role contention.** Two parties that hold the same role, for example through a forwarded invitation or one opened twice, make the other peer's pinned key change again and again. Each time one of them restarts, the other peer abandons its attempt with the other. A client whose pinned peer key is replaced three times within one `rendezvous_timeout` SHOULD:

- report role contention to the application, as an event of its own rather than a failure;
- back off before it negotiates again, for example by leaving the relay for one `rendezvous_timeout`.

Only fresh replacements count. A replacement counts when the replacing `hello`'s `sent_at` is within 60 seconds of the receiver's clock, or when an `offer` pinned the new key (§10.5). A second holder of the role seals its `hello`s at once and the relay delivers them promptly, so they count, while the relay alone, replaying `hello`s of the peer's past sessions in order, could otherwise cause a false report. Which envelopes are accepted does not change.

The application can then tell the user that the invitation is in use elsewhere. Hosts with counters also limit each role's connections per room (§16).

## 13.3 Retransmission during negotiation

- Every retransmission resends the identical envelope (§10.3).
- The initiator retransmits its `offer` until it receives an `answer`. Retransmissions back off from 1 s, doubling, capped at 8 s.
- Every resend of the offer, timed or responsive, also resends the `candidates` envelopes that the initiator has sent via the relay since the offer, identically. A responder that has not pinned the initiator's key discards candidates that arrive before the offer (§10.5), for example when the offer was lost or overtaken.
- A sender SHOULD issue its Sends one after the other, in the order it sealed the envelopes, so that the relay delivers them in that order.
- A responder `hello` under the pinned key, whether a new envelope or a duplicate, received while the initiator awaits the answer makes the initiator resend the offer. A responder sends `hello` only while not negotiating, so such a `hello` means that the offer has not arrived.
- A duplicate `offer` received after answering makes the responder resend the answer.
- The two responsive resends above happen at most once per second.
- Retransmission stops at handover, or when the attempt is abandoned.

## 13.4 Staying connected

From first contact until handover or abandonment, a peer MUST stay connected.

A peer that needs to stay connected beyond `expires_at` (§15) rolls over:

1. It opens a new connection about 15 seconds before `expires_at`, with fresh request authentication and admission.
2. It closes the old one once the new one is `Subscribed`.

While the connections overlap, an envelope may be delivered twice. The replay window drops the duplicate (§9).

No signaling payload is interpreted by the relay.

## 13.5 Arrival orders and loss (informative)

How the rules above handle each case:

- **Initiator first.** Its `hello`s reach nobody. The responder subscribes and sends `hello`. The initiator offers, sealed to the responder's key. The responder pins the initiator's key from the offer's header, and answers.
- **Responder first.** Its `hello`s reach nobody. The initiator subscribes and sends `hello`. The responder pins the initiator's key and replies with a new `hello`. The initiator offers.
- **Both at once.** Each receives the other's `hello`. The initiator offers. The responder may also reply with a `hello` before the offer arrives. The initiator then resends the offer, and the responder resends its answer for the duplicate (§13.3).
- **Lost initiator hello.** As "initiator first": the offer's header gives the responder the initiator's key. Only a responder that is not negotiating takes a key from an offer (§10.5). One still negotiating with an earlier initiator session discards the offer until its own attempt ends, and then answers a retransmission.
- **Lost responder reply.** The initiator's resend, 2 seconds later, draws another reply. If every copy is lost, the next `Subscribed`, at a rollover or a presence window, starts the greeting again.
- **Lost offer or answer.** The initiator retransmits the offer, and the responder answers each duplicate.
- **A peer restarts.** Its new session sends `hello` under a new key. The other peer retires the old key, abandons its attempt, and keeps its own key. An initiator that sees the responder restart offers at once, sealed to the new key. A responder that sees the initiator restart replies with `hello`, and the restarted initiator offers. Envelopes still in flight from the old session are rejected as retired. Those sealed to the old session are discarded by the new one (§10.5).
- **A peer times out.** The other peer sees a restart. The peer that timed out keeps its receiving state (§10.1), so it negotiates again with the other peer's unchanged key: a responder's reply `hello` is a new envelope, and starts the initiator's next attempt.
- **A peer waits long.** Every 600 seconds without contact, it starts a new session and greets under the new key (§13.2). A connected peer that pinned the old key sees a restart and replies or offers; one that is not connected learns the new key at its next greeting.
- **Rollover duplicates and retransmissions.** Their bytes are identical, so the replay window drops them. They trigger only the responsive resends of §13.3.
- **A replayed `hello` from an old session of the peer.** Only a `hello` sealed within the last 600 seconds passes, and none sealed before the live key's reference time (§10.1). Where there is a reference, a replay therefore cannot displace the live key. Without one, as in a receiver that just started or one that pinned the key from an offer, a recent recording can still pass for the peer. The receiver then retires the live key, and offers to, or waits for, a session that no longer exists. The live peer's envelopes are rejected as retired until its own `rendezvous_timeout` gives it a new session, whose `hello` is newer than every recording and repairs this. Each old session of the peer can be replayed this way once, since its key is retired afterwards, and only within 600 seconds of its `hello`: each replay costs at most one `rendezvous_timeout` of the live peer (§18).
- **A recorded session envelope from a peer session the receiver never saw.** It is sealed to the receiver key of its time, which a waiting receiver replaces at least every 600 seconds (§13.2), so it is useless after that. Before then, only an `offer`, at a responder that is not negotiating, can pin its key; any other message under a new key is discarded (§10.5). A replayed offer costs what a replayed `hello` does.

---

# 14. Signaling handover

This follows the useful part of the SaltyRTC model.

Both peers SHALL create the signaling data channel with these parameters before negotiating:

```text
RTCDataChannel {
    label:      "siggy-signaling",
    negotiated: true,
    id:         0,
    ordered:    true            ; reliable
}
```

Each data channel message carries one envelope as a binary message. It uses the same envelope format, ephemeral keys, session keys and sequence counter as the relay path (§10). `hello` never travels on the data channel, so every envelope there is sealed under session keys, and a receiver accepts only the pinned peer key there (§10.5).

Once the data channel is open, each peer sends `handover` over it:

```text
Peer A -> encrypted handover (data channel) -> Peer B
Peer B -> encrypted handover (data channel) -> Peer A
```

A peer MUST NOT send envelopes via the relay after sending `handover`.

A peer that has both sent and received `handover` SHALL close its relay connection.

Subsequent signaling SHALL use the peer-to-peer data channel. This includes:

- renegotiation,
- later ICE exchange,
- application-specific signaling.

Peers SHOULD use the perfect negotiation pattern for renegotiation, with the responder as the polite peer.

The session, and its session keys, last until the data channel or the peer connection closes (§10.1).

Once it has both sent and received `handover`, the initiator can start the short-authentication-string exchange over the data channel (§10.6). SDKs do so by default, and the application shows the code once it appears.

This removes the signaling service from the steady-state data path.

---

# 15. Connection lifetime

Connections are short. A connection is meant to cover a greeting and one negotiation, not a long wait. A peer that needs longer rolls over (§13.4).

```text
expires_at = min(connect_time + age, RoomAuth.expiry, ticket.expires_at)
```

- `age` depends on the admission that admitted the Connect:
  - the `max_connection_age` of the admitting offer (§7.2);
  - for the `ticket` scheme, the ticket's own `max_connection_age`;
  - `Info.max_connection_age`, when the Connect needed no admission or the value is null.
- `ticket.expires_at` applies only to connections admitted by a ticket.

Recommended `Info.max_connection_age`:

```text
60 seconds
```

Every connection age MUST be at least 30 seconds.

These ages are for Connect. Listen connections of the doorbell extension, which deliver only rings, have ages of their own, in hours (specs/doorbell-relay.md §5).

Operators set ages per admission strategy. Each age is how long one admission holds a connection.

- Cheap anonymous admission such as `pow` SHOULD get the shortest ages, near the 30-second minimum, especially on hosts without counters.
- Paid or attributable admission, such as tickets from `bearer` or payment grants, MAY get ages as long as its tickets last. With long-lived tickets and authorization, a paying peer can stay connected around the clock.

The relay MUST close each connection at `expires_at` with `session_expired`, independently of client behavior. Host profiles describe how they enforce this.

Clients SHOULD disconnect immediately after signaling handover.

---

# 16. Limits

Every relay SHALL enforce these stateless limits:

```text
maximum request body, RequestAuth and admission credential size
ciphertext length (§11.6)
connection ages (§15)
timestamp window (§9)
its admission policy (§7)
```

A relay whose host keeps transient counters SHALL additionally enforce:

```text
maximum messages per second, per source and per room
maximum connections per source
maximum simultaneous connections per room and role
```

- Counting a room's connections per role keeps a second holder of one role (§13.2) from taking the other role's slots.
- Such a host SHOULD also reject repeated requests (§9).

A host that cannot keep counters cannot enforce those three limits. It SHOULD require inline admission for Connect, for example `pow`, `ticket` or a static `bearer` list.

Every host SHALL also bound what a request or connection can hold before it is authenticated, or before its body has arrived:

- buffered bytes;
- streams and flow-control credit, on multiplexed transports;
- the time it may take to authenticate, and to deliver its body.

Host profiles and binding documents specify these bounds. Without them, anonymous clients could hold relay memory and connections without ever being admitted (§1).

Each connection is admitted separately. A client that stays connected longer than one connection age rolls over, and pays admission again (§13.4).

The recommended ciphertext limit is:

```text
48 KiB (49 152 bytes) encrypted message
```

Some hosts impose lower message limits. Fanout's default published content limit is currently 65,536 bytes.

Larger signaling messages SHALL be fragmented (§11.5).

---

# 17. Abuse resistance

Room security prevents namespace hijacking.

It does not prevent anonymous users from creating arbitrary valid rooms.

The service therefore SHALL additionally apply coarse abuse controls:

```text
body-size limits                     all hosts
connection-age limits                all hosts
pre-authentication resource bounds   all hosts (§16)
admission policy (§7)                all hosts; chosen per deployment
per-IP connection rate               hosts with counters
per-IP publish rate                  hosts with counters
per-room publish rate                hosts with counters
concurrent-connection limits         hosts with counters; per room and role
repeated-request rejection (§9)      hosts with counters
```

Admission schemes range from pure anti-spam (`pow`) to operator-issued API keys (`bearer`) to payment (`x402`, `mpp`, `cashu`).

Relays MAY maintain an operator-managed blocklist of source address prefixes and room references, checked on every request. The list can hold SHA-256 hashes of `canonical(RoomRef)` instead of the references themselves.

Optional later measures:

```text
adaptive throttling
automatic temporary source bans (hosts with counters)
```

Admission is not part of room security.

On hosts without counters, a party that creates its own room can open many connections to one channel. Each envelope it publishes is then delivered once per connection. Admission and the connection age bound the cost of this, but do not prevent it.

## 17.1 Cost of rejection

Every request that reaches a relay costs something, even one the relay rejects: CORS preflights, unknown paths and invalid credentials included. Relays SHOULD therefore reject with minimal work:

- run the cheapest checks first, and put the admission check before signature verification wherever the policy requires admission (§6.3);
- answer rejected requests with small responses.

Hosts that bill per request pass this cost to the operator, whether or not the request was valid. Where the host keeps no counters, nothing caps it. Such hosts suit operators who charge for use, or who can absorb abuse. Operators of free public relays SHOULD prefer either:

- hosts with a fixed cost and counters, where abuse degrades service instead of growing the bill;
- hosts with a hard usage cap, where usage beyond the cap fails instead of being billed.

---

# 18. Security properties

The design provides:

### No preregistration

With `pk`, any party can generate a valid room locally.

### Room isolation

A request for a room is accepted only with that room's own authorization material, as the room security scheme defines. For `pk`, that is a capability signed by the room's key.

### Unforgeable room mapping

Channels are keyed HMACs of the room security scheme and the authenticated room identity.

An attacker cannot intentionally select another authenticated room which maps to an existing room without breaking the underlying cryptographic assumptions.

### Room identity out of URLs

Relay URLs carry only the room security scheme. Room identifiers, credentials and admission credentials stay out of URL-based logs.

### Signaling confidentiality

SDP, ICE candidates, and application signaling are encrypted between peers, under session keys that need `signaling_secret` and one of the two peers' ephemeral secrets (§10.2).

The relay sees ciphertext only.

### Signaling integrity

AES-GCM authenticates signaling envelopes. The AAD binds each envelope to its room, sender role, both ephemeral keys and sequence number.

### Nonce uniqueness

Fresh per-session ephemeral keys (§10.1) keep AES-GCM keys, and therefore nonces, unique across restarts and reloaded invitations. One sequence counter per session keeps them unique within a session (§10.3).

### Forward secrecy

Every message but `hello` is sealed under session keys, which need an ephemeral secret of one of the two peers. Once both peers have erased a session's ephemeral secrets and session keys (§10.1), a later compromise of `signaling_secret`, of the room's credentials or of the relay does not decrypt that session's recorded envelopes.

Limits:

- During a session, any holder of `signaling_secret` can act as a peer. One that also carries both peers' traffic can sit between them. Users who compare the short authentication string detect it, except with probability 2⁻⁴⁰ per session (§10.6). Forward secrecy protects past sessions, not live ones.
- `hello` messages are sealed under keys derived from `signaling_secret` alone, so they are not forward secret. They carry only their send time and padding.
- A device compromised during a session exposes that session.

### Session freshness

Every envelope but `hello` names the receiver's ephemeral key, and a receiver discards, before any other work, envelopes that name another key (§10.5). Recorded envelopes therefore cannot be replayed into a later session of the receiver. A recording stays usable only while the receiver keeps the key pair it names: a waiting receiver replaces it at least every 600 seconds (§13.2), and a receiver in contact when its attempt times out, `rendezvous_timeout` after contact unless it reaches handover. Within a session, the replay window and the retired keys (§9) reject duplicates and superseded sessions of the peer.

Under a key the receiver has never accepted, only a `hello` is accepted, or an `offer` at a responder that is not negotiating (§10.5). A recorded `close`, answer or candidate batch from a peer session that the receiver never saw is discarded, so it can neither end the receiver's session nor displace the live key.

`hello` carries its send time (§10.1). Receivers discard a `hello` sealed more than 600 seconds from their own clock, and one under a new key that is older than the live key's reference time. Only the relay, or a holder of the peer's role, can deliver a replay at all.

Limit: without a reference time, as in a receiver that just started or one that pinned the key from an offer, a `hello` recorded in the last 600 seconds can still pass for the peer, and so can a recorded `offer` at a responder that is not negotiating. Each such replay costs at most one `rendezvous_timeout` of the live peer, and each old session of the peer can be replayed once (§13.5). The relay can deny service more simply by dropping envelopes.

### Encryption conformance

The relay rejects envelopes that do not match the envelope structure, and ciphertexts that are distinguishable from random bytes (§11.6). Accidental plaintext is not forwarded.

### Transport authorization

The room security scheme determines who may use a room.

### Admission independence

Admission (§7) determines whether a relay spends resources on a request, according to operator policy. It never grants access to a room without that room's authorization, and a relay's admission secrets reveal nothing about rooms or signaling.

---

# 19. Privacy considerations

The relay learns who talks to whom, when, and from where, at the granularity of IP addresses. It does not learn what they say.

## 19.1 Visible to the relay operator

The relay operator can observe:

```text
room identity, from the authenticated credential (pk: the room public key)
peer identity (pk: the peer public access key)
role
credential metadata, as the scheme exposes it (pk: capability expiry and permissions)
connection source: IP address and port, of every connection and request
request headers such as Origin and User-Agent, which name the web application and the browser
request timestamps, and so each device's clock offset
admission credentials and their outcome (tokens, payment payloads, payer identities)
proof-of-work solving time, and so a rough device class
message timing, order and sizes (at least 144 bytes of ciphertext each)
ephemeral keys and sequence numbers
ciphertext
```

From these the operator can infer:

- **Message types.** A `hello` is recognizable by its null `receiver_ephemeral`. Sizes, even in padding buckets (§11.4), together with direction, order, timing and retransmission patterns, reveal most other types, for example the offer and the answer.
- **Session pairing.** The ephemeral keys link each envelope to its sender's session and to the receiver's session. The operator sees which sessions negotiated with each other, how many attempts they needed, and when they handed over.
- **The communication graph.** Which addresses meet in which room, when, and how often. A waiting peer that follows the presence schedule can be followed from address to address while it waits ([specs/presence-schedule.md](specs/presence-schedule.md) §6).

Room identities appear in request headers and bodies, not URLs. They reach logs only if the operator logs those values, which §3.2 forbids.

A relay that offers the doorbell also sees each listening peer for as long as it waits, and when peers ring (specs/doorbell-relay.md §10).

Payment schemes can link rooms to payers. Operators and clients that care about this choose schemes accordingly. For example, Cashu ecash hides payer identity from the relay.

## 19.2 Not visible to the relay operator

```text
signaling_secret and every ephemeral secret
SDP
ICE candidate contents
application signaling contents
post-handover signaling
past signaling, even if signaling_secret leaks later (§18)
```

## 19.3 Visible to others

- **The other peer**, including anyone who holds that peer's credentials, learns a peer's IP addresses from its ICE candidates: host candidates (mDNS names in browsers), and with STUN its public address. The SDP also reveals browser and media capabilities. Applications that must hide addresses from the other peer use a TURN server with relay-only ICE, outside this protocol. They MAY also hold back candidates until the user has accepted the peer. The `sent_at` of a peer's `hello` (§10.1) also tells the other peer how far off that peer's clock is. It is encrypted, so the relay does not learn it.
- **Network observers** see the relay's address and host name, the timing and sizes of encrypted records, and after handover the direct flow between the two peers.

## 19.4 Retention

- Relays MUST NOT store or log accepted ciphertext beyond what delivery needs. The ciphertext of a rejected envelope is never logged or stored (§11.6).
- Operators SHOULD NOT log room or peer identities. A blocklist can match hashes instead (§17).
- Operators SHOULD keep connection metadata, such as addresses, `Origin` headers, timestamps and message IDs, only as long as abuse handling needs it. At most 7 days is RECOMMENDED. Operators SHOULD publish how long they keep it.
- These rules cover every intermediary the operator deploys in front of the relay, such as proxies, tunnels and CDNs, and the logs that host platforms keep by default.

## 19.5 Clients

- Browser clients SHOULD refuse to run in a non-secure context. A page delivered over plain HTTP can be rewritten on the wire, which voids end-to-end encryption. Clients also refuse relay hints that are not `https:` (§4.1).
- A client MAY round its request timestamps down to a few seconds, to blur its clock offset. The rounding uses up that much of the window (§9).
- Applications SHOULD tell users which relay operator they use. The relay learns a user's address as soon as the user joins, and the relay in an invitation is chosen by whoever made it.

Beyond the padding buckets, resisting traffic analysis is outside the scope of this protocol (§20).

---

# 20. Non-goals

This protocol does not provide:

- TURN.
- STUN.
- user identity.
- account management.
- durable room state.
- offline message delivery.
- multi-device synchronization.
- anonymity from the relay operator.
- hiding message types, timing or the communication graph from the relay operator (§19.1). Padding blurs sizes only (§11.4).
- hiding a peer's IP addresses from the other peer (§19.3).
- protection against global traffic analysis.
- durable signaling history.
- billing, refunds or metering beyond what an admission scheme's third party provides.
- waking a peer that is not running. A waiting peer's application must be open. Applications can use push notifications or email to bring the other peer online.

---

# 21. Default profile

A minimal deployment SHALL use:

```text
Room security:       pk (Ed25519 room keys and capabilities, strict verification)
Relay URLs:          /v1/r/pk/{admit,connect,send}; no room identifiers or credentials
Admission:           per deployment (§7); counterless hosts require at least pow on Connect
Internal channel:    HMAC-SHA-256
E2E signaling:       AES-256-GCM under per-session keys (§10)
Key agreement:       X25519, a fresh ephemeral key pair per session; forward secret
KDF:                 HKDF-SHA-256
Encoding:            deterministic CBOR (§5)
Padding:             128-byte minimum plaintext; size buckets by default (§11.4)
Transport:           HTTPS + WebSocket or WebTransport (binding documents); https: only
Room persistence:    none
Timestamp window:    30 seconds back, 10 seconds ahead (§9)
Connection TTL:      60 seconds by default; per admission offer (§7.2, §15)
Waiting peers:       presence schedule convention (optional; specs/presence-schedule.md);
                     doorbell (optional; specs/doorbell.md, specs/doorbell-relay.md)
Post-connect path:   RTCDataChannel "siggy-signaling" (negotiated, id 0)
TURN:                none
```

The resulting service is a stateless, permissionless, end-to-end encrypted WebRTC rendezvous relay whose only long-lived secrets belong either to the clients or to the relay's routing and admission layers.

---

# Appendix A. Wire structures

Room security credentials, binding framing, and admission `params` and credentials are defined in their extension documents.

```cddl
; common
role       = 0 / 1                 ; 0 initiator, 1 responder
unix-time  = uint                  ; seconds since the Unix epoch
safe-uint  = uint .le 9007199254740991   ; 2^53 − 1: every uint of Envelope and SignalMessage (§10.3)
sha256     = bstr .size 32

RoomRef      = [scheme: tstr, room_id: bstr]
ChannelInput = [room: RoomRef, receiver_role: role]

RequestAuth  = [credential: bstr, timestamp: unix-time, request_nonce: bstr .size 16, proof: bstr,
                admission: Admission / null]
RequestProof = ["siggy-req", 1, method: "GET" / "POST", canonical_path: tstr, timestamp: unix-time,
                request_nonce: bstr .size 16, body_hash: sha256, credential_hash: sha256]

Admission          = [scheme: tstr, credential: bstr]
Offer              = [scheme: tstr, params: bstr, max_connection_age: uint / null]
AdmissionPolicy    = [connect: [* Offer], send: [* Offer], admit: [* Offer], grants: [* Offer],
                      ticket_ttl: uint]
AdmitRequest       = ["siggy-admit", 1, scope: 0 / 1, grant: Admission / null]
AdmitResponse      = [ticket: bstr .cbor SignedTicket, expires_at: unix-time]
AdmissionChallenge = [code: uint, offers: [* Offer]]
TicketBody         = ["siggy-ticket", 1, key_id: uint, room: RoomRef, peer_id: bstr / null,
                      ops: uint .le 3, expires_at: unix-time, max_connection_age: uint / null,
                      grant: tstr, subject: tstr / null]
SignedTicket       = [body: bstr .cbor TicketBody, mac: bstr .size 32]

Envelope = [1, sender_role: role, sender_ephemeral: bstr .size 32,
            receiver_ephemeral: bstr .size 32 / null, sequence: safe-uint,
            ciphertext: bstr .size (144..49152)]
AAD      = ["siggy-aad", 1, room: RoomRef, sender_role: role, sender_ephemeral: bstr .size 32,
            receiver_ephemeral: bstr .size 32 / null, sequence: safe-uint]
SessionTranscript = ["siggy-session", 1, room: RoomRef, initiator_ephemeral: bstr .size 32,
                     responder_ephemeral: bstr .size 32]

SignalMessage = hello / offer / answer / candidates / application / handover / close / fragment / sas
hello       = [0, sent_at: safe-uint, padding]
offer       = [1, sdp: tstr, padding]
answer      = [2, sdp: tstr, padding]
candidates  = [3, [* Candidate], padding]
application = [4, data: bstr, padding]
handover    = [5, null, padding]
close       = [6, [code: safe-uint, reason: tstr], padding]
fragment    = [7, [fragment_id: safe-uint, index: safe-uint, count: 2..16, data: bstr], padding]
sas         = [8, [step: 0 / 1 / 2, value: bstr .size 32], padding]
Candidate   = [candidate: tstr, sdp_mid: tstr / null, sdp_mline_index: safe-uint / null,
               username_fragment: tstr / null]
padding     = bstr

SasCommitment = ["siggy-sas-commit", 1, th: bstr .size 32, r_i: bstr .size 32]

CredentialBundle = ["siggy-bundle", 1, room_scheme: tstr, client_credential: bstr,
                    signaling_secret: bstr .size 32, relays: [* RelayHint]]
RelayHint        = [binding: uint, base_url: tstr, ticket: bstr .cbor SignedTicket / null]

Info = ["siggy-info", 1, room_schemes: [+ tstr], max_ciphertext: uint,
        max_connection_age: uint, admission: AdmissionPolicy]
```

Byte-string constants:

| Constant | Used in |
|---|---|
| `"webrtc-signal-v1"` | channel derivation (§8) |
| `"webrtc-signaling-v1"` | HKDF info for `master` (§10.2) |
| `"initiator-to-responder"`, `"responder-to-initiator"` | direction labels (§10.2) |
| label ‖ `" hello key"` / `" hello nonce"` ‖ `sender_ephemeral` | HKDF-Expand info for hello keys (§10.2) |
| label ‖ `" key"` / `" nonce"` ‖ `th` | HKDF-Expand info for session keys (§10.2) |
| `"siggy-session"` | context of `SessionTranscript`, hashed into `th` (§10.2) |
| `"siggy-sas-commit"` | context of `SasCommitment` (§10.6) |
| `"siggy-sas"` ‖ `th` ‖ `r_i` ‖ `r_r` | HKDF-Expand info for the short authentication string (§10.6) |
| `"siggy-msg"` | message ID hash prefix (§9) |

The short authentication string uses the alphabet `0123456789ABCDEFGHJKMNPQRSTVWXYZ` (§10.6).

---

# Appendix B. Reference ciphertext conformance test

The test decides whether a ciphertext `c` of `n` bytes is distinguishable from uniformly random bytes.

It scores `c` under three fixed probability models. Each score is the number of bits the model saves over the uniform distribution:

```text
score_i(c) = 8n + log2 M_i(c)
```

The test rejects when `max_i score_i(c) ≥ τ`, with `τ = 132`. That is `128 + log2 3`, plus a margin of 2 bits for numeric error.

**Bound.** Take a uniform random `X` and any probability model `M` over `n`-byte strings. Then

```text
Pr[M(X) ≥ 2^(τ − 8n)] ≤ 2^(−τ)
```

At most `2^(8n − τ)` strings can each carry that much probability mass, because the masses sum to at most 1. Each such string has uniform probability `2^(−8n)`. A union bound over the three models gives a false-positive probability below `2^(−128)`.

AES-GCM output is computationally indistinguishable from uniform, whatever the plaintext and key. The bound therefore applies to correctly encrypted envelopes. An efficient test that did better would distinguish AES from a random permutation.

All three models depend only on the byte histogram `h[0..255]` of `c`.

**text.** Bytes are i.i.d. `T` is printable ASCII `0x20–0x7E` plus `0x09`, `0x0A` and `0x0D`, so `|T| = 98`. With `ε = 2⁻⁶`:

- `P(b) = (1 − ε)/98` for `b ∈ T`;
- `P(b) = ε/158` otherwise.

With `t = Σ_{b∈T} h[b]`:

```text
score_text = t · (8 − log2(98/(1−ε))) − (n − t) · (log2(158/ε) − 8)
           ≈ 1.362570 · t − 5.303781 · (n − t)
```

**base64.** The same form, with `B` = `A–Z a–z 0–9 + / - _ =`, so `|B| = 67`. With `u = Σ_{b∈B} h[b]`:

```text
score_base64 ≈ 1.911191 · u − 5.562242 · (n − u)
```

**sparse.** An adaptive order-0 predictor with a symmetric Dirichlet prior `α = 1/16` over 256 symbols:

```text
log2 M(c) = log2 Γ(16) − log2 Γ(n + 16) + Σ_b [log2 Γ(h[b] + 1/16) − log2 Γ(1/16)]
score_sparse = 8n + log2 M(c)
```

Numeric error MUST NOT increase a score by more than the 2-bit margin included in `τ`. Computing in IEEE double precision and rounding the result down is sufficient. Test vectors pin scores for a set of inputs (Appendix C).

Detection is approximate and not normative. `text` flags about 97 or more text bytes. `base64` flags about 69 or more base64 characters. `sparse` flags strongly skewed content such as zero padding: an all-zero ciphertext flags from 22 bytes.

With the 128-byte padding minimum (§11.4), an unencrypted `SignalMessage` carries either at least 128 bytes of mostly text, or text plus zero padding. That content is intended to reach `τ`. The implementation plan measures this on a corpus of real SDP and candidate messages.

---

# Appendix C. Test vectors

Normative test vectors live in `vectors/v1/`:

- request auth, request proof and admission encodings (`Info` appears inside the binding vectors; ticket encodings and MACs come with Admit, which is not built);
- channel derivation with a test `K_channel`;
- key agreement: X25519 from fixed ephemeral secrets, and a small-order peer key whose output is all zero;
- the key schedule: `master`, hello keys, `SessionTranscript` and `th`, `S`, and session keys in both directions;
- nonces, AAD with a null and a non-null `receiver_ephemeral`, sealed `hello` and session envelopes, and message IDs;
- receiving: every receive-step rejection, non-canonical key fields, integers above 2⁵³ − 1, and which messages may pin a new key (§10.5);
- short authentication strings: `SasCommitment` and the commitment, the three `sas` messages, the 5-byte code and its rendering;
- conformance test scores.

Extension documents list their own vectors in the same tree.

Where this text and the published vectors disagree, the disagreement is a bug to be resolved in this specification.

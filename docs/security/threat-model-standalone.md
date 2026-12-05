# siggy security analysis: threat model of the standalone deployment

- **Extends:** siggy core protocol v1, §1, §17, §18, §19 ([spec.md](../../spec.md)); [room-pk.md](../../specs/room-pk.md), room-webauthn.md (removed since), [admission-pow.md](../../specs/admission-pow.md), [binding-https-ws.md](../../specs/binding-https-ws.md), [binding-webtransport.md](../../specs/binding-webtransport.md), [host-standalone.md](../../specs/host-standalone.md), [presence-schedule.md](../../specs/presence-schedule.md), [passkey-keys.md](../../specs/passkey-keys.md)
- **Kind:** security analysis (informative). It adds no requirements. Where it recommends a spec change, the spec is still the source of truth until that change is made.
- **Since:** the doorbell and the Workers host came later and are not covered, and the `webauthn` scheme this report reads was removed on 2026-12-05; see [README.md §0](README.md#0-scope-and-what-changed-since-2026-12-05).
- **Scope:** the standalone relay serving both bindings, the `pk` and `webauthn` room security schemes, `pow` admission, the E2E layer, the Rust and TS client SDKs, and the browser example app, as built at commit `2396546`.
- **Method:** STRIDE per DFD element and per trust-boundary-crossing flow, attack trees for the top risks, and a privacy review. Claims were checked against the code, and the main denial-of-service findings were reproduced against the `siggy-relay` binary (Appendix B).

> **Status after the fixes** is tracked in [README §4](README.md#4-status-after-the-fixes). This report is historical and left as written.

Evidence markers used throughout:

| Marker | Meaning |
|---|---|
| **[V]** | Verified by running something: an experiment, a benchmark or the test suite |
| **[C]** | Verified by reading the code at the cited path |
| **[S]** | Suspected: follows from the code or from dependency defaults, but was not exercised |

---

## 1. Scope and assumptions

### 1.1 In scope

| Component | Code | Documents |
|---|---|---|
| Standalone relay binary `siggy-relay`: WebSocket listener, WebTransport listener, broker, limiter, config | `hosts/standalone/src/{server,ws,wt,broker,limiter,source,config,clock,tls}.rs` | host-standalone.md |
| Relay core: authorization pipeline, admission evaluation, channel derivation, envelope checks | `crates/relay-core`, `crates/admission`, `crates/guard` | spec §6–§9, §11.6, §12, §15–§17 |
| Wire codecs | `crates/proto`, `crates/binding` | spec §5, Appendix A; binding documents |
| Room schemes, relay side | `crates/room`, `crates/room-pk`, `crates/room-webauthn` | room-pk.md, room-webauthn.md |
| Room schemes, client side | `crates/room-client`, `ts/packages/client/src/room` | same |
| `pow` admission | `crates/admission-pow`, `ts/packages/client/src/admission/pow.ts` | admission-pow.md |
| E2E layer | `crates/e2e`, `ts/packages/client/src/e2e` | spec §9–§11 |
| Rust client SDK | `crates/client` | spec §13, §14; presence-schedule.md |
| TS client SDK `@siggy/client` | `ts/packages/client` | same |
| Browser example app | `ts/apps/example` | spec §4.1 (invitation URL) |
| Conventions | presence schedule (implemented in both SDKs); passkey-derived keys (convention only, analyzed because the example app's passkey profile and future apps depend on it) | presence-schedule.md, passkey-keys.md |

### 1.2 Out of scope

- Admit, tickets and the grant schemes (`bearer`, `x402`, `mpp`, `cashu`, `upstream`). The standalone build publishes an empty `grants` list and answers Admit with `not_found` (`hosts/standalone/src/ws.rs` `handle`, `wt.rs` `session`). They appear below only where the core design leans on them: the spec's answer to counterless hosts and to paid long connections is tickets (§7.5, §15, §16).
- The Fastly and Cloudflare hosts.
- The security of WebRTC itself (ICE, DTLS, SCTP) beyond how siggy authenticates its inputs, and the security of the browser, OS and authenticator.

### 1.3 Trust assumptions

| # | Assumption | Consequence if it fails |
|---|---|---|
| A1 | TLS (TCP) and QUIC-TLS 1.3 (UDP) to the relay are sound, and relay certificates are WebPKI-valid in production. Development certificates are pinned with `serverCertificateHashes` for at most 14 days. | The network attacker becomes an honest-but-curious or malicious relay (§1.4). E2E confidentiality still holds. |
| A2 | Every TLS-terminating proxy in front of the relay (Cloudflare tunnel, reverse proxy) is part of the relay trust boundary. | See threat T-08. The proxy sees everything the operator sees. |
| A3 | Operating system clocks on relay and clients are synchronized within a few seconds (spec §9, presence-schedule.md §1). There is no authenticated time source. | Requests fail with `clock_skew`, presence windows stop overlapping, and expired capabilities may be accepted by a relay with a wrong clock (T-29, T-55). |
| A4 | Browsers keep the URL fragment out of HTTP requests and Referer headers, isolate origins, and provide a CSPRNG (`crypto.getRandomValues`). Native clients have `getrandom`. | Invitation secrets leak (T-48). Salt collisions would reuse AES-GCM nonces (T-36). |
| A5 | Authenticators keep passkey private keys and PRF secrets inside, and honor user presence and verification flags. The passkey sync provider is trusted by the user. | `webauthn` room authority and passkey-derived roots are compromised (T-44). |
| A6 | Ed25519 (strict, room-pk.md §8), ECDSA P-256, AES-256-GCM, HKDF-SHA256, HMAC-SHA256 and SHA-256 are secure. | All goals fail. |
| A7 | The page origin that serves the client JavaScript is trusted by its users, and its supply chain is intact. | Script on the origin reads every secret (T-49, T-63). |
| A8 | The relay host is a single process on one machine that the operator controls (host-standalone.md §1). | Out of scope. |

### 1.4 Relay operator models

| Model | Capabilities | What siggy promises against it |
|---|---|---|
| **Honest-but-curious (HbC)** | Runs the code as shipped. Reads everything the process sees: source addresses, `RequestAuth` (capabilities, public keys, proofs), timing, sizes, envelope headers and ciphertext. May keep logs. | Confidentiality and integrity of signaling (§18). Room isolation. No learning of `signaling_secret`, `room_sk`, `peer_sk`, SDP, ICE candidates or message contents. No anonymity (§20). |
| **Malicious** | Anything HbC can do, plus arbitrary deviation: drop, delay, reorder, duplicate or replay envelopes, deliver to anyone, lie in `Info` and `Subscribed`, serve a different policy, record everything forever. | The same confidentiality and integrity goals. **No** availability goal: a malicious relay can always deny service. Replays and injections must be caught by receivers (§9, §11.6). |

The TLS terminator of A2 is modelled as the operator. A network attacker who breaks A1 is modelled as a malicious relay that also sits in front of the real one.

### 1.5 Security goals

Derived from spec §1 and §18. G1–G9 are the §18 properties, G10–G13 are availability and privacy goals implied by §1, §15–§17 and §19.

| ID | Goal | Source |
|---|---|---|
| G1 | **Room isolation.** A request for a room is accepted only with that room's own authorization material. | §18 Room isolation, Transport authorization; room-pk.md §9; room-webauthn.md §7 |
| G2 | **Unforgeable room mapping.** Clients cannot select or learn channels, and rooms never collide across schemes. | §8, §18 |
| G3 | **Room identity out of URLs** and out of relay logs. | §3.2, §18 |
| G4 | **Signaling confidentiality** against the relay and the network. | §10, §18 |
| G5 | **Signaling integrity**, including replay and reordering, against the relay and the network. | §9, §11.2, §18 |
| G6 | **Nonce uniqueness** across restarts and reloaded invitations. | §10.1, §18 |
| G7 | **Encryption conformance.** Accidental plaintext is not forwarded. | §11.6, §18 |
| G8 | **Admission independence.** Admission never grants room access, and admission secrets say nothing about rooms. | §7.1, §18 |
| G9 | **No preregistration.** Anyone can create a `pk` room offline. | §1, §18 |
| G10 | **Bounded resources for anonymous clients**: every unauthenticated or cheaply authenticated action has a bounded cost to the relay. | §1, §16, §17, §17.1; binding-webtransport.md §2 |
| G11 | **Relay stays out of the steady state**: signaling moves to the data channel. | §1, §14 |
| G12 | **Minimal metadata** to the operator: only what §19 lists. | §19 |
| G13 | **Invitation secrecy**: bundles stay out of URLs sent to servers and out of logs. | §4.1 |

The invariants of `AGENTS.md` were checked and hold in the code: the relay never receives `room_sk`, `peer_sk` or `signaling_secret` (no relay-side type carries them); the relay forwards envelope bytes unchanged and only computes byte statistics over ciphertext (`crates/relay-core/src/relay.rs` `send`, `crates/guard`); clients never learn channel names (`ChannelId` has no `Display` and a redacted `Debug`, `crates/relay-core/src/authz.rs`; tests in Appendix A); nothing is persisted except an optional `K_channel` key file.

---

## 2. Assets and actors

### 2.1 Assets

| ID | Asset | Where it lives | C | I | A | Notes |
|---|---|---|---|---|---|---|
| AS1 | `signaling_secret` | both peers' bundles; host `localStorage` in the example app; derived from the passkey PRF root under passkey-keys.md | **H** | H | – | Decrypts both directions of a room's signaling, past and future (no forward secrecy, T-38). |
| AS2 | `peer_sk` + capability (client credential) | bundles, `localStorage` (example host) | **H** | H | – | Lets its holder act as that role until the capability expires. No revocation. |
| AS3 | `room_sk` (`pk`) | room creator memory; destroyed after issuing in the example app (`ts/apps/example/src/profiles/keypair-schedule.ts`); derivable from the passkey root under passkey-keys.md | **H** | H | – | Mints capabilities for the room forever. |
| AS4 | Passkey P-256 private key (`webauthn`) and PRF root | authenticator; sync provider | **H** | H | – | Room authority of every room of that passkey. |
| AS5 | Invitation URL (`https://app/#<bundle>`) | out-of-band channel, clipboard, browser history, host `localStorage` | **H** | H | – | Contains AS1 and AS2 of the guest. |
| AS6 | `K_channel` | relay memory; optional key file (`--channel-key-file`) | M | H | – | Maps authenticated rooms to channels. Leak lets a party compute channel ids, useful only together with channel-name logs. |
| AS7 | SDP and ICE candidates | peers; ciphertext at the relay | **H** | H | – | Reveal IP addresses (host, srflx), DTLS fingerprints, ICE credentials, media capabilities. |
| AS8 | DTLS fingerprint binding | inside the E2E-authenticated SDP | – | **H** | – | Integrity of this binding is what stops a relay man-in-the-middle of WebRTC (T-41). |
| AS9 | Relay availability: CPU, memory, file descriptors, bandwidth, per-source and per-room slots | relay process | – | – | **H** | Free public relays run on one small server (host-standalone.md §5). |
| AS10 | Rendezvous availability for a given pair of peers | relay slots at slot times; client state machines | – | – | M | Targeted denial matters more than global denial for many apps. |
| AS11 | Metadata: source IPs, room and peer public keys, passkey `room_key`, timing, sizes, salts, sequence numbers | relay, TLS terminator, network | M | – | – | §19 lists most of it. See §6. |
| AS12 | Client code integrity | app origin, npm and crates.io supply chain | – | **H** | – | Whoever controls it reads every secret. |

### 2.2 Actors

| ID | Actor | Holds / can do | Trust |
|---|---|---|---|
| AC1 | **Peers** (initiator and responder) | Their own bundle: role credential and `signaling_secret`. | Trusted by each other only as far as "knows the bundle". |
| AC2 | **Room creator / host** | Both bundles at creation time; `room_sk` or the passkey. In the example app, the host is also the initiator. | Fully trusted for its room. |
| AC3 | **Relay operator** (HbC or malicious, §1.4), including its TLS terminator | Everything in the relay trust boundary. | Trusted for availability only. |
| AC4 | **Network attacker** | Observes, blocks, delays and injects packets; can spoof UDP source addresses; cannot break TLS (A1). May manipulate unauthenticated NTP. | Untrusted. |
| AC5 | **Other relay users** | Their own rooms; share the relay's CPU, memory, per-source buckets (behind a shared NAT) and bandwidth. | Untrusted, honest in the common case. |
| AC6 | **Abusive anonymous clients** | Unlimited self-made `pk` and `webauthn` rooms (any P-256 key works as a "passkey"), many source addresses (IPv6 prefixes, botnets, browser visitors), GPUs for PoW. | Untrusted. |
| AC7 | **Compromised browser origin** | Script on the app origin (XSS, malicious dependency, hostile extension with host permissions), other apps on a shared development origin such as `http://localhost:5173`. | Untrusted. Reads `localStorage`, the URL fragment and in-memory secrets; can drive WebAuthn ceremonies. |
| AC8 | **Malicious peer holding room credentials** | One role's bundle: the intended guest turned hostile, a thief of the invitation, an unfurl bot that opened the link, a second person the link was forwarded to. | Untrusted beyond its role. |
| AC9 | **Out-of-band channel provider** | Messaging or mail service that carries the invitation; link-preview bots. | Untrusted; sees AS5 in plaintext. |

---

## 3. Data flow diagrams

### 3.1 Trust boundaries

| ID | Boundary | Inside |
|---|---|---|
| TB1 | Peer A device, browser origin sandbox (or native process) | app JS, `@siggy/client` or `siggy-client`, `localStorage`, WebRTC stack |
| TB2 | Peer B device | same |
| TB3 | Out-of-band invitation channel | messaging provider, mail, clipboard, QR code, link-preview bots |
| TB4 | Public Internet | network attacker AC4 |
| TB5 | Relay host | `siggy-relay` process memory, broker, limiter, `K_channel`, config, logs |
| TB6 | Optional TLS terminator in front of TB5 | `cloudflared` or a reverse proxy; talks plain HTTP to the relay on loopback or a private address |
| TB7 | Authenticator and passkey sync provider | P-256 key, PRF secret |
| TB8 | App origin hosting | static files for the example app; the web supply chain |
| TB9 | Direct peer-to-peer path | ICE, DTLS, SCTP data channels (no TURN, spec §1) |

### 3.2 Context DFD

```mermaid
flowchart LR
    subgraph TB1["TB1 Peer A device"]
        A["Peer A app + siggy client"]
        AS[("localStorage and memory")]
    end
    subgraph TB7["TB7 Authenticator"]
        AU["Passkey"]
    end
    subgraph TB8["TB8 App origin"]
        ORG["Static app files"]
    end
    subgraph TB3["TB3 Invitation channel"]
        CH["Messaging, clipboard, QR"]
    end
    subgraph TB2["TB2 Peer B device"]
        B["Peer B app + siggy client"]
    end
    subgraph TB4["TB4 Internet"]
        NET(("On-path observer"))
    end
    subgraph TB5["TB5 Relay host"]
        subgraph TB6["TB6 Optional TLS terminator"]
            PX["cloudflared or proxy"]
        end
        WS["WS listener TCP"]
        WT["WT listener UDP"]
        RC["relay-core"]
        BR["Broker"]
        LM["Limiter"]
        KC[("K_channel")]
    end
    ORG -->|"X1 app JS over HTTPS"| A
    ORG -->|"X1 app JS over HTTPS"| B
    A <-->|"X2 WebAuthn ceremony"| AU
    A <-->|"X3 bundles, host credential"| AS
    A -->|"X4 invitation URL with bundle in fragment"| CH
    CH -->|"X5 invitation URL"| B
    A <-->|"X6 Info, Connect, Send, deliveries over TLS"| NET
    B <-->|"X7 Info, Connect, Send, deliveries over TLS"| NET
    NET <-->|"X8 HTTPS and WebSocket"| WS
    NET <-->|"X8 HTTPS and WebSocket via tunnel"| PX
    PX -->|"X9 plain HTTP plus CF-Connecting-IP"| WS
    NET <-->|"X10 QUIC, HTTP/3, WebTransport"| WT
    WS -->|"X11 LogicalRequest"| RC
    WT -->|"X11 LogicalRequest"| RC
    RC <-->|"X12 gates and permits"| LM
    RC -->|"X13 HMAC input"| KC
    RC -->|"X14 Publication"| BR
    BR -->|"X15 Deliver"| WS
    BR -->|"X15 Deliver"| WT
    A <-->|"X16 ICE, DTLS, data channels, TB9"| B
```

### 3.3 (a) Room creation and invitation distribution

```mermaid
flowchart TD
    subgraph TB1["TB1 Host device"]
        R1["CSPRNG"]
        H1["Host app: createPkRoom or passkey profile"]
        H2["Sign capabilities"]
        H3["Build bundles"]
        HS[("localStorage")]
        UI["Invitation UI and clipboard"]
    end
    subgraph TB7["TB7 Authenticator"]
        AU["Passkey"]
    end
    subgraph TB3["TB3 Invitation channel"]
        CH["Messaging provider"]
        BOT["Link-preview bot"]
    end
    subgraph TB8["TB8 App origin"]
        ORG["Static server"]
    end
    subgraph TB2["TB2 Guest device"]
        G1["Browser navigation"]
        G2["Guest app: read fragment, replaceState, validate bundle"]
    end
    R1 -->|"A1 room_sk, two peer keys, signaling_secret"| H1
    H1 -->|"A2 pk: Ed25519 sign with room_sk, then destroy room_sk"| H2
    H1 -->|"A2w webauthn: see DFD (e)"| AU
    AU -->|"A2w assertion"| H2
    H2 -->|"A3 capabilities"| H3
    H3 -->|"A4 host bundle and invitation URL"| HS
    H3 -->|"A5 invitation URL"| UI
    UI -->|"A6 URL with guest bundle in fragment"| CH
    CH -->|"A7 URL"| G1
    CH -.->|"A7b URL, may execute JS"| BOT
    G1 -->|"A8 GET path only, no fragment, no Referer"| ORG
    ORG -->|"A9 app JS"| G2
    G1 -->|"A10 fragment, local only"| G2
```

### 3.4 (b) Connect over WebSocket and WebTransport

```mermaid
sequenceDiagram
    box TB1 Peer device
        participant C as Client SDK
    end
    box TB5 Relay host
        participant L as Listener
        participant M as Limiter
        participant R as relay-core
        participant K as Broker
    end
    Note over C,L: TB4 crossing. WS over TCP and TLS, or via TB6 tunnel. WT over QUIC.
    rect rgba(128,128,128,0.08)
    Note over C,K: WebSocket binding (binding id 0)
    C->>L: B1 TCP and TLS handshake, 10 s deadline
    C->>L: B2 GET /v1/r/pk/connect Upgrade with siggy.v1 and siggy.auth.b64(RequestAuth), or Siggy-Auth header
    L->>M: B3 per-source session slot (Limits.session)
    L->>R: B4 Relay.connect: source gate, decode, window, claim, permission, expiry, admission, verify, room gate
    R-->>L: B5 Subscription with channel, expires_at, room permit (channel never leaves TB5)
    L-->>C: B6 101 with Sec-WebSocket-Protocol siggy.v1 only, or HTTP error before upgrade
    L->>K: B7 register(channel)
    L-->>C: B8 text frame subscribed with expires_at
    K-->>C: B9 binary Deliver frames, byte for byte
    L-->>C: B10 close 4001 at expires_at, or 4002, 4503
    end
    rect rgba(128,128,128,0.08)
    Note over C,K: WebTransport binding (binding id 1)
    C->>L: B11 QUIC Initial. Per-source slot taken here, before address validation
    C->>L: B12 HTTP/3 CONNECT /v1/r/pk/connect, accepted before authentication
    C->>L: B13 first bidi stream: canonical RequestAuth up to 9216 bytes, 10 s deadline
    L->>R: B14 Relay.connect, as B4
    L-->>C: B15 ConnectReply code on the auth stream
    L->>K: B16 register(channel)
    L-->>C: B17 uni delivery stream: Subscribed, Deliver frames, Closing
    end
```

### 3.5 (c) Send and delivery

```mermaid
sequenceDiagram
    box TB1 Sender device
        participant S as Sender SDK
    end
    box TB5 Relay host
        participant L as Listener
        participant R as relay-core
        participant K as Broker
    end
    box TB2 Receiver device
        participant D as Receiver SDK
    end
    S->>S: C0 Sealer: pad to 128 bytes, AES-256-GCM, guard self-check
    alt WebSocket binding
        S->>L: C1 POST /v1/r/pk/send with Siggy-Auth, body is the envelope. Body read before any limiter
    else WebTransport binding
        S->>L: C1w bidi stream on the Connect session: SendRequest, credential inherited from the session
    end
    L->>R: C2 Relay.send: source gate, body size, authorize, room gate, strict envelope, sender_role, guard
    R->>K: C3 Publication to channel(room, peer(role)) with message_id and unchanged bytes
    K-->>D: C4 Deliver to every session on that channel, deduplicated per session for 30 s
    L-->>S: C5 202 with Siggy-Message-Id, or SendResponse
    D->>D: C6 Opener: strict parse, role, retired salts, replay window, GCM, fragments
```

### 3.6 (d) Handover to the data channel

```mermaid
sequenceDiagram
    box TB1 Peer A
        participant A as Initiator
    end
    box TB5 Relay host
        participant R as Relay
    end
    box TB2 Peer B
        participant B as Responder
    end
    A->>R: D1 hello (E2E), via DFD (c)
    R->>B: D1 hello
    B->>R: D2 hello
    R->>A: D2 hello
    A->>R: D3 offer with a=fingerprint (E2E)
    R->>B: D3 offer
    B->>R: D4 answer with a=fingerprint (E2E)
    R->>A: D4 answer
    A-->>B: D5 candidates both ways via the relay (E2E)
    Note over A,B: TB9 crossing, direct path, no TURN
    A->>B: D6 ICE connectivity checks (reveals IP addresses to the peer and to on-path observers)
    A->>B: D7 DTLS handshake, fingerprints checked against the E2E-authenticated SDP
    A->>B: D8 data channel siggy-signaling opens (negotiated, id 0)
    A->>B: D9 handover envelope over the data channel
    B->>A: D10 handover envelope over the data channel
    A->>R: D11 close relay connection
    B->>R: D11 close relay connection
    A->>B: D12 later renegotiation and application signaling over the data channel (E2E inside DTLS)
```

### 3.7 (e) Passkey capability signing (`webauthn`)

```mermaid
sequenceDiagram
    box TB1 Host device
        participant P as Example app
        participant S as SDK room/webauthn
        participant W as Browser WebAuthn
    end
    box TB7 Authenticator
        participant U as Passkey
    end
    box TB5 Relay host
        participant R as Relay
    end
    P->>W: E0 once: credentials.create, ES256, UV required, no attestation
    W->>U: E0 make credential
    U-->>P: E0 credential id and room_key from getPublicKey, stored in localStorage
    P->>S: E1 two WebAuthnCapability values, one per role, fresh Ed25519 session keys
    S->>S: E2 batch of SHA-256 hashes, challenge = SHA-256(canonical CapabilityBatch)
    S->>W: E3 credentials.get with challenge, allowCredentials, UV required
    W->>U: E4 getAssertion with rpIdHash and clientDataHash
    U->>U: E5 user presence and verification
    U-->>W: E6 authenticatorData and P-256 signature
    W-->>S: E7 clientDataJSON with type, challenge, origin, crossOrigin
    S->>S: E8 assemble SignedWebAuthnCapability per role, local checkAssertion
    S-->>P: E9 host keeps its credential, guest credential goes into the invitation (DFD a)
    P->>R: E10 later, every request: UP flag, JSON type and challenge, ECDSA, Ed25519 proof. Origin, rpIdHash, signCount not checked
```

---

## 4. STRIDE analysis

### 4.1 Rating

Likelihood (L) and impact (I) are Low, Medium or High. The rating follows this matrix, with judgment noted where it deviates.

| | I Low | I Medium | I High |
|---|---|---|---|
| **L High** | Medium | High | High (Critical if it breaks G1, G4 or G5 at scale) |
| **L Medium** | Low | Medium | High |
| **L Low** | Info | Low | Medium |

"Residual" is the risk left after the existing mitigation. Threats whose residual risk is negligible are rated Info and kept for completeness, because they document what the design does get right.

### 4.2 Relay entry points: listeners and proxy (flows X8–X10, B1–B3, B11–B13, C1)

| ID | Element / flow | STRIDE | Threat | Existing mitigation | Residual risk | L | I | Rating |
|---|---|---|---|---|---|---|---|---|
| T-01 | WS listener, B1 | D | Slow TLS handshake or slow request headers hold connections. | 10 s TLS handshake and `header_read_timeout` (`hosts/standalone/src/ws.rs` `HANDSHAKE_TIMEOUT`). Idle keep-alive connections are closed after about 10 s **[V]**. | No per-source or global cap on TCP connections before a request exists; each lives at most 10 s. | M | L | Low |
| T-02 | WS listener, C1 | D | **Slow-body Send.** A client sends the `Send` headers with a decodable `Siggy-Auth`, then trickles the body. | `Content-Length` must not exceed `max_body`; body capped at `max_body` (`ws.rs` `send`). | No read timeout on the body, and no limiter runs before the body is complete: the `SourcePublish` gate is inside `Relay::send`, after `axum::body::to_bytes`. 400 connections from one address were held open for 70 s **[V]** (Appendix B.2). Only the file-descriptor limit bounds it. Behind a Cloudflare quick tunnel (200 concurrent requests, host-standalone.md §6) one client takes the relay down. | H | H | **High** (F-02) |
| T-03 | WT listener, B11–B13 | D | **Unauthenticated WebTransport session pins memory.** The client opens the Connect session, opens the auth stream but writes nothing, then opens up to about 98 more bidirectional streams and fills each to its QUIC flow-control window. | 10 s auth deadline; the session counts against the per-source limit (binding-webtransport.md §2; `wt.rs` `connect_session`). | The endpoint uses quinn defaults (`wt.rs` `bind` sets no transport config): 100 concurrent bidi streams, 1.25 MB per-stream window, unlimited connection window. The relay reads only the first stream. Each session got 114 MB accepted without the relay reading it; relay memory grew by 49 MB for one session and by 266 MB (about 89 MB each) for three concurrent sessions from one address **[V]** (Appendix B.1). 16 sessions per source are allowed, so one address can pin well over 1 GB (up to about 1.8 GB of granted credit), renewable every 10 s. Authenticated sessions (free self-made rooms) can do the same, since only 16 send streams are read at a time. | H | H | **High** (F-01) |
| T-04 | WT listener, B11 | D, S | **Spoofed QUIC Initials exhaust a victim's per-source slots.** The per-source session permit is taken on the first Initial, before the peer's address is validated; no Retry is used. | Per-source limit of 16 (`limiter.rs`), 10 s handshake timeout (`wt.rs` `session`). | An attacker who can spoof UDP from the victim's address (or /64) holds all 16 of its slots with 16 Initials every 10 s. The slot table is shared with the WebSocket listener's Connect, so the victim loses both bindings **[C]**. Spoofing itself was not exercised **[S]**. Also usable against a room's schedule if the attacker knows the victim's address and slot times (T-58). | M | M | Medium (F-04) |
| T-05 | WT listener, B12–B13 | D | Unauthenticated sessions held open to occupy slots. | 10 s deadline (`app.wt_auth_timeout`), per-source counting, tests `auth_timeout`, `webtransport_session_without_auth_times_out`. | Bounded: 16 sessions per source for 10 s each, apart from T-03 memory. | M | L | Low |
| T-06 | WS Connect, B2–B10 | D | Authenticated connections held to their full age. | Per-source 16 and per-room 8 exact counts; relay timers enforce `expires_at` regardless of client behavior (`ws.rs` `run_session`, test `lifetime_expiry_closes_with_session_expired`). | By design (§15); cheap anonymous connections get 30 s under `pow`. | M | L | Low |
| T-07 | Proxy header, X9 | S | Client address spoofed through `CF-Connecting-IP` to dodge or poison per-source limits. | Header trusted only from the configured proxy address, and only when it holds exactly one valid address (`source.rs` `ClientAddr::resolve`; tests `proxy_header_trusted_only_from_proxy`, `untrusted_proxy_header_ignored`). | `--trust-proxy loopback` trusts every local process, including other users on the host. | L | M | Low (F-17) |
| T-08 | TLS terminator, TB6 | I, T | The tunnel provider sees `RequestAuth` values, `Info`, timing, sizes and ciphertext; it can replay requests within the window (T-15), rewrite `Info` (T-30), and log headers. | A2 makes it part of the relay trust boundary; spec forbids logging `RequestAuth` (§3.2, binding-https-ws.md §2), but that binds operators, not providers. | Deployment choice. Quick-tunnel users hand HbC-level visibility to a third party. | L | M | Low |
| T-09 | WS Connect, B2 | I | `RequestAuth` in `Sec-WebSocket-Protocol` is logged or echoed by intermediaries. | Relay answers `siggy.v1` only and never echoes (`ws.rs` `connect`; test `subprotocol_answer_never_echoes_auth`). | Corporate proxies and CDN logs outside the operator's control. Capabilities are not secret, and proofs expire with the window, so the leak is metadata plus a replay window. | L | L | Info |
| T-10 | All HTTP responses | E, D | CORS `Access-Control-Allow-Origin: *`, and WebSocket has no origin check: any website can make its visitors' browsers use the relay, spreading abuse over residential addresses and solving PoW on their CPUs. | No cookies or ambient credentials exist, so there is no cross-site request forgery (binding-https-ws.md §8). Per-room limits still apply. | Inherent to a browser-reachable public relay. | L | M | Low |
| T-11 | Binding choice | T | Downgrade between bindings. | No negotiation exists: the bundle fixes the hint order (§13); both bindings use TLS. | A network attacker who blocks UDP cannot downgrade anything, but WT-first clients do not fall back to WebSocket, so blocking causes failure (T-54). | L | L | Info |
| T-12 | WS Connect, client frames | D | Ping-frame flood on an open WebSocket. | Frames capped at 4096 bytes; binary frames close the session (`ws.rs` `read_client`, test `client_frames`). | "At most once every 15 s" (binding-https-ws.md §5) is not enforced. TCP bounds the rate. | L | L | Info (F-23) |

### 4.3 Relay core: authorization, admission, channels, broker, limiter (flows X11–X15, B4–B5, C2–C4)

| ID | Element / flow | STRIDE | Threat | Existing mitigation | Residual risk | L | I | Rating |
|---|---|---|---|---|---|---|---|---|
| T-13 | `authorize`, B4 / C2 | S | Access to a room without its authority: forged or foreign capability, wrong request signer, credential of another scheme, small-order or non-canonical keys. | Self-certifying verification with `verify_strict` (room-pk.md §7, §8; `crates/room-pk/src/lib.rs` `verify`; `crates/room/src/ed25519.rs`), claim/verify consistency checks, scheme-qualified `RoomRef`. Many negative tests (Appendix A). | Negligible under A6. | L | H | Info |
| T-14 | `authorize` | E | Permission escalation: a send-only capability connects, a capability's role or bits are altered. | Permission bits checked before admission; the capability bytes are signed (`authz.rs` step 5; tests `missing_connect_permission_is_forbidden`, `escalated_capability_is_unauthorized`). | Negligible. | L | H | Info |
| T-15 | `authorize`, captured `RequestAuth` | S, T | **Replay within the timestamp window.** A party that saw a `RequestAuth` (TLS terminator, TLS-inspecting middlebox, a log reader in real time) replays it. Timestamps up to `W` in the future are accepted (`ctx.now.abs_diff(auth.timestamp)`, `authz.rs` step 3), so one request stays valid for `2W` = 60 s (600 s at the spec's maximum `W`). A replayed Connect from any address yields a subscription (ciphertext, timing, a room slot). A PoW solution is reusable the same way. | Spec §9 accepts this. Send replays are identical envelopes: the broker suppresses them per session for 30 s, and receivers' replay windows drop them. Request proofs bind operation, path, body and credential (test `proof_does_not_replay_across_operations_or_fields`). | The standalone host has memory and counters, but keeps no nonce cache. | L | M | Low (F-11) |
| T-16 | `authorize`, verify step | D | **Signature verification on demand.** Anyone can make valid requests for self-made rooms: 2 Ed25519 verifications (93 µs) for `pk`, P-256 + JSON + Ed25519 (269 µs) for `webauthn` **[V]** (Appendix B.3). Send never requires admission, and the default policy requires none at all (`pow_bits` 0, `config.rs`). | Source gates run before any scheme work (test `source_gate_runs_before_any_scheme_work`); admission runs before verify when configured (test `admission_before_verify`); per-source buckets of 20 sends/s (burst 60) and 2 connects/s (burst 30). | Per-source limits key IPv4 addresses and IPv6 /64 prefixes (`source.rs` `source_of`). A /48 gives 65 536 independent budgets. At the default rates one source costs about 2 ms of CPU per second with `pk`, 6 ms with `webauthn`, 35 ms with T-17. | M | M | Medium (F-05) |
| T-17 | `webauthn` verify | D | **Quadratic `clientDataJSON` parsing.** Duplicate keys are detected by a linear scan per key (`crates/room-webauthn/src/json.rs` `StrictVisitor::visit_map`), and parsing runs before ECDSA. No passkey is needed: any P-256 key produces a "valid" credential, and even a forged signature pays the full parse. | Size bounded by the 9 216-byte `RequestAuth` limit; `serde_json` recursion limit. | An 8 KB flat object with 1 143 keys costs 1.5–1.7 ms per verification, 5.7 times a normal `webauthn` credential and 16 times `pk` **[V]** (Appendix B.3). | M | M | Medium (F-03) |
| T-18 | Channel derivation, X13 | I | Clients learn or infer channel names. | `ChannelId` has no `Display`, a redacted `Debug`, and no public constructor; the only producer is `Authorized::channel` (`authz.rs`). Tests `channel_names_never_appear_in_client_visible_bytes`, `channel_names_never_appear`, `channel_and_key_debug_are_redacted`. | A leaked `K_channel` key file lets a holder map known rooms to channel ids, which only matters if channel names are logged somewhere. | L | L | Info |
| T-19 | Channel derivation | T, E | A client selects another room's channel, or rooms of two schemes collide. | HMAC over `canonical([RoomRef, role])`; destination inferred from the authorized role (§8, §12.1). Tests `channels_differ_per_room`, `…_per_role`, `…_per_scheme`, `…_per_key`, `channel_matches_spec_formula`. | Negligible. | L | H | Info |
| T-20 | Envelope checks, C2 | T, I | **Guard evasion.** Plaintext is forwarded; the relay is used as a free general-purpose data relay or covert channel. | Strict structure, sender role, length bounds and the Appendix B test in `Enforce` mode (`relay.rs` `run_guard`); client self-check (`seal.rs`). Tests in Appendix A. | Deliberate encoding (encryption under a published key, compression) passes, as the spec states (§11.6). Rooms carry up to 20 × 48 KB per second: about 1 MB/s of arbitrary data per room. | M | L | Low |
| T-21 | Envelope checks | S | A peer sends with the other role's `sender_role`. | `view.sender_role != authz.role()` gives `forbidden` (`relay.rs` `send`; tests `spoofed_sender_role_is_forbidden`, `sender_role_spoof_is_forbidden`). Receivers also check the role, and the role is in the AAD and the key schedule. | Negligible. | L | M | Info |
| T-22 | Broker, X14–X15 | D | **Fan-out amplification.** A party with its own room opens 8 subscriptions on one channel and sends 48 KB envelopes at the room rate: 20/s × 48 KB × 8 ≈ 7.7 MB/s of relay egress per room, from about 1 MB/s of ingress. | Per-room connection cap (8), per-room and per-source publish rates, per-connection queue with `slow_consumer` (`broker.rs`; tests `connections_per_room`, `publish_rate_per_room`, `slow_consumer_is_closed`). | Limits count messages, not bytes. Defaults are looser than plan.md §5.3 (8 per room, not 4). Many sources multiply it. A small VPS with a bandwidth quota degrades or bills. | M | M | Medium (F-13) |
| T-23 | Broker | D | Slow consumer stalls publishers. | Non-blocking `try_send` into a 32-deep queue; the lagging session is removed and closed (`broker.rs` `deliver`). | Negligible. | L | L | Info |
| T-24 | Broker dedup | T | Replayed Sends delivered twice. | 30 s / 64-entry `message_id` ring per channel, per session (`broker.rs`; test `duplicate_envelope_delivered_once`). Receivers' replay windows are the real defense. | Negligible. | L | L | Info |
| T-25 | Limiter | D | IPv6 address-rich attackers get independent budgets per /64; bucket maps grow with the number of sources and are swept only above 256 entries every 10 s. | Buckets drop once refilled (`limiter.rs` `sweep`). | Sources are cheap on IPv6; no aggregation at /56 or /48. | M | M | Medium (F-05) |
| T-26 | Limiter, room gate | D | **Room slot exhaustion by a credential holder.** Anyone holding one role's bundle opens 8 connections (the per-room cap covers both roles) and locks the legitimate other peer out. | Room gates only see authenticated requests (test `room_gates_never_see_unauthenticated_requests`). | Insider or invitation thief (AC8). | L | M | Low (F-16) |
| T-27 | Limiter, source gate | D | Collateral lockout behind a shared NAT or CGNAT: many users share 16 connections and 2 connects/s, made worse by presence-schedule peers that reconnect periodically. | Burst of 30 connects. | Availability degradation, not a vulnerability. | M | L | Low |
| T-28 | Connection lifetime | D | Connections outlive `expires_at`. | Relay timers, never pings (`ws.rs`, `wt.rs` `sleep_until(deadline)`; tests `lifetime_expiry_closes_with_session_expired` on both bindings). | Negligible. | L | L | Info |
| T-29 | Relay clock | T | The relay's clock is set back (NTP spoofing, misconfiguration): expired capabilities are accepted again; set forward: everyone gets `clock_skew`. | OS time sync (A3). | No authenticated time. Useful mostly to replay a stolen, expired capability. | L | M | Low |
| T-30 | `Info`, X6 | T | A malicious relay or TLS terminator raises the advertised PoW difficulty; the TS SDK solves up to 32 bits (about 4 × 10⁹ hashes) on the user's CPU. | `Info` relies on TLS (§12.3). The Rust SDK refuses offers above 24 bits (`crates/client/src/admission.rs` `DEFAULT_MAX_BITS`). | TS `PowProvider.bitsFor` has no cap **[C]**. | L | L | Low (F-12) |
| T-31 | Relay records | R | A peer denies having sent a message; the operator cannot attribute abuse. | None, by design: the relay keeps no logs of content or senders (§3.2, §19). | Accepted. Abuse response relies on the blocklist, which the standalone host does not implement (F-18). | L | L | Info |
| T-32 | Admission, `pow` | D, E | **PoW precomputation and GPUs.** Solutions bind the whole `RequestProof`, so they cannot be precomputed further ahead than the window. A GPU computes about 10⁹–10¹⁰ SHA-256 per second: 16–18 bits cost it microseconds. One solution can be replayed for 60 s (T-15). | admission-pow.md §6 states it; counters are the real bound on this host. | PoW slows browsers and casual scripts only. | H | L | Medium (design, accepted) |

### 4.4 E2E layer and peers (flows C0, C6, D1–D12)

| ID | Element / flow | STRIDE | Threat | Existing mitigation | Residual risk | L | I | Rating |
|---|---|---|---|---|---|---|---|---|
| T-33 | AEAD, C0/C6 | I | The relay or network reads signaling. | AES-256-GCM with keys from HKDF over `signaling_secret`, which never reaches the relay (§10; `crates/e2e/src/keys.rs`; vectors `e2e.json`). | Holds under A6. | L | H | Info |
| T-34 | Opener, C6 | T | **Malicious relay drops, reorders, duplicates or injects.** | GCM tag; AAD binds room, role, salt and sequence; replay window checked before and committed after decryption (`open.rs`; tests `rejects_tampering`, `replay_and_reordering`, `window_committed_only_after_decrypt`, `injected_envelopes_are_discarded_by_the_session`). | Dropping and delaying cannot be prevented or detected: availability is not a goal against a malicious relay. | H | L | Medium (accepted) |
| T-35 | Opener, new-salt branch | T, D | **Cross-session replay.** A receiver accepts any authentic envelope under any salt that is not among the last 4 retired (`open.rs` `Opener::open`, `RETIRED_SALTS`). A relay that recorded earlier sessions can replay an old `hello`, `offer` or `close` to a freshly loaded peer, and can cycle through 5 or more old salts to defeat retirement, forcing repeated "peer restarted" resets. | The DTLS fingerprint in a replayed offer belongs to a dead `RTCPeerConnection`, so no connection results; salts are retired. | No freshness in the protocol. Impact is bounded by what a malicious relay can do anyway by dropping. | L | L | Low (F-09) |
| T-36 | Sealer | I | **Nonce reuse.** Two sealers with the same key and nonce: same salt (RNG failure, caller-supplied salt), wrapped sequence, or persisted sequence numbers. | Salt from the CSPRNG per session; sessions draw new salts on timeout (`crates/client/src/session/mod.rs`, `ts/.../session.ts` `#newSealer`); sealers refuse to wrap; retransmissions resend identical bytes (tests `refuses_to_wrap`, `identical_messages_give_distinct_ciphertexts`, `salt_restart_and_retirement`). | The public APIs accept a caller-chosen salt (`Sealer::new(…, salt)` in Rust, `SealerOptions.salt` in TS) and a start sequence for tests: an integrator can reuse a salt. | L | H | Low (API misuse only, F-21) |
| T-37 | Peers, D1–D5 | S | **Peer impersonation between roles.** Both peers hold `signaling_secret`, so either can compute the other direction's keys and forge envelopes "from" the other role. | The relay routes by the authorized role: a responder credential can only publish with `sender_role` = responder to the initiator's channel (§12.1, T-21). A forged initiator envelope therefore never reaches the responder unless the forger also holds an initiator capability. | A party holding both bundles (the room creator; every device under passkey-keys.md; anyone who copies the host's `localStorage`) can impersonate either role. Nothing binds a bundle to a person (T-48). | L | M | Low |
| T-38 | Key schedule | I | **No forward secrecy.** `signaling_secret` is static for the room's life (7 days in the example `pk` profile, 24 h in the passkey profile, forever for passkey-derived rooms). Whoever recorded ciphertext (an operator or TLS terminator, which the spec does not forbid from storing accepted envelopes) and later obtains the secret (T-48, T-49, passkey root exposure) decrypts all past SDP and ICE, including IP addresses. | None in v1. | Design gap; see F-08. | L | H | Medium (F-08) |
| T-39 | Envelope header and size, C1–C4 | I | **Traffic analysis.** Cleartext salts and sequence numbers show restarts and message counts; byte-identical retransmissions are visible; sizes separate SDP-bearing messages (offer, answer: hundreds to thousands of bytes) from 144-byte `hello` and small candidate batches; direction and order then name them; the moment of handover is visible as both connections closing. | 128-byte minimum padding (§11.4); SDKs can pad further (`minPlaintext`), but the session uses the minimum. | Spec §19 says message types are not observable; in practice they are largely inferable (flagged in §7.3). | H | L | Medium (F-10) |
| T-40 | Reassembly | D | A peer floods fragment sets. | 8 pending sets × 16 × 49 136 bytes, 30 s expiry (`open.rs` `MAX_PENDING_SETS`; tests `pending_sets_are_bounded`, `incomplete_sets_expire_after_30s`). | Only room members can send. | L | L | Info |
| T-41 | DTLS, D7 | S, T | The relay man-in-the-middles WebRTC by swapping fingerprints or ICE credentials. | `a=fingerprint` travels inside E2E-authenticated SDP. | Holds while G4/G5 hold. | L | H | Info |
| T-42 | Session, D5–D10 | T | Path confusion: `handover` accepted via the relay, `hello` via the data channel, offer from the wrong role. | Path and role rules in both SDKs (`ts/.../session.ts` `#receive`; Rust `session/mod.rs`; TS test "discards messages on the wrong path or from the wrong role"). | Negligible. | L | M | Info |
| T-43 | Session, greeting | D | **Session-salt restart livelock.** Two holders of the same role (an invitation opened in two tabs or forwarded to two people; home rooms, passkey-keys.md §4) keep appearing under different salts; the other peer resets its negotiation each time (§10.1, §13.2). A malicious peer can do it on purpose. | §13.2 keeps each peer's own salt on a peer restart, so two honest peers never restart each other. | Nothing detects or surfaces a second holder. | M | L | Low (F-16) |

### 4.5 Room schemes (flow B4, DFD e)

| ID | Element / flow | STRIDE | Threat | Existing mitigation | Residual risk | L | I | Rating |
|---|---|---|---|---|---|---|---|---|
| T-44 | `webauthn` verify, E10 | S | **Capability minting without the user's intent.** `origin`, `rpIdHash` and `signCount` are not checked (room-webauthn.md §5), UV is not required (`WebAuthnScheme::default()` in `server.rs`; the `require_user_verification` field is not exposed on the CLI), and `crossOrigin` is ignored. Any script on any origin under the RP ID, or a permitted cross-origin iframe, mints capabilities with one touch. | A credential is RP-scoped; the challenge must equal the batch hash; UP is required. | Documented trade-off; the UV knob exists but cannot be turned on. | L | M | Low (F-14) |
| T-45 | `webauthn` credential, B2/B13 | I | **Linkability and identity leakage.** Every request carries `room_key` (global per passkey), `clientDataJSON` with the page `origin` (and `topOrigin` if embedded), `authenticatorData` with `rpIdHash` and flags (UV; BE/BS reveal a synced passkey versus a hardware key), and the batch hash list (links capabilities signed in one ceremony). | room-webauthn.md §7 documents `room_key` linkability. | The origin, RP and flag leakage is not listed in §19 or room-webauthn.md §7. If the passkey also signs an Ethereum account (EIP-7951), the relay can tie signaling activity to an on-chain identity. | H | L | Medium (privacy, §6) |
| T-46 | `webauthn` JSON | T | Parser differentials (duplicate keys, re-serialization) between browser and relay. | Exact bytes hashed; duplicate keys rejected; `type` and `challenge` must be strings (tests `wrong_type_and_duplicate_keys_are_rejected`, `extra_client_data_fields_are_fine`). | Negligible. | L | M | Info |
| T-47 | `webauthn` signature | T | ECDSA malleability. | Both S forms accepted by design; signatures are never identifiers (`lib.rs` `normalize_s`; test `high_s_is_accepted`). | Negligible. | L | L | Info |
| T-66 | `pk` authority | I, E | `room_sk` leaks and mints capabilities forever. | Creator may delete it after issuing (room-pk.md §3); the example app destroys it. Passkey-derived rooms can rotate `generation`. | Depends on the app. | L | H | Medium (app-dependent) |

### 4.6 Clients and the example app (flows X1–X5, A1–A10, E0–E9)

| ID | Element / flow | STRIDE | Threat | Existing mitigation | Residual risk | L | I | Rating |
|---|---|---|---|---|---|---|---|---|
| T-48 | Invitation URL, A5–A10 | I, S | **Capability theft from the invitation.** The URL fragment carries the guest's `peer_sk`, capability and `signaling_secret`. It is visible to: the messaging provider (it stores the text); link-preview bots, some of which execute JavaScript; clipboard managers; the host's screen (readonly input on the session page); browser history and history sync before `replaceState` runs; extensions with `tabs` or `history` permission; shoulder surfers and screenshots. A thief becomes the guest: it gets a P2P connection to the host, the host's IP addresses, and everything the app sends over the data channel. | The fragment never reaches a server over HTTP (§4.1, A4); the app removes it with `history.replaceState` and sets `referrer: no-referrer` (`ts/apps/example/src/main.ts` `route`, `index.html`); expiry (7 days `pk`, 24 h passkey). Referer never carries fragments in any case. The example e2e test checks the secret stays in the fragment and never reaches the console. | Bearer secret with no single use, no binding to a person, no revocation, and a multi-day lifetime. The example app joins automatically on page load, so an unfurl bot that runs JS consumes the invitation. | M | M | Medium (F-06, F-07) |
| T-49 | Example app storage, X3/A4 | I | **Both roles' secrets at rest.** `saveHost` stores the host bundle and the invitation URL (the guest bundle) in `localStorage` (`ts/apps/example/src/profiles/profile.ts`); no CSP (`index.html`). Any XSS, hostile extension, other app on the same development origin (`http://localhost:5173`), or disk access reads both roles and can impersonate either. | "Forget room" deletes it; capabilities expire. | High exposure for a demo that will be copied into real apps. | M | M | Medium (F-07) |
| T-50 | Example app, A7–A10 | S, I | **Invitation phishing.** An attacker-crafted invitation makes the victim join the attacker's room, connect to relay URLs the attacker chose (the bundle's hints), and reveal IP addresses through ICE. The room fingerprint is shown, but nothing prompts a comparison. | Bundle validation (`decodeInvite`), expiry check. | Inherent to invitation links; the app could restrict hints to its own relays. | M | L | Low (F-07) |
| T-51 | Example app, `?certHash=` | T | A link with `?certHash=` pins an arbitrary certificate hash for the WebTransport hint; with a network position, an attacker becomes the relay. | Hash must be 64 hex digits (`relay.ts` `parseHash`). | Development feature exposed in production builds. The attacker only gains relay powers (§1.4). | L | L | Info (F-07) |
| T-52 | TS SDK transport | I | **Plaintext relay hints.** `WebSocketTransport` accepts `http://` base URLs for any host and maps them to `ws://` (`ts/.../binding/wspost.ts` `webSocketBase`, `transport/select.ts`). The Rust SDK refuses them unless `allow_plain` is set (`crates/client/src/transport/ws.rs`). | Browsers block mixed content from `https` pages, except to loopback. | Node, Deno, Bun and `http` pages send `RequestAuth` in clear: metadata leak and replay window. | L | M | Low (F-12) |
| T-53 | TS SDK admission | D | No PoW difficulty cap (T-30). | – | – | L | L | Low (F-12) |
| T-54 | SDK relay selection | D | A WT-capable client with a WT-first bundle never tries the WebSocket hint if UDP is blocked (common on corporate networks, or by a network attacker). | Spec §13: first supported hint. | No runtime fallback in either SDK **[C]**. | M | L | Low (F-15) |
| T-55 | Client clock | D | A wrong or manipulated client clock gives `clock_skew`, misaligned presence windows, and false "invitation expired" errors. | SDKs report `clock_skew` (test `sdk_with_a_wrong_clock_reports_clock_skew`). | Availability only. | L | L | Info |
| T-56 | TS crypto | I | Keys live in the JS heap (no zeroization); AES-GCM and Ed25519 run in pure JS (`@noble/*`), where constant time is best effort. | Audited libraries; secrets are not logged (`Debug`-style redaction in both SDKs). | Co-resident timing attacks are impractical over this protocol. | L | L | Info |

### 4.7 Presence schedule (client convention)

| ID | Element / flow | STRIDE | Threat | Existing mitigation | Residual risk | L | I | Rating |
|---|---|---|---|---|---|---|---|---|
| T-57 | Presence windows | I | A waiting peer reconnects at `phase + n·30·2^L` for as long as its capability lasts (up to 7 days in the example). The relay cannot compute the phase in advance (presence-schedule.md §2), but learns it from the first window, and sees the same `room_pk` from each new IP address: long-term location tracking of a waiting device. Network observers see the periodic pattern too. | – | Not discussed in presence-schedule.md. | H | L | Medium (privacy, F-22) |
| T-58 | Presence windows | D | Targeted denial at known slot times: room slot exhaustion (T-26) or spoofed-Initial slot exhaustion (T-04) during the victim's windows only. | 16-minute cap on the gap; any extra presence is allowed. | Needs credentials or an on-path position plus spoofing. | L | M | Low |
| T-59 | Background tabs | D | Throttled timers miss windows (plan.md S15). | Web Worker recommendation. | Availability only. | M | L | Info |

### 4.8 Operations and supply chain

| ID | Element / flow | STRIDE | Threat | Existing mitigation | Residual risk | L | I | Rating |
|---|---|---|---|---|---|---|---|---|
| T-60 | Logs | I | Credentials, ciphertext or channel names in logs. | siggy code logs addresses, operations and error codes only (`main.rs` comment; `ws.rs`, `wt.rs` `tracing` calls reviewed **[C]**); `Publication`, `ChannelId` and secrets have redacted `Debug`. | `RUST_LOG` comes from the environment; trace level on `hyper`, `quinn`, `wtransport` or `rustls` may record headers or stream data. Tunnel provider logs (T-08). | L | M | Low (F-20) |
| T-61 | Config | I | `--trust-proxy` with a private (not loopback) `--ws-listen` silently serves plain HTTP, even when a certificate is configured (`config.rs` `Cli::into_config`, test `behind_proxy_with_cert_is_plain_on_loopback`). Other hosts on that network (home LAN, shared VPC) read and replay traffic. | Plain HTTP refused on public addresses (`is_private`). | Footgun. | L | M | Low (F-17) |
| T-62 | Key file | I | `K_channel` key file read by another user. | Random per process by default. | Only matters with channel-name logs (T-18). | L | L | Info |
| T-63 | Supply chain, TB8 | T, E | A malicious or vulnerable dependency: `wtransport` 0.7 (young, plan.md S6), `quinn`, `rustls`, `p256`, `ed25519-dalek`, `serde_json`, `axum`; `@noble/*`, Vite, TypeScript and Playwright in the web build. A compromised app origin reads every secret (A7). | Lockfiles pinned (`Cargo.lock`, `pnpm-lock.yaml`); few runtime JS dependencies; `#![forbid(unsafe_code)]` in siggy crates. | No CI, `cargo-deny`, `cargo audit` or `pnpm audit` in the repository; no CSP or SRI on the example app. | L | H | Medium (F-19) |
| T-64 | TLS material | S | Development certificates in production; expired pins. | `--dev-cert` limited to 14 days; `--cert/--key` for WebPKI. | Operator discipline. | L | M | Low |
| T-65 | Abuse response | D | No way to block a hostile prefix or room at run time. | Spec §17 allows a blocklist. | Not implemented on this host. | L | L | Info (F-18) |

---

## 5. Abuse cases and attack trees

The five highest risks, each as an attack tree. `OR` means any child suffices; `AND` means all are needed. Leaves carry the threat ID and an estimated attacker cost.

### 5.1 AT-1: Take the relay down from a handful of addresses (G10)

Goal: exhaust memory, file descriptors, CPU or bandwidth of a free public relay. This is the top risk: one unauthenticated client suffices for the first two branches.

```text
Exhaust the standalone relay                                           OR
├── Memory                                                             OR
│   ├── Unauthenticated WT sessions fill QUIC stream buffers  (T-03)    cost: 1 address; 50–115 MB per session, 16 sessions per address
│   └── Authenticated WT sessions (self-made room) do the same (T-03)   cost: 1 Ed25519 key pair
├── File descriptors / tasks                                           OR
│   ├── Slow-body HTTP Send, unbounded per source             (T-02)    cost: 1 address, 1 decodable RequestAuth (no valid signature)
│   └── Via Cloudflare quick tunnel: 200 slow requests suffice (T-02)   cost: trivial
├── CPU                                                                OR
│   ├── webauthn credentials with 8 KB clientDataJSON         (T-17)    cost: any P-256 key; ~35 ms CPU per second per address
│   └── Valid self-made pk requests at the per-source rate     (T-16)   AND
│       ├── many sources (IPv6 /48, botnet, drive-by browsers T-10)
│       └── no Send admission (default)
├── Slots of other users                                               OR
│   └── Spoofed QUIC Initials from victim addresses           (T-04)    cost: UDP spoofing position
└── Bandwidth
    └── Fan-out: 8 subscribers × 48 KB × 20/s per room         (T-22)   AND
        ├── many rooms (free)
        └── many sources for the publish buckets
```

Mitigations: F-01, F-02, F-03, F-04, F-05, F-13.

### 5.2 AT-2: Take over an invitation and impersonate a peer (G13, G4 for that room)

```text
Act as the guest (or host) of a room                                   OR
├── Obtain the guest bundle                                            OR
│   ├── Read the invitation in the messaging provider            (T-48, AC9)
│   ├── Unfurl bot executes the page, auto-joins                  (T-48, F-07)
│   ├── Hostile extension reads the URL or the page               (T-48, AC7)
│   ├── Clipboard manager, screen share, screenshot               (T-48)
│   ├── History or history sync before replaceState               (T-48) [S]
│   └── Read the host's localStorage (holds the invitation URL)   (T-49)  OR
│       ├── XSS or malicious dependency on the app origin          (T-63)
│       ├── Another app on http://localhost:5173 during development
│       └── Disk access to the browser profile
├── Obtain the host bundle                                             OR
│   └── Same localStorage paths                                   (T-49)
└── Mint a fresh capability                                            OR
    ├── pk: steal room_sk (example app destroys it)                (T-66)
    └── webauthn: run script on any RP origin, get one touch       (T-44)
Then, with a bundle:                                                   AND
├── connect before, or instead of, the real peer (first to meet wins)
└── optionally lock the real peer out: 8 room slots                  (T-26)
    or keep it restarting under new salts                             (T-43)
```

What the thief gets: the peer's IP addresses via ICE, the data channel (in the example app, the chat), and decryption of all signaling of the room for the capability lifetime; with recorded ciphertext, also the past (T-38). Mitigations: F-06, F-07, F-08.

### 5.3 AT-3: Profile and track users from relay-side metadata (G12)

```text
Build a profile of a user                                              OR
├── As the relay operator or TLS terminator                            AND
│   ├── Link sessions                                                  OR
│   │   ├── same room_pk across a room's life (presence windows)  (T-57)
│   │   ├── same room_pk forever for passkey-derived pair rooms (passkey-keys.md §7)
│   │   └── same room_key across all rooms of a passkey           (T-45)
│   ├── Attribute identity                                             OR
│   │   ├── clientDataJSON origin and rpIdHash name the app       (T-45)
│   │   ├── room_key equals a known Ethereum account signer       (T-45)
│   │   └── source IP addresses at every window                   (T-57)
│   └── Infer behavior                                                 OR
│       ├── message types from sizes, direction, order            (T-39)
│       ├── restarts and retries from salts and sequence numbers  (T-39)
│       └── connection success from the handover moment           (T-39)
└── As an on-path network observer (no TLS break)                      AND
    ├── periodic connections to the relay (schedule)              (T-57)
    └── direct P2P flow to the other peer's address after handover (D6, no TURN)
```

Mitigations: F-10, F-22, and the privacy guidance in §6.

### 5.4 AT-4: Deny one specific rendezvous (AS10)

```text
Stop peers A and B from meeting                                        OR
├── Malicious relay drops or delays                               (T-34) always possible
├── Malicious relay replays old sessions to force restarts        (T-35)
├── Hold the room's 8 slots with a stolen bundle                  (T-26)
├── Keep restarting under new salts with a stolen bundle          (T-43)
├── Exhaust the victims' per-source slots                              OR
│   ├── spoofed QUIC Initials                                     (T-04)
│   └── share their NAT and use its budget                        (T-27)
├── Block UDP for a WT-first bundle (no fallback)                 (T-54)
├── Skew a peer's clock via unauthenticated NTP                   (T-55, T-29)
└── Take the whole relay down                                     (AT-1)
```

Mitigations: F-01, F-04, F-15, F-16.

### 5.5 AT-5: Decrypt signaling after the fact (G4)

```text
Read past SDP and ICE of a room                                        AND
├── Have the ciphertext                                                OR
│   ├── be the operator or TLS terminator and record accepted envelopes (T-08)
│   └── compromise the relay host or its logs
└── Obtain signaling_secret later                                      OR
    ├── invitation or host bundle            (AT-2)
    ├── host localStorage, valid for days    (T-49)
    ├── passkey PRF root during a ceremony, via script on the RP origin (passkey-keys.md §7)
    └── device theft while the capability or room is still in use
```

No step requires breaking cryptography, and the passkey-derived branch yields every past session of a device pair. Mitigation: F-08.

---

## 6. Privacy analysis

### 6.1 What each observer learns

| Observer | Learns | Does not learn |
|---|---|---|
| Relay operator (HbC) and TLS terminator | Source IP address and port of every connection and request; binding used; for `pk`: `room_pk`, `peer_pk`, role, permissions, capability expiry and nonce; for `webauthn`: `room_key`, label (a free-form string, by default `siggy.example/invite/<random>`), session `peer_pk`, role, permissions, expiry, the batch hash list, `authenticatorData` (`rpIdHash`, UP/UV/BE/BS flags, `signCount`), `clientDataJSON` (`origin`, `crossOrigin`, `topOrigin`); request timestamps and nonces; envelope sizes, timing, salts, sequence numbers, retransmissions; connection lifetimes and the handover moment; PoW solutions. | `signaling_secret`, private keys, SDP, ICE candidates, message contents, post-handover traffic. |
| Malicious relay | The above, plus whatever it can provoke: it can replay old envelopes to see whether a peer reacts (a new salt appears when a receiver abandons), and it can withhold deliveries to measure retries. | The same. |
| On-path network observer | Relay IP and host name (SNI; quick-tunnel host names are random but shared by all users of one relay); timing and sizes of TLS records or QUIC packets, which reproduce the presence-schedule period and message sizes; after handover, the direct flow between the two peers' addresses. | Anything inside TLS. |
| The other peer (or anyone holding its bundle) | Your host candidates (mDNS names in browsers, real addresses in native clients) and, with STUN, your public address; your browser and media capabilities from the SDP. | Nothing else. |
| Other relay users | Nothing about other rooms. Shared limits (NAT, per-room buckets) can leak coarse load. | – |

### 6.2 Linkability

| Case | Linkable by the relay | Across what |
|---|---|---|
| `pk` room, fresh per invitation (example app) | Only by IP address, timing and fingerprinting of capability parameters (expiry pattern, label style) | within one room: all presence windows of a waiting peer, up to the capability lifetime (T-57) |
| Passkey-derived rooms (passkey-keys.md) | Yes, by `room_pk` per label and generation | the device pair's whole history. Periodic labels (the month) cut the link at period boundaries (passkey-keys.md §7). |
| `webauthn` rooms | Yes, by `room_key` | every room and session of that passkey, across labels and apps sharing the RP ID; to the RP's own account system if the RP also uses that passkey for login; to an on-chain account if the passkey signs one (room-webauthn.md §6). The origin in `clientDataJSON` names the application. |
| Capabilities signed in one ceremony | Yes, by the identical batch list | all rooms and roles authorized together (room-webauthn.md §2 allows up to 64). |
| Two peers of one room | Yes, by the room reference; and by IP addresses after handover on the network | – |

### 6.3 Passkey identity correlation

`webauthn` deliberately makes the passkey's public key the room identity, matching Ethereum passkey accounts. The consequences beyond what room-webauthn.md §7 lists:

- **Application disclosure.** `clientDataJSON.origin` and `authenticatorData.rpIdHash` tell the relay which web application the user uses, and `topOrigin` which site embeds it.
- **Authenticator class.** The BE and BS flags distinguish a synced passkey from a device-bound one, and `signCount` distinguishes some hardware keys.
- **Account correlation.** An RP that runs its own relay can join relay activity with its login records for the same credential.
- **Delegation leaks.** A capability granted to someone else (room-webauthn.md §6) carries the batch list, revealing how many other capabilities were signed with it.

Passkey-derived keys (passkey-keys.md) avoid all of this, because the relay only sees Ed25519 keys derived per label.

### 6.4 Assessment against §19

§19 is accurate except for one claim: "message types" are listed as not observable. Sizes, direction, order, retransmission patterns and timing make them largely inferable (T-39). §19 also does not list the `webauthn` origin, RP and flag leakage (T-45), or the long-term IP tracking the presence schedule enables (T-57).

---

## 7. Findings

### 7.1 Summary

Severity reflects the likely real-world consequence for the standalone deployment. "Kind" is **D** (design, spec-level), **I** (implementation) or **O** (deployment and operations).

| ID | Severity | Kind | Evidence | Finding | Recommended mitigation |
|---|---|---|---|---|---|
| F-01 | **High** | I | [V] | Unauthenticated WebTransport sessions pin tens of MB of relay memory each (measured 49–89 MB; up to 114 MB of granted credit), through quinn's default flow-control windows; 16 per source (T-03). | Configure the QUIC transport in `wt.rs` `bind`: `max_concurrent_bidi_streams` about 20 (16 sends + auth + headroom), `max_concurrent_uni_streams` about 4 (HTTP/3 control and QPACK streams), `stream_receive_window` 64 KiB (the largest `SendRequest` is about 57.6 KB), connection `receive_window` about 1 MiB, `datagram_receive_buffer_size` `None`. Spec: binding-webtransport.md §2 should require transport-level limits for unauthenticated sessions, not only session counts. Add a wire test that opens many streams and asserts bounded credit. |
| F-02 | **High** | I, O | [V] | Slow-body `POST /send` holds connections indefinitely with no per-source bound; one client exhausts the Cloudflare quick tunnel's 200 concurrent requests (T-02). | In `ws.rs` `send`: wrap the body read in a timeout (10 s, as `SEND_READ_TIMEOUT` on WebTransport), and take a per-source in-flight permit (for example from `Limits::session`) plus the `SourcePublish` token before reading the body. Consider a global cap on concurrent HTTP connections. |
| F-03 | Medium | I, D | [V] | `webauthn` `clientDataJSON` duplicate-key detection is quadratic and runs before ECDSA: up to about 1.7 ms per request, 16 times `pk`, with no passkey needed (T-17). | Cap `client_data_json` (real ones are about 150–250 bytes; 1 024 is generous) and `authenticator_data` in `SignedWebAuthnCapability::decode`; check the fixed WebAuthn Level 3 prefix `{"type":"webauthn.get","challenge":"…"` first (room-webauthn.md §5 allows it); detect duplicates with a set. Spec: add the length cap to room-webauthn.md §5. |
| F-04 | Medium | I | [C] [S] | Per-source slots are taken on unvalidated QUIC Initials; spoofed Initials lock a victim address out of both bindings (T-04). | Take the permit only after the handshake completes, with a separate global cap on pending handshakes; or answer `IncomingSession::retry()` unless `remote_address_validated()` (at least when many handshakes are pending). |
| F-05 | Medium | D, I | [V] costs, [C] limits | Signature verification is available on demand to address-rich attackers: Send never has admission, the default policy has none, and IPv6 sources are /64 prefixes (T-16, T-25). | Hierarchical per-source limits (/64, /56, /48 for IPv6, with rising thresholds). Cache the capability verification per WT session (its credential is fixed, so each send needs only the request proof). Make the public-relay recipe (`pow` on Connect) a one-flag mode, and consider low-bit `pow` on Send (admission-pow.md §5: 10 bits). |
| F-06 | Medium | D | [C] | Invitations are multi-day bearer secrets with no single use, binding to a person, or revocation; whoever opens the link first becomes the peer (T-48, T-37). | Spec guidance in §4.1: keep invitation lifetimes short (hours), and recommend an optional short authentication string after handover, derived from both DTLS fingerprints and `signaling_secret`, for users to compare out of band. SDKs could surface "a second holder of this role is active" when salts oscillate (see F-16). |
| F-07 | Medium | I | [C] | Example app: stores both roles' secrets (host bundle and invitation URL) in `localStorage`; no CSP; joins automatically on page load (unfurl bots consume invitations); accepts `?certHash=` in production; trusts the bundle's relay hints blindly (T-48, T-49, T-50, T-51). | Require a click to join; do not persist the invitation URL (or store secrets encrypted under a non-extractable WebCrypto key, or a passkey PRF); add a CSP (`default-src 'self'; script-src 'self'; connect-src` the configured relays; `object-src 'none'; base-uri 'none'`); drop `?certHash` from production builds; restrict or confirm relay hints that are not the app's configured relays. |
| F-08 | Medium | D | [C] | No forward secrecy for signaling: recorded ciphertext plus a later `signaling_secret` compromise reveals past SDP and ICE (T-38). | v2: ephemeral X25519 shares in `hello`, mixed into the direction keys (as Noise or SaltyRTC do). v1: state in §10 and §19 that there is no forward secrecy; add to §11.6 or §19 that relays MUST NOT store accepted ciphertext beyond delivery; recommend per-invitation secrets and generation rotation for passkey-derived rooms. |
| F-09 | Low | D | [C] | Receivers accept authentic envelopes under any non-retired salt; a relay can replay recorded sessions to freshly loaded peers and cycle more than 4 old salts (T-35). | v2: bind the greeting to freshness (the responder's `hello` echoes the initiator's salt, or `hello` carries the sender's time, rejected when older than `W`). v1: keep more retired salts (64 × 16 bytes is cheap). |
| F-10 | Medium | D | [C] | Spec conflict: §19 says message types are unobservable; sizes, order and timing reveal them. `webauthn` requests also reveal the app origin, RP and authenticator flags (T-39, T-45). | Fix §19 and room-webauthn.md §7. In both SDKs, pad by default to size buckets (for example 256 B, 1 KiB, 4 KiB, 16 KiB) and consider padding `hello` and `candidates` to a common size. |
| F-11 | Low | D, I | [C] | Requests stay valid for `2W` because future timestamps are accepted; exact replays (and PoW solutions) are accepted within it; the standalone host keeps no nonce cache although it keeps counters (T-15, T-32). | Accept at most a few seconds of future skew; on hosts with counters, keep `(credential_hash, request_nonce)` for `2W` and reject repeats (transient, like the counters, so compatible with §1). Spec: allow this in §9. |
| F-12 | Low | I | [C] | TS SDK accepts `http://` relay hints for any host and solves PoW up to 32 bits; the Rust SDK refuses plain URLs by default and caps at 24 bits (T-30, T-52). | Match the Rust SDK: `allowPlain` option, loopback exempt; `maxBits` default 24. |
| F-13 | Low | I, O | [C] | Limits count messages, not bytes; defaults diverge from plan.md §5.3 (8 connections per room instead of 4; 2 connects/s with burst 30 instead of 10 per minute; 16 connections per source instead of 20), enlarging fan-out (T-22). | Add byte-rate buckets per room and per source; align defaults with the plan or update the plan. |
| F-14 | Low | I, D | [C] | `webauthn`: UV cannot be required (the field exists, the CLI does not expose it); `crossOrigin` is ignored; any script under the RP ID mints capabilities with one touch (T-44). | Add `--webauthn-require-uv`; consider rejecting `crossOrigin: true`; state the RP-wide minting power in room-webauthn.md §7. |
| F-15 | Low | I | [C] | No fallback from a failed WebTransport hint to the WebSocket hint of the same deployment (T-54). | Spec §13: clients SHOULD try the next hint of the same deployment on connection failure (they share one channel namespace, host-standalone.md §4). Implement in both drivers. |
| F-16 | Low | D, I | [C] | A second holder of a role (forwarded or doubly opened invitation) causes restart livelock and can hold all 8 room slots (T-26, T-43). | Count room slots per role (for example 4 + 4); detect oscillating peer salts and report them; document in §13.2 and passkey-keys.md §4 (home rooms). |
| F-17 | Low | I, O | [C] | `--trust-proxy` with a private non-loopback listen address silently serves plain HTTP even with a certificate; `loopback` trust lets any local process choose its source (T-07, T-61). | Require an explicit `--ws-plain` flag; allow implicit plain only on loopback; document the local-user caveat. |
| F-18 | Info | I | [C] | No blocklist of prefixes or rooms (spec §17 allows one); operators have no run-time abuse response (T-65). | Optional blocklist file (prefixes, and SHA-256 of `RoomRef`s), reloaded on SIGHUP. |
| F-19 | Low | O | [C] | No CI, dependency auditing or license and source policy; the web example has no CSP or SRI (T-63). | CI with `cargo-deny` (advisories, sources, licenses), `cargo audit`, `pnpm audit`, pinned toolchains; track `wtransport` maturity (plan.md S6). |
| F-20 | Info | O | [C] | siggy's own logging is clean; dependency trace logs and proxy logs may capture `Siggy-Auth` or `Sec-WebSocket-Protocol` (T-60). | Default filter such as `info,hyper=warn,quinn=warn,wtransport=warn,rustls=warn`; document "never trace in production"; exclude headers from tunnel log exports. |
| F-21 | Info | I | [C] | `Sealer::new` (Rust) and `SealerOptions.salt` (TS) accept caller-chosen salts; misuse reuses AES-GCM nonces (T-36). | Make random salts the only public constructor; move salt and start-sequence injection behind a test-only feature or clearly named function. |
| F-22 | Info | D | [C] | The presence schedule enables long-term IP tracking of a waiting device via its stable room key (T-57). | Document in presence-schedule.md §6; recommend short capability lifetimes for invitations. |
| F-23 | Info | I | [C] | WebSocket ping frames are not rate-limited (T-12). | Ignore or close on pings faster than the binding allows. |

### 7.2 Details of the verified High and Medium findings

**F-01: WebTransport stream buffering.** `hosts/standalone/src/wt.rs` `bind` builds `wtransport::ServerConfig` with only keep-alive and idle timeout, so `quinn::TransportConfig::default()` applies: 100 concurrent bidirectional streams, a 1 250 000-byte per-stream receive window and an unlimited connection window (`quinn-proto` 0.11.18, `config/transport.rs`). `connect_session` reads only the first bidirectional stream. `wtransport`'s driver reserves one application slot per accepted stream, so the other streams stay inside quinn, which still grants their full initial credit and buffers their data. The experiment (Appendix B.1) wrote 114 MB per session without the relay reading any of it, and the relay's resident memory grew by 49 MB for a single session and by 266 MB for three concurrent sessions, until the 10 s auth deadline closed them. Nothing in binding-webtransport.md §2 ("unauthenticated sessions count against the host's per-source limits") bounds this, because the limit counts sessions, not bytes.

**F-02: Slow-body Send.** `ws.rs` `send` decodes `Siggy-Auth` (no signature check), checks `Content-Length`, then awaits `axum::body::to_bytes(body, limit)` with no timeout. `Relay::send`, which holds the first limiter gate (`SourcePublish`), runs only after the body is complete. `hyper`'s `header_read_timeout` covers headers, not bodies. The experiment (Appendix B.2) kept 400 such requests from one address open for 70 s while sending one byte per 8 s per connection; an idle keep-alive connection was, by contrast, closed after about 10 s. The file-descriptor limit on the test machine was 1 048 576, so the practical bound is memory (up to 49 KB of buffered body per connection) and the tunnel's concurrency cap.

**F-03: Quadratic `clientDataJSON`.** `crates/room-webauthn/src/json.rs` compares each new key against every earlier one. With the maximum credential size, about 8.7 KB of JSON fits. Benchmarks (Appendix B.3): 286 keys cost 355 µs per verification, 571 keys 633 µs, 1 143 keys 1 525 µs, against 269 µs for a normal credential and 93 µs for `pk`. The relay does not check the signature before parsing, and it accepts any P-256 key as a room authority, so the attacker needs no authenticator. At the default per-source rates (22 requests/s) one address costs about 35 ms of CPU per second.

**F-04: Unvalidated Initials.** `wt.rs` `serve` calls `app.limits.session(&src)` on the `IncomingSession`, before `incoming.await` completes the handshake and without checking `remote_address_validated()`. The permit lives until the 10 s `HANDSHAKE_TIMEOUT` fires. The same `Limits` table serves the WebSocket listener's Connect (`ws.rs` `connect`). The spoofing step was not exercised.

**F-05: Verification on demand.** `ServerConfig::policy` returns an empty policy unless `--pow-bits` is set, and never populates `send`. Per-source keys are IPv4 addresses or IPv6 /64 prefixes (`source.rs` `source_of`). Measured costs are in Appendix B.3.

**F-06, F-07: Invitations and the example app.** Verified in `ts/apps/example/src/main.ts` (`route` joins as soon as a fragment is present), `profiles/profile.ts` (`saveHost` writes `hostBundle` and `inviteUrl`), `index.html` (no CSP), and `relay.ts` (`certHash` from the query string).

**F-08: Forward secrecy.** `crates/e2e/src/keys.rs` derives `master` from `signaling_secret` and the room only; salts are public. Any later holder of the secret recomputes every direction key from the salts in recorded envelopes.

**F-10: Traffic analysis.** `hello` always seals to exactly 144 bytes of ciphertext; SDP-bearing messages are typically 400–6 000 bytes. The Rust and TS sessions construct their sealers with the 128-byte minimum (`session/mod.rs`, `session.ts` `#newSealer`).

### 7.3 Spec conflicts and gaps flagged

As `AGENTS.md` asks, conflicts are flagged here rather than resolved silently.

1. **§19 vs. observed behavior.** "Message types" are listed as not observable (F-10).
2. **binding-webtransport.md §2** bounds unauthenticated sessions by count only. It needs transport flow-control limits to meet §1's "bound resource consumption for anonymous clients" (F-01).
3. **plan.md §5.3 vs. implementation.** Limit defaults differ (F-13). The plan is not normative, but one of the two should change.
4. **§9 window semantics.** `|now − timestamp| ≤ W` admits future timestamps, doubling the replay life, up to 600 s at the permitted maximum `W` (F-11).
5. **§4.1 and §10.** No statement that there is no forward secrecy, and no rule against storing accepted ciphertext (F-08).
6. **room-webauthn.md §7** omits origin, RP and flag disclosure and RP-wide minting power (F-10, F-14).
7. **§13** gives no fallback rule when the first hint fails at run time (F-15).

---

## Appendix A. Mapping of §18 properties to threats and tests

Test names are Rust `#[test]` functions unless marked TS (Vitest `it(...)` descriptions) or e2e (the example app's browser test). Paths: relay-core tests under `crates/relay-core/src/tests/`, integration tests under `dev/integration/tests/suite/`, host wire tests under `hosts/standalone/tests/wire/`.

| §18 property | Goal | Threats | Existing negative tests | Gaps |
|---|---|---|---|---|
| No preregistration | G9 | – (enabler of AC6) | relay-core `pk_connect_happy_path`, `webauthn_connect_happy_path`; integration `rendezvous_ws_ws`, `rendezvous_wt_wt`, `rendezvous_ws_wt`, `rendezvous_wt_ws`, `webauthn_room_across_bindings` | – |
| Room isolation | G1 | T-13, T-14, T-44, T-66 | room-pk `forged_capability_is_rejected`, `wrong_request_signer_is_rejected`, `small_order_room_key_is_rejected`, `malformed_and_non_canonical_credentials_are_rejected`; room-webauthn `other_passkey_cannot_sign_for_room`, `capability_outside_batch_is_rejected`, `challenge_mismatch_is_rejected`, `missing_user_presence_is_rejected`, `wrong_session_key_is_rejected`, `invalid_room_key_is_rejected`, `labels_separate_rooms`; relay-core `forged_capability_is_unauthorized`, `escalated_capability_is_unauthorized`, `wrong_request_signer_is_unauthorized`, `credential_of_another_scheme_is_unauthorized`, `malformed_credential_is_unauthorized`; integration `forged_capability_is_unauthorized`, `another_rooms_capability_stays_in_its_room`, `wrong_signer_is_unauthorized`; TS "rejects forged capabilities, wrong signers, S + L and malformed credentials", "rejects missing UP, wrong type, wrong challenge, duplicate keys and bad signatures"; vectors `room-pk.json`, `room-webauthn.json` | No test that UV can be enforced by the deployed binary (F-14). |
| Unforgeable room mapping | G2 | T-18, T-19 | relay-core `channels_are_deterministic`, `channels_differ_per_room`, `channels_differ_per_role`, `channels_differ_per_scheme`, `channels_differ_per_key`, `channel_matches_spec_formula`, `static_channel_key_is_hmac_sha256`, `channel_and_key_debug_are_redacted`; integration `channel_names_never_appear_in_client_visible_bytes`; host `channel_names_never_appear` | – |
| Room identity out of URLs | G3, G13 | T-09, T-48, T-60 | proto `paths_name_the_scheme_only`; binding `paths_invalid`, `subprotocols_invalid`; integration `auth_in_the_url_is_never_read`, `auth_carried_exactly_once`; host `auth_in_query_string_rejected`, `subprotocol_answer_never_echoes_auth`, `unknown_path_and_query_string`; e2e "the invitation keeps its secret in the fragment only, and the guest clears it" and the console check | No test that dependency logs stay clean at the default filter (F-20). |
| Signaling confidentiality | G4 | T-33, T-38, T-41, T-52 | e2e `keys_separate_direction_salt_room_secret`, `matches_rfc5869_by_hand`, `nonce_and_aad_layout`; TS "separates directions, salts, rooms and secrets"; vectors `e2e.json`; integration `boundary_ciphertexts_are_forwarded_unchanged` | Forward secrecy is not provided (F-08). No TS test refusing plain relay URLs (F-12). |
| Signaling integrity | G5 | T-34, T-35, T-42 | e2e `rejects_tampering`, `rejects_wrong_role`, `rejects_malformed`, `replay_and_reordering`, `window_committed_only_after_decrypt`, `forged_new_salt_does_not_unpin`, `salt_restart_and_retirement`, `fragment_violations`; replay `matches_naive_model`, `too_old_after_jump`; integration `injected_envelopes_are_discarded_by_the_session`, `junk_from_a_credential_holder_does_not_break_the_rendezvous`; TS "rejects the wrong role, tampering and malformed envelopes", "rejects replays and stale sequence numbers but accepts reordering inside the window", "discards messages on the wrong path or from the wrong role" | No test of cross-session replay into a fresh `Opener`, or of cycling more than 4 retired salts (F-09). |
| Nonce uniqueness | G6 | T-36 | e2e `sequences_start_at_zero_and_increase`, `refuses_to_wrap`, `identical_messages_give_distinct_ciphertexts`, `fragmentation_needs_sequence_space`, secret `generate_is_random`; TS "refuses more than 16 fragments without consuming sequence numbers", "rendezvous timeout: abandons after 60 s under a new salt and retries", "a peer that sees the other restart keeps its own salt (§13.2)" | Public APIs still accept caller salts (F-21). |
| Encryption conformance | G7 | T-20, T-21 | guard `plaintext_is_rejected`, `base64_encoded_ciphertext_is_rejected`, `random_passes`, `model_probabilities_are_normalized`, `thresholds_match_appendix_b`; relay-core `enforce_rejects_plaintext`, `structural_checks_apply_in_every_mode`, `spoofed_sender_role_is_forbidden`, `extra_field_is_bad_request`, `trailing_bytes_are_bad_request`, `ciphertext_bounds`, `non_canonical_cbor_is_bad_request`, `publication_debug_hides_bytes`; e2e `guard_self_check_refuses_unencrypted_output`; integration `unencrypted_ciphertexts_are_plaintext_suspected`, `malformed_envelopes_are_bad_requests`, `oversize_is_too_large`, `sender_role_spoof_is_forbidden`; host `plaintext_rejected_and_not_delivered`; TS "rejects plaintext SDP, zero padding and base64", "rejects a plaintext envelope with plaintext_suspected (422)" | Deliberate evasion is out of scope by design. |
| Transport authorization | G1 | T-13, T-14, T-15, T-29 | relay-core `missing_connect_permission_is_forbidden`, `missing_send_permission_is_forbidden`, `expired_capability_is_unauthorized`, `clock_skew_window_edges`, `configured_window_is_honoured`, `skew_is_relative_to_the_relay_clock`, `proof_does_not_replay_across_operations_or_fields`, `operation_mismatch_is_bad_request`, `connect_with_body_is_bad_request`, `tampered_body_is_unauthorized`, `oversized_request_auth_is_too_large`; integration `expired_capability_is_unauthorized`, `missing_permissions_are_forbidden`, `tampered_body_is_unauthorized`, `proof_replayed_on_another_operation_is_unauthorized`, `clock_skew_both_ways`, `unknown_scheme_is_not_found`; order tests `size_before_scheme_lookup` … `verify_before_room_gate_and_envelope` | Identical replay within the window is accepted by design; no test documents the `2W` lifetime (F-11). |
| Admission independence | G8 | T-16, T-32 | relay-core `admission_does_not_replace_authentication`, `admission_runs_before_signature_verification`, `admission_before_verify`, `solution_is_bound_to_its_request`, `bad_solution_is_rejected`, `missing_credential_requires_admission`, `unlisted_scheme_requires_admission`, `empty_lists_ignore_credentials`; integration `connect_admission_is_enforced`, `empty_send_list_ignores_credentials`, `sdk_without_a_matching_strategy_fails_clearly`; host `websocket_connect_requires_pow`, `webtransport_connect_requires_pow`, `admission_challenge_is_cbor` | – |
| (Availability, §15–§17) | G10 | T-01 … T-06, T-16, T-17, T-22, T-25 | host `connections_per_source`, `connections_per_room`, `connect_rate_per_source`, `publish_rate_per_source`, `publish_rate_per_room`, `publish_rate_over_webtransport`, `slow_consumer_is_closed` (both bindings), `auth_timeout`, `untrusted_proxy_header_ignored`, `lifetime_expiry_closes_with_session_expired` (both bindings), `client_uni_stream_is_bad_request`; integration `webtransport_session_without_auth_times_out`, `webtransport_client_unidirectional_stream_is_a_bad_request`, `connections_per_source`; relay-core `source_gate_runs_before_any_scheme_work`, `room_gates_never_see_unauthenticated_requests`, `oversized_body_is_rejected_before_authentication` | No tests for F-01 (stream flood), F-02 (slow body), F-03 (JSON cost), F-04 (unvalidated Initials) or byte-rate fan-out (F-13). |

## Appendix B. Experiments

All experiments ran on 2026-09-24 against the `siggy-relay` debug binary built from commit `2396546`, on Linux (WSL2), from scratch directories outside the repository. Nothing in the repository was changed. The existing unit tests of `siggy-relay-core`, `siggy-room-webauthn`, `siggy-e2e`, `siggy-room-pk` and `siggy-admission-pow` pass.

### B.1 WebTransport stream flood (F-01)

- Relay: `siggy-relay --no-ws --wt-listen 127.0.0.1:14433 --dev-cert`.
- Client: a small `wtransport` 0.7 program. It opens a session to `/v1/r/pk/connect`, opens the auth stream and writes nothing, then opens 95 more bidirectional streams and writes 1 200 000 bytes to each without finishing them.
- Result: every write completed (114 MB accepted per session). Relay resident memory rose from 108.7 MB to 157.8 MB with one session, back to 111.4 MB after the 10 s auth deadline, and to 375.0 MB with three concurrent sessions from the same address.

### B.2 Slow-body Send (F-02)

- Relay: `siggy-relay --ws-listen 127.0.0.1:18080 --trust-proxy loopback --no-wt` (plain HTTP on loopback, the tunnel recipe).
- Client: a Python script opens 400 TCP connections from one address, sends `POST /v1/r/pk/send` headers with a canonical but unsigned `RequestAuth` in `Siggy-Auth` and `Content-Length: 49000`, then writes one body byte per connection every 8 s. A 401st connection completes `GET /v1/info` and then idles.
- Result: all 400 slow connections stayed open for the whole 70 s run (410 open descriptors in the relay). The idle keep-alive connection was closed by the relay between 8 and 16 s.

### B.3 Verification costs (F-03, F-05)

Release build, one core, calling the relay-side verifiers directly:

| Operation | Cost per call |
|---|---|
| `pk` claim | 10.3 µs |
| `pk` verify, valid (2 × Ed25519 `verify_strict`) | 93.2 µs |
| `pk` verify, bad capability signature | 45.0 µs |
| `webauthn` claim | 6.1 µs |
| `webauthn` verify, valid, normal `clientDataJSON` (440-byte credential) | 269.0 µs |
| `webauthn` verify, valid, 2 007-byte `clientDataJSON`, 286 keys | 354.6 µs |
| `webauthn` verify, valid, 4 002 bytes, 571 keys | 633.2 µs |
| `webauthn` verify, valid, 8 006 bytes, 1 143 keys | 1 525.1 µs |
| same 8 006-byte case, forged signature | 1 667.7 µs |

The attacker's credentials in the `webauthn` rows were signed with an arbitrary P-256 key, which the relay accepts as a passkey.

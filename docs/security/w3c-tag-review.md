# siggy security and privacy review: W3C TAG style

- **Extends:** siggy core protocol v1 ([spec.md](../../spec.md)), and the extensions listed under Scope
- **Kind:** security and privacy review (informative)
- **Since:** the doorbell and the Workers host came later and are not covered, and the `webauthn` scheme this report reads was removed on 2026-12-05; see [README.md §0](README.md#0-scope-and-what-changed-since-2026-12-05).
- **Scope:**
  - specs: core; [room-pk](../../specs/room-pk.md), room-webauthn (removed since), [passkey-keys](../../specs/passkey-keys.md), [presence-schedule](../../specs/presence-schedule.md), [admission-pow](../../specs/admission-pow.md), [binding-https-ws](../../specs/binding-https-ws.md), [binding-webtransport](../../specs/binding-webtransport.md), [host-standalone](../../specs/host-standalone.md);
  - browser code: `ts/packages/client` (the TypeScript SDK) and `ts/apps/example` (the Vite example app);
  - out of scope: the Admit, ticket and grant payment schemes, and the Fastly and Cloudflare hosts, except where the reviewed design depends on them.
- **Reviewed revision:** commit `2396546` on `main`.
- **Method:** the W3C *Self-Review Questionnaire: Security and Privacy* (all questions, §2 below), the TAG *Web Platform Design Principles*, the W3C *Privacy Principles*, and the TAG draft *Good Practices for Capability URLs*. The review is written the way a TAG design review would read the design, not as a code audit.

> **Status after the fixes** is tracked in [README §4](README.md#4-status-after-the-fixes). This report is historical and left as written.

Every finding says how it was established:

| Tag | Meaning |
|---|---|
| **[code]** | Checked in the repository's code at the file and line cited. |
| **[spec]** | Checked in the spec text cited. |
| **[inferred]** | Follows from platform specifications or documented browser behavior. Not tested against this code in a browser. |

Paths are relative to the repository root. `core §n` is a section of `spec.md`, and `pk §n`, `webauthn §n`, `ws §n`, `wt §n`, `standalone §n`, `pow §n`, `presence §n` and `passkey §n` are sections of the corresponding extension documents.

---

# 1. Summary

## 1.1 What siggy does, from the web platform's point of view

siggy is a rendezvous service for two browsers that want an `RTCPeerConnection`. It adds no browser API. It is a protocol and a JavaScript library built from existing platform features.

1. A **room** is created outside the relay. With `pk` it is created offline, in the page: an Ed25519 key signs one capability per role (pk §4). With `webauthn` a passkey signs the capabilities through an ordinary `navigator.credentials.get()` assertion (webauthn §2).
2. Each peer holds a **credential bundle**: a peer signing key, a capability and a 32-byte `signaling_secret` (core §4.1). The example app gives the guest its bundle as an **invitation URL whose fragment carries the bundle**.
3. Each peer opens a short-lived authenticated subscription to the relay: a **WebSocket** whose credential rides in `Sec-WebSocket-Protocol`, or a **WebTransport** session that authenticates in-band (ws §2, wt §5). It then sends **AES-256-GCM** envelopes with `fetch` POSTs or WebTransport streams. The relay sees ciphertext only (core §10, §11).
4. SDP and ICE travel through the relay encrypted. Once an `RTCDataChannel` opens, signaling hands over to it and the relay connections close (core §14).
5. Peers that are online at different times follow a **presence schedule**: timer-driven 30-second connection windows derived from the room secret (presence §2, §3).
6. Relays may ask for **admission**, for example proof of work solved in the page (pow §3).

The relay is stateless. It keeps no database and cannot read signaling. It still sees metadata: IP addresses, the `Origin` header, room and peer public keys, timing and sizes (core §19).

## 1.2 Platform features used

| Feature | Used for | Where | Notes |
|---|---|---|---|
| WebSocket, subprotocol-carried auth | Connect (binding 0) | ws §2, §5; `transport/websocket.ts` | Browsers cannot set WebSocket headers, so `RequestAuth` rides in `Sec-WebSocket-Protocol: siggy.v1, siggy.auth.<b64>`. §3.3 evaluates this. |
| `fetch` + CORS | Info, Admit, Send | ws §3, §4, §6, §8 | `Siggy-Auth` request header, so every call is preflighted. `credentials: "omit"` [code: `transport/websocket.ts` `info()`, `send()`]. `Access-Control-Allow-Origin: *`. |
| WebTransport (+ `serverCertificateHashes`) | binding 1 | wt §1–§6; standalone §2; `transport/webtransport.ts` | Auth arrives on the first stream. Certificate hashes are meant for development certificates only. |
| `RTCPeerConnection`, `RTCDataChannel` | the goal, and post-handover signaling | core §13, §14; `session/driver.ts`, `session/peer.ts` | A negotiated channel `siggy-signaling`, id 0. siggy provides no STUN or TURN. |
| WebAuthn assertions (ES256 / P-256) as capability signatures | the `webauthn` room scheme | webauthn §2, §5; `room/webauthn.ts` | The challenge is `SHA-256(canonical(CapabilityBatch))`: a deterministic, data-derived challenge, not a server nonce. |
| WebAuthn PRF (`prf` / CTAP `hmac-secret`) | passkey-derived `pk` keys | passkey §1, §2 | Spec only. The TS SDK does not implement it [code: no `prf` in `ts/packages/client/src`]. |
| Web Crypto `getRandomValues` | all key and nonce generation | `util/random.ts` | Signing and AEAD use `@noble/*` in JavaScript, not `crypto.subtle`, so keys are ordinary byte arrays. |
| `localStorage` | the example: host bundle, guest invite URL, passkey id and `room_key`, binding choice | `apps/example/src/profiles/profile.ts:143`, `eth-passkey.ts`, `relay.ts` | The SDK itself stores nothing [code: no storage APIs in `ts/packages/client/src`]. |
| URL fragment | carries the invitation secret | core §4.1; `apps/example/src/main.ts:116-122` | Read once, then removed with `history.replaceState`. The page sets `<meta name="referrer" content="no-referrer">` (`index.html`). |
| Web Workers | recommended for PoW and the schedule | pow §5, presence §6 | Not used. The SDK solves on the main thread and schedules with main-thread timers [code: `admission/pow.ts:152,210`; `session/driver.ts:389-404`]. |
| Timers, background throttling | rollover, retransmission, presence windows | core §13, §15; presence §6 | Background throttling interacts badly with PoW and with the schedule (§3.9, §3.10). |
| Clipboard API (`writeText`) | "Copy link" in the example | `apps/example/src/ui.ts:197` | The secret invitation goes to the system clipboard. |

## 1.3 Parties

| Party | Trusted for | Not trusted for |
|---|---|---|
| The app origin, which serves the page | everything: it holds every key | n/a |
| The relay operator, and any TLS terminator in front of it (for example Cloudflare in the tunnel recipe, standalone §6) | liveness, and honest `Subscribed` timing | signaling content (E2E), room membership (capabilities) |
| The other peer | what the user chose to share | nothing else |
| Anyone who holds an invitation URL | the guest's full role (by design) | n/a |
| Other origins | nothing | they can still call the relay (CORS `*`) |
| The authenticator and its sync provider | the `webauthn` authority key, and the PRF root | n/a |

---

# 2. Self-Review Questionnaire: Security and Privacy

Numbering follows the W3C Group Note's question list. Question text is abbreviated.

### 2.1 What information does this feature expose, and for what purposes?

- **To the relay:** the source IP address, standard request headers (`Origin`, `User-Agent`, `Accept-Language`, and cookies on WebSocket, see 2.14), `room_id` and `peer_id`, role, capability expiry and permissions, the request timestamp, envelope sizes and timing, session salts and sequence numbers, and admission credentials (core §19). Purpose: authorization, routing and abuse control.
  - Under `webauthn` the relay also sees the passkey's P-256 public key `room_key` and the room **label**, in cleartext (webauthn §1, §2). Pair labels contain device names (passkey §4).
- **To the other peer:** ICE candidates, so IP addresses (host candidates are usually mDNS-obfuscated by browsers; server-reflexive candidates carry the public IP whenever the app configures STUN), SDP (codecs, fingerprints), and under `webauthn` the host's `room_key` and label, which are inside the guest's capability.
- **To whoever holds an invitation URL:** everything the guest gets. Holding the URL *is* being the guest.
- **To other origins:** nothing new. They can call the relay, but they cannot use a room without its credentials.

### 2.2 Do features expose the minimum amount of information necessary?

Mostly, for `pk`:

- `room_pk` and `peer_pk` are fresh random keys per room. They are the minimum a stateless verifier needs to check a self-certifying capability (pk §1, §7).
- URLs carry no room identity (core §3.2).
- Plaintext is padded to at least 128 bytes (core §11.4).

Not for `webauthn`:

- The **label is sent in cleartext**, but the relay only needs a unique room identifier. `room_id = canonical([room_key, SHA-256(label)])`, with the capability carrying the label hash, would authorize exactly as well and keep labels such as `…/pair/alices-iphone/work-laptop` from the operator (finding F4).
- `room_key` cannot be hidden without zero-knowledge proofs, which the core rules out (core §1). webauthn §7 already says this.

The inline `pow` credential and the timestamp are necessary. The timestamp does disclose clock offset (2.7).

### 2.3 Do the features expose personal information or PII, or information derived from it?

- **IP addresses** are personal data in many jurisdictions. The relay sees them. It also sees *pairs* of IPs sharing one room: a communication graph at IP granularity. The other peer sees them through ICE.
- **`webauthn` `room_key`** is a stable pseudonymous identifier. Where the same passkey signs an Ethereum smart account (webauthn §6, "Ethereum identity"), it links siggy activity to a public on-chain account and its financial history.
- **Labels** may contain user-chosen device or person names.
- **Admission** may carry payer identities (core §19; out of scope).

### 2.4 How do the features deal with sensitive information?

- **Sensitive:** `signaling_secret`, `peer_sk`, `room_sk`, the PRF root, bundles, and admission credentials.
- **Sound:**
  - None of these reach the relay (core §3.3, §10).
  - Bundles MUST NOT be logged or placed in URL paths or queries (core §4.1).
  - `SessionKey` redacts itself in `toString`, `toJSON` and the Node inspector [code: `room/ed25519.ts`].
  - The example never logs bundles, and its e2e test asserts this (`apps/example/README.md`, Security notes).
- **Weak:**
  - The example writes the **guest's invitation URL** (the guest's secret) and the host bundle to `localStorage` for the whole capability lifetime, up to 7 days [code: `profiles/profile.ts:143-147`; `keypair-schedule.ts:39`] (F5).
  - Keys live in JavaScript memory as extractable bytes. "Zeroize afterwards" (passkey §1) is best effort in JavaScript: the garbage collector may have copied them.

### 2.5 Does exposed data carry related but distinct information that may not be obvious to users?

Yes:

- **ICE candidates → location.** Anyone holding the invitation can join and receive the host's offer and candidates, without the host confirming who joined (F9).
- **`room_key` → identity.** Every guest a `webauthn` host invites learns the same `room_key`. Guests of different invitations can therefore recognize the same host, and so can anyone who can see the key on chain (F4).
- **Timestamps → clock offset**, a weak fingerprinting signal (2.7).
- **Connection times → routine.** The presence schedule's window times follow from secret material, but the relay can simply watch when a `room_pk` connects and learn when a peer started waiting and how long it waited.
- **The `Origin` header → which app.** It tells a third-party relay which application the user runs. `no-referrer` does not suppress `Origin` on CORS or WebSocket requests [inferred].

### 2.6 Do features introduce state that persists across browsing sessions?

- **The SDK:** none [code].
- **The example:** `localStorage` keys `siggy.example.host.<profile>` (the host bundle and the guest invitation URL), `siggy.example.passkey` (credential id, `room_key`, creation time) and `siggy.example.binding`. "Clear site data" removes them.
- **The passkey itself** is persistent state *outside* site storage. Clearing site data does not delete it, so `room_key` survives as a stable identifier for that RP. Using it needs a user ceremony, which limits its value as a tracking vector.
- **Passkey-derived keys** (passkey §2) are persistent by design: the same rooms on every device, indefinitely.

### 2.7 Do features expose information about the underlying platform to origins?

The SDK exposes no new platform information to the embedding origin. It detects WebTransport by feature detection [code: `transport/select.ts`], which any page can do. The relay, which is a third party, learns:

- **Clock offset**, at one-second resolution, from `RequestAuth.timestamp` on every request (core §6.1). It is stable per device, so it is a low-entropy fingerprinting signal.
- **Device speed**, from the time between an `Info` fetch and the PoW-solved Connect.
- **Network stack signals:** TLS and QUIC fingerprints and `User-Agent`, as with any server.

### 2.8 Does this specification allow an origin to send data to the underlying platform?

No new mechanism. WebRTC, WebSocket and WebTransport are used as specified. One side effect: a **relay hint's `base_url` is attacker-controlled input** when it comes from an invitation. The SDK accepts `http:` URLs and any host, including RFC 1918 and loopback addresses, and turns them into `ws:` and `fetch` targets [code: `binding/wspost.ts:128-133`; `e2e/bundle.ts:58`]. A crafted invitation can therefore make a guest's browser send preflights and WebSocket handshakes to hosts on its local network. There is no ambient credential, and Local Network Access prompts or blocks apply in current Chromium [inferred], so the impact is limited to probing (F11).

### 2.9 Do features enable access to device sensors?

No.

### 2.10 Do features enable new script execution or loading mechanisms?

No. Bundles and envelopes are strictly decoded canonical CBOR (core §5). Nothing is evaluated.

### 2.11 Do features allow an origin to access other devices?

- **Roaming authenticators** (USB, NFC, hybrid) are reached through the browser's WebAuthn mediation only.
- **Passkey sync** is the explicit cross-device mechanism of passkey-keys: one passkey yields the same rooms on every device (passkey §1). This is a feature, but it widens the blast radius of one compromised device.
- **LAN hosts** can be reached through relay hints (2.8).

### 2.12 Do features allow an origin some control over the user agent's native UI?

Only the standard WebAuthn prompt. The prompt shows the RP name and account, never *what is being authorized*. siggy uses that prompt to sign capability batches, and the user sees the same UI as for signing in (§3.5).

### 2.13 What temporary identifiers do the features create or expose?

| Identifier | Lifetime | Visible to |
|---|---|---|
| `request_nonce` | one request | relay |
| `session_salt` | one signaling session or page load (core §10.1) | relay, peer |
| `peer_pk` (`pk`, and `webauthn` session keys) | capability lifetime | relay, peer |
| `room_pk` (`pk`) | the room; stable for passkey-derived rooms (passkey §7) | relay, peer |
| `room_key` (`webauthn`) | the passkey's life, across all rooms | relay, every guest, possibly a blockchain |
| `message_id` | dedup window | relay |
| channel id | never exposed (core §8) | relay only |

### 2.14 How does this distinguish first-party and third-party contexts?

The SDK makes no distinction. Relevant platform behavior:

- **Embedded use.** In a cross-origin iframe, `localStorage` is partitioned, so the example's "resume" does not survive a change of top-level site [inferred]. WebAuthn `get()` works only if the embedder delegates `publickey-credentials-get`. The resulting `clientDataJSON` then has `crossOrigin: true` and a `topOrigin`, which the relay ignores [spec: webauthn §5; code: `crates/room-webauthn/src/lib.rs` `check_assertion`] (F1).
- **The relay is a third party** for every app that uses it. WebSocket handshakes use credentials mode `include`, so cookies scoped to the relay's host are sent, subject to SameSite and third-party-cookie policy [inferred]. The `fetch` calls use `credentials: "omit"` [code]. The binding says "Credentials (cookies) are never used" only in its CORS section (ws §8) (F13).

### 2.15 How do the features work in Private Browsing?

- The SDK works unchanged.
- The example's `localStorage` is discarded at the end of the private session, so a host cannot come back to wait again. The code handles storage failure gracefully [code: `relay.ts`, `profile.ts` try/catch].
- A passkey registered from a private window is stored by the authenticator or provider and **outlives the private session**. Browsers differ in whether they warn about this [inferred]. The example registers a new passkey whenever none is stored [code: `eth-passkey.ts` `createInvite`], so every private-window session creates another persistent passkey.
- The invitation URL is not kept in history in private windows.

### 2.16 Does the specification have both Security Considerations and Privacy Considerations sections?

Partly:

- The core has "Security properties" (§18), "Information visible to the relay operator" (§19) and "Non-goals" (§20).
- Scheme documents have Security considerations sections.
- **No document has a Privacy Considerations section.** Retention of relay logs, the `Origin` header, IP pairs, clock-offset fingerprinting, invitation-URL hygiene and peer IP exposure through ICE are all unaddressed (F17).

### 2.17 Do features enable origins to downgrade default security protections?

- **`serverCertificateHashes`** bypasses Web PKI for WebTransport. It is limited to development in the spec (standalone §2), and `RelayHint` cannot carry hashes, so an invitation cannot pin a certificate (sound). The example still honors a `?certHash=` **query parameter in every build**, so a crafted link can pin an arbitrary 14-day certificate for the WebTransport hint [code: `apps/example/src/relay.ts:64`] (F11).
- **Plain `http:` and `ws:` relays** are accepted by the SDK from any page [code: `binding/wspost.ts:128`]. The standalone relay itself refuses plain HTTP except on loopback or private addresses [code: `hosts/standalone/src/config.rs:127-133`] (sound).
- **Non-secure contexts:** the SDK does not check `isSecureContext`, and its `pk` flow runs over `http:`. The E2E guarantee is then void, because the page that holds the keys can be rewritten on the wire. WebAuthn and WebTransport are `[SecureContext]` and refuse by themselves; WebSocket and `fetch` do not [inferred] (F11).

### 2.18 What happens when a document using the feature enters the BFCache?

The example stops the driver on `pagehide` [code: `main.ts:129`] and has no `pageshow` handler, so a page restored from the BFCache shows a dead session. An open WebSocket already makes pages ineligible for the BFCache in several engines [inferred]. No security problem: salts and sequence state stay in memory and are never reused across sessions (core §10.1). A restored page should start a fresh session (F21).

### 2.19 What happens when a document using the feature gets disconnected?

Timers and sockets die with the document. The relay closes each connection at `expires_at` whatever the client does (core §15), so a vanished client costs at most one connection age.

### 2.20 Does the spec define when and how new kinds of errors are raised?

Yes: core §12.2 maps error codes to HTTP statuses and close codes, and the SDK surfaces them as `SiggyError`. Two gaps:

- **Browsers hide WebSocket handshake statuses** (ws §5). A browser client therefore cannot tell `clock_skew` apart from anything else, yet core §9 says it SHOULD tell the user the clock is wrong. The `Date` response header is not CORS-exposed (ws §8 does not list it), and `Info` carries no server time, so there is no browser-visible way to detect skew (F14).
- **An expired capability** makes the driver retry forever with backoff rather than raising a terminal error [code: `session/driver.ts:243-251,325-333`; no expiry check in `session/`] (F8).

### 2.21 Does the feature allow sites to learn about the user's use of assistive technology?

No. The accessibility concerns are elsewhere:

- **PoW** puts the cost on slow devices (§3.10).
- **Time pressure:** a PoW solution must be found within the timestamp window.
- **The presence schedule** needs the tab to stay open, which assistive setups and mobile browsers may not allow.

### 2.22 What should this questionnaire have asked?

For protocols built on platform primitives, it could ask:

- "Does your design use a platform feature for a purpose other than the one it was designed for, and what does the user see?" (WebAuthn as a signing oracle, §3.5)
- "Does your design create capability URLs, and how are they revoked?" (§3.4)

### 2.23 Threat models

| Attacker | Can | Cannot |
|---|---|---|
| **Passive network** | see TLS metadata: relay hostname through SNI, timing, sizes | read `RequestAuth`, envelopes or plaintext (TLS, then E2E) |
| **Active network** | block the relay; against an `http:` relay or page, rewrite everything (F11) | break E2E if the page itself is served over HTTPS |
| **Malicious relay operator** | log metadata (§4); drop or delay messages; replay envelopes, which receivers reject (core §9); link `webauthn` rooms; set an absurd PoW difficulty (F6); keep connections from ending before `expires_at` | read or forge signaling; join rooms; learn `signaling_secret` |
| **Malicious inviter** (crafts the link) | send the guest to any relay or LAN address (F11); pin a certificate through `?certHash` in the example (F11); learn the guest's IP | nothing beyond what an inviter legitimately has |
| **Anyone holding a leaked invitation** | become the guest: decrypt the host's offer, learn the host's IPs, disrupt the real guest's rendezvous by restarting salts (core §10.1) | anything after the host stops waiting; there is no revocation before expiry (§3.4) |
| **Script on the app origin** (XSS, compromised dependency, extension) | read `localStorage` bundles (F5); run a passkey ceremony that signs up to 64 capabilities with any label and any expiry (F2); capture the PRF root (passkey §7) | use a passkey of a different RP ID |
| **Other origins in the same RP ID scope** (subdomains under a parent RP ID, related origins, associated native apps) | obtain assertions the relay accepts, because the relay checks no origin (F1) | nothing further |
| **Unrelated malicious website** | use the relay through CORS `*` for its own rooms; use visitors' browsers to generate relay load (§3.7) | touch another site's rooms or passkeys: capabilities are needed, and WebAuthn is scoped to its RP ID |
| **Same-origin policy** | not weakened. siggy relies on it: all secrets live in one origin's memory and storage. No cross-origin channel is added: no `postMessage` API, no shared storage | n/a |

---

# 3. Design-principle review

## 3.1 Priority of constituencies

The design favors users on the points that matter most:

- E2E encryption the relay cannot bypass;
- no accounts;
- no persistent relay state;
- identifiers kept out of URLs;
- the relay leaves the path at handover.

Some costs are pushed onto users for the benefit of operators or developers:

- **PoW** makes the user's CPU and battery pay the operator's anti-abuse cost. Attackers with GPUs pay proportionally far less (pow §6).
- **Presence schedule and continuous presence** keep tabs awake and connections cycling. The SDK default is *continuous* [code: `session/driver.ts:200`], the most expensive mode for users.
- **WebAuthn as a signing oracle** is convenient for developers ("one passkey, many rooms"), but the user consents to something the prompt never describes (§3.5).
- **`webauthn` linkability** trades user privacy for a public identity model that suits Ethereum-style apps (webauthn §7).

None of these is wrong in itself. Each needs a user-protective default in the SDK, and disclosure.

## 3.2 Secure by default

| Default | Status |
|---|---|
| Room identity and credentials out of URLs (core §3.2) | Good. |
| Strict canonical CBOR; no JSON signed by siggy (core §5) | Good. It removes signature-malleability and parser-differential classes. |
| UV `"required"` requested by `signCapabilityBatch` and `registerPasskey` [code] | Good, but the returned UV flag is not checked [code: `room/webauthn.ts:361` calls `checkAssertion` without `requireUserVerification`], and the standalone relay never requires UV [code: `hosts/standalone/src/server.rs:107`] (F15). |
| `fetch` with `credentials: "omit"`, `cache: "no-store"` for Info [code] | Good. |
| Relay URL scheme | `http:` accepted (F11). |
| Secure context | not checked (F11). |
| PoW solver | main thread, no difficulty cap (F6). |
| Presence | continuous; never stops at capability expiry (F7, F8). |
| Capability lifetime | chosen freely by the signer, no ceiling anywhere (F2). |
| Example CSP | none [code: `apps/example/index.html`], although passkey §7 recommends a strict CSP (F20). |

## 3.3 Credentials outside URLs, and auth in `Sec-WebSocket-Protocol`

**Principle.** Keeping bearer material out of URLs is correct. URLs are logged, cached, synced, shown in UI and sent as `Referer`. core §3.2 and ws §2 apply this strictly: nothing is ever read from the query, and `/v1/r/pk/connect` names only the scheme. This is better than most real-time APIs, which put tokens in query strings.

**The subprotocol trick.** Browsers cannot set headers on `new WebSocket()`. The long-standing WHATWG request for that has not been met, and `WebSocketStream` does not add headers either. siggy therefore offers `siggy.v1, siggy.auth.<base64url(RequestAuth)>`. The Kubernetes API server is established precedent: it accepts `base64url.bearer.authorization.k8s.io.<token>` for browser clients.

**Assessment: acceptable for siggy, better than the usual case, and still with residual risk.**

- **Not a bearer token in the usual sense.** `RequestAuth` is a signed, single-operation proof, bound to method, path, timestamp (±30 s), nonce and credential hash (core §6.2). The long-lived part, the capability, is useless without `peer_sk`. A logged value lets the reader **replay one Connect within the timestamp window**. That subscribes the reader to the room's channel, where it receives ciphertext it cannot read, and reveals `room_pk` and `peer_pk`. This is a far smaller exposure than a leaked session token.
- **No echo.** The relay answers only `siggy.v1` and MUST NOT echo the auth token (ws §2). So the token never appears in response-header logs, nor in `WebSocket.protocol`.
- **Residual risk 1: header logging.** CDNs, WAFs, reverse proxies and TLS terminators often log request headers selectively. "Operators MUST NOT log" (ws §2) binds the operator but not intermediaries. In the Cloudflare tunnel recipe, Cloudflare terminates TLS (standalone §6).
- **Residual risk 2: inline admission.** `RequestAuth.admission` is **not covered by the proof** (core §7.3). A static `bearer` API key sent inline from a browser Connect is a true long-lived bearer secret inside the subprotocol. core §7.5 recommends tickets instead, and admission-bearer is out of scope here, but the binding should forbid this combination outright (F12).
- **Residual risk 3: header size.** The token limit is 12 KiB (ws §9). Common intermediaries cap a single header line at 8 KiB; nginx's default is one example. Large `webauthn` credentials plus inline admission can therefore fail at proxies with an opaque browser error [inferred].
- **Alternatives considered:**
  1. **First-message authentication**, as graphql-ws does and as siggy's own WebTransport binding does (wt §5). It keeps credentials out of every header. The cost is that the relay must accept an upgrade before authenticating, and on Fanout/GRIP hosts the handoff happens at upgrade (core §17.1 cost of rejection). This is a sound optional alternative for hosts that can hold unauthenticated sockets for about 10 seconds.
  2. **Cookies.** Rejected rightly: ambient authority, CSRF exposure, third-party cookie blocking.
  3. **A short-lived, relay-issued connect ticket** obtained by `fetch`. It is still bearer-like and adds a round trip.

  The current choice is defensible. Keep it, and add the recommendations of F12.

## 3.4 Invitation secrets in URL fragments: capability URLs

The invitation `https://app.example/#<bundle>` is a capability URL in the sense of the TAG draft *Good Practices for Capability URLs*. Against that draft:

| Practice | siggy | Status |
|---|---|---|
| Keep the secret out of the server request | Fragment: never sent to the app server or the relay (core §4.1) | Good |
| Avoid `Referer` leaks | Fragments are never part of `Referer` [inferred: Fetch strips fragments]. The example also sets `no-referrer` [code: `index.html`], which protects path and query (`?certHash`, `?binding`) and suppresses the page URL toward the relay. Defense in depth, fine. | Good |
| Remove from the address bar | `history.replaceState` before any other work [code: `main.ts:121`] | Good for session history and screenshots taken after load |
| Remove from **global browser history and sync** | `replaceState` rewrites the current session-history entry. It does not erase the visit the browser already recorded, which history sync may carry to other devices and the sync provider [inferred]. The README's "removes it from the address bar and history" overstates this. | Gap (F10) |
| Browser extensions | Any extension with tab or URL access sees the fragment at navigation time [inferred] | Inherent. Document it. |
| Carrier channel | The link lives on in the messenger or email used to send it, and in clipboard history and cloud-clipboard sync, because the example copies it [code: `ui.ts:197`] | Inherent. The UI copy understates it. |
| Displayed in plain text | Host UI shows the full link in a text field [code: `ui.ts:193`], so screen sharing leaks it | Gap (F10) |
| Short-lived | 7 days (`pk`) and 24 hours (`webauthn`) [code: `keypair-schedule.ts:39`, `eth-passkey.ts:58`] | 7 days is long for a one-shot invitation |
| Revocable | No. The relay is stateless and capabilities are self-contained. The host's only lever is to stop waiting. A leaked link lets its holder impersonate the guest to a host that is still waiting, and learn the host's IPs. | Gap (F10) |
| Tell users what the link grants | UI: "Send this link privately to your guest. Their credentials are in the part after #, which browsers never send to a server." [code: `ui.ts:213`] It never says that **anyone with the link can join as the guest until the expiry date**. | Gap (F10) |
| No third-party script on the landing page | The example loads none. The spec does not say so. | Add to the spec |

**Practical single use without relay state.** After the first handover the host can send the guest a *fresh* bundle over the data channel: a new room, capability and secret. Both then discard the invitation's room, which turns a replayable link into an effectively single-use one. Optionally, an out-of-band PIN can be mixed into `signaling_secret` (for example `HKDF(secret, PIN)`), so that the link alone is not enough. This is a split capability, as in Magic Wormhole-style codes.

## 3.5 WebAuthn assertions as capability signatures

**What happens.** `signCapabilityBatch` calls `navigator.credentials.get()` with `challenge = SHA-256(canonical(CapabilityBatch))`. The assertion becomes a long-lived capability for up to 64 session keys (webauthn §2). The relay verifies:

- the UP flag;
- `type == "webauthn.get"`;
- the challenge;
- the P-256 signature.

It deliberately ignores `origin`, `rpIdHash` and `signCount` (webauthn §5).

**Why this is sound in parts:**

- The authority key never leaves the authenticator.
- RP ID scoping, which the browser enforces, keeps sites with other RP IDs from producing assertions for the passkey at all. **A malicious site on a different registrable domain cannot get the user to sign a capability for the user's rooms.**
- The relay hashes `client_data_json` exactly as received, and its JSON parser rejects duplicate keys [spec: webauthn §5; code: `ts/packages/client/src/util/json.ts`, `crates/room-webauthn/src/json.rs`]. That avoids the classic re-serialization bugs.
- Accepting high-S signatures is harmless, because signatures are never used as identifiers.
- Not checking `signCount` is right for synced passkeys and a stateless verifier.

**Where WebAuthn is used outside its intended purpose.** WebAuthn assertions are designed as *authentication* proofs over a fresh, server-chosen challenge. A data-derived challenge turns the authenticator into a signing oracle, with three consequences.

1. **Nothing to see before signing.** The prompt says roughly "Use your passkey for *example.com*" and shows the account name. In the example that is "siggy example room authority" [code: `eth-passkey.ts` `registerRoomPasskey`]. The user cannot see the label, role, expiry or number of capabilities. WebAuthn Level 1 had `txAuthSimple` for this; it was removed in Level 2. The only standardized "confirm what you sign" UI is Secure Payment Confirmation, and it is payment-specific. Consent is therefore consent to "this site may use my passkey", not to "grant this session key access to my room until *date*".
2. **Blast radius of one ceremony.** Script running on an eligible origin at a moment when the user expects a ceremony can substitute its own batch: up to 64 capabilities, any labels, any expiry, for example year 2100. Labels are predictable (`app/pair/a/b`, passkey §4). The spec defines no ceiling on capability lifetime and no revocation, so the only recovery is to abandon the passkey. The impact is bounded by core §2.2: capabilities give **access** (connecting, sending, jamming rendezvous, relay resources), not **confidentiality**, which needs `signaling_secret`. When `signaling_secret` comes from the same passkey's PRF (webauthn §6), the same attacker would also capture it (passkey §7), and the compromise is total (F2).
3. **Origin not bound.** Because the relay checks no `origin`, any context the platform lets use the RP ID yields acceptable capabilities (F1):
   - subdomains, when the RP ID is a parent domain (for example `rpId: "example.com"` used by `user-content.example.com`);
   - origins listed under WebAuthn Level 3 Related Origin Requests (`/.well-known/webauthn`);
   - native apps with associated domains;
   - cross-origin iframes that the RP's page lets sign, with `crossOrigin: true`;
   - native CTAP clients, which can set any `clientDataJSON`. Only UP or UV limits them.

   The PRF has the same scope: RP ID, not origin (passkey §1 "Scope").

**`clientDataJSON` parsing.** A full strict JSON parse with duplicate-key rejection is safe. The optional prefix fast path (webauthn §5) matches WebAuthn Level 3's serialization order; the limited verification algorithm in Level 3 describes the same approach. The TS and Rust parsers should share vectors for duplicate keys, extra fields, `crossOrigin` and `topOrigin`. webauthn §8 lists some of these.

**Ethereum passkey sharing.** webauthn §6 invites using the passkey that signs a smart account (EIP-7951, ERC-7913) as a room authority. Then:

- every siggy ceremony is indistinguishable, to the user, from a transaction signature, and the reverse;
- the signaling feature enlarges the wallet's attack surface;
- users get trained to approve routine passkey prompts;
- smart-account verifiers commonly do not check `origin` either [inferred], so the related-origin concerns above apply to money.

The linkage to the on-chain identity is a privacy issue too (§4). Recommend a dedicated passkey, ideally under its own RP ID, unless the app and the wallet are one trust domain (F3).

**User verification.** The spec RECOMMENDS `userVerification: "required"`, and a relay MAY require the UV flag (webauthn §2, §5). The SDK requests it but does not check the flag it gets back, and the standalone relay has no option to require it (F15). Browsers fail a `"required"` ceremony when UV is impossible [inferred], so in practice the flag is set when the SDK is used unmodified.

## 3.6 WebAuthn PRF (passkey-derived keys)

**Sound:**

- UV MUST be required. This is correct, because `hmac-secret` keeps separate UV and non-UV secrets (passkey §1).
- Fixed per-purpose PRF inputs isolate other uses of the same passkey.
- HKDF with canonical CBOR `info` gives clean domain separation.
- Clients MUST NOT assume cross-device portability, and SHOULD display a fingerprint (passkey §6). That is appropriately cautious given known inconsistencies in cross-device (hybrid) flows.
- Generations rotate a room.

**Concerns:**

- **Scope is the RP ID, not the origin.** Every origin that can use the RP ID derives every key. A dedicated RP ID equal to the app's exact host should be RECOMMENDED (F1).
- **One ceremony exposes everything, forever.** The root derives every room of every label, for both roles, including `signaling_secret`. The spec says so (passkey §7). With no per-room secret beyond the passkey, a single XSS during a ceremony is a permanent compromise until the user sets up a new passkey.
- **Key custody in JavaScript.** Derived seeds are byte arrays. "Zeroize" is best effort. Where possible, import derived keys as non-extractable Web Crypto keys (§3.8).
- **Not implemented in the TS SDK** [code]. No code-level review was possible.

## 3.7 CORS `Access-Control-Allow-Origin: *`

**Is `*` right? Yes, for a permissionless relay** (ws §8):

- Authorization is by signed header, never by ambient credential, and `fetch` omits credentials. A malicious origin gains nothing it could not do from `curl`.
- There is no CSRF surface: every write needs `peer_sk`.
- An origin allowlist would not be a security boundary, because non-browser clients bypass it.

**What a malicious origin can do:**

1. Use the relay for its own rooms. That is the intended permissionless use.
2. **Use its visitors' browsers as a distributed load source**: preflights, `Info` and PoW-admitted connects on rooms it created. That costs operators on per-request-billed, counterless hosts money (core §17.1), and makes source-IP limits count the visitors, not the attacker.
3. Reach a relay on a private network or loopback from any public page. The example's dev relay is at `http://127.0.0.1:4443`. The relay sends no Private Network Access or Local Network Access opt-in, so current Chromium prompts or blocks [inferred]. That is the desirable outcome for a public page, but it is undocumented.

**Precision gaps in the spec:**

- **CORS governs only `fetch`.** WebSocket and WebTransport handshakes are not subject to CORS. They carry an `Origin` header that the relay would have to check itself [inferred]. Any operator policy restricting origins must therefore be an `Origin` check at the upgrade too, not a change to ACAO alone.
- **Cookies on the WebSocket.** "Credentials (cookies) are never used" should extend to the WebSocket handshake. Relays should run on a cookie-free host, and ignore and not log `Cookie` (F13).

## 3.8 Key storage: `localStorage` versus non-extractable keys

The example stores the host bundle **and the guest's invitation** as base64url text in `localStorage` [code: `profile.ts:143-147`]. This storage is:

- synchronous;
- readable by any script on the origin;
- unencrypted at rest;
- kept until expiry or "Forget room".

The guest's secret is kept only so the host can re-copy the link. It does not need to persist at all, and certainly not after the guest has joined (F5).

A better pattern, now that Ed25519 is available in Web Crypto in all major engines:

- Keep `peer_sk` as a **non-extractable** `CryptoKey` (Ed25519) and `signaling_secret` as a non-extractable HKDF base key, persisted in **IndexedDB**, which structured-clones `CryptoKey` objects without exposing their bytes.
- Script injected later can still *use* the keys while it runs, but cannot exfiltrate them for use elsewhere.
- The SDK's `ClientRoomScheme.prove` may already return a `Promise` [code: `room/scheme.ts:29`], so a `CryptoKey`-backed signer fits without an API break.
- The E2E key schedule would need a Web Crypto HKDF and AES-GCM path, which keeps per-session keys non-extractable too.

## 3.9 Presence schedule, background tabs and battery

**The schedule itself is well designed:**

- nested lattices, so extra presence never hurts;
- a per-room phase that spreads load;
- a bounded, documented duty cycle, 3.1 % at the default maximum level (presence §5);
- an explicit note on background tabs (presence §6).

**The implementation does not follow presence §6:**

- **Main-thread timers** schedule windows [code: `session/driver.ts:389-398`]. Hidden tabs clamp timers to at least 1 s. Chromium's intensive throttling aligns chained timers in pages hidden for more than 5 minutes, and not using WebRTC, to one wake-up per minute [inferred]. A waiting peer has no `RTCPeerConnection`, so it qualifies.
- **Late wake-ups skip the window.** When a timer fires after `w.end`, `#planWindow` advances to the next slot *without connecting* [code: `driver.ts:401-405`]. presence §6 says the opposite: "A throttled client may connect earlier and stay longer". With 30-second windows and wake-ups up to 60 s late, a throttled peer can miss windows systematically (F7).
- **Mobile browsers** suspend background pages outright. The schedule is effectively foreground-only there, which core §20 already scopes out, but user-facing copy should say so.
- **Continuous mode is the SDK default** [code: `driver.ts:200`]. Under `pow` it re-solves on every rollover, roughly every 45 s at the recommended 60-second age, until handover. presence §5 calls this "not a reasonable choice under `pow`".
- **No stop at capability expiry.** `#relayWanted` never checks the credential's expiry, so an expired room retries forever with backoff capped at 30 s (F8).

**Recommendations:**

- Run the schedule and the PoW in a dedicated Worker. Worker timers are not subject to intensive throttling [inferred].
- On a late wake-up, join immediately for a full window instead of skipping.
- Listen for `visibilitychange` and `resume` to re-plan.
- Make the presence mode an explicit, required choice.
- Stop at expiry.

## 3.10 Proof of work in browsers

**Sound in principle.** Binding the solution to `canonical(RequestProof)` makes it single-request and single-window (pow §3). It costs the relay one hash, and it reveals nothing about the client (pow §6).

**Problems:**

- **Time limit.** The timestamp is fixed before solving [code: `session/request.ts:40-50`], and the relay accepts ±30 s (core §9). A solve slower than about 30 s is rejected. The SDK's default solver is **pure JavaScript on the main thread**, yielding with `setTimeout(0)` every 4 096 hashes [code: `admission/pow.ts:152,210`]. At the recommended 18 bits, 2^18 hashes means 64 yields. In a hidden tab each yield takes at least 1 s, which gives more than 64 s: the request is stale before it is sent. Under intensive throttling it takes about an hour [inferred]. The spec's cost table assumes wasm (~100 ms), not the SDK's JavaScript (F6).
- **No client-side ceiling.** Difficulty comes from unsigned `Info`, up to 32 bits [code: `pow.ts:201`]. A misconfigured or hostile relay can make clients burn minutes to hours of CPU. Recent Chromium versions may also freeze CPU-heavy background tabs under energy saving [inferred].
- **Fairness and accessibility.** Hash rate varies by one to two orders of magnitude between a desktop and a low-end phone, and by three or more against a GPU attacker. PoW therefore taxes exactly the users with the least headroom, and barely slows capable attackers (pow §6 concedes the latter). Grants at 22 bits (about 4 million hashes) are at the limit of the 30-second window on low-end phones [inferred].

**Recommendations:**

- Ship a Worker, ideally wasm, as the default browser solver.
- Add a `maxBits` default, for example 20, above which the SDK fails with a clear error.
- Re-stamp and restart when a solve outlives about half of `W`.
- Report progress to the UI.
- Operators: prefer tickets for repeated connections from one client.

## 3.11 WebTransport `serverCertificateHashes`

**Sound:**

- Restricted to development: "self-signed certificate valid for at most 14 days" (standalone §2), which matches the WebTransport constraint of at most 2 weeks' validity.
- `RelayHint` has no field for hashes, so bundles and invitations cannot pin certificates.
- The SDK takes hashes only from application configuration [code: `transport/webtransport.ts`, `WebTransportTransportOptions`].

**Gap:** the example accepts `?certHash=<hex>` from the page URL in every build [code: `relay.ts:64`]. Gate it behind `import.meta.env.DEV` (F11). Production relays should use Web PKI. A production relay that relied on hashes would need rotation at least every 14 days, and would need a trusted channel to deliver the hashes, which siggy's bundles deliberately are not.

## 3.12 User agency and consent

- **Joining is immediate.** Opening an invitation connects to the relay named in the link and starts WebRTC, without a click [code: `main.ts:116-122` → `joinAsGuest` → `runPeer`]. The user's IP goes to a relay they did not choose, and later to the inviter through ICE. A "Join" step that shows the relay host, the inviter-visible facts and the expiry would give the user a real choice (F9).
- **The host does not approve who joined.** The host sees the same room fingerprint as anyone holding the link. Nothing authenticates the *person* who joined. Consider showing a short authentication string derived from both session salts and the E2E master key, for voice or visual comparison after contact. It costs nothing on the wire.
- **Revocation** is "stop waiting" (§3.4). "Forget room" deletes local state only; the link stays valid until expiry. The UI should say so.
- **Passkey ceremonies** are described nowhere at the moment of consent (§3.5). The app should show, *before* invoking WebAuthn, what is about to be authorized: label, roles, expiry.

## 3.13 A permissionless design versus abuse

Permissionless rooms are the design's core value. The review supports it. Abuse is contained by:

- stateless limits;
- per-source counters where the host has them;
- short connection ages;
- admission (core §16, §17).

The browser-specific abuse vector is the drive-by one: any website can make its visitors generate relay traffic (§3.7). This cannot be solved in the protocol. It argues for hosts with counters and fixed cost for free relays, which core §17.1 and standalone §5 already recommend, and for per-origin accounting as an operator option. The operator may then learn the `Origin`, which is a privacy trade-off to disclose.

## 3.14 Serialization

Deterministic CBOR with strict decoding, context strings in every signed structure, and "never sign JSON" (core §5) are exemplary. They eliminate encoding malleability and parser-differential signature bugs. The remaining JSON is:

- `clientDataJSON`, which the authenticator signs, parsed strictly (§3.5);
- the unsigned WebSocket control frame `{"type":"subscribed",…}`. Its forgery by the relay would only affect liveness, which the relay is trusted for anyway.

---

# 4. Privacy

## 4.1 Identifiers visible to the relay

| Identifier | `pk` | passkey-derived `pk` | `webauthn` |
|---|---|---|---|
| `room_id` | random per room: unlinkable across rooms | stable per label and generation: links a device pair's sessions over time (passkey §7) | `[room_key, label]`: `room_key` links **all rooms and sessions of one passkey**; label in cleartext (F4) |
| `peer_id` | random per room | derived per role: stable | per session key; the SDK generates one per invitation [code: `eth-passkey.ts`] |
| IP address | every request; the relay also sees the pair of IPs per room | same | same |
| `Origin`, `User-Agent` | every request [inferred] | same | same |
| clock offset | from timestamps (2.7) | same | same |

## 4.2 Cross-site tracking

- **Through the same passkey:** not possible across RP IDs. Two unrelated sites cannot obtain the same `room_key`, because passkeys are RP-scoped and the browser enforces it. The exceptions are deliberate sharing:
  - Related Origin Requests;
  - one RP ID serving several sites;
  - a **wallet-hosted passkey** used by many apps through popups or iframes, a common Ethereum pattern. Every app using it then shares one `room_key`, and a shared relay can link the user across all of them.
- **Through relays:** a popular third-party relay sees `Origin` plus IP for every app that uses it. It can correlate users across sites by IP and `User-Agent`, like any shared third-party endpoint. siggy adds no identifier that crosses sites under `pk`.
- **Through guests:** under `webauthn`, every guest of one host learns the same `room_key`. Guests of different invitations can therefore collude to link the host, or match the key against a public registry or blockchain.
- **Through ICE:** the other peer, which includes anyone holding the invitation, learns the host's IP addresses once the app uses STUN. The example uses `iceServers: []` [code: `apps/example/src/peer.ts:139`], so it exposes only mDNS host candidates, but real deployments will add STUN. Apps that need IP privacy should offer TURN with `iceTransportPolicy: "relay"`, and defer candidate exchange until the host approves the joiner (F9).

## 4.3 Data retention

The core forbids logging `RequestAuth` (core §3.2), credentials (core §7.6) and rejected ciphertext (core §11.6). It says nothing about:

- retention of connection logs: IP, `Origin`, times;
- `message_id`s;
- room identifiers in operator telemetry;
- host-platform default logs (CDN access logs, tunnel provider logs).

The standalone host logs only coarse events at `debug` level [code: `hosts/standalone/src/ws.rs`, e.g. line 341], which is good practice to write down as a requirement. Recommend a Privacy Considerations section that sets a short default retention for connection metadata, and requires operators to publish their retention policy (F17).

## 4.4 Third-party relays

The relay in an invitation is chosen by the inviter, and in practice by the app developer. The guest's browser contacts it on open (§3.12). Under data-protection law it acts as a processor of IP addresses, which users are not told about. Apps should name the relay operator. The spec should state that a relay learns, at minimum, "who talks to whom, when, and from where", at IP granularity.

---

# 5. Findings and recommendations

Severity reflects impact on users of a correctly deployed siggy app. No finding breaks signaling confidentiality against the relay; that core property holds.

| ID | Area | Issue | Severity | Recommendation | Basis |
|---|---|---|---|---|---|
| F1 | WebAuthn origin binding | The relay ignores `clientDataJSON.origin`, `crossOrigin` and `topOrigin`. Any context allowed to use the RP ID can mint capabilities that the relay accepts: subdomains under a parent RP ID, related origins, associated native apps, delegated cross-origin iframes. PRF has the same RP-ID scope. | Medium | **Spec (webauthn §2, §5):** add `origin: tstr` to `WebAuthnCapability` and to `room_id`. The relay checks `clientDataJSON.origin == capability.origin` and rejects `crossOrigin: true` unless the capability opts in. Rooms then become origin-scoped. **Spec (passkey §1, webauthn §1):** RECOMMEND an RP ID equal to the app's exact host, and warn against parent-domain RP IDs. **SDK:** `checkAssertion` option `expectedOrigins`. **Apps:** `frame-ancestors 'self'` on pages that sign. | [spec] webauthn §5 "Not checked"; [code] `crates/room-webauthn/src/lib.rs` `check_assertion`, `ts/packages/client/src/room/webauthn.ts` `checkAssertion`; platform behavior [inferred] |
| F2 | WebAuthn consent and lifetime | One ceremony, whose prompt describes nothing, can sign up to 64 capabilities with any label and any expiry. There is no lifetime ceiling and no revocation, so same-origin script gets persistent access to every current and predictable future room of the passkey (access, not confidentiality, unless the PRF secret is captured too). | Medium | **Spec (webauthn §2, §7):** add `issued_at` and a relay-enforced maximum validity (`expiry − issued_at ≤ max`, for example 30 days; reject `issued_at > now + W`). Document that WebAuthn prompts show nothing about the batch. RECOMMEND label epochs. **SDK:** `signCapabilityBatch` refuses expiry beyond a configurable default (30 days) and labels outside an app prefix. **Apps:** show label, roles and expiry before the ceremony; strict CSP. | [spec] webauthn §2, §7; [code] `room/webauthn.ts` `signCapabilityBatch` (no bound) |
| F3 | Passkey reuse with wallets | webauthn §6 encourages using a smart-account passkey as a room authority. Siggy ceremonies then look identical to transaction signatures, the wallet's attack surface grows, and siggy use is linked to the on-chain identity. | Medium | **Spec (webauthn §6, §7):** SHOULD NOT share a passkey between a value-bearing wallet and siggy unless both are one trust domain. Add the on-chain linkage to Linkability. **Docs:** a dedicated passkey, ideally a dedicated RP ID. | [spec] webauthn §6; wallet verifier behavior [inferred] |
| F4 | `webauthn` privacy | `room_key` is a global identifier seen by the relay and by every guest. The label is in cleartext, including device names in pair labels. | Medium | **Spec (webauthn §1, §2):** carry `label_hash = SHA-256(label)` in the capability, with `room_id = [room_key, label_hash]`, and keep the label client-side. State guest-side linkability in §7. RECOMMEND `pk` or passkey-derived `pk` for inviting other people. | [spec] webauthn §1, §2, §7; passkey §4 |
| F5 | Example key storage | The host bundle and the **guest's invitation URL** (guest secret) sit in `localStorage` for up to 7 days, readable by any same-origin script. | Medium | **Example:** do not persist the guest invitation, or delete it at first contact. Store the host key as a non-extractable Ed25519 `CryptoKey` and the secret as a non-extractable HKDF key in IndexedDB. **SDK:** a `CryptoKey`-backed `ClientRoomScheme` (`prove` may already be async) and a Web Crypto E2E path. | [code] `apps/example/src/profiles/profile.ts:143-147`; `room/scheme.ts:29` |
| F6 | PoW in browsers | Default solver: main thread, JavaScript, `setTimeout(0)` yields. In hidden tabs an 18-bit solve outlives the 30-second timestamp window (it is fixed before solving), so the request is stale. There is no client-side cap on relay-set difficulty (up to 32 bits). | Medium | **SDK:** a Worker (wasm) solver by default in browsers; `maxBits` default (for example 20); re-stamp when the solve exceeds about `W/2`; progress events. **Spec (pow §5):** give costs for pure-JS and low-end devices, and require solve time much shorter than `W`. | [code] `admission/pow.ts:152,201,210`; `session/request.ts:40-50`; throttling [inferred] |
| F7 | Presence and throttling | The schedule runs on main-thread timers. A wake-up after the window end skips the window, contrary to presence §6, so throttled background peers can miss windows. Continuous presence, the most expensive mode, is the SDK default. | Medium | **SDK:** Worker-based timing; on a late wake-up connect for a full window; re-plan on `visibilitychange` and `resume`; make `presence` a required option. **Docs:** mobile browsers suspend background pages, so the schedule is foreground-only there. | [code] `session/driver.ts:200,389-405`; [spec] presence §6 |
| F8 | Expiry handling | The driver never stops when the capability expires, and retries every ≤30 s indefinitely. | Low | **SDK:** stop at `client.expiry` and emit a terminal `expired` event. The example already refuses expired invitations at join. | [code] `session/driver.ts:243-251,325-333` |
| F9 | Guest consent and IP exposure | Opening an invitation connects immediately to an inviter-chosen relay and starts ICE. The host gives its IPs to whoever holds the link, without approving the joiner. | Medium | **Example and SDK guidance:** a "Join" confirmation showing the relay host and expiry; a host-side "someone joined" gate before candidates are sent; an optional short authentication string from the E2E master key and both salts. **Spec (core §19/§20, new Privacy Considerations):** peers learn each other's IPs; TURN relay-only for IP privacy. | [code] `apps/example/src/main.ts:116-122`; `peer.ts:139` |
| F10 | Capability-URL hygiene | `replaceState` does not remove the recorded history visit or synced history. The link is shown in plain text and copied to the clipboard. The UI copy omits "anyone with this link can join until …". No revocation. 7-day default. The README overstates the history removal. | Low | **Example:** correct the copy; mask the link until revealed; shorter default (24 hours); post-handover re-key (a fresh room over the data channel) so the invitation is effectively single use; optional out-of-band PIN mixed into `signaling_secret`. **Spec (core §4.1):** capability-URL guidance: no third-party script on invite pages, and the history and extension caveats. | [code] `main.ts:121`, `ui.ts:193-213`, `keypair-schedule.ts:39`, `README.md` Security notes; history behavior [inferred] |
| F11 | Insecure transports and contexts | The SDK accepts `http:` or `ws:` relay URLs and private-network hosts from bundles, and runs in non-secure contexts, where E2E is void. The example honors `?certHash=` in production builds. | Low | **SDK:** reject non-`https` base URLs except loopback unless `allowInsecure`; refuse (or warn) when `!isSecureContext`. **Example:** gate `?certHash` and `?binding` behind `import.meta.env.DEV`. **Spec (core §4.1, ws §1):** `base_url` MUST be `https:`, except loopback for development. | [code] `binding/wspost.ts:128-133`, `e2e/bundle.ts:58`, `apps/example/src/relay.ts:64` |
| F12 | Subprotocol auth | Acceptable (proof of possession, ±30 s, no echo), but: intermediaries and TLS terminators may log it; an inline static `bearer` admission credential there is a true bearer secret not covered by the proof; the 12 KiB limit exceeds common 8 KiB per-header proxy limits. | Low | **Spec (ws §2, §9):** extend the no-logging rule to every TLS-terminating intermediary the operator deploys (tunnels, CDNs, WAFs); forbid static-bearer inline admission in the subprotocol carrier (use tickets, core §7.5); lower the token limit to 8 KiB; optionally define in-band first-message auth for hosts that can afford unauthenticated sockets. | [spec] ws §2, §9; core §7.3; standalone §6 |
| F13 | CORS scope and cookies | ACAO `*` is right, but the spec implies CORS is the origin control, while WebSocket and WebTransport ignore CORS. WebSocket handshakes send the relay host's cookies. Private-network relays are reachable from any site. | Low | **Spec (ws §8):** say that restricting origins needs an `Origin` check at upgrade; relays SHOULD be on cookie-free hosts and ignore and not log `Cookie`; public relays send no Private Network Access or Local Network Access opt-in. Document drive-by load as an operator cost. | [spec] ws §8; [code] `hosts/standalone/src/ws.rs:368`; platform behavior [inferred] |
| F14 | Clock-skew visibility | Browsers cannot see WebSocket handshake statuses or the (non-exposed) `Date` header, so they cannot detect `clock_skew` as core §9 asks. | Low | **Spec (core §12.3 or ws §3, §8):** add `now` to `Info`, or add `Date` to `Access-Control-Expose-Headers`. **SDK:** compare and warn. | [spec] core §9, ws §5, §8 |
| F15 | User verification | The SDK requests UV but does not check the returned UV flag. The standalone relay cannot be configured to require UV. | Low | **SDK:** when `userVerification` is `"required"`, pass `requireUserVerification: true` to `checkAssertion`. **Host:** a config flag for `WebAuthnScheme.require_user_verification`. | [code] `room/webauthn.ts:361`; `hosts/standalone/src/server.rs:107` |
| F16 | `serverCertificateHashes` | Correctly limited to development; bundles cannot pin. | Info | Keep. See F11 for the example's query parameter. | [spec] standalone §2; [code] `e2e/bundle.ts` (no hash field) |
| F17 | Missing privacy section | No Privacy Considerations anywhere; no retention guidance; `Origin`, IP pairs (communication graph), clock offset and ICE exposure undocumented. | Low | **Spec:** add a Privacy Considerations section to the core (and to webauthn and passkey): relay-visible metadata including `Origin` and IP pairs, retention defaults, operator disclosure, third-party relay notice, and peer IP exposure. | [spec] core §18–§20 |
| F18 | Fingerprinting | Request timestamps reveal per-device clock offset; PoW timing reveals device class, to the relay. | Info | **Spec:** mention it in Privacy Considerations. Optionally let clients coarsen timestamps to the nearest few seconds within `W`. | [spec] core §6.1, §9 |
| F19 | PRF custody | Derived keys are extractable JavaScript bytes, and zeroization is best effort. The PRF is not implemented in the TS SDK. | Info | **Spec (passkey §1):** state that zeroization in JavaScript is best effort; RECOMMEND importing derived keys as non-extractable Web Crypto keys. **SDK:** when implemented, a PRF helper that returns `CryptoKey`s. | [spec] passkey §1, §7; [code] absence of `prf` |
| F20 | Example hardening | No Content Security Policy. passkey §7 calls for a strict CSP and no third-party script. | Low | **Example:** production CSP (`script-src 'self'`; `connect-src` limited to the relay origins; `frame-ancestors 'none'` as a response header, since `<meta>` cannot set it). | [code] `apps/example/index.html` |
| F21 | BFCache | `pagehide` stops the session and there is no `pageshow` restart, so a restored page is dead. No security impact. | Info | **Example:** on `pageshow` with `persisted`, start a fresh session (new salt). | [code] `apps/example/src/main.ts:129` |
| F22 | Private browsing | A passkey registered in a private window outlives it, and every private session registers another one. | Info | **Example:** warn before registering in a likely-ephemeral context; set `excludeCredentials` when a stored id exists. **Docs:** passkeys are persistent state outside site data. | [code] `eth-passkey.ts` `createInvite`; platform behavior [inferred] |

## 5.1 What is sound

Briefly, and why:

- **Room identity kept out of URLs, and no query parsing at all** (core §3.2, ws §1). This removes the most common credential leak on the web.
- **E2E by construction:**
  - per-session salts prevent AES-GCM nonce reuse on reloaded invitations (core §10.1);
  - the AAD binds room, role, salt and sequence (core §11.2);
  - the relay's conformance test catches accidental plaintext (core §11.6).
- **Deterministic CBOR, context strings, never signing JSON** (core §5): no malleability or parser-differential signature classes.
- **Self-certifying `pk` rooms** with strict Ed25519 rules pinned across implementations (pk §7, §8): permissionless without a namespace to squat.
- **Signed, time-boxed request proofs** instead of bearer tokens (core §6.2). This is what makes the subprotocol carrier acceptable.
- **No ambient authority:** `fetch` omits credentials, and ACAO `*` with no credentials is the correct CORS posture for a public API.
- **WebAuthn verification details:** exact-bytes hashing, duplicate-key rejection, `signCount` ignored for synced passkeys, high-S accepted with the reason stated.
- **The PRF convention** requires UV, isolates inputs and warns about portability.
- **Relay handoff:** the relay leaves the data path at handover (core §14) and holds no persistent state (core §20), which minimizes what an operator can accumulate.

## 5.2 Not verified

- Behavior in real browsers under throttling, BFCache, private browsing and history sync. These are marked [inferred] above.
- The Rust `clientDataJSON` parser's exact behavior beyond duplicate-key rejection. Captured browser assertions, which room-webauthn.md §8 asks for, were not in the tree.
- Out-of-scope hosts (Fastly, Cloudflare) and payment admission schemes, including how their platforms log `Sec-WebSocket-Protocol`.

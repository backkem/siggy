# Security review

- **Covers:** the standalone relay (`siggy-relay`, both bindings), relay core, the `pk` and `webauthn` room schemes (the latter since removed, §0), `pow` admission, the E2E layer, the Rust and TypeScript SDKs, and the example app, as of the first build (commit `2396546`, 2026-09-24); and, since, the doorbell, the transport seam, the Cloudflare Workers host and the session machines as merged (2026-12-05). See §0.
- **Kind:** consolidated review, informative.
- **Reports:**
  - [threat-model-standalone.md](threat-model-standalone.md): STRIDE per element and per data flow, data-flow diagrams, attack trees, privacy (IDs `TM-F-nn`, threats `T-nn`).
  - [w3c-tag-review.md](w3c-tag-review.md): W3C TAG-style security and privacy self-review, and design principles (IDs `W3C-Fnn`).
  - [owasp-review-standalone.md](owasp-review-standalone.md): OWASP Top 10, API Top 10 and ASVS implementation review (IDs `OW-F-nn`).
  - [doorbell-and-workers.md](doorbell-and-workers.md): the doorbell and the Workers host, by the same methods in one report: data-flow diagrams and STRIDE, an OWASP-style code review, privacy, abuse and cost, experiments (findings #26 to #41 below).

## 0. Scope, and what changed since (2026-12-05)

The first three reports read the first build, as of 2026-09-24; the fourth, the doorbell and the Workers host, as of 2026-12-05. The commits they name belong to the history before the repository was published, and so does `plan.md`, the first build's implementation plan that they cite: what of it still guides the code is in [docs/implementation.md](../implementation.md).

- **The fixes.** §3 is the plan the reviews led to, and §4 its status: the fixes were made on a line of their own (work packages 1 to 10), which says for each finding of §2 what was fixed, accepted or left, and re-ran the reviewers' experiments (§4.3). That line was later joined with the doorbell, the transport seam and the Workers host, which had been built without it. Every statement of §2 to §4 about the standalone host, relay core, the `pk` scheme, the E2E layer, the SDKs and the example holds for this tree, except where this section says otherwise. §4.8 gives the suites and the experiments as re-run on the joined tree.
- **The `webauthn` room scheme was removed on 2026-12-05** (§3.5, carried out): its specification, `crates/room-webauthn`, the client code in both SDKs, its host settings and flags, its vectors and tests, and the example's `eth-passkey` profile. Passkeys reach siggy only through passkey-derived `pk` rooms ([specs/passkey-keys.md](../../specs/passkey-keys.md)), now built: `siggy-passkey` derives them in Rust, and the TypeScript SDK derives them and runs the browser ceremony, from shared vectors. The relay sees no passkey material at all. Everything §2 to §4 say about `webauthn` (findings #6, #11 to #13, #24; W3C-F1 to F4 and F15; TM-F-03 and TM-F-14; the `webauthn` rows of §4) is history: those findings are closed by the removal, and nothing of the scheme is in the tree.
- **Still planned, not done:** the simplification of the E2E receive path (§3.4). Its text is carried as written.
- **Reviewed since the join** ([doorbell-and-workers.md](doorbell-and-workers.md), 2026-12-05): the doorbell ([doorbell.md](../../specs/doorbell.md), [doorbell-relay.md](../../specs/doorbell-relay.md)) in relay-core, the binding, the standalone host and both SDKs; the transport seam ([transports.md](../../specs/transports.md)) as the doorbell uses it; the Cloudflare Workers host (`hosts/cloudflare`, [host-cloudflare.md](../../specs/host-cloudflare.md)), including its cost model as an attack surface; the session machines as joined, by reading; the example app's doorbell choice. Its findings are #26 to #41 (§2.5).
- **Answered since that review (2026-12-05):** its Q2, the Workers host requires `pow` as it ships (16 bits on Connect and Listen, 10 on Send and Ring; #28); Q3, the standalone host has a ceiling on Listens (a quarter of its connections in all, 4 per source, an hour per Listen admitted by `pow` under `--public`; #29, experiment A.4 re-run, §4.10); Q4, a listener on the doorbell alone returns to the presence schedule after 5 minutes without a healthy doorbell, in both SDKs (#35). #36 was fixed before. Q1 (the Workers Free allowance as a switch) and Q5 (billing of automatic pongs) stay open.
- **Also changed since, without a finding:** the decoders of `Info` and the admission policies refuse what the specification calls invalid (spec §7.2, §12.3); both SDKs ignore a WebSocket text frame of an unknown type instead of failing (binding-https-ws.md §5); the room-scheme trait no longer passes the relay's clock to a scheme's claim, which only `webauthn` used.
- **Who reviewed what.** The reports were written by AI model sessions (Claude) separate from the ones that wrote the code they review, working from the same specifications and project rules. That independence is real but narrow: one model family may share one set of blind spots. No person has reviewed the code or these reports. The fixes of §4.9 were made by the reviewer of the doorbell and the Workers host itself; the changes listed in the two bullets above were made after every review, by the code's authors.
- **Still not reviewed:**
  - the fixes of §4.9, and the changes since that review (the bullets above: passkey-derived keys and the browser ceremony, the Listen ceiling, the doorbell's fallback, the stricter decoders), by anyone but their authors;
  - the Workers host as deployed: what only a deployment settles (host-cloudflare.md §9), billing of automatically answered pings among it (#40), and whether the platform behaves as its documentation says;
  - the session machines' union by exploration (property tests or fuzzing over input orders): it was read, not explored (doorbell-and-workers.md §4.4);
  - the Nostr doorbell and the Fastly host, which are not built; Admit and tickets, which neither host serves;
  - CI's supply-chain checks (`cargo deny`, `cargo audit`, `pnpm audit`), still missing (§4.5).

## 1. Verdict

The protocol's core guarantees hold, and all three reviews say so independently:

- room isolation;
- channel privacy;
- end-to-end confidentiality and integrity;
- sender-role binding;
- keeping credentials out of URLs;
- the relay never needing plaintext.

The code enforces them structurally, with private `Authorized`/`ChannelId` constructors and E2E crypto kept out of the relay's dependency graph. Negative tests cover them. No reviewer found a way to read signaling, enter someone else's room, or forge a capability.

The weak spots are elsewhere:

1. **Availability of the standalone relay before authentication:** QUIC stream buffers, slow HTTP bodies, and a lifetime timer armed too late. Two of these were reproduced as High.
2. **The `webauthn` scheme's consent and scope model:** origin binding, lifetime ceiling, linkability. (The scheme was removed on 2026-12-05, §0.)
3. **The example app's handling of invitation secrets.**
4. **A few places where the spec says more than the design delivers:** §19 on message types, and forward secrecy.

**The doorbell and the Workers host** (2026-12-05, [doorbell-and-workers.md](doorbell-and-workers.md)). The doorbell keeps its promises to the peers: no transport, the relay operator and Cloudflare included, can make a listener act on a ring it did not get from a holder of `signaling_secret`; a replayed ring starts at most what the original would have; a Listen carries nothing but rings. The weak spots are again availability and cost, and they are worst on the Workers host, where every request and every frame that reaches an object is billed:

1. **The Workers Free plan's daily allowance is a switch anyone can throw** (#27): about 100 000 requests of any kind, from anywhere, stop the relay until 00:00 UTC, and no setting of the host prevents it. One admitted socket could do the same with frames (#26, fixed).
2. **The Workers host ships with no admission** (#28), against core §21 for hosts without counters.
3. **Long-held Listens make the standalone host's connection ceiling cheap to hold** (#29): one admission holds a place for 4 hours.
4. **The standalone host's daily allowance could be spent by anyone** (#30, fixed), and four smaller departures from the specification are fixed (#31 to #34).

With the fixes, the doorbell is fit for strangers on the standalone host once Q3 (a Listen ceiling) is answered. The Workers host is fit for a deployment whose operator accepts that anyone can stop it for the day (Free) or run up its bill (paid); for a public deployment it needs Q1 (a rate-limiting rule in front, documented) and Q2 (`pow` by default) answered first. doorbell-and-workers.md §9 has the questions. Answered since (2026-12-05, §0): Q2, Q3 and Q4; Q1 and Q5 stay open.

## 2. Consolidated findings

Duplicates across the reports are merged, and the severity is the consolidated one where the reports differed. Evidence: **V** means reproduced by a reviewer, **C** means confirmed in code (by the reviewer, and by me for every High and Medium).

### 2.1 Implementation: standalone relay

| # | Finding | Severity | Evidence | Sources | Fix | Status |
|---|---|---|---|---|---|---|
| 1 | An unauthenticated WebTransport session pins 50–125 MB, because quinn's default flow-control windows apply (100 streams × 1.25 MB, unbounded connection window). At 16 sessions per source, one address can hold more than 1 GB. | **High** | V, C (`wt.rs` `bind` sets only keep-alive and idle timeout) | TM-F-01, OW-F-01 | Custom transport config: about 20 bidi and 4 uni streams, a 64 KiB stream window, and a connection window around 1 MiB. Add a wire test for bounded credit. | **Fixed.** binding-webtransport.md §2; `wt.rs` `transport_config` (4 bidi + 64 KiB before auth, 20 + 1 MiB after); test `unauthenticated_session_gets_bounded_stream_credit`; re-run B.1: +0.5 MB for 1 session (was +118 MB). |
| 2 | A slowly trickled `POST /send` body is held open indefinitely: no body timeout, and no per-source permit on HTTP requests. One client can exhaust a quick tunnel's 200-request cap. | **High** (the tunnel is the recommended free recipe) | V, C (`ws.rs:170` `to_bytes` without a timeout) | TM-F-02, OW-F-03 | 10 s body timeout; take a per-source in-flight permit and the `SourcePublish` gate before reading the body. | **Fixed.** host-standalone.md §5.2; `ws.rs` `send` (permit + gate before the body, 10 s timeout); tests `slow_send_body_is_cut_off`, `slow_sends_are_limited_per_source`; re-run B.2: 16 held then closed by 10 s (was 400 held for 70 s). |
| 3 | On WebTransport, the lifetime timer is armed only after `open_uni()` succeeds. A client that withholds stream credit stays connected past `expires_at`, breaking spec §15. | Medium | V, C (`wt.rs:196`, `:217`) | OW-F-02 | Put the deadline in the same `select!` as `open_uni()`, or wrap the call in a timeout. | **Fixed.** the deadline is in the `open_uni` `select!` (`wt.rs`); test `withheld_delivery_stream_credit_still_expires`; re-run: closed at 30 s (was open past 90 s). |
| 4 | The per-source slot is taken on the first unvalidated QUIC packet, so spoofed packets could lock a victim address out of both bindings. | Medium | C, spoofing not tested | TM-F-04 | Take the permit after the handshake completes, and require address validation (QUIC Retry) under load. | **Fixed.** slot taken after the session request; global pending-handshake cap; QUIC Retry above a threshold; tests `unfinished_handshakes_do_not_take_source_slots`, `retry_under_load_still_admits_real_clients`. |
| 5 | No global connection ceiling. Per-source limits multiply across sources and IPv6 /64 prefixes. | Medium | C | OW-F-04, TM-F-05 | Global semaphore on accept. Hierarchical IPv6 limits (/64, /56, /48). | **Fixed.** `--max-connections` 4096 on accept for both bindings; /56 ×4 and /48 ×16 factors; tests `global_connection_ceiling_spans_both_bindings`, `ipv6_is_counted_at_64_56_and_48`. |
| 6 | `webauthn` duplicate-key detection is quadratic and runs before the ECDSA check: about 1.7 ms per request against 0.09 ms for `pk`, with no passkey needed. | Medium | V, C (`json.rs:66`) | TM-F-03 | Cap `client_data_json` at 1 KiB and `authenticator_data` at 1 KiB; use a set; check the Level 3 prefix first. Add the cap to room-webauthn.md §5. | **Fixed.** room-webauthn.md §2, §5; 1 KiB caps at decode, Level 3 prefix, `HashSet`; test `b3_attack_credential_is_rejected_at_claim`; re-run B.3: the 8 KB / 1 143-key credential is rejected at claim in 0.3 µs (was 2 085 µs to verify). **Removed with the scheme (2026-12-05).** |
| 7 | Send never needs admission, so signature checks are available on demand. On a WebTransport session the capability is re-verified on every send. | Low (Medium on hosts without PoW) | V costs, C | TM-F-05 | Cache the capability verification per WebTransport session. Make the public-relay recipe a single flag. | **Fixed.** credential signatures verified once per WT session (`authz.rs`), each Send's proof separately; `--public` preset; tests `session_credential_is_verified_once`, `public_preset`; B.3: per-Send `verify_proof` ≈ 54 µs. |
| 8 | `--trust-proxy` with a private, non-loopback listen address silently serves plain HTTP. `--dev-cert` is allowed on public interfaces. | Low | C | TM-F-17, OW-F-07 | Require an explicit `--ws-plain`, and allow implicit plain only on loopback. Warn when `--dev-cert` binds a non-loopback address. | **Fixed.** `--ws-plain` required off loopback; `--dev-cert` and `--guard` warnings; tests `plain_off_loopback_needs_ws_plain`, `startup_warnings`. |
| 9 | `K_channel` is not zeroized; `time 0.3.45` has advisory RUSTSEC-2026-0009 (transitive via wtransport). WebSocket pings aren't rate-limited. Limit defaults differ from plan.md §5.3. Only message counts are limited, not bytes. | Low | C | OW-F-08, OW-F-09, TM-F-23, TM-F-13 | Zeroize the key; `cargo update -p time`; limit pings; add byte-rate buckets; align the plan with the code. | **Fixed.** `K_channel` is `ZeroizeOnDrop` (`ports.rs`, `config.rs`); `time` 0.3.47 in `Cargo.lock`; ping budget; byte-rate buckets per source and per room; tests `ping_budget`, `publish_bytes_per_source`, `debug_redacts_the_channel_key`. plan.md §5.3 matches the code (WP9, §4.6). |
| 10 | No CI with `cargo-deny`/`cargo audit`/`pnpm audit`. The default log filter doesn't quiet dependency traces that could capture `Siggy-Auth`. | Low | C | TM-F-19, TM-F-20 | CI workflow; default filter `info,hyper=warn,quinn=warn,wtransport=warn,rustls=warn`. | **Partly.** the default filter is fixed (`config.rs`; test `default_log_filter_parses`); CI is still deferred until the repo is public (§3.3). |

### 2.2 Design and spec

| # | Finding | Severity | Sources | Proposed change | Status |
|---|---|---|---|---|---|
| 11 | **`webauthn` origin binding.** The relay ignores `clientDataJSON.origin`, so any context allowed to use the RP ID can mint capabilities: sibling subdomains, related origins, native apps, iframes. | Medium | W3C-F1, TM-F-14 | Add `origin` to `WebAuthnCapability` and to the room ID: `room_id = canonical([room_key, origin, label])`. The relay requires `clientDataJSON.origin` to equal it and `crossOrigin` not to be true. Recommend the RP ID equal the app's exact host. | **Fixed.** room-webauthn.md §1, §2, §5; `origin` in the capability and `room_id`; `crossOrigin`/`topOrigin` rejected; both SDKs; tests `origin_must_match_exactly`, `cross_origin_assertions_are_rejected`. **Removed with the scheme (2026-12-05).** |
| 12 | **`webauthn` consent and lifetime.** One ceremony, whose prompt shows nothing about what is signed, can sign 64 capabilities with any expiry; there is no revocation. | Medium | W3C-F2, W3C-F3 | Add `issued_at` to the capability; the relay enforces a maximum validity (default 30 days, configurable). The SDK defaults to short capabilities. Discourage reusing a wallet's passkey (edit room-webauthn.md §6). | **Fixed.** `issued_at` bound to the batch; `--webauthn-max-lifetime` (30 d default, 1–90); SDK refuses > 30 d; tests `issued_at_is_bound_to_the_batch`, `lifetime_up_to_the_relays_maximum`. No revocation, accepted. **Removed with the scheme (2026-12-05).** |
| 13 | **`webauthn` linkability.** `room_key` identifies the user across rooms, to the relay and to every guest, and labels travel in cleartext. | Medium | W3C-F4, TM-F-10 | Carry `label_hash` instead of the label. State the linkability plainly in room-webauthn.md §7, which also omits origin, RP and flag disclosure. | **Fixed** (stronger than proposed): a keyed `room_tag = HMAC(signaling_secret, label)` replaces the label; room-webauthn.md §7 states the residual linkability; test `room_tag_derivation`. **Removed with the scheme (2026-12-05).** |
| 14 | **§19 overclaims.** Sizes, order and timing reveal message types. | Medium | TM-F-10, W3C-F17, W3C-F18 | Fix §19. Add a Privacy Considerations section to the core: IP pairs, clock offsets, the PoW timing fingerprint, log retention. Pad to size buckets by default in both SDKs. | **Fixed.** spec §19.1–§19.5 (privacy considerations, what is observable); padding buckets in both SDKs; test `padding_is_configurable`. |
| 15 | **No forward secrecy.** A later-stolen `signaling_secret` decrypts recorded SDP and ICE, and passkey-derived rooms keep the same secret forever. | Medium | TM-F-08 | v1: say so in §10 and §19, add "relays MUST NOT store accepted ciphertext", and recommend rotating generations. v2: ephemeral X25519 in `hello`. | **Fixed in v1** (beyond the plan): ephemeral X25519 session keys (spec §10); a later secret opens only `hello`; test `forward_secrecy_signaling_secret_alone_does_not_open_the_offer`. |
| 16 | **Invitations are multi-day bearer secrets.** No single use, no revocation, and whoever opens the link first becomes the peer. | Medium | TM-F-06, W3C-F9, W3C-F10 | §4.1: short lifetimes. Optional short authentication string after handover (from both DTLS fingerprints and `signaling_secret`). Clients join on a click, not on load. | **Fixed.** spec §4.1, §10.6 (SAS commit-reveal over the key agreement); 24 h invitations; click-to-join and post-handover re-key in the example. |
| 17 | **Replay window is 2W.** Future timestamps are accepted, and there is no nonce cache. | Low | TM-F-11 | §9: allow at most a few seconds of future skew. Hosts with counters MAY remember `(credential_hash, request_nonce)` for 2W. | **Fixed.** spec §9 `now − W ≤ ts ≤ now + F` (F 10 s ≤ W); nonce cache for `W + F` in the standalone host; tests `a_repeated_connect_is_refused`, `the_key_is_credential_hash_and_nonce_for_w_plus_f`. |
| 18 | **Cross-session replay.** A relay can replay recorded sessions to a freshly loaded peer and cycle more than 4 retired salts. | Low | TM-F-09 | v1: keep 64 retired salts. v2: bind `hello` to freshness. | **Fixed.** every envelope names the receiver key; 64 retired keys; `hello` carries `sent_at`; tests `cycling_more_than_four_keys_cannot_bring_back_a_session`, `step7_hello_freshness`. The late-wake residual is fixed too: due deadlines apply before inputs (WP9, §4.6). |
| 19 | **No fallback to the next hint.** When WebTransport fails (UDP blocked), clients don't try the same deployment's WebSocket hint. | Low | TM-F-15 | §13: try the next hint of the same deployment on connection failure. Implement in both drivers. | **Fixed.** spec §13; hint fallback (not after auth/admission errors) in both SDKs. The example's two hints have different `base_url`s, so it does not itself fall back. |
| 20 | **A second holder of a role** (forwarded invitation) causes restart livelock and can take all room slots. | Low | TM-F-16 | Room slots per role; report oscillating salts as a distinct event. | **Fixed.** role slots 4 + 4 (host); a `role_contention` event after three fresh replacements within one rendezvous timeout; tests `role_contention_is_reported_and_backs_off`, `room_slots_per_role`. |

### 2.3 SDKs and example app

| # | Finding | Severity | Sources | Fix | Status |
|---|---|---|---|---|---|
| 21 | **Example app stores secrets and joins without asking.** Both roles' secrets, including the guest's invitation URL, sit in `localStorage` for 7 days. There is no CSP. The page joins on load, so link-preview bots use up invitations. `?certHash=` is accepted in production builds. | Medium | TM-F-07, W3C-F5, W3C-F9, W3C-F11, W3C-F20 | Click to join; never persist the invitation; keep keys as non-extractable WebCrypto keys in IndexedDB; strict CSP; drop `?certHash` from production builds; confirm relay hints that aren't the configured relay. | **Fixed.** click-to-join; the invitation is never persisted; strict production CSP; `?certHash`/`?binding` dev-only; foreign relays confirmed; Playwright suite. Key storage is an AES-GCM `vault`, not the proposed non-extractable `CryptoKey`s (§4.5). |
| 22 | **TS SDK gaps against Rust.** It accepts `http://` relays and runs in non-secure contexts; PoW goes up to 32 bits with no cap; it solves on the main thread; the timestamp goes stale while solving in background tabs. | Low | TM-F-12, W3C-F6, W3C-F11 | Refuse plain URLs except loopback; cap at 24 bits; offer a Worker solver; restart a solve that has outlived the window. | **Fixed.** `transport/security.ts` refuses plain and non-secure contexts; 24-bit cap; Worker solver offered; solve restarted after `W/2`; test `tls_configuration`. The Worker solver is opt-in (the SDK's default is a main-thread async solve); the example uses it under its CSP (WP9, §4.6). |
| 23 | **TS presence schedule under throttling.** A late wake-up skips a window, contrary to presence-schedule.md §6. The driver retries forever after the capability expires. The default is continuous presence. | Low | W3C-F7, W3C-F8 | Join a window that is still open even when late; run the schedule from a Worker; stop with an `expired` event; document the cost of the default. | **Fixed.** a late wake-up joins the open window; a terminal `expired` event; re-plan on `visibilitychange`/`resume`; `schedule.test.ts`. Worker timers are opt-in; the example uses them (WP9, §4.6). |
| 24 | **User verification is not enforced.** The SDK requests it but doesn't check the flag, and the relay can't be configured to require it. | Low | W3C-F15, TM-F-14 | SDK checks the UV flag; relay flag `--webauthn-require-uv`. | **Fixed.** `--webauthn-require-uv`; both SDKs check the UV flag when requested; tests `webauthn_flags`, `user_verification_when_configured`. **Removed with the scheme (2026-12-05).** |
| 25 | **Nonce misuse is possible.** `Sealer::new` (Rust) and `SealerOptions.salt` (TS) accept caller-chosen salts. | Info | TM-F-21 | Random salt only; injection behind a test feature. | **Fixed.** D1 replaced salts with per-session ephemeral keys with private constructors; injection is behind the Rust `insecure-test-vectors` feature and, in TS, a build-excluded test alias; tests `build.test.ts`, `fresh_pairs_differ_and_debug_is_redacted`. |

### 2.4 Where I disagree or would leave things as they are

- **W3C-F14 (clock skew is invisible to browsers).** The project decided that clocks come from the OS (core §9). Keep that. At most, expose `Date` through CORS as a diagnostic, without turning it back into clock synchronization.
- **OW-F-05 (guard or admission can be switched off).** These are intended operator settings. A startup warning when a public listener runs with `--guard observe|off` is enough.
- **TM-F-22 (presence schedule enables IP tracking of a waiting device).** Real but inherent to waiting. Documenting it in presence-schedule.md §6 is enough.
- **W3C-F21, W3C-F22 (back-forward cache, private browsing).** Example-app polish, not security.

### 2.5 The doorbell and the Workers host

From [doorbell-and-workers.md](doorbell-and-workers.md) §8, which has the evidence and the places in the code. **V** reproduced (Appendix A there, or a test), **C** confirmed in code, **D** from the platform's documentation.

| # | Finding | Severity | Evidence | Status |
|---|---|---|---|---|
| 26 | Workers: one admitted Connect or Listen could send client frames without end, each waking its object and billed, past `pow` and any rule in front of the Worker. | Medium | V, C, D | **Fixed**: a ping budget per socket, kept in its attachment (§4.9) |
| 27 | Workers Free: about 100 000 requests of any kind, from anyone, stop the relay until 00:00 UTC; on a paid plan they are a bill. | Medium | C, D | Open: Q1 |
| 28 | Workers defaults: no `pow`, no per-source counters. | Medium | C | **Fixed** (2026-12-05): `pow` required as shipped, 16 and 10 bits (§0) |
| 29 | Standalone: a Listen holds its connection places for 4 hours for one admission, so the connection ceiling is cheap to hold. | Medium | V | **Fixed** (2026-12-05): a Listen ceiling (§4.10) |
| 30 | Standalone: requests without credentials spent the daily allowance, before the per-source gate. | Medium | V, C | **Fixed** |
| 31 | Standalone: WebTransport `Info` ignored the daily allowance. | Low | V, C | **Fixed** |
| 32 | Standalone: 11 or 12 rings a minute against `ring_rate` 6. | Low | V, C | **Fixed** |
| 33 | Standalone: the ping budget at three times the binding's rate. | Low | V, C | **Fixed** |
| 34 | Both SDKs: a loop of Listen renewals in a credential's last 30 s. | Low | V | **Fixed** |
| 35 | The example's host waits on the doorbell alone: a long doorbell outage loses meetings; only `not_found` sends an on-demand waiter back to the schedule. | Low | C | **Fixed** (2026-12-05): back to the schedule after 5 minutes without a healthy doorbell, in both SDKs (§4.10) |
| 36 | Workers: a failed `setAlarm` after the socket was accepted leaves the socket in the object, holding a slot. | Low | C | **Fixed**: the alarm is armed before the socket is accepted |
| 37 | Workers: repeat memory per object, lost on hibernation; no repeat check for Send and Ring. | Low | C | Accepted (host-cloudflare.md §3.2, §4) |
| 38 | A forwarded invitation can hold its role's Listen slots and ring budget. | Low | C | Accepted, as #20 |
| 39 | Workers: `wrangler tail` and Tail Workers show `Sec-WebSocket-Protocol`, a browser's credential (the platform redacts only `Siggy-Auth`). | Low | C, D | **Documented** |
| 40 | Workers: exact pings on a Listen are answered by the platform and cannot be bounded by the relay; whether they are billed is unsettled. | Low | C, D | Open: Q5, on a deployment |
| 41 | Rings have no forward secrecy. | Info | C | Accepted (doorbell.md §14) |



## 3. Plan

Nothing is published or deployed, so every finding is fixed before the first release. Nothing waits for a v2.

- **In place.** Wire changes go into protocol version 1 as it stands. Version numbers and context strings stay, and `vectors/v1` is regenerated.
- **Spec first.** Protocol changes land in `spec.md` and `specs/` before the code (AGENTS.md).
- **Tests reproduce the reviews.** Each availability fix comes with a test that reproduces the reviewer's experiment and fails without the fix.
- **CI is deferred** until the repository is public (§3.3). Until then, the local checks in §3.3 run before every merge.
- **The minor findings that §2 merged away are in too:** W3C-F3, F10–F13, F17–F19; TM-F-18, TM-F-22; OW-F-06.

### 3.1 Design decisions

These fix the shapes that every work package builds against. The spec work packages turn them into normative text and may refine details, but a change of shape comes back here first.

**D1. Forward secrecy and fresh sessions (#15, #18).** An ephemeral X25519 key pair replaces the session salt.

- Each signaling session has a fresh X25519 key pair. Its public key takes the salt's place everywhere: pinning, restart detection, retired salts, replay windows and fragment sets.
- `hello` becomes `[0, sent_at, padding]` (below). The keys travel in the envelope header:

```cddl
Envelope = [
  version:            1,
  sender_role:        role,
  sender_ephemeral:   bstr .size 32,          ; the sender's X25519 public key for this session
  receiver_ephemeral: bstr .size 32 / null,   ; the receiver's key this envelope is sealed to; null only for hello
  sequence:           uint,
  ciphertext:         bstr .size (144..49152),
]

AAD = ["siggy-aad", 1, room: RoomRef, sender_role: role, sender_ephemeral: bstr .size 32,
       receiver_ephemeral: bstr .size 32 / null, sequence: uint]
```

- Keys. `master` and the direction `label` are as in core §10.2 today:

```text
hello keys, for receiver_ephemeral = null:
    K = HKDF-Expand(master, label ‖ " hello key"   ‖ sender_ephemeral, 32)
    P = HKDF-Expand(master, label ‖ " hello nonce" ‖ sender_ephemeral, 4)

session keys, for everything else:
    dh = X25519(own ephemeral secret, other ephemeral public)      ; all-zero output: discard
    th = SHA-256(canonical(["siggy-session", 1, room: RoomRef,
                            initiator_ephemeral: bstr .size 32, responder_ephemeral: bstr .size 32]))
    S  = HKDF-Extract(salt = master, IKM = dh)
    K  = HKDF-Expand(S, label ‖ " key"   ‖ th, 32)
    P  = HKDF-Expand(S, label ‖ " nonce" ‖ th, 4)
```

- **Which keys.** Only `hello` uses hello keys, and every other type uses session keys. A receiver discards a type that arrives under the wrong kind of key. It discards, without decrypting, an envelope whose `receiver_ephemeral` is not its own current key.
- **Learning the peer's key.** A sender uses session keys once it knows the peer's current ephemeral key, from any authenticated envelope. The initiator learns it from the responder's `hello`. The responder learns it from the offer's header, even when the initiator's `hello` was lost.
- **Nonces.** One sequence counter per sender session spans both kinds of key. Each key belongs to one sender session, so nonces stay unique.
- **Erasure.** A peer erases its ephemeral secret and session keys when the session ends: a new session, a close, or the end of the data channel.
- **Retired keys.** Receivers keep the last 64 retired peer keys instead of 4.
- **Result.**
  - A `signaling_secret` stolen later decrypts only `hello` messages, which carry nothing.
  - A recorded session cannot be replayed into a peer that has since restarted, because its session envelopes name a receiver key that peer no longer has.
  - `signaling_secret` still authenticates the exchange. Any holder of it can still act as a peer (D4).
- **Fresh greetings.** `hello` carries the sender's clock, `sent_at`. Receivers discard a `hello` more than 600 s from their own clock, and ignore, for restart detection, a `hello` older than the one that pinned the current key. A relay can then replay only recent greetings.
- **Short authentication string.** A commit-reveal over the data channel after handover:
  - the initiator sends a commitment to a random `r_i`;
  - the responder sends a random `r_r`;
  - the initiator reveals `r_i`.

  Then `sas = HKDF-Expand(S, "siggy-sas" ‖ th ‖ r_i ‖ r_r, 5)`: 40 bits, shown as 8 Crockford base32 characters in two groups of four.
  - A man in the middle who holds `signaling_secret` must fix its own values in each leg before the honest peer's fresh value is revealed, so a session's two codes match by chance only (2⁻⁴⁰).
  - A code derived from the key agreement alone, the first design, falls to a birthday search of about 2²⁰ keys per side, because both peers announce their keys first.
- **Libraries.** Rust uses `x25519-dalek` in the client closure only, since the relay does no key agreement. TS uses `@noble/curves`.

**D2. `webauthn` capability (#6, #11, #12, #13, #24; W3C-F3).**

```cddl
WebAuthnCapability = [
  context:          "siggy-cap-webauthn",
  version:          1,
  room_key:         bstr .size 64,
  origin:           tstr,              ; the exact clientDataJSON origin allowed to sign; 1 to 256 bytes
  room_tag:         bstr .size 32,     ; replaces label
  peer_pk:          bstr .size 32,
  role:             role,
  permissions:      uint .le 3,
  issued_at:        unix-time,
  expiry:           unix-time,
  capability_nonce: bstr .size 16,
]

room_id = canonical([room_key: bstr .size 64, origin: tstr, room_tag: bstr .size 32])
```

- **One window per ceremony.** `CapabilityBatch` gains `issued_at`, equal to every capability's, and the relay rebuilds the challenge from the capability's own `issued_at`. Staggered start times therefore cannot chain one ceremony into a longer grant.
- **Room tag.** `room_tag` is opaque to the relay. Clients derive `room_tag = HMAC-SHA-256(signaling_secret, "siggy-webauthn-room" ‖ label)`, so the label stays on the client and the relay cannot guess it.
- **Claim.**
  - `client_data_json` and `authenticator_data` are at most 1 024 bytes each.
  - `issued_at < expiry`, and `expiry − issued_at ≤ max_capability_lifetime`. The relay configures the maximum: 30 days by default, 1 to 90 days allowed.
  - `issued_at ≤ now + F` (D3).
- **Verify.**
  - Check the fixed Level 3 prefix first; detect duplicate keys with a set.
  - `origin` must equal `capability.origin`. `crossOrigin` must be absent or false, and `topOrigin` absent.
  - Require UV when the relay is configured to (`--webauthn-require-uv`).
- **SDKs.**
  - Refuse lifetimes beyond 30 days by default.
  - Check the UV flag when UV was requested.
  - Take the expected origin as an option.
- **Spec text.**
  - Recommend an RP ID equal to the app's exact host.
  - Advise against reusing a wallet's passkey.
  - State plainly that `room_key` links rooms, to the relay and to guests, and that anything running under the RP ID can mint capabilities.

**D3. Replay window (#17).**

- Accept `now − W ≤ timestamp ≤ now + F`. F is RECOMMENDED to be 10 s and MUST NOT exceed W.
- Hosts with counters SHOULD remember each accepted `(credential_hash, request_nonce)` for `W + F`, and reject a repeat with `unauthorized`. The standalone host does.

**D4. Invitations (#16; W3C-F9, W3C-F10).** Core §4.1 guidance, all implemented by the example app:

- invitation capabilities SHOULD be short-lived: 24 hours RECOMMENDED;
- clients SHOULD join only after a user action;
- apps SHOULD show the SAS (D1) after handover;
- apps MAY re-key after the first handover: they send a fresh room's bundle over the data channel, so the invitation is effectively single-use;
- the invitation page carries no third-party script, and the UI says that anyone with the link can join until it expires.

**D5. Rendezvous (#19, #20).**

- **Hint fallback.** Core §13: after a connection failure, but not after an auth or admission error, a client tries the next hint of the same deployment.
- **Role slots.** Hosts with counters count room slots per role: 4 + 4 by default.
- **Role contention.** SDKs report a `role_contention` event, and back off, when the peer's key changes 3 times within one rendezvous timeout.

**D6. Privacy and transports (#14; W3C-F11–F14, F17–F19; TM-F-22).**

- **§19 says what is actually visible:**
  - message types, from size, timing and the null receiver key;
  - which sessions pair up;
  - for `webauthn`, the origin, the RP ID hash and the authenticator flags;
  - IP pairs;
  - clock offsets;
  - PoW solving time.
- **A Privacy Considerations section in the core,** including "relays MUST NOT store accepted ciphertext beyond delivery".
- **Padding.** By default, SDKs pad the encoded `SignalMessage` to the smallest of 256, 1 024, 4 096, 16 384 and 49 136 bytes that fits.
- **Transport rules.**
  - `base_url` MUST be `https:`, except loopback for development.
  - SDKs refuse non-secure contexts.
- **binding-https-ws.md.**
  - The no-logging rule covers every intermediary the operator deploys.
  - Relays ignore `Cookie` and never log it.
  - Restricting origins needs an `Origin` check at upgrade.
  - `Date` is exposed through CORS, so SDKs can say how far off the clock is. This is a diagnostic only: nothing corrects the clock.
- **Conventions.**
  - presence-schedule.md §6: IP tracking of a waiting device.
  - passkey-keys.md §1: zeroization in JavaScript is best effort.

**D7. Relay limits (#1–#5, #7–#10; TM-F-18, OW-F-06).**

| Area | Change |
|---|---|
| QUIC | `max_concurrent_bidi_streams` 20, `max_concurrent_uni_streams` 4, a 64 KiB stream window, a 1 MiB connection window, no datagram buffer; binding-webtransport.md requires transport-level bounds for unauthenticated sessions |
| HTTP Send | 10 s body timeout; a per-source in-flight permit and the `SourcePublish` gate before reading the body |
| WebTransport lifetime | the deadline in the same `select!` as `open_uni()` |
| Handshakes | per-source permit only after the handshake completes; a global cap on pending handshakes; QUIC Retry under load |
| Global | a connection ceiling on accept; IPv6 per-source limits at /64, /56 and /48 |
| Verification cost | capability verification cached per WebTransport session; a `--public` preset: `pow` on Connect, low-bit `pow` on Send, guard enforced |
| Configuration | `--ws-plain` required for plain HTTP off loopback; warnings for `--dev-cert` and `--guard observe\|off` on public listeners; the proxy header must carry exactly the client address |
| Hygiene | zeroize `K_channel`; limit ping rate; byte-rate buckets per source and per room; update `time`; the default log filter `info,hyper=warn,quinn=warn,wtransport=warn,rustls=warn`; align plan.md §5.3 with the code |
| Blocklist | an optional file of address prefixes and SHA-256 of `RoomRef`s, reloaded on SIGHUP |

**D8. What stays.**

- Clocks come from the OS. Beyond the `Date` diagnostic (D6), there is no skew detection.
- Guard and admission remain operator settings, with a startup warning (D7).

### 3.2 Work packages

| WP | Scope | Depends on | Owns |
|---|---|---|---|
| 1 | Relay availability: D7 | – | `hosts/standalone`, `crates/binding`, and in `relay-core`, `room`, `room-pk` and `room-webauthn` only what D7 needs; `specs/host-standalone.md`, `specs/binding-webtransport.md`, plan.md §5.3 |
| 2 | Core spec: D1, D3–D6 | – | `spec.md` |
| 3 | Extension specs: D2, and the extension parts of D5 and D6 | – | the other `specs/*.md` |
| 4a | Rust E2E and client: D1, the client side of D4–D6, #25 | 1, 2 | `proto`, `e2e`, `client`; e2e vectors and integration tests |
| 4b | Rust relay side and `webauthn`: D2, D3, role slots, `Date` header | 1, 2, 3 | `room-webauthn`, `room-client`, `relay-core`, `hosts/standalone`; `webauthn` vectors |
| 5 | TS SDK: D1–D6 client side, #22–#25 | 2, 3; vectors from 4 | `ts/packages/client` |
| 6 | Example app: #21, D4; W3C-F9–F11, F20–F22 | 5 | `ts/apps/example` |
| 7 | Verification: rerun the reviewers' experiments, a focused review of D1, a status column for §2 | all | `docs/security` |

WP 1, 2 and 3 run in parallel. So do WP 4a, 4b and 5. Every work package updates `docs/implementation.md` where it changes a documented interface.

### 3.3 Deferred: CI

Set up when the repository becomes public, as GitHub Actions. It follows plan.md §10:

- **Every pull request:**
  - `cargo fmt --check`;
  - `cargo clippy --workspace --all-targets --all-features -- -D warnings`;
  - `cargo test --workspace --all-features`;
  - the target matrix: `wasm32-wasip1` and `wasm32-unknown-unknown` builds of the crates plan.md §10 lists;
  - `cargo xtask deps`, the dependency firewall (not written yet);
  - `cargo deny check` (advisories, licenses, sources, duplicate crypto crates) and `cargo audit`;
  - `pnpm install --frozen-lockfile`, `pnpm -r typecheck`, `pnpm -r test` and `pnpm audit`;
  - the example's browser test (`pnpm --filter example test:e2e`) against Chromium.
- **Nightly:** fuzz targets, the Cloudflare quick-tunnel test, and `cargo audit` against the latest advisory database.
- **Repository settings:** Dependabot for Cargo, npm and Actions; pinned toolchains (`rust-toolchain.toml`, `packageManager`); actions pinned by commit hash.

Until then, run these before every merge:

```sh
cargo fmt --check
cargo clippy --workspace --all-targets --all-features -- -D warnings
cargo test --workspace --all-features
cargo build --target wasm32-wasip1 -p siggy-proto -p siggy-guard -p siggy-room -p siggy-room-pk -p siggy-room-webauthn \
  -p siggy-admission -p siggy-admission-pow -p siggy-relay-core
cargo build --target wasm32-unknown-unknown -p siggy-proto -p siggy-guard -p siggy-room -p siggy-room-pk -p siggy-room-webauthn \
  -p siggy-room-client -p siggy-admission -p siggy-admission-pow -p siggy-relay-core -p siggy-binding -p siggy-e2e -p siggy-client
cd ts && pnpm -r typecheck && pnpm -r test && pnpm --filter example test:e2e
```

### 3.4 Planned: simplification pass

**Status:** planned, not started. It runs after WP9, on a go-ahead. Still planned and not started (2026-12-05).

**Why.** WP8 closed several Low findings of the independent review (§4.2) with timing rules in the E2E receive path.

- Each rule is sound on its own.
- Together they form a stack of interacting windows (600, 600, 60 and 30 s) that both SDKs must match exactly, and that forced knock-on rules elsewhere.
- Most of them defend against one attacker: the relay, replaying recorded envelopes to derail a rendezvous. The relay can do that more simply by dropping envelopes.

**Principle,** to be stated in core §18: the relay can always deny service. The protocol resists denial of service by the relay alone only where that costs nearly nothing: a field or a single check, not a rule that other rules must work around.

**Remove:**

| Rule | Where | Why it can go |
|---|---|---|
| Reference time: a `hello` under a new key must not be older than the one that pinned the live key | core §10.1 "Hello freshness", §10.5 step 7, receiving state; Rust `OpenError::BeforeReference` and `Pinned.reference`; the TS equivalents | It only stops the relay replaying a `hello` recorded in the last 600 s, which costs at most one `rendezvous_timeout`. |
| Pinning restriction: only a `hello`, or an `offer` at a responder that is not negotiating, may pin a new key | core §10.5 "New keys" and steps 4, 6 and 8; Rust `Pinning`, `CannotPin`, `Held`; TS `pinning` | Waiting-key rotation (kept) already bounds how long envelopes sealed to a receiver's key stay usable: at most 600 s without contact, plus `rendezvous_timeout` after it. |
| Its knock-ons: holding the fragments of an offer under a new key, and resending `candidates` with every resend of the offer | core §10.5, §11.5, §13.3; both sessions and both drivers | They exist only because of the pinning restriction. |
| Cache of new keys that failed decryption | core §10.5 "Cost of new keys" (MAY) | The 16 per second cap alone bounds the CPU cost. |
| Role contention counts only fresh replacements | core §13.2 | Without it, the relay can replay recent `hello`s to cause a false report and a 60 s back-off. The report says the role *may* be in use elsewhere. |

**Keep:**

- forward secrecy (ephemeral keys, session keys) and the SAS commit-reveal;
- `hello.sent_at` with the 600 s bound: one field and one check, which bounds how old a replayed greeting can be;
- rotation of a waiting peer's key every 600 s, which bounds replays and a waiting device's key exposure;
- the cap of 16 key agreements per second with new keys. It now applies to every receiver, since without the pinning restriction any receiver may compute one;
- canonical X25519 keys, the 2⁵³ − 1 integer range, the SAS `not_started` failure, timers before inputs (WP9), the Rust SAS reset on abandonment, the TS guard against a repeated `handover`, and the Rust driver's in-order sending.

**What changes:**

- **Wire format:** nothing. `Envelope`, `AAD` and `SignalMessage` stay as they are.
- **Spec:**
  - core §10.1, §10.5, §11.5, §13.2, §13.3 and §13.5.
  - §18 "Session freshness" states the limit plainly: the relay can derail a rendezvous by replaying envelopes recorded within the life of the receiver's current key, as it can by dropping envelopes.
- **Code:**
  - Rust: `crates/e2e` endpoint and `crates/client` session;
  - TS: `ts/packages/client/src/e2e/crypto.ts`, `session/session.ts` and `session/driver.ts`.
- **Vectors:** regenerate the `open` cases in `e2e.json` (the `pinning` and `held_first` fields, and `BeforeReference`).
- **Tests:**
  - delete the tests of the removed rules;
  - keep the regression tests of the kept ones;
  - add tests that pin the accepted limits. A replayed recent `hello` costs at most one `rendezvous_timeout`. A recorded envelope sealed to an expired key is discarded.
- **Status:** in §4.2, WP7a item 1 becomes "fixed by waiting-key rotation; replays within the key's life accepted (§3.4)", and item 4 becomes "accepted (§3.4)".

**Size:** one work package covering the spec, both SDKs and the vectors, with the local checks of §3.3. It removes roughly a third of the receive-path rules added in WP2 and WP8, and most of the subtlety the two SDKs have to match.

### 3.5 Planned: passkeys through `pk` rooms only

**Status:** done (2026-12-05). The scheme is removed as the table below lists, and the build of steps 1 to 4 is in the tree: the derivation in `siggy-passkey` and in the TypeScript SDK from `vectors/v1/passkey-keys.json`, the browser ceremony in the TypeScript SDK, the fingerprint in both, and a passkey profile in the example. The plan is kept below as written. W3C-F19 (custody of the PRF output) applies now, and stays best effort as passkey-keys.md §1 says.

**Why.** The project's intent is `pk` rooms only. The `webauthn` scheme, in which the passkey's own P-256 key signs capabilities, predates this work:

- specified in `98f3c72`;
- built in `2396546`, as `crates/room-webauthn`, the SDKs' `webauthn` code, and the example's `eth-passkey` profile.

The security work then hardened it. It is the largest optional surface, and the only part that needs stored state (`room_key`, `signaling_secret`, capabilities) and origin rules. Passkey-derived `pk` rooms (`specs/passkey-keys.md`) give what was meant: one passkey yields every key, including `signaling_secret`, with nothing stored and nothing passkey-related at the relay. That convention is specified but not built.

**Decision:** siggy supports passkeys only through passkey-derived `pk` rooms. The `webauthn` room security scheme is removed.

**Remove:**

| What | Where |
|---|---|
| The scheme's spec | `specs/room-webauthn.md`; its rows in spec.md §2.1 and §3.4; the §19 pointer; the comparison and the "combined" paragraph in passkey-keys.md §7 |
| Relay side | `crates/room-webauthn`; its registration and the `--webauthn-*` flags in `hosts/standalone`; the `webauthn` settings in host-cloudflare.md, host-fastly.md and host-standalone.md |
| Client side | `crates/room-client/src/webauthn.rs`; `ts/packages/client/src/room/webauthn.ts`, and `util/json.ts`, which only it uses |
| Vectors and tests | `vectors/v1/room-webauthn.json` and `dev/vectors/src/room_webauthn.rs`; the `webauthn` tests in `relay-core`, `dev/integration`, `hosts/standalone/tests/wire/webauthn.rs` and the TS SDK |
| Example | the `eth-passkey` profile and its browser e2e flows |
| Scheme-specific core hook | `ClaimContext` in `RoomScheme::claim` (the clock and future skew), which only `webauthn` needs. The future-skew check itself stays in relay-core. |

The removal is about 4 600 lines, a third of them tests, plus about 1 000 lines of vectors.

**Build:**

1. **Derivation in both SDKs.** Given a 32-byte `root`, a label and a generation, derive `room_sk`, both `peer_sk`s and `signaling_secret` (passkey-keys.md §2). Then mint short-lived capabilities locally (§3) and build the bundle in memory.
   - Rust (`crates/room-client`) takes the root from the application, since native platforms reach PRF through their own authenticator APIs.
   - Vectors from fixed roots go in `vectors/v1/passkey-keys.json`, which passkey-keys.md §8 then cites.
2. **A browser PRF helper in the TS SDK:**
   - registration with the `prf` extension, checking `prf.enabled`, and a discoverable credential (`residentKey: "required"`), so that `get()` needs no stored credential ID;
   - evaluation with the fixed input `"siggy/v1/root"` and `userVerification: "required"` (§1).

   Add `residentKey: "required"` to passkey-keys.md §1: it is what makes the flow storage-free.
3. **The fingerprint** of §6 in both SDKs, so users can check that two devices derived the same rooms.
4. **An example profile, `passkey-pair`,** replacing `eth-passkey`:
   - two devices that share one synced passkey meet in a pair room (§4);
   - each device keeps only its own name and its partner's, which are app data and not secret;
   - the page shows the fingerprint;
   - browser e2e runs with the CDP virtual authenticator's PRF support where Chromium offers it. Otherwise it supplies a fixed root through a test hook, and says so.

**Update:** spec.md §2.1, §3.4, §19 and Appendix C; passkey-keys.md; plan.md (D24, the crate table, tests, milestones); docs/implementation.md; README.md ("Passkey-friendly"); AGENTS.md ("`pk` first, `webauthn` optional"). In this README:

- §2 findings #6 and #11–#13 become "removed with the scheme", and #24 as well, since the scheme is where its UV check lived. The UV rule for PRF stays: passkey-keys.md §1 requires `userVerification: "required"`.
- The same goes for W3C-F1–F4 and F15, TM-F-03 and TM-F-14, and the `webauthn` items of §4.2.
- W3C-F19 (PRF custody) becomes relevant, and stays best effort as passkey-keys.md §1 says.

**Ordering.**

- §3.4 changes the E2E receive path; this plan changes room schemes, the SDKs' room code and the example. They can run in parallel.
- Both regenerate vectors. `dev/vectors/src/fixtures.rs` `other_rooms()` uses a `webauthn` `RoomRef` as a second scheme for channel and message-ID cases. Replace it with a reserved test scheme name (for example `x-test`), and regenerate `e2e.json`, `message-id.json` and `schedule.json` once, after both packages.

**Size:**

- one work package for the removal (specs, both SDKs, relay, vectors, docs);
- one for the build (derivation, PRF helper, fingerprint, example, vectors);
- the local checks of §3.3.

## 4. Status after the fixes

Verification of the fix work packages, at commit `d460c21`. Statuses come from reading the current code, specs and tests, not the plan; the Appendix B experiments were re-run against a release `siggy-relay`; the whole suite was run once. §1–§3 are the pre-fix assessment and plan, kept as written; the current state of each finding is the Status column of §2 and the tables below. WP9 then fixed the residual items that verification found (§4.6); the statuses and §4.4 include it, and the experiments of §4.3 were not re-run for it.

### 4.1 Minor findings (merged away in §2)

| ID | Finding | Status | Evidence |
|---|---|---|---|
| W3C-F3 | Reusing a wallet's passkey as a room authority | **Fixed** | room-webauthn.md §6, §7: dedicated passkey and RP ID recommended; on-chain linkage stated. |
| W3C-F10 | Capability-URL hygiene | **Fixed** | example: 24 h invitations, masked link, post-handover re-key, corrected README wording. The optional out-of-band PIN was not built. |
| W3C-F11 | Insecure transports and non-secure contexts | **Fixed** | SDK refuses non-`https` (loopback aside) and non-secure contexts; `?certHash`/`?binding` dev-only; test `refuses to run in a non-secure context`. |
| W3C-F12 | Subprotocol auth | **Fixed**; the 12 KiB limit **accepted** | the `bearer` credential is barred from the `siggy.auth.` subprotocol: the relay rejects it (test `bearer_token_in_the_subprotocol_is_refused`), and both SDKs refuse it before sending (WP9; tests `a_bearer_credential_never_goes_in_the_subprotocol`, `refuses a bearer credential in the subprotocol before sending`). The no-logging rule covers every intermediary (binding-https-ws.md §2). The proposed 8 KiB token limit is deliberately not adopted: the limit stays 12 KiB with a `SHOULD` under 8 000 characters, which every credential siggy defines meets with a ticket, and operators must pass 12 KiB (binding-https-ws.md §9). |
| W3C-F13 | CORS scope and cookies | **Fixed** | binding-https-ws.md §8; `Cookie` dropped and not logged, `Date` exposed, no Private Network Access opt-in; tests `cookies_are_ignored`, `no_private_network_opt_in`. The `Origin` check for origin-restricted deployments is an operator MUST. |
| W3C-F14 | Clock-skew visibility | **Accepted** (D8) with a diagnostic | the clock stays the OS clock; `Date` is exposed through CORS and the SDKs report the offset; test `clock_skew_reports_the_relays_offset`. The sign mismatch between the SDKs is fixed (WP10): both report device clock minus relay clock, positive when the device is ahead, as spec §9 now states; the Rust test pins both signs, the TS tests `reads the relay's Date after clock_skew` and `a Send refused with clock_skew reports the offset too` pin them in TS. |
| W3C-F17 | Missing privacy considerations | **Fixed** | spec §19.1–§19.5; room-webauthn.md §7; passkey-keys.md §7. |
| W3C-F18 | Fingerprinting (clock offset, PoW timing) | **Fixed** (documented) | spec §19.1. Timestamp coarsening (a MAY) is offered by neither SDK. |
| W3C-F19 | PRF key custody | **Fixed** (spec) | passkey-keys.md §1: zeroization in JS is best effort; non-extractable keys recommended. The PRF is still unimplemented in the TS SDK. |
| OW-F-05 | Guard/admission can be switched off | **Accepted** (operator setting, D8) with a startup warning | `config.rs`; test `startup_warnings`. The warning covers `--guard`, not a public listener without admission. |
| OW-F-06 | Proxy header single-value only | **Fixed** | `source.rs`: exactly one address or the proxy's own; warn once; tests `list_shaped_proxy_headers_are_not_split`, `proxy_header_trusted_only_from_proxy`. |
| TM-F-18 | No blocklist | **Fixed** | `--blocklist` of prefixes and room hashes, reloaded on SIGHUP; checked at accept and every gate; tests `blocklist_prefixes_and_rooms`, `blocked_peers_are_dropped_at_accept`. |
| TM-F-22 | Presence schedule enables IP tracking | **Accepted** (documented) | presence-schedule.md §6. |
| W3C-F21 | Back-forward cache | **Fixed** | example starts a fresh session on `pageshow`; Playwright test. |
| W3C-F22 | Private browsing | **Fixed** | example warns before registering and passes `excludeCredentials`. |

### 4.2 WP7a (independent review of the new cryptography)

| # | Item | Status | Evidence |
|---|---|---|---|
| 1 | Recorded non-hello envelopes from an unseen peer session had no age limit | **Fixed** | spec §10.5, §13.2, §18; a waiting key pair expires every 600 s; only a `hello`, or an `offer` at a non-negotiating responder, pins a new key; tests `a_waiting_peer_starts_a_new_session_every_600_s`, `a_day_old_recording_is_sealed_to_an_expired_key`, `a_recorded_close_from_an_unseen_peer_session_is_discarded`. The late-wake residual (an in-contact key rotated only in the timer pass, after inputs) is fixed in WP9: both sessions apply every due deadline before an input; test `a_suspended_responder_in_contact_does_not_answer_a_day_old_offer` and its TS twin (§4.6). |
| 2 | Rust SAS not reset on abandonment | **Fixed** | `Session::abandon` clears the SAS; test `an_early_sas_step_does_not_disable_the_next_attempts_sas`. |
| 3 | Repeated `handover` in TS | **Fixed** | the repeat is discarded and `SasExchange.start()` is ignored once started; test `a repeated handover after the code appeared changes nothing`. |
| 4 | Relay-triggered false role contention | **Fixed** | only fresh replacements count (a `hello` within 60 s of the clock, or an offer); test `replayed_old_hellos_do_not_count_toward_role_contention`. Replayed offers still count, which spec §13.2 makes explicit (an offer cannot outlive the receiver key it is sealed to). |
| 5 | A SAS that never starts is not reported | **Fixed** | `SasFailure::NotStarted` / `not_started` after 30 s in both SDKs; the example shows it; test `a_responder_reports_not_started_when_step_0_never_comes`. |
| 6 | One X25519 per unknown key | **Fixed** | key agreements with new keys are bounded to 16/s and skip the last 8 failed keys; test `key_agreements_with_new_keys_are_bounded`. The TS residual, one agreement per envelope under the pinned key after a new own session until one was accepted, was confirmed and is fixed in WP9: the pinned key's session keys are derived once per own session, as in Rust; test `derives the pinned key's session keys once per own session, not per envelope` (§4.6). |
| 7 | Non-canonical keys, uint range, ciphertext limits, shipped test hooks | **Fixed** | canonical X25519 key fields; every uint at most 2^53-1 in both SDKs and the relay; `set_max_ciphertext`/`Info.max_ciphertext`; `insecure-test-vectors` off by default, TS `testing.ts` out of the build; tests `step1_non_canonical_key_fields_are_malformed`, `sequence_above_2_pow_53_minus_1_is_rejected`, `build.test.ts`. |
| 8 | `webauthn` `clientDataJSON` parse divergence; login-passkey reuse; captured-vector wording | **Fixed** | both parsers cap nesting at 16 and require finite numbers, with 16/17-deep and 1e300/1e400 vectors; room-webauthn.md §6, §8; tests `client_data_nesting_is_at_most_16_deep`, `client_data_numbers_must_be_finite`. |
| 9 | `RequestProof` not bound to a relay | **Accepted, documented** | spec §9 "Across relays". |

### 4.3 Re-run experiments (Appendix B)

Release `siggy-relay`, on Linux (WSL2), one core for B.3. "Before" is a release build of the reviewed commit `2396546`; "after" is `d460c21`. Throwaway drivers ran outside the repository and were not committed.

**B.1 WebTransport stream flood** (one source opens the auth stream, writes nothing, then floods ~95 further bidi streams).

| | Appendix B | Before (re-run) | After |
|---|---|---|---|
| Credit accepted, 1 session | 114 MB | 114 MB (95 streams) | **65 KB** (1 stream, then blocked) |
| Relay RSS growth, 1 session | +49 MB | +118 MB | **+0.5 MB** |
| Relay RSS growth, 3 sessions | +266 MB | +351 MB | **+1.0 MB** |
| 16 sessions / 17th | not run | — | +3.4 MB; the 17th is refused (per-source cap) |
| Authenticated flood | same as unauth | — | ~18 streams, ~1.3 MB (1 MiB window), closed at `expires_at` |

**B.2 slow-body Send** (400 `POST /send` from one source, one body byte per 8 s), against `--ws-listen 127.0.0.1:18080 --trust-proxy loopback --no-wt`.

| | Appendix B | Before (re-run) | After |
|---|---|---|---|
| Slow connections held | 400, for 70 s | 400, for the whole 70 s run | **16 accepted, closed by 10 s**; the other 384 get 429 at once |
| Idle keep-alive connection | closed ~10 s | closed at 12 s | closed at 10 s |

**B.3 verification costs** (release, one core; medians). The reviewer's 8 KB, 1 143-key `webauthn` credential is now rejected at claim.

| Operation | Appendix B | Before (re-run) | After |
|---|---|---|---|
| `pk` claim | 10.3 µs | 12.8 µs | 12.3 µs |
| `pk` verify, valid | 93.2 µs | 111 µs | 108 µs |
| `pk` verify, bad capability signature | 45.0 µs | 55 µs | 56 µs |
| `webauthn` claim | 6.1 µs | 7.2 µs | 7.2 µs |
| `webauthn` verify, normal `clientDataJSON` | 269 µs | 322 µs | 327 µs |
| `webauthn` verify, 286 keys (2 KB) | 355 µs | 458 µs | **rejected at claim, 0.3 µs** |
| `webauthn` verify, 571 keys (4 KB) | 633 µs | 766 µs | **rejected at claim, 0.3 µs** |
| `webauthn` verify, 1 143 keys (8 KB) | 1 525 µs | 2 085 µs | **rejected at claim, 0.3 µs** |
| same, forged signature | 1 668 µs | 1 954 µs | **rejected at claim, 0.3 µs** |
| largest accepted `clientDataJSON` (1 KiB, ~140 keys) | — | — | 335 µs |
| `pk`/`webauthn` `verify_proof` only (cached per WT session) | — | — | ~54 µs |

The 1 KiB cap (room-webauthn.md §5) bounds the parse before any ECDSA, and the size check is at claim, before the signature. Verifying a credential's own signatures is now done once per WebTransport session, so each later Send costs only the ~54 µs request-proof check.

### 4.4 Suite results

After WP9, at `5d2238e` (the later commit changes only this file), in a clean worktree. At `d460c21` the counts were 691, 784 and 9.

| Check | Result |
|---|---|
| `cargo fmt --check` | clean |
| `cargo clippy --workspace --all-targets --all-features -- -D warnings` | clean |
| `cargo test --workspace --all-features` | **698 passed, 0 failed** (36 binaries) |
| `wasm32-wasip1` / `wasm32-unknown-unknown` builds (plan.md §10 crates) | both build |
| `pnpm install --frozen-lockfile` | clean |
| `pnpm -r typecheck` | clean (2 projects) |
| `pnpm -r test` | **788 passed, 0 failed** (12 files, `@siggy/client`) |
| `pnpm --filter example build` | clean |
| `pnpm --filter example test:e2e` | **10 passed, 0 failed** (Playwright, Chromium) |

### 4.5 What remains

Nothing found reopens a High or Medium finding. Open items, all low or deferred:

- **CI** (§3.3): deferred when this was written. Since then a review of the whole repository added GitHub Actions workflows (fmt, clippy, tests, rustdoc, both wasm targets, the SDK, both end-to-end runs, the Workers host locally), not yet run on GitHub, and the dependency firewall as a test (`dev/integration/tests/firewall.rs`). Still missing: `cargo deny`, `cargo audit`, `pnpm audit` and Dependabot. `cargo audit` was not run here (`time` is at 0.3.47 in `Cargo.lock`).
- **Captured `webauthn` assertions** (moot since the scheme was removed, §0). Only one Chrome assertion (CDP virtual authenticator) is recorded (`vectors/v1/room-webauthn.json`); Safari, Firefox, Android and hardware-key assertions are not captured. room-webauthn.md §8 acknowledges this.
- **Fastly and Cloudflare hosts** were specified (`specs/host-fastly.md`, `specs/host-cloudflare.md`) but not built when this was written. The Workers host has been built since, and is not reviewed (§0); the Fastly host is still not built.
- **Example key storage** wraps the whole bundle under a non-extractable AES-GCM key (`vault.ts`), not the per-key non-extractable `CryptoKey`s W3C-F5 proposed. The SDK signs and encrypts with raw key bytes (passkey-keys.md §1: some derivations need them), so page script can still decrypt the bundle while it runs.
- **`clientDataJSON` numbers within about 1 ulp of the f64 maximum** may parse differently in `serde_json` (no `float_roundtrip`) and in JS `Number()`. Accepted: real authenticators put no numbers in `clientDataJSON`, and both parsers already require finite numbers (room-webauthn.md §5).

Found during WP9, outside its items:


### 4.6 WP9: the residual items

| # | Item (§4.5 before WP9) | Fix | Tests |
|---|---|---|---|
| 1 | A due deadline applied only after the input | Both sessions apply every due time-based transition (authorization expiry, rendezvous timeout, waiting key age, SAS deadline, back-off end) before an input (`session/mod.rs` `on_deadlines`; `session.ts` `#applyDeadlines`) | `a_suspended_responder_in_contact_does_not_answer_a_day_old_offer`; TS `deadlines come before inputs: a suspended responder in contact does not answer a day-old offer` |
| 2 | The Rust session clock was monotone | The OS time given with each input is used as given, for `sent_at`, freshness and deadlines, as in TS. A monotone clamp would also have frozen every timer while the OS clock was behind; now a step back only delays the deadlines set before it | `a_clock_step_back_still_gives_hellos_a_peer_accepts` (1 000 s back) |
| 3 | W3C-F12: `bearer` in the subprotocol | Both SDKs refuse it before sending: Rust `TransportError::Refused` (`bad_request`), TS a `bad_request` `SiggyError` | `a_bearer_credential_never_goes_in_the_subprotocol`; TS `refuses a bearer credential in the subprotocol before sending` |
| 4 | Worker paths unused by the example | The example solves `pow` with the SDK's Worker solver and runs the driver's timers from `workerTimers()`; the SDK's worker scripts are served from its origin; one Trusted Types policy, `siggy-workers`, passes only their URLs; the CSP adds `worker-src 'self'` and `trusted-types siggy-workers`, no `blob:` | e2e `keypair-schedule over HTTPS + WebSocket, through a relay that requires pow` (`--pow-bits 8 --send-pow-bits 4`), the timer worker in every flow, no CSP violations |
| 5 | TS: one X25519 per envelope under the pinned key after a new own session | Derived once per own session and cached, as in Rust | `derives the pinned key's session keys once per own session, not per envelope` |
| 6 | TS: `Info.max_ciphertext` applied after the first seals | The TS driver holds deliveries until the first `Info` read answers, at most `INFO_WAIT` (2 s). The Rust driver had no race (it delivers `Subscribed` after the read); its bound is now 2 s too | TS `knows the deployment's ciphertext limit before the first offer is sealed`; `the_ciphertext_limit_is_known_before_the_first_seal` |
| 7 | HTTP connections past `expires_at` (the WebSocket analog of OW-F-02) | A non-upgraded HTTP/1.1 connection lives at most 60 s, and a response write that stalls for 10 s closes it (host-standalone.md §5.2, §5.3) | wire `a_client_that_never_reads_its_responses_is_closed`, `http_connections_end_at_their_maximum_age` |
| 8 | `--retry-threshold` above `--max-pending-handshakes` | Refused at startup (`LimitsError::RetryThreshold`) | `limits_flags_and_validation` (config tests) |
| 9 | Stale facts | plan.md §5.3 checked against the code's defaults (Send body 49 235 B, `W`/`F`, first contact, new rows); binding-webtransport.md §2: 57 683 bytes; presence-schedule.md §7 and passkey-keys.md §8: the real vector file, or none yet | – |

### 4.7 WP10

| Item | Fix | Tests |
|---|---|---|
| Upgraded WebSocket sessions left the connection ceilings (found by WP9) | The connection's `ConnectionPermit` moves into the WebSocket session on upgrade, so an established session counts against `--max-connections` and `--max-sockets-per-source` until it closes, as a WebTransport session does (host-standalone.md §5.2, §5.3) | wire `websocket_sessions_keep_their_connection_slots`, which failed before the fix |
| The SDKs reported the clock offset with opposite signs | Both report device clock minus relay clock, positive when the device is ahead (core §9) | `clock_skew_reports_the_relays_offset` (both signs); integration `sdk_with_a_wrong_clock_reports_clock_skew`; the TS driver tests |

### 4.8 After the merge (2026-12-05)

The fixes were merged into the tree that had grown the doorbell, the transport seam and the Workers host (§0). The merged standalone relay was measured again, and the suites run, on Linux (the development sandbox, 24 cores) unless said otherwise.

**The experiments,** with the programs of `dev/experiments` (README there), which do what the reviewers' throwaway drivers did, against a release `siggy-relay`:

| Experiment | §4.3 "after" | Merged tree |
|---|---|---|
| B.1, credit one unauthenticated session gets | 65 KB, 1 stream, then blocked | 49 152 B written in 16 KiB writes on 1 stream, the next write blocked (the 64 KiB window) |
| B.1, relay RSS growth, 1 / 3 / 16 sessions | +0.5 MB / +1.0 MB / +3.4 MB | +0.95 MB / +0.6 MB / +3.2 MB (from 7.9 MB at rest; memory is not returned between rounds) |
| B.1, a 17th session from the same source | refused | refused (the WebTransport session request rejected) |
| B.2, 400 slow Sends from one source | 16 taken and closed by 10 s; 384 get 429 at once | 16 taken, each answered 400 at 10.0 s; 384 answered 429 at once; none held at 70 s |
| B.2, idle keep-alive connection | closed at 10 s | closed at 10.0 s |
| B.3, `pk` claim / verify valid / bad capability signature | 12.3 / 108 / 56 µs | 13.3 / 75.4 / 37.7 µs |
| B.3, `webauthn` claim / verify, normal credential | 7.2 / 327 µs | 7.5 / 265 µs |
| B.3, `webauthn` with 2, 4 and 8 KiB `clientDataJSON` | rejected at claim, 0.3 µs | rejected at claim, 0.2 to 0.3 µs |
| B.3, largest accepted `clientDataJSON` (1 KiB) | 335 µs | 285 µs |
| B.3, `verify_proof` only (cached per WebTransport session) | ~54 µs | 38 µs (`pk` and `webauthn`) |

B.3 ran pinned to one core (`taskset -c 0`); its absolute numbers depend on the machine, and only their order and the claim-time rejections are compared.

**The doorbell under the fixes' defences** (host-standalone.md §7, doorbell-relay.md §4): Listen and Ring take the source gate, Ring before its body and within the Send body time; both pass the timestamp window with its future skew and the nonce cache; Listen keeps its TCP connection's places, refuses `bearer` in the subprotocol, bounds its writes by `expires_at`, and has the ping budget. Both SDKs read the doorbell's offers from `DoorbellInfo`, so a relay that requires proof of work on Listen and Ring still brings peers together (tests in both SDKs and an end-to-end flow). The Workers host: host-cloudflare.md §4 lists what it shares and what has no equivalent there; its channel objects refuse a repeated Connect or Listen while they remember it.

**Suites,** at the merged tree:

| Check | Result |
|---|---|
| `cargo fmt --check`, `cargo clippy --workspace --all-targets --all-features -D warnings`, rustdoc `-D warnings` | clean (Windows host) |
| `cargo test --workspace --all-features` | 789 passed, 0 failed, 20 ignored, on the Windows host and on Linux |
| `pnpm -r typecheck` | clean |
| `pnpm -r test` | 865 passed, 3 skipped (13 files) |
| example end to end, standalone relay | 13 passed |
| example end to end, Workers host run locally | 9 passed, 4 skipped (WebTransport, and the second relay that requires `pow`, which is a standalone relay) |
| `hosts/cloudflare/test-local.sh` (wire cases and the Rust doorbell against the Worker) | passed |
| `wasm32-wasip1`, `wasm32-unknown-unknown` builds of the CI list | both build |

### 4.9 The doorbell and the Workers host (2026-12-05)

The fixes of the review of the doorbell and the Workers host ([doorbell-and-workers.md](doorbell-and-workers.md) §8.1), each in a commit of its own with a test that failed before it:

| # | Fix | Test | Experiment, before → after |
|---|---|---|---|
| 26 | Workers: a ping budget per socket (a burst of 4, then one per 15 s) in its attachment, so hibernation does not refill it; a socket over it is closed with `bad_request` | `pings_are_bounded_per_socket`; wire `a_ping_flood_on_connect_is_closed`, `a_ping_flood_on_listen_is_closed` (both hosts) | 2 000 frames on one Connect: 2 000 reached the object, socket open → 7, closed with 4400. On a Listen, spelled with a space: 2 000 → 5, closed |
| 30 | relay-core reads the daily allowance first and counts a request only once it is authenticated and admitted | `requests_without_credentials_do_not_spend_the_allowance` | allowance 100, 200 each of `Info`, `DoorbellInfo` and forged Sends from one source: a real Listen and Ring from elsewhere then got 503 → subscribed and 202 |
| 31 | WebTransport `Info` answers `unavailable` over the allowance | `info_over_the_allowance_is_unavailable` | – |
| 32 | The ring rate a sliding window of 60 s | `rings_per_minute_hold_in_every_minute` | one ring a second: 11 in the first minute → 6 |
| 33 | The ping budget at one per 15 s after its burst | `ping_budget` | – |
| 34 | Both SDKs keep a Listen granted less than `renew_ahead` to its end | `a_listen_granted_less_than_renew_ahead_is_not_renewed_in_a_loop`, and its TypeScript twin | 50 renewals in 5 s → none |

#39 is documented (host-cloudflare.md §6, the host's README). #36 was fixed after this table (the alarm armed before the socket is accepted), and #28, #29 and #35 on 2026-12-05 (§4.10). Open: #27 and #40, questions for the maintainers (doorbell-and-workers.md §9). Experiments: `dev/experiments` `doorbell-abuse` (README there).

**Suites**, at `da5f344`, the last commit before this table was written in:

| Check | Result (at `da5f344`) |
|---|---|
| `cargo fmt --check`, `cargo clippy --workspace --all-targets --all-features -D warnings`, rustdoc `-D warnings` | clean (Windows host) |
| `cargo test --workspace --all-features` | 796 passed, 0 failed, 22 ignored, on the Windows host and on Linux (789 before; the 2 more ignored are the new cases for another host) |
| `pnpm -r typecheck` | clean |
| `pnpm -r test` | 866 passed, 3 skipped (13 files) |
| example end to end, standalone relay | 13 passed |
| example end to end, Workers host run locally | 9 passed, 4 skipped |
| `hosts/cloudflare/test-local.sh` | passed: 20 wire cases (18 before; the two ping-flood cases are new) and the Rust doorbell rendezvous; no errors logged by the Worker |
| `wasm32-wasip1`, `wasm32-unknown-unknown` builds of the CI list, and the Workers host for `wasm32-unknown-unknown` | build (Linux) |

### 4.10 The doorbell's open questions, answered (2026-12-05)

Three of the questions of [doorbell-and-workers.md](doorbell-and-workers.md) §9, answered after that review and carried out by the code's authors (§0: not reviewed since):

| # | Change | Tests | Experiment, before → after |
|---|---|---|---|
| 28 (Q2) | The Workers host requires `pow` as it ships: `POW_BITS = "16"`, `SEND_POW_BITS = "10"` in `wrangler.toml`, and the same when the variables are unset; a private deployment sets 0. The local checks write `.dev.vars` on every run, and `hosts/cloudflare/test-local.sh` runs against the shipped policy | `the_shipped_configuration_requires_pow`, `nothing_set_gives_the_defaults` | – |
| 29 (Q3) | The standalone host's Listen ceiling (host-standalone.md §7): at most a quarter of `--max-connections` in all (`--max-listens`) and 4 per source with the IPv6 factors (`--max-listens-per-source`), refused with `rate_limited` before authentication; a Listen admitted by `pow` lasts `--pow-listen-age`, an hour under `--public` | `listens_are_counted_per_source_and_in_all`, `listen_ceiling_flags_and_the_public_listen_age`; wire `listens_have_a_ceiling_per_source_and_in_all` | A.4 below |
| 35 (Q4) | A listener on the doorbell alone returns to the presence schedule, at its slowest level and from its next slot, after 5 minutes without a healthy doorbell subscription, whatever the reason, and to the doorbell alone once one is healthy again (doorbell.md §8, `doorbell_down`); in both SDKs | `five_minutes_without_a_healthy_doorbell_bring_back_the_schedule`, `the_fallback_ends_when_listening_ends`, `on_demand_falls_back_to_the_slowest_schedule_while_the_doorbell_is_down`, `the_fallback_is_for_on_demand_sessions_only`, and their TypeScript twins | – |

**A.4 again** (doorbell-and-workers.md Appendix A): on Linux, a release `siggy-relay --ws-listen 127.0.0.1:18080 --trust-proxy loopback --no-wt --doorbell --max-connections 64 --max-listen-age 300`, and `doorbell-abuse hold URL 4 16 90`: 16 Listens from each of 4 loopback sources, held 90 s, and a Connect from a fifth source at the start and at the end.

| Run | Listens held | Refused | The fifth source's Connect | After 90 s |
|---|---|---|---|---|
| Before the ceiling | 64 of 64, in 0.0 s | none | refused, at once and after 90 s | 64 of 64 still open |
| With the ceiling's defaults (16 in all, 4 per source) | 16 | 48, with HTTP 429 | subscribed, at once and after 90 s | 16 of 16 still open |
| With `--max-listens-per-source 16` (only the total binds) | 16 | 48, with HTTP 429 | subscribed, at once and after 90 s | 16 of 16 still open |

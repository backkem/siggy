# siggy example: browser-to-browser WebRTC chat

A small vanilla TypeScript + Vite app that connects two browsers with WebRTC
through a siggy relay, using [`@siggy/client`](../../packages/client). The
relay only ever sees ciphertext. Once the data channel is up, the peers hand
signaling over to it (spec §14) and close their relay connections. The chat
then runs peer to peer.

It demonstrates two ways to share a room:

| Profile | Room | Who signs capabilities | Presence |
|---|---|---|---|
| **Key pair drives timing** (`keypair-schedule`) | `pk`, sent in an invitation link | a throwaway Ed25519 room key, offline | presence schedule, max level 5 |
| **Passkey pair** (`passkey-pair`) | `pk`, derived from a passkey on both sides | each browser, with the room key the passkey derives | presence schedule, max level 5 |

The invitations follow the guidance of spec §4.1: invitations last 24 hours,
the guest joins only after a click, both sides show the short authentication
string after handover, and the host re-keys after the first handover, so the
link is effectively single use.

## Run it locally

You need Rust (cargo), Node ≥ 22.18 and pnpm 10.

```sh
# 1. The relay: plain ws:// on loopback (browsers allow it from http://localhost).
#    --dev-cert also starts WebTransport with a self-signed 14-day certificate
#    and prints its SHA-256 hash. --doorbell offers the relay's doorbell (the
#    `?doorbell=on` choice below).
cargo run -p siggy-host-standalone -- --trust-proxy loopback --ws-listen 127.0.0.1:4443 --dev-cert --doorbell

# 2. The app (from ts/). `dev` builds the SDK first, then starts Vite.
pnpm install
pnpm --filter example dev                      # http://localhost:5173
```

To use WebTransport as well, pass the certificate hash that the relay printed:

```sh
VITE_SIGGY_CERT_HASH=<hex from "Certificate SHA-256:"> pnpm --filter example dev
```

In development (`vite` dev server) you can also open
`http://localhost:5173/?certHash=<hex>` without restarting Vite, and pick the
binding with `?binding=auto|ws|wt`. Production builds ignore both query
parameters (W3C-F11): a crafted link must not pin a certificate or choose a
binding. There, choose the binding on the start page.

Open `http://localhost:5173` (use `localhost`, not `127.0.0.1`: WebAuthn needs
a domain as its RP ID). Create an invitation, then open the link in another
browser, profile or private window, and click Join.

### Build order

`@siggy/client` resolves to the SDK's compiled `dist/`, so the SDK must be
built before the app is typechecked, served, built or tested. The `dev`,
`build`, `typecheck` and `test:e2e` scripts do this for you: each runs `sdk`
(`pnpm --filter @siggy/client build`) first. When running `vite` or `tsc`
directly, run `pnpm --filter example sdk` beforehand. `pnpm -r build` from
`ts/` also builds the SDK first, because the workspace dependency orders it.

### Configuration

| Variable | Default | Meaning |
|---|---|---|
| `VITE_SIGGY_WS_URL` | `http://127.0.0.1:4443` | HTTPS + WebSocket base URL (binding 0) |
| `VITE_SIGGY_WT_URL` | `https://127.0.0.1:4433` when a hash is set | WebTransport base URL (binding 1) |
| `VITE_SIGGY_CERT_HASH` | none | hex SHA-256 of the relay's dev certificate, passed as `serverCertificateHashes` |

Both URLs go into the bundles as relay hints, WebTransport first (spec §13).
Each browser uses the first hint whose binding it supports and has chosen. The
standalone relay serves both bindings from one broker, so a WebSocket peer and
a WebTransport peer still meet. The same variables set the production build's
`connect-src` (below). Plain `http:` is accepted only when `VITE_SIGGY_WS_URL`
itself is a plain loopback URL, as in development.

Behind a Cloudflare quick tunnel (host-standalone.md §6), set
`VITE_SIGGY_WS_URL=https://<random>.trycloudflare.com`.

### Scripts

| Script | What it does |
|---|---|
| `sdk` | build `@siggy/client` (run first by `dev`, `build`, `typecheck` and `test:e2e`) |
| `dev` | Vite dev server on `http://localhost:5173`, without a Content Security Policy |
| `build` | typecheck, then production build into `dist/`, with the policy in a `<meta>` |
| `preview` | serve `dist/` on `http://localhost:4173`, with the policy as a header |
| `typecheck` | strict `tsc` over the app and the e2e tests |
| `test:e2e` | end-to-end browser test (see below) |

## The profiles

### Key pair drives timing (`src/profiles/keypair-schedule.ts`)

1. The host calls `createPkRoom` (room-pk.md §4). A fresh Ed25519 room key
   signs one capability per role, valid for 24 hours, and is then destroyed.
   A random `signaling_secret` is shared by both bundles. Nothing touches a
   network.
2. The host keeps the initiator bundle, encrypted (see Security notes). The
   responder bundle becomes the invitation: `http://localhost:5173/#<base64url bundle>`.
3. Both peers follow the presence schedule (presence-schedule.md).
   `phase = KeySchedule.presencePhase()` comes from the room's key material,
   so every room gets its own slot lattice and the relay cannot compute it. A
   waiting peer is connected from 5 s before to 25 s after each slot of its
   level. It moves up one level every two slots, up to level 5 (every 16
   minutes).
4. The UI counts down to the next presence window, from the driver's
   `presence` status and `presence` events. The host may close the tab
   and later choose "Wait in my room again" on the start page. The two peers
   meet at the next common slot without agreeing on a time.
5. After the first handover, the host creates another room the same way,
   valid for 7 days, and sends the guest its bundle (Re-keying, below).

### Passkey pair (`src/profiles/passkey-pair.ts`)

Two browsers that hold one synced passkey (a platform keychain or a password
manager carries it to both) reach each other with nothing paired: no
invitation, no link, no re-key. This is specs/passkey-keys.md, the only way
passkeys reach siggy: every room is an ordinary `pk` room, and the relay
sees nothing of the passkey.

1. Each browser is named, and told its partner's name, on the start page:
   for example `laptop` and `phone` on one, `phone` and `laptop` on the
   other. The names are not secret and are kept in `localStorage`.
2. "Create a passkey" registers one with the SDK's `registerPasskey`
   (discoverable, user verification required, the PRF extension checked);
   "Use my passkey" evaluates it with `passkeyRoot`: the PRF input
   `siggy/v1/root`, no credential ID, the UV flag checked. Either gives the
   32-byte root, held in memory only.
3. The root derives the pair room `siggy.example/pair/<a>/<b>` (the names in
   bytewise order; `a` is the initiator) and the passkey's fingerprint for
   this app, which the page shows: two browsers that show the same
   fingerprint hold the same passkey. The root is wiped afterwards; the
   room's keys stay in memory while the page is open.
4. Each browser mints its own capability, valid for an hour, and a fresh one
   a minute before it ends, starting a new session with it. Nothing about the
   room is stored: closing the page forgets it, and using the passkey again
   derives it again.
5. Both follow the presence schedule, as the key-pair profile does; with the
   doorbell on, the initiator waits on the doorbell alone and the responder
   rings.

### The doorbell

With the doorbell chosen on the start page (or `?doorbell=on` in a development
build, which production builds ignore like `?binding=`), the peers use the relay's doorbell (specs/doorbell.md, specs/doorbell-relay.md),
which the relay must offer (`siggy-relay --doorbell`; the Workers host offers it
by default):

- The host waits on the doorbell alone (presence `onDemand`): after its own
  first attempt of 30 s it holds one Listen on the relay and nothing on the
  signaller. The doorbell pill shows `listening`.
- Both peers choose it on the start page: the invitation carries nothing in
  its query, so a link cannot change how the app connects (W3C-F11).
- The guest keeps its profile's presence and rings on arrival. The host hears
  the ring, checks its tag, and comes to the signaller at once: the two meet in
  a fraction of a second instead of at the next common slot.

Both run this app, so each knows the other rings, and a waiting peer with a
healthy doorbell lets its schedule rise to level 6 (doorbell.md §8).

### Joining

The invitation fragment is the guest's `CredentialBundle`, exactly as in spec
§4.1 (`https://app.example/join#<credential-bundle>`). The app picks the
profile from the bundle's `room_scheme`. Nothing identifying the room appears
in the path or query.

Opening the link connects to nothing. The page reads the fragment, removes it
from the address bar, and shows a confirmation: the relay's host, which it
flags when it is not this app's configured relay, when the invitation
expires, the room fingerprint, and what joining reveals (the guest's IP
address to the relay and to the inviter). Only the Join button starts the
driver. Link previews and prefetchers that load the page therefore neither
use up the invitation nor reveal anything to the relay. A production build
cannot connect to a relay outside its `connect-src`, so the page says so and
disables Join for such an invitation.

### Short authentication string

After handover the SDK runs the SAS exchange (spec §10.6) and reports the
8-character code with a `sas` event. Both sides show it, with a prompt to
compare it with the contact over another channel. On `sasFailed` the code is
withdrawn, including after it appeared, and the page warns not to trust the
connection. Every connection is a new session, so a reconnect shows a new
code.

### Re-keying

After the first handover in the invitation's room, the host sends the guest
a bundle for a fresh room over the data channel (`src/rekey.ts`). Both keep
that room for later sessions and drop the invitation's room, so nobody waits
in it any more: the invitation is effectively single use (spec §4.1 MAY).

The messages are this app's own, sent with `driver.sendApplication` after
handover: siggy `application` messages on the `siggy-signaling` data channel,
sealed under the session keys like all signaling there. Both are canonical
CBOR:

```cddl
rekey   = ["siggy-example-rekey", 1, bundle: bstr]           ; host → guest: canonical(CredentialBundle) for the guest's role in the fresh room
rekeyed = ["siggy-example-rekeyed", 1, room: bstr .size 32]  ; guest → host: SHA-256(canonical(RoomRef)) of the room the guest stored
```

- The guest accepts `rekey` only after handover, and only for a bundle of the
  same room scheme, for the responder role, unexpired, for another room, and
  with exactly the relay hints it already uses, so a re-key cannot move it to
  another relay. It stores the room, then answers `rekeyed`.
- The host switches only on a `rekeyed` that names the room it sent. It then
  replaces the invitation's room with the fresh one in storage.
- A connection lost between the two messages leaves the host in the
  invitation's room, and the host re-keys again at the next first handover.
  If the guest had already stored the fresh room by then, the two no longer
  meet: the guest opens the invitation link again.
- Other application messages are ignored.

### Errors

- `roleContention`: "This invitation is in use elsewhere", with the time the
  driver tries again (spec §13.2).
- `clockSkew`: "Your clock is about N s off", from the relay's `Date` where
  the binding exposes it (spec §9). Nothing adjusts the clock.
- `expired`: "Invitation expired" (or "This room expired"); the driver has
  stopped.
- After handover, when the peer leaves or the connection drops, the page
  offers to wait again (host) or rejoin (guest), in the room's current form.

## Security notes

- **Secrets travel only in the URL fragment**, which browsers never send to a
  server. The page reads it once and removes it from the address bar and the
  current session-history entry with `history.replaceState`, before any other
  work. That keeps it out of screenshots taken later and out of the back and
  forward buttons. It does **not** remove the visit that global history has
  already recorded, which history sync may carry to other devices, and
  browser extensions with access to tab URLs see the fragment. The link also
  stays in the chat or mail that carried it, and in clipboard history. The
  page sets `referrer: no-referrer`.
- **No invitation is ever stored.** The guest keeps its invitation in memory
  until it joins, and stores only the fresh room from the re-key. The host
  sees the link only on the page that created it, masked until it clicks
  Reveal, and can copy it; the page says "Anyone with this link can join as
  your guest until …". After the re-key the link is dropped from the page.
- **Each browser's own room credentials are encrypted at rest** in IndexedDB
  (`src/vault.ts`): AES-256-GCM under a key the browser generates as a
  non-extractable `CryptoKey` and stores beside the records. What this
  protects against:
  - storage inspectors, dumps and backups of site data, and extensions or
    tools that read stored values without running script in the page: they
    see ciphertext;
  - script exporting the key: it cannot.

  What it does not protect against:
  - script running in the page (an XSS, a compromised dependency, an
    extension that injects script): it can ask the browser to decrypt. The
    Content Security Policy below is the defense there;
  - a complete copy of the browser profile: browsers write a stored
    `CryptoKey`'s bytes into their IndexedDB files, so the copy holds the key
    too. The encryption helps against partial copies, such as synced or
    exported `localStorage`.

  The SDK signs and encrypts with raw key bytes, so a room's credentials are
  decrypted into memory while it is used. "Forget" deletes this browser's
  copy only: the credentials stay valid until they expire.
- **The app never logs bundles, keys, SDP or candidate addresses.** The
  protocol log shows steps and states only. The e2e test checks that the
  bundle never reaches the console or the log, and that no bundle or
  invitation secret is readable anywhere in `localStorage`, `sessionStorage`
  or IndexedDB.
- **Before handover, leaving the page stops quietly**, so the other peer keeps
  waiting. After handover it sends `close` over the data channel. A page
  restored from the back-forward cache (`pageshow` with `persisted`) starts a
  fresh session, with new ephemeral keys (W3C-F21).
- **Timers and proof of work run in Web Workers** (`src/workers.ts`), which
  browsers do not throttle in a hidden tab (presence-schedule.md §6,
  admission-pow.md §5): the driver gets `workerTimers()`, and admission is a
  `PowProvider` in `"worker"` mode. The provider solves whatever `pow` the
  relay's `Info` offers, and sends nothing to a relay that offers none. The
  workers run the SDK's own scripts (`POW_WORKER_SOURCE`,
  `TIMER_WORKER_SOURCE`), which the build serves from the app's origin as
  `siggy-pow-worker.js` and `siggy-timer-worker.js`.

### Content Security Policy

Production builds carry a strict policy (W3C-F20, TM-F-07). `vite build`
puts it in a `<meta>`, and `vite preview` also sends it as a header, the only
way to set `frame-ancestors`:

```text
default-src 'self'; script-src 'self'; worker-src 'self';
connect-src 'self' <each relay origin> <ws: or wss: origin of the WebSocket relay>;
object-src 'none'; base-uri 'none'; form-action 'none';
require-trusted-types-for 'script'; trusted-types siggy-workers;
frame-ancestors 'self'
```

`connect-src` comes from the `VITE_SIGGY_*` variables (`src/relay-urls.ts`),
so the page can reach its own relays and nothing else. The app sets text
only through the DOM, never `innerHTML`. Its one Trusted Types policy,
`siggy-workers` (`src/workers.ts`), exists because the `Worker` constructor
takes only a `TrustedScriptURL` under `require-trusted-types-for`: it returns
the exact URLs of the two worker scripts and throws for anything else, and
`trusted-types` allows no other policy. The workers come from the app's origin, so
`worker-src` needs no `blob:`. The dev server has no policy, because Vite's
hot reload injects inline code.

A real deployment should send the policy as a response header too. For a
relay at `relay.example`, with nginx:

```nginx
add_header Content-Security-Policy "default-src 'self'; script-src 'self'; worker-src 'self'; connect-src 'self' https://relay.example wss://relay.example; object-src 'none'; base-uri 'none'; form-action 'none'; require-trusted-types-for 'script'; trusted-types siggy-workers; frame-ancestors 'self'" always;
```

or, for static hosts that read a `_headers` file (Netlify, Cloudflare Pages):

```text
/*
  Content-Security-Policy: default-src 'self'; script-src 'self'; worker-src 'self'; connect-src 'self' https://relay.example wss://relay.example; object-src 'none'; base-uri 'none'; form-action 'none'; require-trusted-types-for 'script'; trusted-types siggy-workers; frame-ancestors 'self'
```

Add the WebTransport origin (`https://relay.example:4433`, say) when the relay
serves one on another port. Serve the page with no third-party script: any
script on the invitation page can read the fragment.

## Modules

| File | Role |
|---|---|
| `src/main.ts` | Routing and the session controller. The start page lists this browser's rooms and creates invitations. `#fragment` shows the join confirmation; the fragment is cleared after reading. Runs the re-key and restarts sessions (reconnect, back-forward cache). |
| `src/profiles/profile.ts` | The shared `Profile` interface (`draftInvite`, `plan`, `freshRoom`), `PeerPlan` (bundle, validated client, presence mode, relay selection, display facts), and the invitation and storage helpers. |
| `src/profiles/keypair-schedule.ts` | The `pk` room created offline, with presence-schedule timing. |
| `src/profiles/passkey-pair.ts` | The passkey pair: the names, the ceremony (or, in the test build only, the root from `?passkeyRoot=`), the pair room derived from the root, the fingerprint, capabilities minted each hour. |
| `src/bytes.ts` | Hexadecimal and a room's identity as text: the SDK exports no byte utilities. |
| `src/profiles/index.ts` | The invitation profiles; maps a bundle's `room_scheme` to its profile. |
| `src/rekey.ts` | The re-key messages and the guest's checks on a fresh room. |
| `src/vault.ts` | Encrypted records in IndexedDB under a non-extractable AES-GCM key. |
| `src/relay.ts` | Relay configuration, the relay hints for bundles, the binding choice (auto/ws/wt) turned into `SelectRelayOptions`, and which relay a bundle leads to. |
| `src/relay-urls.ts` | The configured relay URLs, shared with `vite.config.ts` for `connect-src`. |
| `src/workers.ts` | The SDK's `pow` solver and timers in Web Workers, started through the `siggy-workers` Trusted Types policy. |
| `src/worker-urls.ts` | The worker script names and the policy name, shared with `vite.config.ts`. |
| `src/peer.ts` | Runs one peer. It uses `SignalingDriver.fromBundle` with `rtcPeerConnectionFactory`, and adds a negotiated `chat` data channel (id 1, beside `siggy-signaling` id 0). The driver's events feed the log, the SAS, the alerts and the countdown. |
| `src/ui.ts` | DOM rendering: start page (with the passkey pair's card), join confirmation, session page (alerts, security code, masked invitation, status pills, facts, countdown, protocol log, chat), and messages. |
| `vite.config.ts` | The Content Security Policy: a `<meta>` in production builds and a header from `vite preview`. Serves the SDK's worker scripts from the app's origin. |
| `e2e/harness.ts` | Starts `siggy-relay` (cargo build, plain ws on loopback, `--dev-cert` for WebTransport, optional extra flags such as `--pow-bits`), builds the app and serves it with `vite preview`, and launches the system Chromium through playwright-core. |
| `e2e/example.test.ts` | The browser tests (see below). |

## End-to-end test

```sh
pnpm --filter example test:e2e      # builds the SDK and the relay first
```

The test uses `node:test` and `playwright-core` with the system Chromium at
`/usr/bin/chromium` (override with `CHROMIUM_PATH`); it downloads no browsers.
It runs against a production build behind `vite preview`, with its Content
Security Policy. Each case opens browser contexts for a host and a guest:

- `keypair-schedule` over HTTPS + WebSocket, and over WebTransport;
- `keypair-schedule` over HTTPS + WebSocket through a second relay that
  requires `pow` (8 bits on Connect, 4 on Send), with its own build of the
  app: the solves run in the SDK's worker, a plain-string `Worker` and any
  other Trusted Types policy are refused;
- `keypair-schedule` where the host creates the invitation, closes its tab,
  the guest arrives and waits, and the host resumes from the start page;
- `keypair-schedule` where, after the re-key, the guest leaves, the host
  waits again in the fresh room, a third browser opens the old invitation and
  reaches nobody, and the guest rejoins from the start page;
- the passkey ceremony in one tab, through Chromium's CDP WebAuthn virtual
  authenticator with the PRF extension (`hasPrf`, ctap2.1, internal transport,
  resident key, user verification): a passkey is registered and evaluated,
  the fingerprint is shown, and after a reload the same passkey gives the
  same fingerprint and room, with nothing but the names stored;
- the passkey pair: two browser contexts that hold one passkey meet with
  nothing paired. A virtual authenticator makes its PRF secret at
  registration and never hands it out (the protocol's `getCredentials` and
  `addCredential` do not carry it), and it belongs to one tab, so two
  contexts cannot share a passkey: this case uses a second build of the app
  with its test hooks (`VITE_SIGGY_TEST_HOOKS=on`), which takes the root from
  `?passkeyRoot=` instead of a ceremony. The derivation and the rendezvous
  are real; the ceremony is the previous case's;
- a synthetic back-forward cache restore, which starts a fresh session;
- the Content Security Policy header and `<meta>` from `vite preview`, and
  the worker scripts it serves;
- a production build ignoring `?certHash`, `?binding` and `?doorbell`, and
  holding no code that reads `?passkeyRoot`;
- the doorbell: the host waits on the doorbell alone, the guest opens the
  invitation and rings; the test prints, and bounds at two seconds, the time
  from the guest page's navigation to its data channel opening;
- interoperability: the Rust SDK waits on the doorbell (`dev/integration`,
  `doorbell::a_rust_waiter_is_rung_by_a_typescript_page`, built and started
  by the test) and a page rings it; the Rust side checks the ring and opens
  the page's greeting and offer. The Rust SDK has no WebRTC, so this case ends
  at the offer. It prints the time from the page's navigation to the offer.

The connection cases check that:

- opening the invitation makes no relay request or WebSocket until Join is
  clicked, and the confirmation shows the relay host and the expiry;
- the invitation keeps its secret in the fragment only, masked on the host's
  page, and the guest clears it from the address bar;
- both peers open the data channel, complete handover and close their relay
  connection;
- both show the same security code, and a reconnect shows a new one;
- both move to the fresh room, and the old invitation no longer reaches the
  host;
- the peers exchange chat messages both ways;
- no bundle or invitation secret is readable in storage, and the vault key is
  non-extractable;
- both run their timers in the SDK's timer worker;
- no page error or Content Security Policy violation occurs.

Chromium runs with `--allow-loopback-in-peer-connection` and with mDNS host
candidates disabled, so two peers on one machine connect without STUN.

Set `SIGGY_E2E_VERBOSE=1` to print both protocol logs. Also set
`SIGGY_E2E_SCREENSHOTS=<dir>` to save screenshots.

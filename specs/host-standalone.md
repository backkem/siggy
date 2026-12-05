# siggy host profile: standalone relay

- **Extends:** siggy core protocol v1 ([spec.md](../spec.md))
- **Implementation:** built (`hosts/standalone`, the `siggy-relay` binary); no Admit, so no tickets, and configuration by flags and environment variables only.
- **Bindings:**
  - WebTransport ([binding-webtransport.md](binding-webtransport.md));
  - HTTPS + WebSocket ([binding-https-ws.md](binding-https-ws.md)), optional; either or both.

## 1. Runtime

```text
Rust, native
QUIC + HTTP/3 + WebTransport           (UDP)
HTTP/1.1 + WebSocket                   (TCP; optional)
in-memory subscription table
```

- Subscriptions and counters live in process memory and end with their connections. No database or KV store is used.
- A standalone relay is a single node. Both peers of a room must reach the same process.

## 2. Secrets and configuration

| Item | Source | Notes |
|---|---|---|
| `K_channel` | random at start, or a key file | Channels only live as long as connections. |
| `K_ticket` | key file | Random at start is acceptable only if no paid or metered grant is offered (core §7.5). |
| Admission policy and scheme secrets | configuration file | As the enabled scheme documents list them. |
| TLS certificate | PEM files | Must be acceptable to browsers. |

For development, a self-signed certificate valid for at most 14 days can be pinned with WebTransport `serverCertificateHashes`.

Configuration files are not room state. The no-persistent-state rule is about rooms and signaling.

## 3. Behavior

- **Info, Admit and Connect sessions** follow the binding. Admit and Connect sessions are accepted before authentication, which arrives on their first stream; the per-source session limit covers them from the end of their handshake (§5.3). Admit reaches third parties with an ordinary HTTP client.
- **Delivery:**
  - Each Connect session is registered under its channel in the in-memory table.
  - Send publishes to every session registered under the destination channel.
  - A session that does not keep up with its deliveries is closed with `slow_consumer`.
- **Duplicate suppression:** each channel remembers its most recent `message_id`s for a short time (core §9).
- **Lifetime:** each session closes at `expires_at` with `session_expired`. The timer starts when Connect succeeds. It covers everything the relay then waits for: writing the reply, opening the WebTransport delivery stream and writing `Subscribed`. A client that withholds stream credit or stops reading is still closed at `expires_at`.
- **Verified sessions.** WebTransport sends inherit the Connect's credential (binding-webtransport.md §6). The relay verifies that credential's own signatures once, at Connect, and each send's request proof separately. Every other check of core §6.3 runs on every send: the timestamp window, the claim, the permission, the expiry, admission, the proof and the repeat check (§5.6). The shortcut applies only to the exact credential bytes the Connect carried.

## 4. Serving both bindings

A standalone relay MAY serve both bindings from one process.

- Both bindings share one broker and one `K_channel`, so they share one channel namespace. A peer on WebTransport and a peer on WebSocket meet in the same room.
- The same relay can therefore reach browsers without WebTransport support. A bundle lists both of its hints (core §13).

Rules for the WebSocket listener:

- **TLS.** It MAY listen on plain HTTP only on a loopback or private interface, behind a TLS-terminating proxy or tunnel. Anywhere else it MUST terminate TLS itself.
  - Plain HTTP is never implied off loopback. On a loopback address, trusting a proxy (`--trust-proxy`) implies it. On a private address, the operator MUST ask for it explicitly (`--ws-plain`); otherwise the listener terminates TLS, or refuses to start without a certificate.
  - Other hosts on a private network can read plain HTTP. Operators SHOULD prefer loopback.
- **Client address.** Behind a proxy or tunnel, per-source counters use the client address the proxy reports (for example `CF-Connecting-IP`). The relay trusts that header only on connections from the configured proxy; otherwise every client would share one address and one limit.
  - The header MUST carry exactly one client address, as `CF-Connecting-IP` and `X-Real-IP` do. A list such as an `X-Forwarded-For` chain is not split: which element is the client depends on the proxies in front. The relay then counts the request as the proxy's own and logs a warning once.
  - A repeated header, or a value that is not an IP address, is treated the same way.
  - Trusting `loopback` trusts every process on the machine, including other users'.
- **Lifetime.** The relay enforces connection lifetime (core §15) with its own timers, exactly, without relying on pings.
- **Refused bodies.** Before refusing a Send or a Ring it has admitted (§5.3: `too_large`, or a missing or malformed `Siggy-Auth`), the relay reads the rest of its body and discards it, up to 256 KiB and for at most 2 s. Answering with request bytes still unread makes the connection end in a reset, and a client still writing the body would see the reset instead of the answer (RFC 9112 §9.6). A body declared longer than 256 KiB is not read: its sender may see a reset.
- **Pings.** The relay ignores `{"type":"ping"}` frames and WebSocket control pings up to a budget: a burst of 4, then one every 15 seconds: the rate binding-https-ws.md §5 and doorbell-relay.md §9 allow. A client that exceeds it is closed with `bad_request`, as binding-https-ws.md §5 provides.
- **Browser access** (binding-https-ws.md §2, §8):
  - every HTTP response carries `Date`, and CORS exposes it with `Siggy-Message-Id`;
  - the relay drops `Cookie` from every request before anything reads it, and never logs it;
  - it never sends `Access-Control-Allow-Private-Network`;
  - a Connect whose `siggy.auth.` subprotocol carries a `bearer` admission credential gets `bad_request`.

## 5. Limits and admission

This host keeps transient counters. It therefore enforces the counter-based limits of core §16:

- messages per second, per source and per room;
- connections per source;
- simultaneous connections per room and role.

It rejects repeated requests (core §9, §5.6 below). It also counts bytes as well as messages, and bounds what a client can hold before it authenticates, per source and in total (core §1, §17.1).

### 5.1 Sources

- A source is an IPv4 address, or an IPv6 address counted at its /64.
- Every per-source limit also applies to the /56 and the /48 of an IPv6 address, at 4 and 16 times the /64's value. One subscriber usually holds a /64 or a /56, and one site a /48. An address-rich client therefore gains a bounded budget, not one per /64.

### 5.2 Defaults

| Limit | Default | What it counts |
|---|---|---|
| Connections per source | 16 | Open WebSocket and WebTransport sessions, authenticated or not |
| TCP connections per source | 32 | Connections to the WebSocket listener, from accept until they close, WebSocket sessions included; not counted for a trusted proxy |
| Sends in flight per source | 16 | Sends and Rings, from before the body is read until the response |
| Connections per room and role | 4 | Authenticated sessions of one role in one room, with room for rollover (core §13.4): 4 + 4 per room |
| Connects per source | 2/s, burst 30 | Connect and Info requests |
| Sends per source | 20/s, burst 60 | |
| Sends per room | 20/s, burst 60 | Both roles together |
| Bytes per source | 128 KiB/s, burst 2 MiB | Envelope bytes of authenticated Sends |
| Bytes per room | 64 KiB/s, burst 1 MiB | Envelope bytes of authenticated Sends |
| Connections in total | 4 096 | TCP and QUIC connections of both bindings, from accept until they close, pending handshakes and WebSocket sessions included |
| Pending QUIC handshakes | 512 | In total |
| Retry threshold | 64 | Pending QUIC handshakes above which a client first validates its address; at most the pending cap |
| Send body time | 10 s | An HTTP Send or Ring body, or a WebTransport `SendRequest` |
| HTTP connection age | 60 s | An HTTP/1.1 connection to the WebSocket listener that has not upgraded to a WebSocket, from accept |
| Response write time | 10 s | How long writing a response on such a connection may stall |
| Remembered requests | 262 144 | Entries of the nonce cache (§5.6), in total: about 14 MiB |

- A request over a limit gets `rate_limited`. A connection over a limit before any request exists is closed, or its WebTransport session is refused with HTTP 429.
- A byte burst MUST hold at least one Send body of the maximum size, or such a Send could never pass.
- The bytes per room bound a room's fan-out: its receivers get at most the connections per room (both roles) times that rate.
- Counting per role keeps a second holder of one role, for example the recipients of a forwarded invitation, from taking the other role's slots (core §16).

### 5.3 Before authentication

- **Accepting.** Every TCP and QUIC connection counts against the total from the moment it is accepted until it closes. A TCP connection also counts against its source, unless it comes from the trusted proxy. A TCP connection that upgrades to a WebSocket keeps both places for the whole session, as a WebTransport session keeps its place in the total.
- **QUIC handshakes.** A handshake counts against the pending cap until it completes, and against its source only once its address is validated. Above the Retry threshold, a client whose address is not validated gets a QUIC Retry first (RFC 9000 §8.1). Packets with a spoofed source address therefore never use up that address's slots. A Retry threshold above the pending cap would refuse handshakes before any Retry, so the relay refuses to start with one.
- **Connection slots per source** are taken only after the QUIC handshake and the WebTransport session request are complete (binding-webtransport.md §2).
- **Transport budget.** QUIC connections get the transport limits of binding-webtransport.md §2: a small budget until Connect succeeds, and room for concurrent sends after.
- **Send and Ring.** A Send, or a Ring of the doorbell (§7), takes its source's send token and in-flight slot before its body is read; a request refused there is answered at once, its body unread, and the connection closes. The body MUST arrive within the Send body time. Otherwise the relay answers `bad_request` and closes the connection.
- **HTTP connections.** An HTTP/1.1 connection that does not upgrade to a WebSocket holds its TCP and global slots for as long as it is open, so its life is bounded as a WebSocket session's is (core §15):
  - at the HTTP connection age, the relay stops reading new requests, finishes the one in progress, and closes the connection, dropping it at most one response write time later;
  - a response write that makes no progress for the response write time closes the connection at once. A client that pipelines requests and never reads the responses therefore cannot hold its slots.

  Neither bound applies after the upgrade: a WebSocket session ends at its `expires_at`.

### 5.4 Blocklist

The operator MAY keep a blocklist file (core §17). It lists:

- source address prefixes: an IPv4 or IPv6 address, with an optional prefix length;
- rooms, as `room:` and the hexadecimal SHA-256 of their `canonical(RoomRef)`.

```text
# one entry per line; '#' starts a comment
198.51.100.7
203.0.113.0/24
2001:db8:bad::/48
room:<64 hex digits>
```

- The relay checks the prefixes on every request and every new connection, and the rooms on every authenticated Connect and Send.
- Behind a trusted proxy, the prefix check uses the address the proxy reports. Otherwise a blocked TCP or QUIC peer is dropped before its handshake.
- A blocked request gets `rate_limited`, like any other exhausted limit.
- The relay reloads the file on `SIGHUP`. A file that fails to parse leaves the previous list in force.
- A room hash reveals nothing to someone who does not already know the `RoomRef`.

### 5.5 Admission

Admission is optional. A standalone relay MAY publish an empty policy.

**Public-good hosting.** A standalone relay runs at a fixed cost, for example on one small server. Its counters give real per-source and per-room limits. Abuse degrades service instead of growing the bill, which makes this the RECOMMENDED profile for free public relays (core §17.1).

**The public preset** (`--public`) configures a relay for anonymous use, after admission-pow.md §5:

- `pow` of 18 bits on Connect, with a 30-second connection age;
- `pow` of 10 bits on Send;
- the conformance test enforced (core §11.6).

Explicit difficulties replace the preset's. The preset refuses to start with the test weakened, or with either difficulty 0.

### 5.6 Repeated requests

The relay keeps a nonce cache (core §9):

- It remembers the `(credential_hash, request_nonce)` of each request that succeeds, for `W + F` seconds. It stores 16 bytes of a hash of the pair and the time the entry expires, nothing else.
- A request whose pair it remembers gets `unauthorized`, on either binding: the cache spans both.
- It records a request only after every other check has passed, just before the request takes effect: the subscription for a Connect, the publish for a Send. A refused request, for example one answered with `admission_required`, is not recorded, and can be retried unchanged. A Send whose publish fails is forgotten again.
- Checking and recording are one atomic step, so of two concurrent identical requests only one succeeds.
- Entries are swept as they expire. When the cache holds its maximum (§5.2), new requests get `rate_limited` until entries expire; the relay never forgets an entry early.
- Like the counters, the cache lives in process memory and ends with the process.

### 5.7 Settings

The core settings of core §9:

| Flag | Default | Allowed | Setting |
|---|---|---|---|
| `--timestamp-window` | 30 s | at most 300 s | `W`: how old a request timestamp may be |
| `--future-skew` | 10 s | at most `W` | `F`: how far ahead of the relay's clock a request timestamp may be |
| `--max-conns-per-room-role` | 4 | | connections per room and role (§5.2) |
| `--max-replay-entries` | 262 144 | | remembered requests (§5.6) |

The relay refuses to start with a setting outside its allowed range.

### 5.8 Operation

- **Startup warnings.** The relay warns when:
  - a development certificate serves an address other than loopback;
  - the conformance test is weakened (`--guard observe` or `off`) on a listener that other hosts reach, directly or through a trusted proxy;
  - plain HTTP runs without a trusted proxy, so all clients share the proxy's limits.
- **Logs.** Without `RUST_LOG`, the relay logs at `info,hyper=warn,quinn=warn,wtransport=warn,rustls=warn`. Dependency traces can record request headers and stream data, including `Siggy-Auth`. Operators MUST NOT enable them in production (binding-https-ws.md §2).
- **`K_channel`.** The relay keeps one copy, zeroized when the relay stops. It clears the copy in its start-up configuration.

## 6. Deployment recipes (informative)

**Public server.**

- Serve WebTransport on UDP 443 and HTTPS + WebSocket on TCP 443, with one certificate:

```text
siggy-relay --public --cert fullchain.pem --key key.pem \
            --ws-listen 0.0.0.0:443 --wt-listen 0.0.0.0:443
```

- List both hints in bundles:

```text
[1, "https://relay.example", null]      ; WebTransport
[0, "https://relay.example", null]      ; HTTPS + WebSocket
```

**Free public relay through a Cloudflare quick tunnel.** No account, no open ports, no certificate to manage:

```text
siggy-relay --public --ws-listen 127.0.0.1:8080 --trust-proxy loopback
cloudflared tunnel --url http://localhost:8080
    → https://<random>.trycloudflare.com
```

- Bundles carry `[0, "https://<random>.trycloudflare.com", null]`.
- Cloudflare terminates TLS and sits in front of the relay. The relay can run on a home machine or a small server.
- A quick tunnel carries HTTP and WebSocket, not WebTransport. The relay serves only the HTTPS + WebSocket binding through it.
- Quick tunnels are meant for testing and demos:
  - the hostname changes on every start;
  - there is no uptime guarantee;
  - Cloudflare limits a quick tunnel to 200 concurrent requests, which likely includes held WebSocket connections.
- Short connection ages (core §15), and the presence schedule's low duty cycle ([presence-schedule.md](presence-schedule.md)), keep a small relay within that limit. The Send body time and the sends in flight per source keep one client from holding many of those requests.
- The tunnel terminates TLS, so it sees every request header. The no-logging rule of binding-https-ws.md §2 covers it: `Siggy-Auth`, `Sec-WebSocket-Protocol` and `Cookie` MUST NOT be logged.
  - Run `cloudflared` at its default log level. Debug logging can record request details.
  - On a named tunnel, add none of these headers to the zone's request logs, such as Logpush fields or custom log fields.

**Stable public relay through a named Cloudflare Tunnel.** This is the same setup with a free Cloudflare account and a tunnel on the operator's own hostname. It keeps the hostname stable, and drops the quick tunnel's limits and test status.

**Behind a reverse proxy on a private network.** The proxy terminates TLS and reports the client address in a single-address header:

```text
siggy-relay --public --ws-listen 10.0.0.5:8080 --ws-plain \
            --trust-proxy 10.0.0.1 --proxy-header x-real-ip
```

## 7. The doorbell (optional)

With `--doorbell` the relay offers the doorbell on its HTTPS + WebSocket listener ([doorbell-relay.md](doorbell-relay.md)); WebTransport answers `not_found` to Listen and Ring (doorbell-relay.md §7.5).

| Option | Default | What |
|---|---|---|
| `--doorbell` | off | Offer Listen, Ring and `GET /v1/doorbell` |
| `--max-listen-age` | 14 400 s | `DoorbellInfo.max_listen_age`; at least 300 |
| `--max-listeners-per-channel` | 4 | Simultaneous Listens per doorbell channel |
| `--max-listens` | a quarter of the connections in total (1 024) | Simultaneous Listens in all, at most the connections in total |
| `--max-listens-per-source` | 4 | Simultaneous Listens per source (a device renewing, and a second one); at most the connections per source |
| `--pow-listen-age` | the Listen age; 3 600 s with `--public` | How long a Listen admitted by `pow` may last; at least 300, at most the Listen age |
| `--rings-per-minute` | 6 | Per room and sender role; 0 = not counted |
| `--daily-allowance` | none | Authenticated and admitted Connects, Listens, Sends and Rings per UTC day before every answer, `Info` and `DoorbellInfo` included, is `unavailable` (doorbell-relay.md §4.5). Requests that anyone can make without credentials (`Info`, `DoorbellInfo`, and requests refused before they are authenticated and admitted) are not counted, so they cannot spend it |

- Listens register in the same broker as Connect sessions, under their doorbell channels, and count against the per-source connection limit. They never take one of the room's signaling slots (`--max-conns-per-room-role`).
- Admission follows the core's lists: `--pow-bits` admits Listen as it admits Connect, conferring `--pow-listen-age`, and `--send-pow-bits` admits Ring as it admits Send. `--public` therefore requires `pow` on both, and a Listen it admits lasts at most an hour.
- **The Listen ceiling.** Listens hold their places for hours, so they have places of their own within the connection limits: at most `--max-listens` in all and `--max-listens-per-source` per source (with the IPv6 factors of §5.1). A Listen over either is refused with `rate_limited` before it is authenticated, and its client keeps its schedule (doorbell.md §8). Waiting devices can therefore never take more than a quarter of the places that signaling needs, and on `--public` holding them costs a `pow` solution per Listen per hour instead of per four hours.
- The relay answers `{"type":"ping"}` with `{"type":"pong"}` on a Listen; WebSocket ping frames are answered by the WebSocket layer. It sends nothing of its own between rings.
- Listen and Ring get the defences of Connect and Send (§5): a Listen keeps its TCP connection's places, refuses a `bearer` credential in the `siggy.auth.` subprotocol, bounds every write by its `expires_at`, and closes a client whose pings exceed the ping budget (each answered ping is a write); a Ring is admitted at the source gate before its body is read, within the Send body time, and counts as a send in flight and against the sends per source. Both are recorded in the nonce cache (§5.6), and both are refused for a blocked address or room (§5.4).
- Rings are counted by number, not in the byte buckets: a ring is at most 32 bytes, and the sends per source and the rings per room and role already bound them.

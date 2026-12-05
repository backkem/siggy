# siggy on Cloudflare Workers

The siggy relay as a Cloudflare Worker, in Rust ([specs/host-cloudflare.md](../../specs/host-cloudflare.md)):
the signaller and the doorbell over HTTPS + WebSocket. The front Worker runs
relay-core as it is; one Durable Object per channel holds that channel's
WebSockets through the hibernation interface. Both are this crate,
`siggy-host-cloudflare`, built for `wasm32-unknown-unknown` with Cloudflare's
[`worker`](https://github.com/cloudflare/workers-rs) crate. The Worker has no
JavaScript of ours: its only JavaScript is the glue `worker-build` generates.

| Part | Where |
|---|---|
| Front Worker: routes, relay-core, the internal requests | `src/front.rs` |
| Channel objects `SignalChannel` and `DoorbellChannel` | `src/objects.rs` |
| Variables and the `K_CHANNEL` secret | `src/config.rs` |
| What the objects keep in memory | `src/channel.rs` |
| Bindings, migrations, build command | `wrangler.toml` |

## Tools

Node.js 22.18 or later, pnpm 10, `curl` (for `test-local.sh`), and the Rust
tools below.

```sh
rustup target add wasm32-unknown-unknown
cargo install --locked worker-build@0.9.0 wasm-bindgen-cli@0.2.130
export WASM_BINDGEN_BIN="$(command -v wasm-bindgen)"   # so worker-build downloads nothing
cd hosts/cloudflare && pnpm install                     # wrangler, pinned in package.json
```

`wasm-bindgen-cli` must be the version of the `wasm-bindgen` crate in
`Cargo.lock`. `wasm-opt` is off (`Cargo.toml`); to shrink the Worker, install
binaryen's `wasm-opt`, set `WASM_OPT_BIN` to it, and remove `wasm-opt = false`.

## Run it locally

No Cloudflare account is needed: `wrangler dev` runs the Worker and its
Durable Objects in workerd on this machine.

```sh
cd hosts/cloudflare
# A made-up K_CHANNEL for local runs. .dev.vars is ignored by git. Add
# POW_BITS=0 and SEND_POW_BITS=0 to it to run without proof of work.
printf 'K_CHANNEL=%s\nLOG_OBJECT_EVENTS=on\n' "$(head -c 32 /dev/urandom | od -An -tx1 | tr -d ' \n')" > .dev.vars
pnpm exec wrangler dev --ip 127.0.0.1 --port 8787       # builds with worker-build, then serves
```

The relay is then at `http://127.0.0.1:8787` (`/v1/info`, `/v1/doorbell`,
`/v1/r/pk/connect` …). The example app takes it as `VITE_SIGGY_WS_URL`.

The checks, from the repository root:

```sh
hosts/cloudflare/test-local.sh                            # wire cases and the Rust doorbell rendezvous, proof of work as shipped
(cd ts && SIGGY_E2E_RELAY=cloudflare pnpm --filter example test:e2e)   # two Chromium peers through the Worker, without proof of work
```

`test-local.sh` ends with what the channel objects did (with
`LOG_OBJECT_EVENTS=on`): an object that starts while holding sockets has woken
from hibernation.

The processor time of the relay pipeline per request, natively and in V8:

```sh
cargo run --release -p siggy-host-cloudflare --example cpu
cargo build --release -p siggy-host-cloudflare --example cpu --target wasm32-wasip1
node hosts/cloudflare/cpu-wasi.mjs target/wasm32-wasip1/release/examples/cpu.wasm
```

## Deploy

With the deployer's own Cloudflare account. The Free plan suffices: its
Durable Objects must be SQLite-backed, which `wrangler.toml` declares; the
relay never writes their storage.

```sh
cd hosts/cloudflare
pnpm exec wrangler login
pnpm exec wrangler deploy                                 # builds, uploads, creates the two Durable Object classes
head -c 32 /dev/urandom | od -An -tx1 | tr -d ' \n' | pnpm exec wrangler secret put K_CHANNEL
```

The Worker answers `internal` to every request until `K_CHANNEL` is set.

As `wrangler.toml` ships, the deployment requires proof of work: `POW_BITS`
16 on Connect and Listen, `SEND_POW_BITS` 10 on Send and Ring (core §21: this
host keeps no per-source counters, specs/host-cloudflare.md §4). Clients read
the offers from `GET /v1/info` and `GET /v1/doorbell` and solve them; both
SDKs do. A private relay, or a test, sets both to `0`.
It is then at `https://siggy.<account>.workers.dev`; bundles carry
`[0, "https://siggy.<account>.workers.dev", null]` as their relay hint.

### What a deployer sets

| Name | Kind | Default | Meaning |
|---|---|---|---|
| `K_CHANNEL` | secret | none: required | 32 random bytes as 64 hex digits; derives every channel (core §8). Keep it: a new one moves every room to new channels. |
| `POW_BITS` | variable | `16` | `pow` difficulty required on Connect and Listen; 0 admits without it |
| `SEND_POW_BITS` | variable | `10` | `pow` difficulty required on Send and Ring; 0 admits without it |
| `POW_CONNECTION_AGE` | variable | `30` | connection age the `pow` Connect offer grants, seconds |
| `MAX_CONNECTION_AGE` | variable | `60` | default connection age, seconds (at least 30) |
| `TIMESTAMP_WINDOW` | variable | `30` | how old a request may be (`W`), seconds (at most 300) |
| `FUTURE_SKEW` | variable | `10` | how far ahead a request may be (`F`), seconds (at most `TIMESTAMP_WINDOW`) |
| `MAX_CIPHERTEXT` | variable | `49152` | largest ciphertext, bytes |
| `GUARD` | variable | `enforce` | ciphertext conformance test: `enforce`, `observe`, `off` |
| `INFO` | variable | `on` | serve `GET /v1/info` |
| `CONNECTIONS_PER_CHANNEL` | variable | `4` | simultaneous Connects per signaling channel (exact) |
| `DOORBELL` | variable | `on` | offer the doorbell (Listen, Ring, `GET /v1/doorbell`) |
| `MAX_LISTEN_AGE` | variable | `14400` | Listen age, seconds (at least 300) |
| `LISTENERS_PER_CHANNEL` | variable | `4` | simultaneous Listens per doorbell channel (exact) |
| `RINGS_PER_MINUTE` | variable | `6` | rings per minute per room and sender role (best effort) |
| `LOG_OBJECT_EVENTS` | variable | off | `on` logs the channel objects' events as counts (diagnostics) |

Variables go in `[vars]` of `wrangler.toml` or the dashboard. A malformed one
makes the Worker answer `internal` and log which variable is wrong.

### Logs

The relay logs no `RequestAuth`, envelope, ring or channel name. Workers Logs
and Logpush are off in `wrangler.toml`. A deployer who turns them on MUST
exclude the `Siggy-Auth` and `Sec-WebSocket-Protocol` request headers
(host-cloudflare.md §6): they carry the room's credentials.
`wrangler tail` (and any Tail Worker) shows each request's headers: the
platform redacts `Siggy-Auth` by default, but not `Sec-WebSocket-Protocol`,
which carries a browser's credential. Do not tail a deployment that strangers
use, or treat what it prints as secret.

### Check a deployment

The checks above take the deployment's base URL instead of a local one. They
read its offers from `GET /v1/info` and `GET /v1/doorbell` and solve the
`pow` it asks, as a client does. A deployment counts every request against
its daily allowance, its owner's and its users': run each once, one at a time.

```sh
export RELAY=https://siggy.<account>.workers.dev        # or the deployment's custom domain
SIGGY_WIRE_RELAY=$RELAY cargo test -p siggy-host-standalone --test wire remote:: -- --ignored --test-threads 1
SIGGY_DOORBELL_RELAY=$RELAY cargo test -p siggy-integration-tests --test suite \
  doorbell::a_peer_waiting_on_another_hosts -- --ignored --nocapture
(cd ts && SIGGY_E2E_RELAY=$RELAY pnpm --filter example test:e2e)
# A measure, not a check: a Listen's opening, and one held with no client frame for 10 minutes, then rung.
SIGGY_WIRE_RELAY=$RELAY SIGGY_WIRE_QUIET_SECS=600 cargo test -p siggy-host-standalone --test wire measure:: -- --ignored --nocapture
```

Every request is signed with the machine's clock and the relay refuses one
more than 30 s old or 10 s ahead (`clock_skew`, core §9): the machine that
runs them needs a synchronized clock. Compare it with the `Date` header of
`curl -sI $RELAY/v1/info`.

# siggy, the paranoid signaller

Private, permissionless WebRTC signaling.

siggy helps two peers find each other and set up a WebRTC connection, then gets out of the way. It never learns what they said and keeps nothing.

## What it does

- **Permissionless.** A room is a key pair made offline. No accounts, no registration, no room database.
- **End-to-end encrypted, with forward secrecy.** SDP, ICE candidates and app signaling are sealed between the peers under keys from a fresh X25519 exchange per session. A room secret stolen later doesn't decrypt recorded sessions. The relay forwards ciphertext only, and rejects anything that looks like plaintext.
- **Checkable.** After connecting, both peers can show a short code. Matching codes mean nobody sits in between, not even someone holding the invitation.
- **Stateless.** The relay checks signed requests, routes each one to a private channel per room and role, and forgets. Once the peers' data channel is up, signaling moves there and the relay connection closes.
- **Discreet.** Relay URLs never carry room identifiers or credentials.
- **No meeting time needed.** Peers who come online at different times follow a presence schedule derived from the room's keys, and a waiting peer can be rung awake through a doorbell that carries no payload.
- **Keys from a passkey.** One passkey's PRF output derives every room, key and secret a user's devices need, so two devices holding the same passkey reach each other with nothing paired. The relay never sees the passkey: the rooms are ordinary `pk` rooms.
- **Pluggable.** Room security and admission are extensions. Proof of work is built; API keys and payments are specified.
- **No TURN or STUN.**

## How it works

```text
Peer A ──signed connect──▶ relay ◀──signed connect── Peer B
Peer A ──encrypted offer / answer / ICE via relay──▶ Peer B
Peer A ════ WebRTC direct; signaling moves to a data channel ════ Peer B
relay connections close
```

## Status

Early. The protocol is specified, and the implementation works end to end. Nothing is published to a package registry, and breaking changes are likely.

Built:

- the core protocol and the `pk` room scheme;
- passkey-derived keys ([specs/passkey-keys.md](specs/passkey-keys.md)): the derivation in Rust (`siggy-passkey`) and TypeScript, and the browser ceremony in the TypeScript SDK;
- end-to-end encryption;
- proof-of-work admission, inline (Connect, Send, and the doorbell's Listen and Ring);
- WebSocket and WebTransport bindings;
- a standalone relay, with per-source counters and a ceiling on long-held Listens;
- a Cloudflare Workers relay, in Rust, which requires proof of work as it ships;
- the doorbell, a wake-up with no payload for a waiting peer, on both relays (over HTTPS + WebSocket) and in both SDKs;
- Rust and TypeScript client SDKs;
- a browser example app.

Specified, not built yet:

- the Fastly host;
- Admit and tickets, and with them proof of work as a grant;
- API-key, payment and upstream admission (`bearer`, `x402`, `mpp`, `cashu`, `upstream`);
- the doorbell on Nostr relays ([specs/doorbell-nostr.md](specs/doorbell-nostr.md), an outline) and on WebTransport (not specified).

The security reviews in [docs/security/](docs/security/) cover the relay, the SDKs and the example, and, separately, the doorbell and the Workers host. Their README's §0 says what each read and what changed since; findings are open unless it says otherwise.

## Try it locally

You need Rust 1.88 or later (1.91 for the Workers host), Node 22.18 or later, and pnpm 10. The end-to-end test also needs Chromium (at `/usr/bin/chromium`, or wherever `CHROMIUM_PATH` says). The commands are for Linux and macOS.

```sh
# Relay: WebSocket on 127.0.0.1:4443, plus WebTransport with a dev certificate.
# --trust-proxy loopback lets the WebSocket listener serve plain HTTP on loopback,
# where a proxy would normally terminate TLS (specs/host-standalone.md §4).
cargo run -p siggy-host-standalone -- --trust-proxy loopback --ws-listen 127.0.0.1:4443 --dev-cert --doorbell

# Example app on http://localhost:5173. Open it in two browser windows.
cd ts && pnpm install && pnpm --filter example dev
```

To run a public relay, follow the recipes in [specs/host-standalone.md](specs/host-standalone.md) §6. They use `--public`, which requires proof of work on Connect, Send, Listen and Ring and keeps the plaintext guard enforced.

Tests, from the repository root:

```sh
cargo test --workspace --all-features                  # Rust, including client-server tests and the test vectors
(cd ts && pnpm install && pnpm -r test)                # TypeScript SDK (builds the Rust relay for its integration tests)
(cd ts && pnpm --filter example test:e2e)              # two Chromium peers, end to end
hosts/cloudflare/test-local.sh                         # the Workers host under its local runtime, proof of work as shipped
```

`POW_BITS=0 SEND_POW_BITS=0 hosts/cloudflare/test-local.sh` runs the Workers host without proof of work. The Workers host has its own tools, and needs no Cloudflare account to run locally: see [hosts/cloudflare/README.md](hosts/cloudflare/README.md), which also says how to deploy it. The checks run in continuous integration as [.github/workflows/](.github/workflows/) lists them.

## Using it from another project

Nothing is published to crates.io or npm. Depend on this repository at a fixed revision: a Cargo git dependency with `rev = "<commit>"` for the Rust crates, and for the TypeScript SDK what [ts/packages/client/README.md](ts/packages/client/README.md) describes.

## Repository

| Path | Contents |
|---|---|
| `crates/` | Protocol crates, `siggy-passkey`, and the Rust client SDK (`siggy-client`, with features `ws` and `webtransport`) |
| `hosts/standalone` | `siggy-relay`, the standalone relay |
| `hosts/cloudflare` | The relay on Cloudflare Workers: a Rust Worker and Durable Objects ([README](hosts/cloudflare/README.md)) |
| `ts/packages/client` | `@siggy/client`, the TypeScript SDK |
| `ts/apps/example` | Example app: rooms from a passkey, and key-pair rooms on a presence schedule |
| `dev/` | Client-server tests, the cross-language test-vector generator, a timing model of rendezvous (`siggy-rendezvous-model`), and the security reviews' experiments (`siggy-experiments`) |
| `vectors/v1/` | Test vectors shared by the Rust and TypeScript implementations |

## Read more

- [spec.md](spec.md): the core protocol.
- [specs/](specs/): extensions, including room security schemes, bindings, hosts, admission schemes and client conventions.
- [docs/implementation.md](docs/implementation.md): how the code is organized.
- [docs/security/](docs/security/): security and privacy reviews.
- [AGENTS.md](AGENTS.md): how to contribute.

## Security

Please report vulnerabilities privately, as [SECURITY.md](SECURITY.md) describes.

## Contributing

Issues and pull requests are welcome. The spec is the source of truth: change it first, then the code. [AGENTS.md](AGENTS.md) has the rules.

## Licence

Licensed under either of [Apache License 2.0](LICENSE-APACHE) or [MIT](LICENSE-MIT), at your option: the Rust crates and the TypeScript packages alike.

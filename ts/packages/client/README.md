# @siggy/client

The TypeScript client of siggy: it lets two peers that share a room's keys find each other through a siggy relay, sets up a WebRTC connection between them with every signaling message end-to-end encrypted, and moves signaling onto a data channel once that connection is up.

The protocol is in [spec.md](../../../spec.md) and [specs/](../../../specs/); the browser example in [ts/apps/example](../../apps/example) uses everything below.

## Runtime

- ES modules only, ES2022.
- Browsers with WebRTC; WebTransport where the browser has it, WebSocket otherwise.
- Node 22 or later for the parts that need no WebRTC (global `fetch` and `WebSocket`).
- The type declarations use `Uint8Array<ArrayBuffer>`: TypeScript 5.7 or later, with the `DOM` library.

## Using it in a project

The package is not published to any registry, npm included, and is marked `"private"` so that it cannot be published by accident. A project depends on it from this repository, at a fixed revision.

The package needs a build step (TypeScript to `dist/`), so a project depends on a tarball built from a checkout pinned to a revision:

```sh
# Once per revision you take, in a checkout of this repository (pnpm 10, Node 22 or later):
git checkout <revision>
cd ts && pnpm install --frozen-lockfile && pnpm --filter @siggy/client build
cd packages/client && pnpm pack       # siggy-client-0.1.0.tgz: dist/, src/ and both licence texts

# In your project, with the tarball kept beside it (for example in vendor/):
pnpm add ./vendor/siggy-client-0.1.0.tgz
```

The tarball is the revision: keep it, or rebuild it from the same revision, and the dependency does not move. Its own dependencies (`@noble/ciphers`, `@noble/curves`, `@noble/hashes`, at fixed versions) come from your registry as usual.

A git dependency on the subdirectory (`pnpm add "git+https://github.com/backkem/siggy.git#<revision>&path:/ts/packages/client"`) is not offered: it installs the sources without `dist/`, so the import fails, and pnpm would build a git dependency in a subdirectory with npm (it has no lockfile of its own there), which this repository does not use.

## Quick start

One peer makes a room and hands the other its half, as text, for example in the fragment of an invitation link (never in the path or the query: the bundle is secret).

```ts
import { CredentialBundle, SignalingDriver, createPkRoom, rtcPeerConnectionFactory } from "@siggy/client";

// The host: a fresh room, valid for a day, reachable through one relay.
const room = createPkRoom({
  expiry: Math.floor(Date.now() / 1000) + 24 * 3600,
  relays: [{ binding: 0, baseUrl: "https://relay.example" }], // 0: HTTPS + WebSocket
});
const invitation = `https://app.example/#${CredentialBundle.toText(room.responder)}`;

// Each peer, with its own bundle (the guest: CredentialBundle.fromText(location.hash)).
const driver = SignalingDriver.fromBundle(room.initiator, {
  peerConnections: rtcPeerConnectionFactory({ configuration: { iceServers: [] } }),
  presence: { mode: "schedule" },
  onEvent: (e) => {
    if (e.type === "connected") console.log("data channel open; the relay connection is closed");
  },
});
driver.start();
```

## Rooms from a passkey

Two devices that hold one synced passkey derive the same rooms from it, with nothing paired and nothing stored (specs/passkey-keys.md). The relay sees ordinary `pk` rooms.

```ts
import { Role, SignalingDriver, pairRoom, passkeyRoot, registerPasskey, rtcPeerConnectionFactory } from "@siggy/client";

// Once per user: a discoverable passkey with the PRF extension, user verification required.
await registerPasskey({ rpName: "Example notes", userName: "my devices" });

// On each device: one ceremony gives the root (UV checked); the names are the app's.
const root = await passkeyRoot();
const pair = pairRoom("com.example.notes", "laptop", "phone"); // the other device: ("phone", "laptop")
const room = root.room(pair.label);
console.log("passkey fingerprint", root.fingerprint("com.example.notes").text); // the same on both devices
root.destroy();

// A capability minted locally, short-lived; mint a new one before it ends.
const bundle = room.bundle(pair.role, Math.floor(Date.now() / 1000) + 3600, {
  relays: [{ binding: 0, baseUrl: "https://relay.example" }],
});
const driver = SignalingDriver.fromBundle(bundle, { peerConnections: rtcPeerConnectionFactory(), presence: { mode: "schedule" } });
driver.start();
```

The derivation (`PasskeyRoot`, `pairRoom`, `homeLabel`) is the same as the Rust crate `siggy-passkey`'s, checked against `vectors/v1/passkey-keys.json`. An application that gets the root some other way passes its 32 bytes to `PasskeyRoot.fromBytes`.

## What is in it

- **Rooms.** `createPkRoom` (the `pk` scheme, specs/room-pk.md), and rooms derived from a passkey (above).
- **The session**, sans-IO: greeting, offer and answer, candidates and handover (spec §13), sealed with AES-256-GCM under keys from a fresh X25519 exchange per session (spec §9 to §11). `SignalingDriver` runs it against a relay transport and an `RTCPeerConnection`.
- **Presence.** `continuous`, the presence schedule (specs/presence-schedule.md), or `onDemand`: connected only when the doorbell rings, which needs a doorbell. A peer on demand whose doorbell has been down for five minutes waits on the schedule at its slowest level until the doorbell is back (specs/doorbell.md §8).
- **The doorbell** (specs/doorbell.md), a wake-up with no payload: `doorbell: { config: { peerRings: true } }` in the driver's options listens on the relay and rings it.
- **Admission.** Proof of work (specs/admission-pow.md): `PowProvider` solves what the relay's offers ask, on the main thread or, with `PowWorkerSolver`, in a Web Worker.
- **Transports.** HTTPS + WebSocket and WebTransport, chosen from the bundle's relay hints.

The index exports what an application uses. The wire codecs, the key schedule and the relay-side checks are internal.

Not built yet: Admit and tickets (and with them proof of work as a grant), the other admission schemes.

## Secrets

A `CredentialBundle` is the whole of a peer's access to a room: keep it out of URLs' paths and queries, out of logs and out of anything a server sees. A passkey's root is the whole of a user's access to every room derived from it. Secret types print as redacted, and have `destroy()` to wipe their bytes (best effort in JavaScript).

## Stability

0.x: the API and the wire format may change before 1.0.

## Licence

Either of [Apache License 2.0](LICENSE-APACHE) or [MIT](LICENSE-MIT), at your option.

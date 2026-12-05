/**
 * Client–relay integration: the TS SDK against the standalone Rust relay
 * (hosts/standalone, `siggy-relay`) over the HTTPS + WebSocket binding.
 *
 * The relay runs as plain HTTP on loopback behind `--trust-proxy loopback`
 * (host-standalone.md §4). Skipped when `cargo` is unavailable or
 * `SIGGY_SKIP_INTEGRATION` is set; `SIGGY_RELAY_BIN` points at a prebuilt
 * binary instead of building one.
 */

import { spawn, spawnSync, type ChildProcess } from "node:child_process";
import { existsSync } from "node:fs";
import { dirname, resolve } from "node:path";
import { fileURLToPath } from "node:url";

import { afterAll, beforeAll, describe, expect, it } from "vitest";

import { PowProvider } from "../src/admission/pow.js";
import { RingKeys } from "../src/doorbell/keys.js";
import { KeySchedule } from "../src/e2e/keys.js";
import { Ring } from "../src/proto/ring.js";
import { RelayDoorbell } from "../src/transport/relay-doorbell.js";
import type { DoorbellEvent } from "../src/transport/seam.js";
import { AUTH_HEADER, encodeAuth } from "../src/binding/wspost.js";
import { SignalingCrypto } from "../src/e2e/crypto.js";
import { Envelope } from "../src/proto/envelope.js";
import { SiggyError } from "../src/proto/errors.js";
import { messageId } from "../src/proto/hash.js";
import type { RequestAuth } from "../src/proto/request.js";
import { createPkRoom } from "../src/room/pk.js";
import { Ed25519Client } from "../src/room/session-key.js";
import { SignalingDriver, type DriverEvent } from "../src/session/driver.js";
import { buildRequestAuth } from "../src/session/request.js";
import type { RelayEvent } from "../src/transport/transport.js";
import { WebSocketTransport } from "../src/transport/websocket.js";
import { FakeNet, waitFor } from "./helpers/fake-peer.js";

const REPO = resolve(dirname(fileURLToPath(import.meta.url)), "../../../..");
const POW_BITS = 6;

function cargoAvailable(): boolean {
  if (process.env["SIGGY_SKIP_INTEGRATION"] !== undefined) return false;
  if (process.env["SIGGY_RELAY_BIN"] !== undefined) return existsSync(process.env["SIGGY_RELAY_BIN"]);
  if (!existsSync(resolve(REPO, "hosts/standalone/Cargo.toml"))) return false;
  return spawnSync("cargo", ["--version"], { stdio: "ignore" }).status === 0;
}

const enabled = cargoAvailable();

async function startRelay(args: string[]): Promise<{ proc: ChildProcess; url: string }> {
  const bin = process.env["SIGGY_RELAY_BIN"] ?? resolve(REPO, "target/debug/siggy-relay");
  const proc = spawn(bin, ["--ws-listen", "127.0.0.1:0", "--no-wt", "--trust-proxy", "loopback", ...args], {
    cwd: REPO,
    stdio: ["ignore", "pipe", "pipe"],
    env: { ...process.env, RUST_LOG: "warn" },
  });
  const url = await new Promise<string>((resolveUrl, reject) => {
    let out = "";
    const timer = setTimeout(() => reject(new Error(`relay did not start: ${out}`)), 30_000);
    proc.stdout?.on("data", (d: Buffer) => {
      out += d.toString();
      const m = /HTTPS? \+ WebSocket:\s+(\S+)/.exec(out);
      if (m !== null) {
        clearTimeout(timer);
        resolveUrl(m[1] as string);
      }
    });
    proc.stderr?.on("data", (d: Buffer) => void (out += d.toString()));
    proc.on("exit", (code) => reject(new Error(`relay exited with ${code}: ${out}`)));
  });
  return { proc, url };
}

function room() {
  const created = createPkRoom({ expiry: Math.floor(Date.now() / 1000) + 3600 });
  return {
    created,
    a: Ed25519Client.fromBundle(created.initiator),
    b: Ed25519Client.fromBundle(created.responder),
    secret: created.initiator.signalingSecret,
    room: created.room,
  };
}

async function first(conn: { events: AsyncIterable<RelayEvent> }): Promise<RelayEvent> {
  const r = await conn.events[Symbol.asyncIterator]().next();
  if (r.done === true) throw new Error("no event");
  return r.value;
}

describe.skipIf(!enabled)("integration with the standalone relay (siggy-relay)", () => {
  let relay: { proc: ChildProcess; url: string };
  let powRelay: { proc: ChildProcess; url: string };

  beforeAll(async () => {
    if (process.env["SIGGY_RELAY_BIN"] === undefined) {
      const build = spawnSync("cargo", ["build", "-q", "-p", "siggy-host-standalone", "--bin", "siggy-relay"], { cwd: REPO, stdio: "inherit" });
      if (build.status !== 0) throw new Error("cargo build of siggy-relay failed");
    }
    relay = await startRelay([]);
    powRelay = await startRelay(["--pow-bits", String(POW_BITS)]);
  }, 900_000);

  afterAll(() => {
    relay?.proc.kill("SIGTERM");
    powRelay?.proc.kill("SIGTERM");
  });

  it("serves Info with the configured policy", async () => {
    const info = await new WebSocketTransport(relay.url, { allowPlain: true }).info();
    expect(info?.roomSchemes).toContain("pk");
    expect(info?.admission.connect).toEqual([]);
    const powInfo = await new WebSocketTransport(powRelay.url, { allowPlain: true }).info();
    expect(powInfo?.admission.connect[0]?.scheme).toBe("pow");
  });

  it("two TS drivers rendezvous, hand over and leave the relay (spec §13, §14)", async () => {
    for (const target of [relay, powRelay]) {
      const r = room();
      const net = new FakeNet();
      const events: DriverEvent[][] = [[], []];
      const drivers = ([0, 1] as const).map(
        (i) =>
          new SignalingDriver({
            client: i === 0 ? r.a : r.b,
            secret: r.secret,
            transport: new WebSocketTransport(target.url, { pingInterval: 0, allowPlain: true }),
            peerConnections: net.factory(i),
            admission: new PowProvider(),
            onEvent: (e) => events[i]!.push(e),
          }),
      );
      drivers[1]!.start();
      await new Promise((res) => setTimeout(res, 100));
      drivers[0]!.start();
      await waitFor(() => drivers.every((d) => d.phase === "connected"), 20_000);
      for (const ev of events) {
        expect(ev.some((e) => e.type === "connected")).toBe(true);
        expect(ev.filter((e) => e.type === "error")).toEqual([]);
        await waitFor(() => ev.some((e) => e.type === "relay" && e.state === "closed"));
      }
      drivers[0]!.sendApplication(Uint8Array.of(7));
      await waitFor(() => events[1]!.some((e) => e.type === "application"));
      for (const d of drivers) d.stop();
    }
  }, 60_000);

  it("delivers envelopes byte for byte with the expected message id", async () => {
    const r = room();
    const t = new WebSocketTransport(relay.url, { pingInterval: 0, allowPlain: true });
    const ca = await t.connect("pk", await buildRequestAuth({ scheme: r.a, op: "connect" }));
    expect((await first(ca)).type).toBe("subscribed");
    const cb = await t.connect("pk", await buildRequestAuth({ scheme: r.b, op: "connect" }));
    expect((await first(cb)).type).toBe("subscribed");
    // The initiator sends; it seals to the responder's key once it learned it.
    const sa = new SignalingCrypto(r.room, r.secret, 0);
    const sb = new SignalingCrypto(r.room, r.secret, 1);
    const now = Math.floor(Date.now() / 1000);
    sa.open(sb.sealHello(now), now);
    // Only a hello (or an offer) pins a new key (spec §10.5): the responder learned the initiator's key first.
    sb.open(sa.sealHello(now), now);
    const env = sa.seal({ type: "application", data: Uint8Array.of(1, 2, 3) });
    const id = await ca.send(await buildRequestAuth({ scheme: r.a, op: "send", body: env }), env);
    expect(id).toBe(messageId(r.room, env));
    const d = await first(cb);
    expect(d).toEqual({ type: "deliver", envelope: env });
    const opened = sb.open(env, Math.floor(Date.now() / 1000));
    expect(opened?.message).toEqual({ type: "application", data: Uint8Array.of(1, 2, 3) });
    ca.close();
    cb.close();
  });

  it("rejects a plaintext envelope with plaintext_suspected (422)", async () => {
    const r = room();
    const t = new WebSocketTransport(relay.url, { pingInterval: 0, allowPlain: true });
    const text = new TextEncoder().encode(
      "v=0\r\no=- 4611731400430051336 2 IN IP4 127.0.0.1\r\ns=-\r\nt=0 0\r\na=group:BUNDLE 0\r\nm=application 9 UDP/DTLS/SCTP webrtc-datachannel\r\nc=IN IP4 0.0.0.0\r\n",
    );
    const env = Envelope.encode({ senderRole: 0, senderEphemeral: new Uint8Array(32).fill(1), receiverEphemeral: null, sequence: 0, ciphertext: text });
    const err = await t.send("pk", await buildRequestAuth({ scheme: r.a, op: "send", body: env }), env).catch((e: unknown) => e);
    expect(err).toBeInstanceOf(SiggyError);
    expect((err as SiggyError).code).toBe("plaintext_suspected");
  });

  it("rejects clock skew, wrong roles, bad proofs, missing auth and missing admission", async () => {
    const r = room();
    const t = new WebSocketTransport(relay.url, { pingInterval: 0, allowPlain: true });
    const env = new SignalingCrypto(r.room, r.secret, 0).sealHello(Math.floor(Date.now() / 1000));
    const now = Math.floor(Date.now() / 1000);
    const skewed = await buildRequestAuth({ scheme: r.a, op: "send", body: env, now: () => now - 600 });
    await expect(t.send("pk", skewed, env)).rejects.toMatchObject({ code: "clock_skew" });
    const asResponder = await buildRequestAuth({ scheme: r.b, op: "send", body: env });
    await expect(t.send("pk", asResponder, env)).rejects.toMatchObject({ code: "forbidden" });
    const badProof: RequestAuth = { ...(await buildRequestAuth({ scheme: r.a, op: "send", body: env })), proof: new Uint8Array(64).fill(1) };
    await expect(t.send("pk", badProof, env)).rejects.toMatchObject({ code: "unauthorized" });
    await expect(t.send("nope", await buildRequestAuth({ scheme: r.a, op: "send", body: env }), env)).rejects.toMatchObject({ code: "not_found" });

    // No Siggy-Auth header at all.
    const res = await fetch(`${relay.url}/v1/r/pk/send`, { method: "POST", body: new Uint8Array(env), headers: { "content-type": "application/octet-stream" } });
    expect([400, 401]).toContain(res.status);
    // A query string on the path is rejected (core §3.2).
    const auth = await buildRequestAuth({ scheme: r.a, op: "send", body: env });
    const q = await fetch(`${relay.url}/v1/r/pk/send?x=1`, { method: "POST", body: new Uint8Array(env), headers: { [AUTH_HEADER]: encodeAuth(auth) } });
    expect(q.status).toBeGreaterThanOrEqual(400);

    // Connect without the required pow credential: the handshake fails.
    const pt = new WebSocketTransport(powRelay.url, { pingInterval: 0, allowPlain: true });
    await expect(pt.connect("pk", await buildRequestAuth({ scheme: r.a, op: "connect" }))).rejects.toBeInstanceOf(SiggyError);
    const powInfo = await pt.info();
    const ok = await pt.connect("pk", await buildRequestAuth({ scheme: r.a, op: "connect", admission: new PowProvider(), offers: powInfo?.admission.connect }));
    const sub = await first(ok);
    expect(sub.type).toBe("subscribed");
    // A pow-admitted connection gets the short 30 s age (spec §15).
    if (sub.type === "subscribed") expect(sub.expiresAt - now).toBeLessThanOrEqual(31);
    ok.close();
  });
});

describe.skipIf(!enabled)("the relay's doorbell with the standalone relay (specs/doorbell-relay.md)", () => {
  let relay: { proc: ChildProcess; url: string };
  let plain: { proc: ChildProcess; url: string };
  /** The doorbell behind proof of work: Listen as Connect, Ring as Send (host-standalone.md §7). */
  let powBell: { proc: ChildProcess; url: string };

  beforeAll(async () => {
    if (process.env["SIGGY_RELAY_BIN"] === undefined) {
      const build = spawnSync("cargo", ["build", "-q", "-p", "siggy-host-standalone", "--bin", "siggy-relay"], { cwd: REPO, stdio: "inherit" });
      if (build.status !== 0) throw new Error("cargo build of siggy-relay failed");
    }
    relay = await startRelay(["--doorbell"]);
    plain = await startRelay([]);
    powBell = await startRelay(["--doorbell", "--pow-bits", String(POW_BITS), "--send-pow-bits", String(POW_BITS)]);
  }, 900_000);

  afterAll(() => {
    relay?.proc.kill("SIGTERM");
    plain?.proc.kill("SIGTERM");
    powBell?.proc.kill("SIGTERM");
  });

  /** Collects a Listen's events. */
  function listen(t: RelayDoorbell): { events: DoorbellEvent[]; sub: ReturnType<RelayDoorbell["listen"]> } {
    const events: DoorbellEvent[] = [];
    return { events, sub: t.listen((e) => events.push(e)) };
  }

  it("serves DoorbellInfo, and a relay without the doorbell answers 404", async () => {
    const r = room();
    const info = await new RelayDoorbell(relay.url, { client: r.a, allowPlain: true }).info();
    expect(info?.protocols).toEqual(["signaller", "doorbell"]);
    expect(info?.maxListenAge).toBeGreaterThanOrEqual(300);
    expect(await new RelayDoorbell(plain.url, { client: r.a, allowPlain: true }).info()).toBeUndefined();
  });

  it("a Listen is subscribed, answers the browser keepalive, and delivers the peer's ring byte for byte", async () => {
    const r = room();
    const listener = listen(new RelayDoorbell(relay.url, { client: r.a, allowPlain: true }));
    await waitFor(() => listener.events.some((e) => e.type === "subscribed"));
    const sub = listener.events.find((e) => e.type === "subscribed");
    if (sub?.type === "subscribed") expect(sub.expiresAt - Math.floor(Date.now() / 1000)).toBeGreaterThan(300);
    listener.sub.keepalive();
    await waitFor(() => listener.events.some((e) => e.type === "keepaliveAnswered"));
    const keys = RingKeys.fromKeySchedule(new KeySchedule(r.room, r.secret));
    const ring = Ring.encode(keys.ring(1, Math.floor(Date.now() / 1000)));
    await new RelayDoorbell(relay.url, { client: r.b, allowPlain: true }).ring(ring);
    await waitFor(() => listener.events.some((e) => e.type === "delivered"));
    const got = listener.events.find((e) => e.type === "delivered");
    expect(got?.type === "delivered" ? got.bytes : undefined).toEqual(ring);
    listener.sub.close();
  });

  it("behind proof of work, a Listen and a Ring read the doorbell's offers from DoorbellInfo and are admitted (specs/doorbell-relay.md §5.1)", async () => {
    const r = room();
    const info = await new RelayDoorbell(powBell.url, { client: r.a, allowPlain: true }).info();
    expect([info?.policy.listen.length, info?.policy.ring.length]).toEqual([1, 1]);
    // Without admission the relay refuses: the Listen closes unsubscribed.
    const bare = listen(new RelayDoorbell(powBell.url, { client: r.a, allowPlain: true }));
    await waitFor(() => bare.events.some((e) => e.type === "closed"));
    expect(bare.events.map((e) => e.type)).toEqual(["closed"]);
    // With a provider that solves what is offered, both are admitted.
    const listener = listen(new RelayDoorbell(powBell.url, { client: r.a, admission: new PowProvider(), allowPlain: true }));
    await waitFor(() => listener.events.some((e) => e.type === "subscribed"));
    const keys = RingKeys.fromKeySchedule(new KeySchedule(r.room, r.secret));
    const ring = Ring.encode(keys.ring(1, Math.floor(Date.now() / 1000)));
    await new RelayDoorbell(powBell.url, { client: r.b, admission: new PowProvider(), allowPlain: true }).ring(ring);
    await waitFor(() => listener.events.some((e) => e.type === "delivered"));
    listener.sub.close();
  });

  it("refuses a ring under the other role, and a Listen on a relay without the doorbell", async () => {
    const r = room();
    const keys = RingKeys.fromKeySchedule(new KeySchedule(r.room, r.secret));
    // The initiator's credential with the responder's ring: forbidden (§4.3, step 4).
    const err = await new RelayDoorbell(relay.url, { client: r.a, allowPlain: true }).ring(Ring.encode(keys.ring(1, Math.floor(Date.now() / 1000)))).catch((e: unknown) => e);
    expect(err).toBeInstanceOf(SiggyError);
    expect((err as SiggyError).code).toBe("forbidden");
    const refused = listen(new RelayDoorbell(plain.url, { client: r.a, allowPlain: true }));
    await waitFor(() => refused.events.some((e) => e.type === "closed"));
    expect(refused.events.map((e) => e.type)).toEqual(["closed"]);
  });

  it("a driver waiting on the doorbell alone is reached by one that rings, in under two seconds (specs/doorbell.md §8)", async () => {
    const r = room();
    const net = new FakeNet();
    const events: DriverEvent[][] = [[], []];
    const config = { peerRings: true };
    const waiter = new SignalingDriver({
      client: r.b,
      secret: r.secret,
      transport: new WebSocketTransport(relay.url, { pingInterval: 0, allowPlain: true }),
      peerConnections: net.factory(1),
      presence: { mode: "onDemand" },
      doorbell: { config },
      onEvent: (e) => events[1]!.push(e),
    });
    waiter.start();
    const protocol = (i: number, kind: string): number => events[i]!.filter((e) => e.type === "protocol" && e.event.kind === kind).length;
    await waitFor(() => protocol(1, "listenSubscribed") > 0, 10_000);
    // Its own first attempt (§6.3) ends 30 s after its start; then it holds the
    // Listen alone, with no signaller connection open or opening. A Connect
    // that failed leaves no `relayClosed`, so the test watches the relay state.
    const attemptEnd = Math.max(...events[1]!.flatMap((e) => (e.type === "protocol" && e.event.kind === "attempt" ? [e.event.until] : [])));
    const relayIdle = (): boolean => {
      const last = events[1]!.filter((e) => e.type === "relay" || (e.type === "error" && e.context === "connect")).at(-1);
      return last === undefined || last.type === "error" || (last.type === "relay" && last.state === "closed");
    };
    await waitFor(() => Date.now() > attemptEnd && relayIdle(), 45_000).catch((e: unknown) => {
      const seen = events[1]!.map((x) => (x.type === "protocol" ? x.event.kind : x.type === "error" ? `error:${x.context}:${String(x.error)}` : x.type));
      throw new Error(`the waiter's first attempt did not end: ${String(e)}\n${seen.join("\n")}`);
    });
    expect(waiter.phase).toBe("greeting");

    const started = Date.now();
    const ringer = new SignalingDriver({
      client: r.a,
      secret: r.secret,
      transport: new WebSocketTransport(relay.url, { pingInterval: 0, allowPlain: true }),
      peerConnections: net.factory(0),
      presence: { mode: "schedule" },
      doorbell: { config },
      onEvent: (e) => events[0]!.push(e),
    });
    ringer.start();
    await waitFor(() => waiter.phase === "connected" && ringer.phase === "connected", 10_000);
    const took = Date.now() - started;
    console.log(`doorbell rendezvous of two TS drivers through siggy-relay, second start to handover: ${took} ms`);
    expect(took).toBeLessThan(2_000);
    expect(protocol(0, "ringSent")).toBeGreaterThan(0);
    expect(events[1]!.some((e) => e.type === "protocol" && e.event.kind === "attempt" && e.event.reason === "ring")).toBe(true);
    for (const d of [waiter, ringer]) d.stop();
  }, 90_000);
});

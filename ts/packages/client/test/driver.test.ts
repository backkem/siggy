import { afterAll, beforeAll, describe, expect, it } from "vitest";

import { PowProvider } from "../src/admission/pow.js";
import type { WorkerLike } from "../src/admission/pow-worker.js";
import { TicketProvider, type AdmissionProvider } from "../src/admission/provider.js";
import { SignalingCrypto } from "../src/e2e/crypto.js";
import { encode as cborEncode } from "../src/proto/cbor.js";
import { HandshakeError, SiggyError } from "../src/proto/errors.js";
import type { RequestAuth } from "../src/proto/request.js";
import { createPkRoom } from "../src/room/pk.js";
import { Ed25519Client } from "../src/room/session-key.js";
import { RingKeys } from "../src/doorbell/keys.js";
import { KeySchedule } from "../src/e2e/keys.js";
import { Ring } from "../src/proto/ring.js";
import {
  INFO_WAIT,
  SignalingDriver,
  healthOfIceState,
  type DriverEvent,
  type DriverOptions,
  type PresenceStatus,
  type RelayRoute,
  type TimerPort,
} from "../src/session/driver.js";
import type { PeerConnectionHandlers } from "../src/session/peer.js";
import { RELAY_DOORBELL_CAPABILITIES } from "../src/transport/relay-doorbell.js";
import type { DoorbellEvent, DoorbellSubscription, DoorbellTransport } from "../src/transport/seam.js";
import { firstSlot } from "../src/session/schedule.js";
import { TIMER_WORKER_SOURCE, workerTimers } from "../src/session/worker-timers.js";
import { InsecureTransportError } from "../src/transport/security.js";
import type { ConnectOptions, RelayClose, RelayConnection, RelayEvent, RelayProbe, RelayTransport } from "../src/transport/transport.js";
import { selectRelay } from "../src/transport/select.js";
import { WebSocketTransport } from "../src/transport/websocket.js";
import { WebTransportTransport } from "../src/transport/webtransport.js";
import { AsyncQueue } from "../src/util/queue.js";
import { FakeNet, waitFor } from "./helpers/fake-peer.js";
import { MiniRelay } from "./helpers/mini-relay.js";

describe("driver end to end over the WebSocket binding", () => {
  const relay = new MiniRelay({ connectPowBits: 6 });
  beforeAll(() => relay.listen());
  afterAll(() => relay.close());

  it("two peers rendezvous, hand over, and close the relay (spec §13, §14)", async () => {
    const created = createPkRoom({ expiry: Math.floor(Date.now() / 1000) + 3600 });
    const net = new FakeNet();
    const events: Record<string, DriverEvent[]> = { a: [], b: [] };
    const drivers = ([0, 1] as const).map((i) => {
      const bundle = i === 0 ? created.initiator : created.responder;
      return new SignalingDriver({
        client: Ed25519Client.fromBundle(bundle),
        secret: bundle.signalingSecret,
        transport: new WebSocketTransport(relay.url, { pingInterval: 0, allowPlain: true }),
        peerConnections: net.factory(i),
        admission: new PowProvider(),
        onEvent: (e) => events[i === 0 ? "a" : "b"]!.push(e),
      });
    });
    const [a, b] = drivers as [SignalingDriver, SignalingDriver];
    a.start();
    await new Promise((r) => setTimeout(r, 50));
    b.start();
    await waitFor(() => a.phase === "connected" && b.phase === "connected");
    expect(events.a!.some((e) => e.type === "connected")).toBe(true);
    expect(events.b!.some((e) => e.type === "connected")).toBe(true);
    // The short authentication string runs by default after handover (spec §10.6).
    const code = (evs: DriverEvent[]): string | undefined => evs.flatMap((e) => (e.type === "sas" ? [e.code] : []))[0];
    await waitFor(() => code(events.a!) !== undefined && code(events.b!) !== undefined);
    expect(code(events.a!)).toBe(code(events.b!));
    await waitFor(() => relay.subs.size === 0);
    expect(relay.rejectedSends).toBe(0);
    expect(relay.published).toBeGreaterThanOrEqual(4); // hellos, offer, answer, candidates

    // After handover, application data flows over the data channel only.
    const before = relay.published;
    const got: Uint8Array[] = [];
    const bEvents = events.b!;
    a.sendApplication(Uint8Array.of(42));
    await waitFor(() => {
      for (const e of bEvents) if (e.type === "application") got.push(e.data);
      return got.length > 0;
    });
    expect(got[0]).toEqual(Uint8Array.of(42));
    expect(relay.published).toBe(before);
    a.stop();
    b.stop();
  });
});

// ---------------------------------------------------------------------------
// Presence schedule and rollover with fake time and a fake transport.

class FakeTimers implements TimerPort {
  t = 1_700_000_000_000;
  #id = 0;
  readonly #timers = new Map<number, { at: number; fn: () => void }>();
  now = (): number => this.t;
  setTimeout(fn: () => void, ms: number): unknown {
    const id = ++this.#id;
    this.#timers.set(id, { at: this.t + ms, fn });
    return id;
  }
  clearTimeout(h: unknown): void {
    this.#timers.delete(h as number);
  }
  async advance(ms: number): Promise<void> {
    const end = this.t + ms;
    for (;;) {
      await flush();
      let next: [number, { at: number; fn: () => void }] | undefined;
      for (const e of this.#timers) if (e[1].at <= end && (next === undefined || e[1].at < next[1].at)) next = e;
      if (next === undefined) break;
      this.#timers.delete(next[0]);
      this.t = Math.max(this.t, next[1].at);
      next[1].fn();
    }
    this.t = end;
    await flush();
  }
}

async function flush(): Promise<void> {
  for (let i = 0; i < 20; i++) await Promise.resolve();
}

class FakeConn implements RelayConnection {
  readonly events = new AsyncQueue<RelayEvent>();
  readonly closed: Promise<RelayClose>;
  #resolve!: (c: RelayClose) => void;
  sent: Uint8Array[] = [];
  isClosed = false;
  constructor(
    readonly transport: FakeTransport,
    readonly opts: ConnectOptions,
    readonly openedAt: number,
  ) {
    this.closed = new Promise((r) => (this.#resolve = r));
  }
  emit(e: RelayEvent): void {
    this.opts.onEvent?.(e);
    this.events.push(e);
  }
  async send(_auth: RequestAuth, envelope: Uint8Array): Promise<string> {
    this.sent.push(envelope);
    return "id";
  }
  close(): void {
    if (this.isClosed) return;
    this.isClosed = true;
    const c: RelayClose = { code: 1000, error: undefined, local: true, reason: "" };
    this.emit({ type: "closed", close: c });
    this.#resolve(c);
  }
}

class FakeTransport implements RelayTransport {
  readonly binding: number = 0;
  readonly baseUrl: string = "https://relay.example";
  readonly conns: FakeConn[] = [];
  constructor(readonly timers: FakeTimers) {}
  async info(): Promise<undefined> {
    return undefined;
  }
  async connect(_scheme: string, _auth: RequestAuth, opts: ConnectOptions = {}): Promise<RelayConnection> {
    const c = new FakeConn(this, opts, this.timers.t);
    this.conns.push(c);
    setTimeout(() => undefined, 0);
    queueMicrotask(() => c.emit({ type: "subscribed", expiresAt: Math.floor(this.timers.t / 1000) + 60 }));
    return c;
  }
  get open(): FakeConn[] {
    return this.conns.filter((c) => !c.isClosed);
  }
}

/** A connection whose close completes asynchronously, as a real WebSocket's does. */
class AsyncCloseConn extends FakeConn {
  override close(): void {
    if (this.isClosed) return;
    this.isClosed = true;
    queueMicrotask(() => this.emit({ type: "closed", close: { code: 1000, error: undefined, local: true, reason: "" } }));
  }
}

class AsyncCloseTransport extends FakeTransport {
  override async connect(_scheme: string, _auth: RequestAuth, opts: ConnectOptions = {}): Promise<RelayConnection> {
    const c = new AsyncCloseConn(this, opts, this.timers.t);
    this.conns.push(c);
    queueMicrotask(() => c.emit({ type: "subscribed", expiresAt: Math.floor(this.timers.t / 1000) + 60 }));
    return c;
  }
}

describe("driver connection management", () => {
  it("connects only during presence windows and backs off through the levels", async () => {
    const statuses: import("../src/session/driver.js").PresenceStatus[] = [];
    const created = createPkRoom({ expiry: 2_000_000_000 });
    const timers = new FakeTimers();
    const transport = new FakeTransport(timers);
    const client = Ed25519Client.fromBundle(created.initiator);
    const d = new SignalingDriver({
      client,
      secret: created.initiator.signalingSecret,
      transport,
      peerConnections: new FakeNet().factory(0),
      presence: { mode: "schedule", maxLevel: 2 },
      clock: timers.now,
      timers,
      onEvent: (e) => {
        if (e.type === "presence") statuses.push(e.status);
      },
    });
    const { presencePhase } = await import("../src/session/schedule.js");
    const phase = presencePhase(client.room, created.initiator.signalingSecret);
    expect(d.presence).toBeUndefined();
    d.start();
    expect(d.presence?.phase).toBe(phase);
    expect(d.presence?.level).toBe(0);
    expect(d.presence?.maxLevel).toBe(2);
    await timers.advance(4 * 3600 * 1000);
    expect(d.presence?.level).toBe(2);
    const starts = transport.conns.map((c) => Math.round(c.openedAt / 1000));
    expect(starts.length).toBeGreaterThan(10);
    // The first connection may join a window in progress; every later one opens
    // exactly at a window start (slot − 5 s) of the room's phase.
    const first = starts[0]!;
    expect(firstSlot(phase, 0, first - 25 + 1)).toBeLessThanOrEqual(first + 5);
    for (const s of starts.slice(1)) expect(firstSlot(phase, 0, s)).toBe(s + 5);
    const gaps = starts.slice(1).map((t, i) => t - starts[i]!);
    expect(gaps.slice(1, 3).every((g) => g === 30 || g === 60)).toBe(true);
    expect(gaps[gaps.length - 1]).toBe(120); // capped at level 2
    // Presence events: entering and leaving each window, levels rising to the cap. Up to
    // three windows follow the previous one without a gap (a window joined in progress,
    // the second level-0 slot, and a level-1 slot 30 s after the last level-0 one).
    expect(statuses.filter((st) => !st.inWindow).length).toBeGreaterThanOrEqual(starts.length - 3);
    expect(statuses.filter((st) => st.inWindow).length).toBe(starts.length);
    expect(new Set(statuses.map((st) => st.level))).toEqual(new Set([0, 1, 2]));
    for (const st of statuses) expect(st.window.end - st.window.start).toBe(30);
    // Each window's connection is closed at its end.
    expect(transport.open.length).toBeLessThanOrEqual(1);
    d.stop();
  });

  it("joins back-to-back windows when the previous connection closes asynchronously", async () => {
    // The connection closed at a window's end stays in the driver until its closed event; the
    // next window, starting at once, must not wait for it (the connections would open late).
    const created = createPkRoom({ expiry: 2_000_000_000 });
    const starts = async (transport: FakeTransport, timers: FakeTimers): Promise<number[]> => {
      const d = new SignalingDriver({
        client: Ed25519Client.fromBundle(created.initiator),
        secret: created.initiator.signalingSecret,
        transport,
        peerConnections: new FakeNet().factory(0),
        presence: { mode: "schedule", maxLevel: 2 },
        clock: timers.now,
        timers,
      });
      d.start();
      await timers.advance(3600 * 1000);
      d.stop();
      const { presencePhase } = await import("../src/session/schedule.js");
      const phase = presencePhase(Ed25519Client.fromBundle(created.initiator).room, created.initiator.signalingSecret);
      const opened = transport.conns.map((c) => Math.round(c.openedAt / 1000));
      for (const t of opened.slice(1)) expect(firstSlot(phase, 0, t)).toBe(t + 5); // at a window start
      return opened;
    };
    const t1 = new FakeTimers();
    const sync = await starts(new FakeTransport(t1), t1);
    const t2 = new FakeTimers();
    const async = await starts(new AsyncCloseTransport(t2), t2);
    expect(async.length).toBeGreaterThan(10);
    // Every window gets its connection, at the same times as with synchronous closes.
    expect(async).toEqual(sync);
  });

  it("rolls over 15 s before expires_at while contact requires staying connected (spec §13.4)", async () => {
    const created = createPkRoom({ expiry: 2_000_000_000 });
    const timers = new FakeTimers();
    const transport = new FakeTransport(timers);
    const client = Ed25519Client.fromBundle(created.initiator);
    const protocol: string[] = [];
    const d = new SignalingDriver({
      client,
      secret: created.initiator.signalingSecret,
      transport,
      peerConnections: new FakeNet().factory(0),
      clock: timers.now,
      timers,
      onEvent: (e) => {
        if (e.type === "protocol") protocol.push(e.event.kind === "sent" || e.event.kind === "received" ? `${e.event.kind}:${e.event.message}` : e.event.kind);
      },
    });
    d.start();
    await timers.advance(10);
    expect(transport.conns).toHaveLength(1);
    // Contact: the responder greets. The initiator starts negotiating (no data channel ever opens here).
    const hello = new SignalingCrypto(client.room, created.responder.signalingSecret, 1).sealHello(Math.floor(timers.t / 1000));
    transport.conns[0]!.emit({ type: "deliver", envelope: hello });
    await timers.advance(10);
    expect(d.session.mustStayConnected).toBe(true);
    await timers.advance(45_000);
    expect(transport.conns).toHaveLength(2);
    expect(transport.conns[0]!.isClosed).toBe(true); // closed once the new one subscribed
    expect(transport.conns[1]!.isClosed).toBe(false);
    // The initiator's offer went out on the first connection.
    expect(transport.conns[0]!.sent.length).toBeGreaterThan(0);
    expect(protocol.slice(0, 4)).toEqual(["relayConnecting", "relaySubscribed", "sent:hello", "received:hello"]);
    expect(protocol).toContain("rollover");
    expect(protocol).toContain("relayClosed");
    expect(protocol.filter((k) => k === "relaySubscribed")).toHaveLength(2);
    d.stop();
    expect(transport.open).toHaveLength(0);
  });

  it("lowers the ciphertext limit to Info.max_ciphertext once subscribed (spec §11.5)", async () => {
    const timers = new FakeTimers();
    const transport = new FakeTransport(timers);
    let infos = 0;
    transport.info = async () => {
      infos++;
      return { roomSchemes: ["pk"], maxCiphertext: 2_000, maxConnectionAge: 60, admission: { connect: [], send: [], admit: [], grants: [], ticketTtl: 0 } } as never;
    };
    const { d } = driverFor(timers, transport, { maxCiphertext: 4_000 });
    expect(d.session.maxCiphertext).toBe(4_000);
    d.start();
    await timers.advance(10);
    expect(d.session.maxCiphertext).toBe(2_000);
    await timers.advance(120_000); // rollovers: Info is read once
    expect(infos).toBe(1);
    d.stop();
  });

  it("knows the deployment's ciphertext limit before the first offer is sealed (spec §11.5)", async () => {
    const info = { roomSchemes: ["pk"], maxCiphertext: 2_000, maxConnectionAge: 60, admission: { connect: [], send: [], admit: [], grants: [], ticketTtl: 0 } } as never;
    const run = async (answerAfter: number | undefined): Promise<{ limit: number; offerAt: number; start: number }> => {
      const timers = new FakeTimers();
      const transport = new FakeTransport(timers);
      // Info answers late, or never.
      transport.info = () => new Promise((resolve) => (answerAfter === undefined ? undefined : timers.setTimeout(() => resolve(info), answerAfter)));
      const { d, created } = driverFor(timers, transport, { maxCiphertext: 4_000 });
      let limit = 0;
      let offerAt = 0;
      const handleLocalOffer = d.session.handleLocalOffer.bind(d.session);
      d.session.handleLocalOffer = (gen, sdp) => {
        limit = d.session.maxCiphertext;
        offerAt = timers.t;
        handleLocalOffer(gen, sdp);
      };
      const start = timers.t;
      d.start();
      await timers.advance(10);
      // The responder greets at once; the initiator offers only once the limit is known.
      const client = Ed25519Client.fromBundle(created.initiator);
      transport.conns[0]!.emit({ type: "deliver", envelope: new SignalingCrypto(client.room, created.responder.signalingSecret, 1).sealHello(Math.floor(timers.t / 1000)) });
      await timers.advance(5_000);
      d.stop();
      return { limit, offerAt, start };
    };
    const late = await run(500);
    expect(late.limit).toBe(2_000);
    expect(late.offerAt - late.start).toBeGreaterThanOrEqual(500);
    // Info never answers: the offer waits at most INFO_WAIT, then uses the configured limit.
    const never = await run(undefined);
    expect(never.limit).toBe(4_000);
    expect(never.offerAt - never.start).toBeGreaterThanOrEqual(INFO_WAIT);
    expect(never.offerAt - never.start).toBeLessThan(INFO_WAIT + 100);
  });

  it("reconnects with backoff after an unexpected close in continuous mode", async () => {
    const created = createPkRoom({ expiry: 2_000_000_000 });
    const timers = new FakeTimers();
    const transport = new FakeTransport(timers);
    const d = new SignalingDriver({
      client: Ed25519Client.fromBundle(created.responder),
      secret: created.responder.signalingSecret,
      transport,
      peerConnections: new FakeNet().factory(1),
      clock: timers.now,
      timers,
    });
    d.start();
    await timers.advance(10);
    const c0 = transport.conns[0]!;
    c0.isClosed = true;
    c0.emit({ type: "closed", close: { code: 4001, error: "session_expired", local: false, reason: "" } });
    await timers.advance(500);
    expect(transport.conns).toHaveLength(1);
    await timers.advance(600);
    expect(transport.conns).toHaveLength(2);
    d.stop();
  });
});

describe("relay selection (spec §13)", () => {
  const hints = [
    { binding: 1, baseUrl: "https://relay.example:4433" },
    { binding: 0, baseUrl: "https://relay.example" },
    { binding: 7, baseUrl: "https://other.example" },
  ];

  it("uses the first hint whose binding the client supports", () => {
    expect(selectRelay(hints, { bindings: [0] })?.transport).toBeInstanceOf(WebSocketTransport);
    const wt = selectRelay(hints, { bindings: [0, 1] });
    expect(wt?.transport).toBeInstanceOf(WebTransportTransport);
    expect(wt?.hint.baseUrl).toBe("https://relay.example:4433");
    expect(selectRelay(hints, { bindings: [] })).toBeUndefined();
    // Node has WebSocket and fetch but no WebTransport.
    expect(selectRelay(hints)?.transport).toBeInstanceOf(WebSocketTransport);
  });

  it("builds a driver from a bundle, and refuses bundles without a usable relay", () => {
    const created = createPkRoom({ expiry: 2_000_000_000, relays: [{ binding: 1, baseUrl: "https://relay.example:4433" }] });
    expect(() => SignalingDriver.fromBundle(created.initiator, { peerConnections: new FakeNet().factory(0), relaySelection: { bindings: [0] } })).toThrow();
    const d = SignalingDriver.fromBundle(created.initiator, { peerConnections: new FakeNet().factory(0), relaySelection: { bindings: [1] } });
    expect(d.session.role).toBe(0);
  });
});

// ---------------------------------------------------------------------------
// The doorbell beside the session (specs/doorbell.md), on a fake doorbell transport.

class FakeBell implements DoorbellTransport {
  readonly capabilities = RELAY_DOORBELL_CAPABILITIES;
  readonly listens: { onEvent: (e: DoorbellEvent) => void; closed: boolean; keepalives: number }[] = [];
  readonly rings: Uint8Array[] = [];
  listen(onEvent: (e: DoorbellEvent) => void): DoorbellSubscription {
    const l = { onEvent, closed: false, keepalives: 0 };
    this.listens.push(l);
    return { keepalive: () => void l.keepalives++, close: () => void (l.closed = true) };
  }
  async ring(ring: Uint8Array): Promise<void> {
    this.rings.push(ring);
  }
  get open(): { onEvent: (e: DoorbellEvent) => void }[] {
    return this.listens.filter((l) => !l.closed);
  }
}

describe("driver with a doorbell", () => {
  it("the attempt ends even when the platform's timer fires a millisecond early (specs/doorbell.md §6.5)", async () => {
    // Node and browsers may run a timer a millisecond before Date.now() reaches
    // its time. A driver that looked only once would find the attempt still
    // wanted, and keep the relay open until its connection expired.
    const created = createPkRoom({ expiry: 2_000_000_000 });
    const timers = new FakeTimers();
    const early: TimerPort = {
      // A millisecond early, as platform timers may be; never earlier than 1 ms.
      setTimeout: (fn, ms) => timers.setTimeout(fn, ms > 1 ? ms - 1 : ms),
      clearTimeout: (h) => timers.clearTimeout(h),
    };
    const transport = new FakeTransport(timers);
    const bell = new FakeBell();
    const d = new SignalingDriver({
      client: Ed25519Client.fromBundle(created.responder),
      secret: created.responder.signalingSecret,
      transport,
      peerConnections: new FakeNet().factory(1),
      presence: { mode: "onDemand" },
      doorbell: { transports: [bell], seed: 1 },
      clock: timers.now,
      timers: early,
    });
    d.start();
    await timers.advance(10);
    expect(transport.open).toHaveLength(1);
    await timers.advance(30_000);
    expect(transport.open, "the attempt is over: nothing on the signaller").toHaveLength(0);
    d.stop();
  });

  it("on demand: its own attempt, then the doorbell alone, then an attempt on a valid ring (specs/doorbell.md §6.3, §6.4, §8)", async () => {
    const created = createPkRoom({ expiry: 2_000_000_000 });
    const timers = new FakeTimers();
    const transport = new FakeTransport(timers);
    const bell = new FakeBell();
    const kinds: string[] = [];
    const d = new SignalingDriver({
      client: Ed25519Client.fromBundle(created.responder),
      secret: created.responder.signalingSecret,
      transport,
      peerConnections: new FakeNet().factory(1),
      presence: { mode: "onDemand" },
      doorbell: { transports: [bell], seed: 1 },
      clock: timers.now,
      timers,
      onEvent: (e) => {
        if (e.type === "protocol") kinds.push(e.event.kind === "attempt" ? `attempt:${e.event.reason}` : e.event.kind);
      },
    });
    d.start();
    await timers.advance(10);
    expect(transport.conns).toHaveLength(1);
    expect(bell.listens).toHaveLength(1);
    expect(bell.rings).toHaveLength(1);
    bell.listens[0]!.onEvent({ type: "subscribed", expiresAt: Math.floor(timers.t / 1000) + 4 * 3600 });
    await timers.advance(31_000);
    expect(transport.open, "the attempt is over: nothing on the signaller").toHaveLength(0);
    expect(bell.rings, "rang once more after 2 s, and no more").toHaveLength(2);
    expect(bell.open).toHaveLength(1);
    // The peer rings: a valid ring brings the waiter to the signaller at once.
    const keys = RingKeys.fromKeySchedule(new KeySchedule(created.room, created.responder.signalingSecret));
    bell.listens[0]!.onEvent({ type: "delivered", bytes: Ring.encode(keys.ring(0, Math.floor(timers.t / 1000))) });
    await timers.advance(10);
    expect(transport.conns).toHaveLength(2);
    expect(transport.open).toHaveLength(1);
    expect(kinds).toContain("attempt:ring");
    expect(bell.rings, "a ring is never answered with a ring").toHaveLength(2);
    // A forged ring (another room's key) starts nothing.
    await timers.advance(31_000);
    expect(transport.open).toHaveLength(0);
    const forged = RingKeys.fromMaster(new Uint8Array(32).fill(9)).ring(0, Math.floor(timers.t / 1000));
    bell.listens[0]!.onEvent({ type: "delivered", bytes: Ring.encode(forged) });
    await timers.advance(10);
    expect(transport.conns).toHaveLength(2);
    d.stop();
    expect(bell.open).toHaveLength(0);
  });

  it("raises the schedule to the fallback level while its doorbell is healthy, and lowers it when not (§8)", async () => {
    const created = createPkRoom({ expiry: 2_000_000_000 });
    const timers = new FakeTimers();
    const bell = new FakeBell();
    const d = new SignalingDriver({
      client: Ed25519Client.fromBundle(created.initiator),
      secret: created.initiator.signalingSecret,
      transport: new FakeTransport(timers),
      peerConnections: new FakeNet().factory(0),
      presence: { mode: "schedule" },
      doorbell: { transports: [bell], config: { peerRings: true }, seed: 2 },
      clock: timers.now,
      timers,
    });
    d.start();
    await timers.advance(10);
    expect(d.presence?.maxLevel).toBe(5);
    bell.listens[0]!.onEvent({ type: "subscribed", expiresAt: Math.floor(timers.t / 1000) + 4 * 3600 });
    await timers.advance(10);
    expect(d.presence?.maxLevel).toBe(6);
    bell.listens[0]!.onEvent({ type: "closed", close: { code: 1006, error: undefined, local: false, reason: "" } });
    await timers.advance(10);
    expect(d.presence?.maxLevel).toBe(5);
    d.stop();
  });

  it("on demand, a doorbell down for five minutes brings back the schedule at its slowest level, until it is healthy (§8)", async () => {
    const created = createPkRoom({ expiry: 2_000_000_000 });
    const timers = new FakeTimers();
    const transport = new FakeTransport(timers);
    const bell = new FakeBell();
    const fallbacks: (number | undefined)[] = [];
    const d = new SignalingDriver({
      client: Ed25519Client.fromBundle(created.responder),
      secret: created.responder.signalingSecret,
      transport,
      peerConnections: new FakeNet().factory(1),
      presence: { mode: "onDemand" },
      doorbell: { transports: [bell], seed: 1 },
      clock: timers.now,
      timers,
      onEvent: (e) => {
        if (e.type === "protocol" && e.event.kind === "fallbackSchedule") fallbacks.push(e.event.level);
      },
    });
    d.start();
    await timers.advance(31_000);
    expect(transport.open, "its own attempt is over").toHaveLength(0);
    expect(d.presence).toBeUndefined();
    // No Listen is ever confirmed: the doorbell is down.
    await timers.advance(260_000);
    expect(fallbacks).toEqual([]);
    await timers.advance(10_000);
    expect(fallbacks).toEqual([6]);
    const status = d.presence!;
    expect([status.level, status.maxLevel]).toEqual([6, 6]);
    // It connects for its next level-6 window.
    await timers.advance(Math.max(0, status.window.start * 1000 - timers.t) + 1_000);
    expect(transport.open).toHaveLength(1);
    // The doorbell is healthy again: back to waiting on it alone.
    for (let i = 0; i < 120 && bell.open.length === 0; i++) await timers.advance(1_000);
    bell.open.at(-1)!.onEvent({ type: "subscribed", expiresAt: Math.floor(timers.t / 1000) + 4 * 3600 });
    await timers.advance(10);
    expect(fallbacks).toEqual([6, undefined]);
    expect(d.presence).toBeUndefined();
    expect(transport.open).toHaveLength(0);
    d.stop();
  });

  it("refuses presence on demand without a doorbell", () => {
    const created = createPkRoom({ expiry: 2_000_000_000 });
    const timers = new FakeTimers();
    const options = {
      client: Ed25519Client.fromBundle(created.initiator),
      secret: created.initiator.signalingSecret,
      transport: new FakeTransport(timers),
      peerConnections: new FakeNet().factory(0),
      presence: { mode: "onDemand" },
    } as const;
    expect(() => new SignalingDriver(options)).toThrow(RangeError);
    expect(() => new SignalingDriver({ ...options, doorbell: { transports: [] } })).toThrow(RangeError);
  });
});

describe("driver with a doorbell end to end over the WebSocket binding", () => {
  const relay = new MiniRelay();
  beforeAll(() => relay.listen());
  afterAll(() => relay.close());

  it("listens and rings again when the peer connection looks unwell after handover (specs/doorbell.md §6.7)", async () => {
    const created = createPkRoom({ expiry: Math.floor(Date.now() / 1000) + 3600 });
    const net = new FakeNet();
    const bells = [new FakeBell(), new FakeBell()];
    const handlers: PeerConnectionHandlers[] = [];
    const events: DriverEvent[] = [];
    const drivers = ([0, 1] as const).map((i) => {
      const bundle = i === 0 ? created.initiator : created.responder;
      const factory = net.factory(i);
      return new SignalingDriver({
        client: Ed25519Client.fromBundle(bundle),
        secret: bundle.signalingSecret,
        transport: new WebSocketTransport(relay.url, { pingInterval: 0, allowPlain: true }),
        peerConnections: (h) => {
          if (i === 0) handlers.push(h);
          return factory(h);
        },
        doorbell: { transports: [bells[i]!], seed: i },
        onEvent: i === 0 ? (e) => events.push(e) : undefined,
      });
    });
    for (const d of drivers) d.start();
    await waitFor(() => drivers.every((d) => d.phase === "connected"));
    const rang = bells[0]!.rings.length;
    const asked = events.filter((e) => e.type === "protocol" && e.event.kind === "attempt").length;
    // ICE `disconnected` on the initiator's connection: unwell.
    handlers[handlers.length - 1]!.onHealth?.("unwell");
    await waitFor(() => bells[0]!.rings.length > rang);
    expect(events.filter((e) => e.type === "protocol" && e.event.kind === "attempt").length).toBe(asked + 1);
    expect(bells[0]!.open.length).toBeGreaterThan(0);
    for (const d of drivers) d.stop();
  });

  it("maps ICE states onto the doorbell's health", () => {
    expect(["new", "checking", "connected", "completed", "disconnected", "failed", "closed"].map((s) => healthOfIceState(s as RTCIceConnectionState))).toEqual([
      undefined,
      undefined,
      "well",
      "well",
      "unwell",
      "failed",
      "failed",
    ]);
  });
});

// ---------------------------------------------------------------------------
// Hint fallback, expiry, clock skew, role contention, late windows (WP5).

interface FlakyOptions {
  readonly baseUrl?: string;
  readonly binding?: number;
  /** An error for every Connect, or undefined to connect. */
  readonly fail?: (() => Error) | undefined;
  readonly probe?: RelayProbe | undefined;
  readonly sendError?: (() => Error) | undefined;
}

/** A fake transport whose Connect can fail, with a probe. */
class FlakyTransport extends FakeTransport {
  override readonly binding: number;
  override readonly baseUrl: string;
  attempts = 0;
  probes = 0;
  constructor(
    timers: FakeTimers,
    readonly opts: FlakyOptions = {},
  ) {
    super(timers);
    this.binding = opts.binding ?? 0;
    this.baseUrl = opts.baseUrl ?? "https://relay.example";
  }
  override async connect(scheme: string, auth: RequestAuth, o: ConnectOptions = {}): Promise<RelayConnection> {
    this.attempts++;
    const f = this.opts.fail?.();
    if (f !== undefined) throw f;
    const c = await super.connect(scheme, auth, o);
    const err = this.opts.sendError;
    if (err !== undefined) (c as FakeConn).send = async () => Promise.reject(err());
    return c;
  }
  async probe(): Promise<RelayProbe> {
    this.probes++;
    return this.opts.probe ?? { reachable: true };
  }
}

function driverFor(timers: FakeTimers, transport: RelayTransport | readonly RelayRoute[], extra: Partial<DriverOptions> = {}, role: 0 | 1 = 0, expiry = 2_000_000_000) {
  const created = createPkRoom({ expiry });
  const bundle = role === 0 ? created.initiator : created.responder;
  const events: DriverEvent[] = [];
  const d = new SignalingDriver({
    client: Ed25519Client.fromBundle(bundle),
    secret: bundle.signalingSecret,
    transport,
    peerConnections: new FakeNet().factory(role),
    clock: timers.now,
    timers,
    onEvent: (e) => events.push(e),
    ...extra,
  });
  return { d, events, created };
}

const protocolKinds = (events: DriverEvent[]): string[] => events.flatMap((e) => (e.type === "protocol" ? [e.event.kind] : []));

describe("hint fallback (spec §13; binding-https-ws.md §5)", () => {
  it("after a connection failure, tries the next hint of the same deployment", async () => {
    const timers = new FakeTimers();
    const wt = new FlakyTransport(timers, { binding: 1, fail: () => new HandshakeError("UDP blocked"), probe: { reachable: false } });
    const ws = new FlakyTransport(timers, { binding: 0 });
    const { d, events } = driverFor(timers, [{ transport: wt }, { transport: ws }]);
    d.start();
    await timers.advance(50);
    expect(wt.attempts).toBe(1);
    expect(wt.probes).toBe(1);
    expect(ws.conns).toHaveLength(1);
    expect(d.transport).toBe(ws);
    expect(protocolKinds(events)).toContain("relayFallback");
    expect(events.find((e) => e.type === "protocol" && e.event.kind === "relayFallback")).toEqual({
      type: "protocol",
      event: { kind: "relayFallback", binding: 0, baseUrl: "https://relay.example" },
    });
    // The hint that worked is kept for later connections.
    ws.conns[0]!.isClosed = true;
    ws.conns[0]!.emit({ type: "closed", close: { code: 4001, error: "session_expired", local: false, reason: "" } });
    await timers.advance(1100);
    expect(ws.conns).toHaveLength(2);
    expect(wt.attempts).toBe(1);
    d.stop();
  });

  it("does not fall back after an error code or a refused handshake", async () => {
    for (const fail of [() => new SiggyError("unauthorized"), () => new SiggyError("admission_required"), () => new HandshakeError("refused")]) {
      const timers = new FakeTimers();
      const first = new FlakyTransport(timers, { fail, probe: { reachable: true, status: 404 } });
      const second = new FlakyTransport(timers);
      const { d, events } = driverFor(timers, [{ transport: first }, { transport: second }]);
      d.start();
      await timers.advance(50);
      expect(second.attempts).toBe(0);
      expect(protocolKinds(events)).not.toContain("relayFallback");
      // It retries the same hint with back-off.
      await timers.advance(1100);
      expect(first.attempts).toBe(2);
      expect(second.attempts).toBe(0);
      d.stop();
    }
  });

  it("backs off once every hint of the deployment failed, then starts over", async () => {
    const timers = new FakeTimers();
    const a = new FlakyTransport(timers, { binding: 1, fail: () => new HandshakeError("down"), probe: { reachable: false } });
    const b = new FlakyTransport(timers, { binding: 0, fail: () => new HandshakeError("down"), probe: { reachable: false } });
    const { d } = driverFor(timers, [{ transport: a }, { transport: b }]);
    d.start();
    await timers.advance(50);
    expect([a.attempts, b.attempts]).toEqual([1, 1]);
    await timers.advance(900);
    expect([a.attempts, b.attempts]).toEqual([1, 1]); // backing off
    await timers.advance(200);
    expect(a.attempts + b.attempts).toBeGreaterThanOrEqual(3);
    d.stop();
  });

  it("fromBundle keeps to one deployment's hints, each with its own ticket", () => {
    const body = (exp: number) => cborEncode(["siggy-ticket", 1, 0, ["pk", new Uint8Array(32)], null, 3, exp, null, "pow", null]);
    const ticket = (exp: number) => cborEncode([body(exp), new Uint8Array(32)]);
    const created = createPkRoom({
      expiry: 2_000_000_000,
      relays: [
        { binding: 1, baseUrl: "https://relay.example", ticket: ticket(1_900_000_000) },
        { binding: 0, baseUrl: "https://relay.example" },
        { binding: 0, baseUrl: "https://other.example" },
      ],
    });
    const d = SignalingDriver.fromBundle(created.initiator, { peerConnections: new FakeNet().factory(0), relaySelection: { bindings: [0, 1] } });
    expect(d.transport).toBeInstanceOf(WebTransportTransport);
    expect(new TicketProvider(ticket(1_900_000_000)).expiresAt).toBe(1_900_000_000);
    expect(new TicketProvider(new Uint8Array(3)).expiresAt).toBeUndefined();
  });
});

describe("clock skew is reported, never corrected (spec §9; W3C-F14)", () => {
  it("reads the relay's Date after clock_skew", async () => {
    const timers = new FakeTimers();
    const t = new FlakyTransport(timers, { fail: () => new SiggyError("clock_skew"), probe: { reachable: true, status: 200, date: timers.t - 95_000 } });
    const { d, events } = driverFor(timers, t);
    d.start();
    await timers.advance(50);
    expect(events).toContainEqual({ type: "clockSkew", offset: 95, cause: "clock_skew" });
    d.stop();
  });

  it("reports a refused handshake whose Date is far off, and nothing when it is close", async () => {
    for (const [skew, reported] of [
      [-40_000, true],
      [3_000, false],
    ] as const) {
      const timers = new FakeTimers();
      const t = new FlakyTransport(timers, { fail: () => new HandshakeError("1006"), probe: { reachable: true, status: 404, date: timers.t + skew } });
      const { d, events } = driverFor(timers, t);
      d.start();
      await timers.advance(50);
      const ev = events.filter((e) => e.type === "clockSkew");
      expect(ev.length > 0).toBe(reported);
      if (reported) expect(ev[0]).toEqual({ type: "clockSkew", offset: 40, cause: "refused" });
      d.stop();
    }
  });


  it("a Send refused with clock_skew reports the offset too", async () => {
    const timers = new FakeTimers();
    const t = new FlakyTransport(timers, { sendError: () => new SiggyError("clock_skew"), probe: { reachable: true, date: timers.t + 20_000 } });
    const { d, events } = driverFor(timers, t);
    d.start();
    await timers.advance(10); // Subscribed: the hello's Send fails
    for (let i = 0; i < 5; i++) await flush();
    expect(events).toContainEqual({ type: "clockSkew", offset: -20, cause: "clock_skew" });
    d.stop();
  });
});

describe("expiry (W3C-F8; presence-schedule.md §3)", () => {
  it("stops with a terminal expired event when the capability expires", async () => {
    const timers = new FakeTimers();
    const t = new FlakyTransport(timers);
    const expiry = Math.floor(timers.t / 1000) + 100;
    const { d, events } = driverFor(timers, t, { presence: { mode: "schedule" } }, 0, expiry);
    d.start();
    await timers.advance(99_000);
    expect(events.some((e) => e.type === "expired")).toBe(false);
    await timers.advance(2000);
    expect(events.at(-1)).toEqual({ type: "expired", reason: "capability", at: expiry });
    expect(d.expired).toBe(true);
    expect(d.phase).toBe("closed");
    expect(t.open).toHaveLength(0);
    const before = t.conns.length;
    await timers.advance(3600_000);
    expect(t.conns).toHaveLength(before); // no retries after expiry
  });

  it("an already expired capability never connects", async () => {
    const timers = new FakeTimers();
    const t = new FlakyTransport(timers);
    const { d, events } = driverFor(timers, t, {}, 0, Math.floor(timers.t / 1000) - 1);
    d.start();
    await timers.advance(10_000);
    expect(t.attempts).toBe(0);
    expect(events.filter((e) => e.type === "expired")).toHaveLength(1);
  });

  it("a ticket that expires first ends the driver with reason ticket", async () => {
    const timers = new FakeTimers();
    const t = new FlakyTransport(timers);
    const at = Math.floor(timers.t / 1000) + 30;
    const ticket: AdmissionProvider = { scheme: "ticket", expiresAt: at, inline: () => ({ scheme: "ticket", credential: new Uint8Array(1) }) };
    const { d, events } = driverFor(timers, [{ transport: t, admission: ticket }], { useInfo: false });
    d.start();
    await timers.advance(31_000);
    expect(events.at(-1)).toEqual({ type: "expired", reason: "ticket", at });
  });
});

describe("role contention in the driver (spec §13.2)", () => {
  it("leaves the relay for one rendezvous_timeout, then greets again", async () => {
    const timers = new FakeTimers();
    const t = new FlakyTransport(timers);
    const { d, events, created } = driverFor(timers, t);
    d.start();
    await timers.advance(10);
    const now = (): number => Math.floor(timers.t / 1000);
    // Four responder sessions (a first pin and three replacements) greet within a minute.
    for (let i = 0; i < 4; i++) {
      const impostor = new SignalingCrypto(created.room, created.responder.signalingSecret, 1);
      t.open.at(-1)?.emit({ type: "deliver", envelope: impostor.sealHello(now()) });
      await timers.advance(2000);
    }
    const contention = events.find((e): e is Extract<DriverEvent, { type: "roleContention" }> => e.type === "roleContention");
    expect(contention).toBeDefined();
    expect(events.some((e) => e.type === "error")).toBe(false);
    expect(t.open).toHaveLength(0);
    const conns = t.conns.length;
    await timers.advance(50_000);
    expect(t.conns).toHaveLength(conns); // still backing off
    await timers.advance(15_000);
    expect(t.conns.length).toBeGreaterThan(conns);
    expect(t.open).toHaveLength(1);
    d.stop();
  });
});

describe("presence schedule under throttled timers (presence-schedule.md §3, §6)", () => {
  /** Moves the clock without firing timers, as a suspended or throttled tab does. */
  function stall(timers: FakeTimers, ms: number): void {
    timers.t += ms;
  }

  it("a timer that fires late still joins the open window, and a missed window is caught up at once", async () => {
    const timers = new FakeTimers();
    const t = new FlakyTransport(timers);
    const statuses: PresenceStatus[] = [];
    const { d } = driverFor(timers, t, { presence: { mode: "schedule", maxLevel: 3 }, onEvent: (e) => e.type === "presence" && statuses.push(e.status) });
    d.start();
    await timers.advance(1);
    // Reach level 3, where windows are 4 minutes apart.
    await timers.advance(10 * 60_000);
    expect(d.presence?.level).toBe(3);
    const w = d.presence!.window;
    const waiting = !d.presence!.inWindow;
    if (waiting) {
      // Sleep through the start and 10 s into the window: the late timer joins at once.
      const before = t.conns.length;
      stall(timers, w.start * 1000 - timers.t + 10_000);
      await timers.advance(0);
      expect(t.conns).toHaveLength(before + 1);
      expect(d.presence?.inWindow).toBe(true);
    }
    // Sleep through the whole of the next window: on waking, a catch-up window of 30 s starts at once.
    await timers.advance((d.presence!.window.end - timers.t / 1000) * 1000 + 100);
    const next = d.presence!.window;
    const before = t.conns.length;
    stall(timers, (next.end + 60) * 1000 - timers.t);
    await timers.advance(0);
    expect(t.conns).toHaveLength(before + 1);
    const now = Math.floor(timers.t / 1000);
    expect(d.presence?.inWindow).toBe(true);
    expect(d.presence?.window.late).toBe("catch-up");
    expect(d.presence?.window.start).toBe(now);
    expect(d.presence?.window.end).toBe(now + 30);
    // After it, the peer disconnects and follows the lattice again.
    await timers.advance(31_000);
    expect(d.presence?.inWindow).toBe(false);
    expect(d.presence?.window.late).toBeUndefined();
    expect(t.open).toHaveLength(0);
    d.stop();
  });

  it("worker timers fire from a worker and fall back to the page without one", async () => {
    // Without a Worker global (Node), the page's timers are used.
    const fallback = workerTimers();
    expect(fallback.inWorker).toBe(false);
    let fired = 0;
    fallback.setTimeout(() => fired++, 1);
    await new Promise((r) => setTimeout(r, 10));
    expect(fired).toBe(1);
    // With a worker: run the source on this thread behind a fake Worker.
    let terminated = false;
    const port = workerTimers({
      createWorker: () => {
        const scope: { onmessage: ((ev: { data: unknown }) => void) | null; postMessage: (m: unknown) => void } = {
          onmessage: null,
          postMessage: (m) => setTimeout(() => w.onmessage?.({ data: m }), 0),
        };
        const w: WorkerLike = {
          onmessage: null,
          onerror: null,
          postMessage: (m) => setTimeout(() => scope.onmessage?.({ data: m }), 0),
          terminate: () => (terminated = true),
        };
        new Function("self", TIMER_WORKER_SOURCE)(scope);
        return w;
      },
    });
    expect(port.inWorker).toBe(true);
    const order: string[] = [];
    port.setTimeout(() => order.push("b"), 20);
    port.setTimeout(() => order.push("a"), 5);
    const cancelled = port.setTimeout(() => order.push("never"), 10);
    port.clearTimeout(cancelled);
    await new Promise((r) => setTimeout(r, 60));
    expect(order).toEqual(["a", "b"]);
    port.dispose();
    expect(terminated).toBe(true);
  });
});

describe("driver safety", () => {
  it("nothing a session call throws escapes a data channel's onmessage", async () => {
    const timers = new FakeTimers();
    const transport = new FlakyTransport(timers);
    let handlers: import("../src/session/peer.js").PeerConnectionHandlers | undefined;
    const net = new FakeNet();
    const { d, events, created } = driverFor(timers, transport, {
      peerConnections: (h) => {
        handlers = h;
        return net.factory(0)(h);
      },
    });
    d.start();
    await timers.advance(10);
    // The responder greets: the initiator creates its peer connection, with the driver's handlers.
    const room = Ed25519Client.fromBundle(created.initiator).room;
    const hello = new SignalingCrypto(room, created.responder.signalingSecret, 1).sealHello(Math.floor(timers.t / 1000));
    transport.conns[0]!.emit({ type: "deliver", envelope: hello });
    await timers.advance(10);
    expect(handlers).toBeDefined();
    const session = d.session as unknown as { handleSignalingMessage: (b: Uint8Array) => void; handleSignalingOpen: (g: number) => void };
    session.handleSignalingMessage = () => {
      throw new Error("boom");
    };
    session.handleSignalingOpen = () => {
      throw new Error("bang");
    };
    expect(() => handlers!.onSignalingMessage(new Uint8Array(10))).not.toThrow();
    expect(() => handlers!.onSignalingOpen()).not.toThrow();
    const errors = events.flatMap((e) => (e.type === "error" ? [e.context] : []));
    expect(errors).toContain("signaling-message");
    expect(errors).toContain("signaling-open");
    d.stop();
  });

  it("refuses to run in a non-secure context (spec §19.5)", () => {
    const g = globalThis as { isSecureContext?: boolean };
    const before = g.isSecureContext;
    g.isSecureContext = false;
    try {
      const timers = new FakeTimers();
      expect(() => driverFor(timers, new FlakyTransport(timers))).toThrow(InsecureTransportError);
    } finally {
      if (before === undefined) delete g.isSecureContext;
      else g.isSecureContext = before;
    }
  });
});

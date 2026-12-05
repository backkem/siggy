/**
 * The doorbell machine's rules as readable examples (specs/doorbell.md §6 to
 * §9), the same examples as the Rust machine's (`crates/doorbell/tests/machine.rs`),
 * plus laws over arbitrary input.
 */

import { describe, expect, it } from "vitest";

import { RingKeys, validateRing } from "../src/doorbell/keys.js";
import {
  DEFAULT_DOORBELL_CONFIG,
  Doorbell,
  RELAY_TRANSPORT_CONFIG,
  type DoorbellCommand,
  type DoorbellConfig,
  type DoorbellInput,
  type Health,
} from "../src/doorbell/machine.js";
import { ReplayMemory } from "../src/doorbell/replay.js";
import { Ring, RingError, decodeRingWide } from "../src/proto/ring.js";
import type { Role } from "../src/proto/types.js";

const MASTER = new Uint8Array(32).fill(7);
const T0 = 1_800_000_000_000;
const INITIATOR: Role = 0;
const RESPONDER: Role = 1;

/** A doorbell on one transport. Keepalives are left out (the transport is assumed to report a dead connection itself) except with `keepalive`. */
function bell(role: Role, config: Partial<DoorbellConfig> = {}, keepalive = false): Doorbell {
  const d = new Doorbell(MASTER, role, config, 1);
  d.addTransport({ ...RELAY_TRANSPORT_CONFIG, keepalive });
  return d;
}

const tick: DoorbellInput = { type: "tick" };
const start: DoorbellInput = { type: "start" };

function subscribed(d: Doorbell, now: number, sub: number, expiresAt = Math.floor(now / 1000) + 4 * 3600): DoorbellCommand[] {
  return d.handle(now, { type: "transport", event: { type: "subscribed", sub, expiresAt } });
}

function subOf(cmds: DoorbellCommand[]): number {
  for (const c of cmds) if (c.type === "subscribe") return c.sub;
  throw new Error("no subscribe");
}

const rings = (cmds: DoorbellCommand[]): number => cmds.filter((c) => c.type === "publish").length;
const attempts = (cmds: DoorbellCommand[]): [number, string][] => cmds.flatMap((c) => (c.type === "attemptNow" ? [[c.until, c.reason] as [number, string]] : []));
const has = (cmds: DoorbellCommand[], type: DoorbellCommand["type"]): boolean => cmds.some((c) => c.type === type);

/** The peer's ring at `now`, as bytes. */
function peerRing(role: Role, now: number, master = MASTER): Uint8Array {
  return Ring.encode(RingKeys.fromMaster(master).ring(role, Math.floor(now / 1000)));
}

function deliver(d: Doorbell, now: number, sub: number, bytes: Uint8Array): DoorbellCommand[] {
  return d.handle(now, { type: "transport", event: { type: "delivered", sub, bytes } });
}

/** A listening initiator whose own first attempt is over. */
function listening(config: Partial<DoorbellConfig> = {}): { d: Doorbell; sub: number } {
  const d = bell(INITIATOR, config);
  const sub = subOf(d.handle(T0, start));
  subscribed(d, T0 + 100, sub);
  d.handle(T0 + 31_000, tick);
  return { d, sub };
}

describe("the doorbell machine (specs/doorbell.md §6)", () => {
  it("on start it listens, attempts and rings, then retries once", () => {
    const d = bell(RESPONDER);
    const c = d.handle(T0, start);
    expect(has(c, "subscribe")).toBe(true);
    expect(attempts(c)).toEqual([[T0 + 30_000, "wanting"]]);
    expect(rings(c)).toBe(1);
    expect(d.pollTimeout()).toBe(T0 + 2_000);
    expect(rings(d.handle(T0 + 2_000, tick))).toBe(1);
    // At most two rings per transport per attempt.
    expect(rings(d.handle(T0 + 4_000, tick))).toBe(0);
  });

  it("contact stops the retry", () => {
    const d = bell(RESPONDER);
    d.handle(T0, start);
    d.handle(T0 + 1_000, { type: "contact", contact: true });
    expect(rings(d.handle(T0 + 2_000, tick))).toBe(0);
  });

  it("a valid ring starts an attempt and is never answered with a ring", () => {
    const { d, sub } = listening();
    const at = T0 + 60_000;
    const c = deliver(d, at, sub, peerRing(RESPONDER, at));
    expect(attempts(c)).toEqual([[at + 30_000, "ring"]]);
    expect(rings(c)).toBe(0);
  });

  it("a ring during an attempt extends it", () => {
    const d = bell(INITIATOR);
    const sub = subOf(d.handle(T0, start));
    subscribed(d, T0 + 100, sub);
    const at = T0 + 25_000;
    const c = deliver(d, at, sub, peerRing(RESPONDER, at));
    expect(attempts(c)).toEqual([[at + 30_000, "ring"]]);
    expect(d.attemptUntil).toBe(at + 30_000);
  });

  it("drops copies, its own role's rings, stale rings and forgeries", () => {
    const { d, sub } = listening();
    const at = T0 + 60_000;
    const n = (bytes: Uint8Array, now = at): number => attempts(deliver(d, now, sub, bytes)).length;
    expect(n(peerRing(INITIATOR, at)), "own role").toBe(0);
    expect(n(peerRing(RESPONDER, at - 31_000)), "stale").toBe(0);
    const forged = peerRing(RESPONDER, at, new Uint8Array(32).fill(8));
    expect(n(forged), "wrong key").toBe(0);
    expect(n(forged.slice(0, 10)), "truncated").toBe(0);
    expect(n(peerRing(RESPONDER, at))).toBe(1);
    // The same ring again, after the attempt it caused ended: a replay.
    d.handle(at + 31_000, { type: "contact", contact: true });
    d.handle(at + 31_000, { type: "contact", contact: false });
    expect(n(peerRing(RESPONDER, at), at + 31_000), "replay").toBe(0);
  });

  it("a forged ring does not block the real one (the replay memory is written only after the tag verified)", () => {
    const { d, sub } = listening();
    const at = T0 + 60_000;
    // A transport predicts the next ring's created_at and sends a bad tag first.
    const real = RingKeys.fromMaster(MASTER).ring(RESPONDER, Math.floor(at / 1000));
    const tag = real.tag.slice();
    tag[0] = (tag[0] as number) ^ 1;
    deliver(d, at, sub, Ring.encode({ ...real, tag }));
    expect(attempts(deliver(d, at, sub, Ring.encode(real)))).toHaveLength(1);
  });

  it("paces fruitless ring-triggered attempts (§6.6)", () => {
    const { d, sub } = listening();
    let now = T0 + 60_000;
    const ring = (t: number): number => attempts(deliver(d, t, sub, peerRing(RESPONDER, t))).length;
    expect(ring(now)).toBe(1);
    now += 30_000; // the attempt ends without contact: quiet for 30 s
    d.handle(now, tick);
    expect(ring(now + 10_000)).toBe(0);
    now += 31_000;
    expect(ring(now)).toBe(1);
    now += 30_000; // again without contact: quiet for 60 s
    d.handle(now, tick);
    expect(ring(now + 45_000)).toBe(0);
    expect(ring(now + 61_000)).toBe(1);
  });

  it("checks pacing before extending an active attempt (§6.4)", () => {
    const { d, sub } = listening();
    const at = T0 + 60_000;
    const ring = (t: number): number => attempts(deliver(d, t, sub, peerRing(RESPONDER, t))).length;
    expect(ring(at)).toBe(1);
    d.handle(at + 30_000, tick); // ends without contact: quiet for 30 s
    // A presence window has the client on the signaller: an active attempt.
    d.handle(at + 35_000, { type: "signaller", on: true });
    expect(d.attemptActive).toBe(true);
    expect(ring(at + 40_000), "quiet: no extension either").toBe(0);
    expect(ring(at + 61_000), "after the quiet, a ring extends the active attempt").toBe(1);
  });

  it("runs one attempt at a time: rings and windows during an attempt only extend it", () => {
    const { d, sub } = listening();
    const at = T0 + 60_000;
    const first = attempts(deliver(d, at, sub, peerRing(RESPONDER, at)));
    expect(first).toEqual([[at + 30_000, "ring"]]);
    // A second valid ring 5 s later moves the same attempt's end; it never starts another.
    const second = attempts(deliver(d, at + 5_000, sub, peerRing(RESPONDER, at + 5_000)));
    expect(second).toEqual([[at + 35_000, "ring"]]);
    expect(d.attemptUntil).toBe(at + 35_000);
    // A presence window inside the attempt starts nothing and rings nothing.
    const w = d.handle(at + 10_000, { type: "windowStarted", level: 0 });
    expect(attempts(w)).toEqual([]);
    expect(rings(w)).toBe(0);
  });

  it("listens again when the connection looks unwell, and lingers after handover", () => {
    const d = bell(INITIATOR);
    const sub = subOf(d.handle(T0, start));
    subscribed(d, T0 + 100, sub);
    expect(has(d.handle(T0 + 20_000, { type: "handover" }), "close"), "lingers").toBe(false);
    expect(has(d.handle(T0 + 30_001, tick), "close"), "stops after linger").toBe(true);
    expect(d.listening).toBe(false);
    const c = d.handle(T0 + 100_000, { type: "peerConnection", health: "unwell" });
    expect(has(c, "subscribe")).toBe(true);
    expect(rings(c)).toBe(1);
    expect(attempts(c)).toHaveLength(1);
  });

  it("keeps a subscription alive, renews it, and backs off after a dead one (§6.8)", () => {
    const d = bell(INITIATOR, {}, true);
    const sub = subOf(d.handle(T0, start));
    // Held for 60 s only.
    d.handle(T0 + 100, { type: "transport", event: { type: "subscribed", sub, expiresAt: Math.floor((T0 + 60_100) / 1000) } });
    let c = d.handle(T0 + 30_100, tick);
    expect(c).toContainEqual({ type: "keepalive", sub });
    expect(has(c, "subscribe"), "renews 30 s before the end").toBe(true);
    const renewed = subOf(c);
    d.handle(T0 + 30_200, { type: "transport", event: { type: "keepaliveAnswered", sub } });
    expect(subscribed(d, T0 + 30_300, renewed), "the old one closes once the new one is up").toContainEqual({ type: "close", sub });
    // The renewed one stops answering: dead after 30 + 10 s, then a backoff of about 1 s.
    expect(d.handle(T0 + 60_300, tick)).toContainEqual({ type: "keepalive", sub: renewed });
    c = d.handle(T0 + 70_300, tick);
    expect(c).toContainEqual({ type: "close", sub: renewed });
    expect(has(c, "subscribe")).toBe(false);
    const retry = d.pollTimeout() as number;
    expect(retry - T0).toBeGreaterThanOrEqual(71_100);
    expect(retry - T0).toBeLessThanOrEqual(71_500);
    expect(has(d.handle(retry, tick), "subscribe")).toBe(true);
  });

  // Finding #34 (docs/security/README.md): a relay grants a Listen no
  // longer than the credential lives (doorbell-relay.md §5.2). One granted for
  // less than renewAhead is kept to its end, not renewed in a loop.
  it("keeps a Listen granted for less than renewAhead to its end instead of renewing it in a loop (§6.8)", () => {
    const d = bell(INITIATOR);
    let sub = subOf(d.handle(T0, start));
    const end = Math.floor((T0 + 20_000) / 1000);
    let subscribes = 0;
    let now = T0;
    for (let i = 0; i < 50; i++) {
      now += 100;
      const c = [...subscribed(d, now, sub, end), ...d.handle(now, tick)];
      if (has(c, "subscribe")) {
        subscribes++;
        sub = subOf(c);
      }
    }
    expect(subscribes, `renewed ${subscribes} times in 5 s`).toBe(0);
    expect(d.handle(end * 1000, tick)).toContainEqual({ type: "close", sub });
  });

  it("hands the fallback level to the schedule only with a healthy doorbell and a peer that rings (§8)", () => {
    let d = bell(INITIATOR, { peerRings: true });
    const c = d.handle(T0, start);
    expect(c).toContainEqual({ type: "maxLevel", level: 5 });
    const sub = subOf(c);
    expect(subscribed(d, T0 + 100, sub)).toContainEqual({ type: "maxLevel", level: 6 });
    expect(d.handle(T0 + 100, { type: "transport", event: { type: "closed", sub } })).toContainEqual({ type: "maxLevel", level: 5 });
    // Without knowing that the peer rings, never 6.
    d = bell(INITIATOR);
    const s2 = subOf(d.handle(T0, start));
    expect(subscribed(d, T0 + 100, s2)).not.toContainEqual({ type: "maxLevel", level: 6 });
  });

  it("rings at the start of its windows up to level 3", () => {
    let d = bell(RESPONDER);
    d.handle(T0, start);
    d.handle(T0 + 31_000, tick);
    expect(rings(d.handle(T0 + 60_000, { type: "windowStarted", level: 1 }))).toBe(1);
    expect(rings(d.handle(T0 + 600_000, { type: "windowStarted", level: 4 }))).toBe(0);
    // During its own attempt a window starts nothing.
    d = bell(RESPONDER);
    d.handle(T0, start);
    d.handle(T0 + 2_000, tick); // the retry
    expect(rings(d.handle(T0 + 10_000, { type: "windowStarted", level: 0 }))).toBe(0);
  });

  it("checks its configuration (§9)", () => {
    for (const bad of [{ tolerance: 61 }, { ringsPerAttempt: 3 }, { fallbackLevel: 7 }, { replayMemory: 59_000 }, { attempt: 29_000 }, { keepalive: 14_000 }, { ringRetry: -1 }]) {
      expect(() => new Doorbell(MASTER, INITIATOR, bad, 0), JSON.stringify(bad)).toThrow(RangeError);
    }
    expect(new Doorbell(MASTER, INITIATOR, {}, 0).config).toEqual(DEFAULT_DOORBELL_CONFIG);
  });

  it("never sends two rings with one created_at, even when asked twice in a second (§5.2)", () => {
    const d = bell(RESPONDER);
    const c = d.handle(T0 + 900, start);
    const first = c.find((x) => x.type === "publish");
    // Unwell and well again within the same second: a new wanting, the same second.
    d.handle(T0 + 950, { type: "handover" });
    const again = d.handle(T0 + 960, { type: "peerConnection", health: "unwell" });
    expect(rings(again), "deferred to the next second").toBe(0);
    const later = d.handle(T0 + 1_000, tick).find((x) => x.type === "publish");
    expect(first !== undefined && later !== undefined).toBe(true);
    if (first?.type === "publish" && later?.type === "publish") {
      expect(Ring.decode(later.ring).createdAt).toBeGreaterThan(Ring.decode(first.ring).createdAt);
    }
  });

  const fallbacks = (cmds: DoorbellCommand[]): (number | undefined)[] => cmds.flatMap((c) => (c.type === "fallbackSchedule" ? [c.level] : []));
  /** Ticks the machine to its next timer, refusing every subscription it opens. */
  const refuseUntil = (d: Doorbell, from: number, stop: (cmds: DoorbellCommand[], now: number) => boolean, limit: number): [DoorbellCommand[], number] => {
    let now = from;
    for (;;) {
      const next = d.pollTimeout();
      if (next === undefined || next > limit) throw new Error("no timer before the limit");
      now = next;
      const c = d.handle(now, tick);
      for (const s of c) if (s.type === "subscribe") c.push(...d.handle(now, { type: "transport", event: { type: "closed", sub: s.sub } }));
      if (stop(c, now)) return [c, now];
    }
  };

  /** Ticks to the next subscription the machine opens, and returns it unanswered. */
  const refuseUntilSubscribe = (d: Doorbell, from: number, limit: number): [DoorbellCommand[], number] => {
    let now = from;
    for (;;) {
      const next = d.pollTimeout();
      if (next === undefined || next > limit) throw new Error("no subscription before the limit");
      now = next;
      const c = d.handle(now, tick);
      if (c.some((x) => x.type === "subscribe")) return [c, now];
    }
  };

  it("five minutes without a healthy doorbell bring back the schedule (§8 \"Back to the schedule\")", () => {
    const d = bell(RESPONDER);
    const sub = subOf(d.handle(T0, start));
    // Healthy at once: nothing to ask, however long.
    expect(fallbacks(subscribed(d, T0 + 100, sub))).toEqual([]);
    expect(fallbacks(d.handle(T0 + 3_600_000, tick))).toEqual([]);
    // The subscription dies and every attempt to subscribe again fails.
    const lost = T0 + 3_600_000;
    expect(fallbacks(d.handle(lost, { type: "transport", event: { type: "closed", sub } }))).toEqual([]);
    const [c, at] = refuseUntil(d, lost, (cmds) => fallbacks(cmds).length > 0, lost + 300_000);
    expect(at, "at 5 minutes, and the machine wakes for it").toBe(lost + 300_000);
    expect(fallbacks(c), "the schedule at its slowest level").toEqual([6]);
    expect(fallbacks(d.handle(at + 60_000, tick)), "asked once").toEqual([]);
    // A healthy subscription again ends it.
    const [cmds, when] = refuseUntilSubscribe(d, at + 60_000, at + 600_000);
    expect(fallbacks(subscribed(d, when + 100, subOf(cmds)))).toEqual([undefined]);
  });

  it("the fallback ends when listening ends; one that never listened never asks", () => {
    const d = bell(RESPONDER);
    expect(fallbacks(d.handle(T0, tick))).toEqual([]);
    expect(fallbacks(d.handle(T0 + 600_000, tick)), "not listening: nothing").toEqual([]);
    const sub = subOf(d.handle(T0 + 600_000, start));
    d.handle(T0 + 600_000, { type: "transport", event: { type: "closed", sub } });
    const [c, at] = refuseUntil(d, T0 + 600_000, (cmds) => fallbacks(cmds).length > 0, T0 + 900_000);
    expect(fallbacks(c)).toEqual([6]);
    d.handle(at + 1, { type: "handover" });
    expect(fallbacks(d.handle(at + 20_000, tick)), "after the linger, it stops listening").toEqual([undefined]);
  });
});

describe("the replay memory (§5.4)", () => {
  it("remembers for its length, then forgets", () => {
    const m = new ReplayMemory(120_000, 64);
    m.insert(100, 1_000);
    expect(m.contains(100)).toBe(true);
    expect(m.contains(101)).toBe(false);
    m.insert(101, 121_000);
    expect(m.contains(100)).toBe(false);
    expect(m.contains(101)).toBe(true);
  });

  it("raises its floor when full", () => {
    const m = new ReplayMemory(120_000, 8);
    for (let t = 10; t < 18; t++) m.insert(t, 0);
    expect(m.size).toBe(8);
    m.insert(30, 0);
    expect(m.size).toBe(8);
    // 10 was evicted and is now below the floor: still seen.
    expect(m.contains(10)).toBe(true);
    expect(m.contains(5)).toBe(true);
    expect(m.contains(25)).toBe(false);
  });

  it("is written only by a ring whose tag verified", () => {
    const keys = RingKeys.fromMaster(MASTER);
    const m = new ReplayMemory(120_000, 64);
    const real = keys.ring(RESPONDER, 1_800_000_000);
    const bad = { ...real, tag: new Uint8Array(16) };
    expect(validateRing(keys, INITIATOR, 1_800_000_000, 30, Ring.encode(bad), { memory: m, nowMs: 0 })).toEqual({ ok: false, reject: "bad_tag" });
    expect(m.size).toBe(0);
    expect(validateRing(keys, INITIATOR, 1_800_000_000, 30, Ring.encode(real), { memory: m, nowMs: 0 }).ok).toBe(true);
    expect(validateRing(keys, INITIATOR, 1_800_000_000, 30, Ring.encode(real), { memory: m, nowMs: 0 })).toEqual({ ok: false, reject: "replay" });
  });
});

// ---------------------------------------------------------------------------
// Laws over arbitrary input, with a seeded generator (no dependency).

/** Mulberry32: a small, seeded generator for test input. */
function rng(seed: number): () => number {
  let a = seed >>> 0;
  return () => {
    a = (a + 0x6d2b79f5) >>> 0;
    let t = a;
    t = Math.imul(t ^ (t >>> 15), t | 1);
    t ^= t + Math.imul(t ^ (t >>> 7), t | 61);
    return ((t ^ (t >>> 14)) >>> 0) / 4294967296;
  };
}

function bytesOf(r: () => number, max: number): Uint8Array {
  const n = Math.floor(r() * (max + 1));
  const b = new Uint8Array(n);
  for (let i = 0; i < n; i++) b[i] = Math.floor(r() * 256);
  return b;
}

describe("laws", () => {
  it("decoding arbitrary bytes throws only RingError, and what decodes re-encodes to the same bytes", () => {
    const r = rng(1);
    const valid = Ring.encode(RingKeys.fromMaster(MASTER).ring(RESPONDER, 1_800_000_000));
    for (let i = 0; i < 5_000; i++) {
      // Half arbitrary, half one-byte mutations of a valid ring.
      let b: Uint8Array;
      if (i % 2 === 0) b = bytesOf(r, 80);
      else {
        b = valid.slice();
        b[Math.floor(r() * b.length)] = Math.floor(r() * 256);
      }
      try {
        const ring = Ring.decode(b);
        expect(Ring.encode(ring)).toEqual(b);
      } catch (e) {
        expect(e).toBeInstanceOf(RingError);
      }
      try {
        decodeRingWide(b);
      } catch (e) {
        expect(e).toBeInstanceOf(RingError);
      }
    }
  });

  it("arbitrary input never throws out of the machine, and its outputs keep the rules", () => {
    const healths: Health[] = ["well", "unwell", "failed"];
    for (let seed = 0; seed < 40; seed++) {
      const r = rng(seed + 100);
      const d = new Doorbell(MASTER, (seed % 2) as Role, { peerRings: seed % 3 === 0 }, seed);
      d.addTransport(RELAY_TRANSPORT_CONFIG);
      d.addTransport({ publishNeedsSubscription: true, keepalive: false });
      let now = T0;
      const subs: number[] = [];
      let lastCreatedAt = 0;
      let attemptEnd = 0;
      for (let step = 0; step < 400; step++) {
        now += Math.floor(r() * 4_000);
        const k = Math.floor(r() * 14);
        const sub = subs.length > 0 && r() < 0.9 ? (subs[Math.floor(r() * subs.length)] as number) : Math.floor(r() * 50);
        const inputs: DoorbellInput[] = [
          { type: "tick" },
          { type: "start" },
          { type: "giveUp" },
          { type: "peerConnection", health: healths[Math.floor(r() * 3)] as Health },
          { type: "handover" },
          { type: "contact", contact: r() < 0.5 },
          { type: "signaller", on: r() < 0.5 },
          { type: "windowStarted", level: Math.floor(r() * 8) },
          { type: "networkChanged" },
          { type: "transport", event: { type: "subscribed", sub, expiresAt: Math.floor(now / 1000) + Math.floor(r() * 20_000) - 100 } },
          { type: "transport", event: { type: "delivered", sub, bytes: r() < 0.5 ? peerRing((1 - (seed % 2)) as Role, now + Math.floor(r() * 80_000) - 40_000) : bytesOf(r, 70) } },
          { type: "transport", event: { type: "keepaliveAnswered", sub } },
          { type: "transport", event: { type: "closed", sub } },
          // Not an input at all: the machine must not throw on it either.
          { type: "nonsense" } as unknown as DoorbellInput,
        ];
        const input = inputs[k] as DoorbellInput;
        let out: DoorbellCommand[] = [];
        expect(() => {
          out = d.handle(now, input);
        }).not.toThrow();
        for (const c of out) {
          if (c.type === "subscribe") subs.push(c.sub);
          if (c.type === "maxLevel") expect([5, 6]).toContain(c.level);
          if (c.type === "attemptNow") {
            expect(c.until).toBeGreaterThan(now);
            attemptEnd = Math.max(attemptEnd, c.until);
          }
          if (c.type === "publish") {
            const ring = Ring.decode(c.ring);
            // created_at strictly increasing per sender (§5.2): equal only for the same ring on another transport.
            expect(ring.createdAt).toBeGreaterThanOrEqual(lastCreatedAt);
            lastCreatedAt = ring.createdAt;
          }
        }
        expect(d.pollTimeout() === undefined || Number.isFinite(d.pollTimeout())).toBe(true);
      }
    }
  });

  it("never runs two attempts at once: every attemptNow during an attempt extends it", () => {
    for (let seed = 0; seed < 40; seed++) {
      const r = rng(seed + 7_000);
      const d = bell(INITIATOR);
      let now = T0;
      const sub = subOf(d.handle(now, start));
      subscribed(d, now + 50, sub);
      let until: number | undefined;
      for (let step = 0; step < 300; step++) {
        now += Math.floor(r() * 6_000);
        const input: DoorbellInput =
          r() < 0.6
            ? { type: "transport", event: { type: "delivered", sub, bytes: peerRing(RESPONDER, now) } }
            : r() < 0.5
              ? { type: "windowStarted", level: Math.floor(r() * 4) }
              : { type: "contact", contact: r() < 0.3 };
        for (const c of d.handle(now, input)) {
          if (c.type !== "attemptNow") continue;
          // An attempt already running is extended, never replaced by an earlier end.
          if (until !== undefined && until > now) expect(c.until).toBeGreaterThanOrEqual(until);
          until = c.until;
        }
      }
    }
  });
});

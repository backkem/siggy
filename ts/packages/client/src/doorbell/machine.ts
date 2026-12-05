/**
 * The doorbell as a sans-IO machine (specs/doorbell.md §6 to §9), the same
 * machine as the Rust client's `siggy-doorbell`: time, transport events and
 * the application's wishes go in; subscribe, keepalive, close, publish a
 * ring, "attempt on the signaller now" and the presence schedule's maximum
 * level come out. No clock, no timers, no randomness of its own: the caller
 * passes the time in milliseconds and a seed for the backoff jitter.
 *
 * @module
 */

import type { KeySchedule } from "../e2e/keys.js";
import { Ring } from "../proto/ring.js";
import type { Role, UnixTime } from "../proto/types.js";
import { RingKeys, validateRing } from "./keys.js";
import { ReplayMemory } from "./replay.js";

/** Timers and limits (specs/doorbell.md §9). Durations are milliseconds unless named otherwise. */
export interface DoorbellConfig {
  /** `T`: the ring tolerance, seconds (at most 60). */
  readonly tolerance: number;
  /** `M`: how long the replay memory keeps a value (at least `2T`). */
  readonly replayMemory: number;
  /** Values the replay memory holds (at least 8). */
  readonly replayCapacity: number;
  /** A second ring this long after the first if there is no contact. */
  readonly ringRetry: number;
  /** Rings per transport per attempt (at most 2). */
  readonly ringsPerAttempt: number;
  /** Ring at the start of later presence windows up to this level. */
  readonly ringLevels: number;
  /** The shortest attempt (at least 30 s). */
  readonly attempt: number;
  /** Pacing of ring-triggered attempts without contact: first step. */
  readonly quietMin: number;
  /** Pacing: the cap. */
  readonly quietMax: number;
  /** Keep listening this long after handover or recovery. */
  readonly linger: number;
  /** Send a keepalive after this long without hearing from a subscription (at least 15 s). */
  readonly keepalive: number;
  /** A keepalive unanswered this long means the subscription died. */
  readonly keepaliveTimeout: number;
  /** Reconnect backoff: the first delay, times 0.8 to 1.2. */
  readonly backoffInitial: number;
  /** Reconnect backoff: the cap. */
  readonly backoffMax: number;
  /** Renew a subscription this long before its hold ends. */
  readonly renewAhead: number;
  /** A subscription not confirmed within this long has failed. */
  readonly subscribeTimeout: number;
  /** The schedule's maximum level without a healthy doorbell (default 5). */
  readonly normalLevel: number;
  /** The schedule's maximum level with one (default 6, at most 6). */
  readonly fallbackLevel: number;
  /** Whether the application knows the other peer rings (specs/doorbell.md §8, condition 2). Without it the level stays normal. */
  readonly peerRings: boolean;
  /**
   * `doorbell_down`: how long the machine listens without a healthy
   * subscription before it asks for the schedule as a fallback
   * (`fallbackSchedule`, specs/doorbell.md §8).
   */
  readonly downAfter: number;
}

/** The specification's defaults (specs/doorbell.md §9). */
export const DEFAULT_DOORBELL_CONFIG: DoorbellConfig = Object.freeze({
  tolerance: 30,
  replayMemory: 120_000,
  replayCapacity: 64,
  ringRetry: 2_000,
  ringsPerAttempt: 2,
  ringLevels: 3,
  attempt: 30_000,
  quietMin: 30_000,
  quietMax: 900_000,
  linger: 10_000,
  keepalive: 30_000,
  keepaliveTimeout: 10_000,
  backoffInitial: 1_000,
  backoffMax: 60_000,
  renewAhead: 30_000,
  subscribeTimeout: 30_000,
  normalLevel: 5,
  fallbackLevel: 6,
  peerRings: false,
  downAfter: 300_000,
});

/** A configuration the specification does not allow (specs/doorbell.md §9). */
export type DoorbellConfigError =
  /** `tolerance` above 60 s. */
  | "tolerance"
  /** `replayMemory` below `2 · tolerance`, or `replayCapacity` below 8. */
  | "replay_memory"
  /** `ringsPerAttempt` above 2. */
  | "rings"
  /** `attempt` below 30 s. */
  | "attempt"
  /** `keepalive` below 15 s. */
  | "keepalive"
  /** A level above 6, or `fallbackLevel` below `normalLevel`. */
  | "level"
  /** A value that is not a non-negative safe integer. */
  | "number";

/** Checks the rules of specs/doorbell.md §9; `undefined` when the configuration is allowed. */
export function checkDoorbellConfig(c: DoorbellConfig): DoorbellConfigError | undefined {
  for (const [k, v] of Object.entries(c)) if (k !== "peerRings" && !(Number.isSafeInteger(v) && (v as number) >= 0)) return "number";
  if (c.tolerance > 60) return "tolerance";
  if (c.replayMemory < c.tolerance * 2_000 || c.replayCapacity < 8) return "replay_memory";
  if (c.ringsPerAttempt > 2) return "rings";
  if (c.attempt < 30_000) return "attempt";
  if (c.keepalive < 15_000) return "keepalive";
  if (c.normalLevel > 6 || c.fallbackLevel > 6 || c.fallbackLevel < c.normalLevel) return "level";
  return undefined;
}

/** What the machine needs to know of a transport (specs/transports.md §3). */
export interface DoorbellTransportConfig {
  /** Rings can only be published on a confirmed subscription (Nostr), not as a request of their own (the relay's Ring). */
  readonly publishNeedsSubscription: boolean;
  /** The machine sends keepalives and expects answers. When false the transport finds dead connections itself and reports them closed. */
  readonly keepalive: boolean;
}

/** The relay's doorbell (specs/doorbell-relay.md): Ring is a request of its own; keepalives are answered (§7.3). */
export const RELAY_TRANSPORT_CONFIG: DoorbellTransportConfig = Object.freeze({ publishNeedsSubscription: false, keepalive: true });

/** The peer connection's health (specs/doorbell.md §6.7). */
export type Health =
  /** Carrying traffic. */
  | "well"
  /** ICE `disconnected`, or nothing heard for `unwell_after`. */
  | "unwell"
  /** ICE `failed` or `closed`. */
  | "failed";

/** An event from a doorbell transport, about subscription `sub`. */
export type DoorbellTransportEvent =
  /** The subscription is active until `expiresAt` (seconds). */
  | { readonly type: "subscribed"; readonly sub: number; readonly expiresAt: UnixTime }
  /** Bytes delivered on a subscription: a ring, or anything else. */
  | { readonly type: "delivered"; readonly sub: number; readonly bytes: Uint8Array }
  /** A keepalive was answered. */
  | { readonly type: "keepaliveAnswered"; readonly sub: number }
  /** The subscription ended, or could not be made. */
  | { readonly type: "closed"; readonly sub: number };

/** What goes into the machine. */
export type DoorbellInput =
  /** Time passed. */
  | { readonly type: "tick" }
  /** The application wants the peer (specs/doorbell.md §2 "wanting"): for as long as it has no well peer connection. */
  | { readonly type: "start" }
  /** The application gave up: stop listening and ringing. */
  | { readonly type: "giveUp" }
  /** The peer connection's health changed (§6.7). */
  | { readonly type: "peerConnection"; readonly health: Health }
  /** Handover completed (core §14): the peer connection is well. */
  | { readonly type: "handover" }
  /** Whether the signaller session is in contact (core §13.2). */
  | { readonly type: "contact"; readonly contact: boolean }
  /** Whether the client is connected, or connecting, to the signaller for this room, for any reason. */
  | { readonly type: "signaller"; readonly on: boolean }
  /** A presence window of this level started (presence-schedule.md §3). */
  | { readonly type: "windowStarted"; readonly level: number }
  /** The device woke from sleep or changed network (§6.8). */
  | { readonly type: "networkChanged" }
  /** A transport event. */
  | { readonly type: "transport"; readonly event: DoorbellTransportEvent };

/** Why the machine asks for an attempt. */
export type AttemptReason =
  /** The client started wanting (§6.3, 1). */
  | "wanting"
  /** A valid ring (§6.4). */
  | "ring";

/** What comes out of the machine, for the caller to execute (specs/transports.md §6 `Command`). */
export type DoorbellCommand =
  /** Subscribe on a transport with a long hold; report `subscribed` or `closed` for `sub`. */
  | { readonly type: "subscribe"; readonly transport: number; readonly sub: number }
  /** Send a keepalive on a subscription; report `keepaliveAnswered`. */
  | { readonly type: "keepalive"; readonly sub: number }
  /** Close a subscription. Do not report the close. */
  | { readonly type: "close"; readonly sub: number }
  /** Publish a ring (its canonical bytes) on a transport. */
  | { readonly type: "publish"; readonly transport: number; readonly ring: Uint8Array }
  /** Be on the signaller now, until at least `until` (an attempt, §6.5). A later one with a later `until` extends the same attempt. */
  | { readonly type: "attemptNow"; readonly until: number; readonly reason: AttemptReason }
  /** The presence schedule's maximum level from now on (§8). */
  | { readonly type: "maxLevel"; readonly level: number }
  /**
   * No subscription has been healthy for `downAfter` while listening: a level
   * asks a listener that waits on the doorbell alone to run the presence
   * schedule at that level (`fallbackLevel`, its slowest), starting there;
   * `undefined`, sent once a subscription is healthy again or the machine
   * stops listening, ends that (§8 "Back to the schedule"). A listener that
   * also runs the schedule ignores both.
   */
  | { readonly type: "fallbackSchedule"; readonly level: number | undefined };

type SubState =
  | { readonly kind: "pending"; readonly since: number }
  // `renews`: whether to renew it `renewAhead` before `expires`. One confirmed
  // with less than that left (its credential ends sooner) is kept to its end:
  // a renewal would end no later.
  | { readonly kind: "up"; readonly expires: number; heard: number; ping: number | undefined; readonly renews: boolean };

interface Sub {
  readonly id: number;
  state: SubState;
}

interface Transport {
  readonly config: DoorbellTransportConfig;
  subs: Sub[];
  failures: number;
  retryAt: number;
  ringPending: boolean;
  rings: number;
}

interface Attempt {
  until: number;
  ringTriggered: boolean;
  contact: boolean;
}

/** All transports, or one. */
type Target = number | "all";

/** A 64-bit seed from a number (only its low 64 bits matter). */
function seedOf(seed: number | bigint): bigint {
  return BigInt.asUintN(64, typeof seed === "bigint" ? seed : BigInt(Math.trunc(seed)));
}

const MASK64 = (1n << 64n) - 1n;

/**
 * One room's doorbell (specs/doorbell.md). Feed it {@link DoorbellInput}s with
 * the time; execute the {@link DoorbellCommand}s it returns; call again by
 * {@link Doorbell.pollTimeout}. It never throws from {@link Doorbell.handle},
 * whatever it is fed.
 */
export class Doorbell {
  readonly role: Role;
  readonly config: DoorbellConfig;
  readonly #keys: RingKeys;
  readonly #transports: Transport[] = [];
  #nextSub = 0;

  #started = false;
  #health: Health | undefined;
  #lingerUntil = 0;
  #contact = false;
  #signaller = false;
  #attempt: Attempt | undefined;
  #ringAt: number | undefined;
  #retryAt: number | undefined;
  #lastCreatedAt = 0;
  #quietUntil = 0;
  #quietStep: number;
  readonly #memory: ReplayMemory;
  #level: number | undefined;
  /** Since when it has listened without a healthy subscription. */
  #unhealthySince: number | undefined;
  /** Whether it has asked for the fallback schedule. */
  #down = false;
  #rng: bigint;
  #now = 0;
  #out: DoorbellCommand[] = [];

  /**
   * A doorbell for `role` in the room whose E2E master key is `master`
   * (core §10.2), given as its 32 bytes or as the room's key schedule. `seed` drives the backoff jitter; pass random bits. Throws
   * a `RangeError` for a configuration §9 does not allow.
   */
  constructor(master: Uint8Array | KeySchedule, role: Role, config: Partial<DoorbellConfig> = {}, seed: number | bigint = 0) {
    const full: DoorbellConfig = { ...DEFAULT_DOORBELL_CONFIG, ...config };
    const err = checkDoorbellConfig(full);
    if (err !== undefined) throw new RangeError(`doorbell configuration: ${err}`);
    this.role = role;
    this.config = Object.freeze(full);
    this.#keys = master instanceof Uint8Array ? RingKeys.fromMaster(master) : RingKeys.fromKeySchedule(master);
    this.#quietStep = full.quietMin;
    this.#memory = new ReplayMemory(full.replayMemory, full.replayCapacity);
    this.#rng = seedOf(seed) ^ 0x5851f42d4c957f2dn;
  }

  /** Adds a doorbell transport; returns its number. Call before the `start` input. */
  addTransport(config: DoorbellTransportConfig): number {
    this.#transports.push({ config, subs: [], failures: 0, retryAt: 0, ringPending: false, rings: 0 });
    return this.#transports.length - 1;
  }

  /** Whether the client wants contact (specs/doorbell.md §2). */
  get wanting(): boolean {
    return this.#started && this.#health !== "well";
  }

  /** Whether it listens now (§6.2). */
  get listening(): boolean {
    return this.wanting || this.#now < this.#lingerUntil;
  }

  /** Whether an attempt is active (§6.5): an attempt of this machine, or the signaller for any reason. */
  get attemptActive(): boolean {
    return this.#signaller || (this.#attempt !== undefined && this.#attempt.until > this.#now);
  }

  /** The end of the machine's current attempt, if any. */
  get attemptUntil(): number | undefined {
    return this.#attempt?.until;
  }

  /** Whether at least one subscription is healthy (§6.8). */
  get healthy(): boolean {
    const now = this.#now;
    const timeout = this.config.keepaliveTimeout;
    return this.#transports.some((t) =>
      t.subs.some((s) => s.state.kind === "up" && now < s.state.expires && (s.state.ping === undefined || now < s.state.ping + timeout)),
    );
  }

  /** The level to hand the presence schedule (§8). */
  get maxLevel(): number {
    return this.config.peerRings && this.healthy ? this.config.fallbackLevel : this.config.normalLevel;
  }

  /** Overwrites the ring keys. The machine is unusable afterwards. */
  destroy(): void {
    this.#keys.destroy();
  }

  /**
   * Feeds one input at `now` (milliseconds) and returns the commands to
   * execute, in order. Timers due at `now` are processed on every call. Time
   * never goes backwards inside the machine: an earlier `now` counts as the
   * latest seen.
   */
  handle(now: number, input: DoorbellInput): DoorbellCommand[] {
    try {
      if (Number.isFinite(now)) this.#now = Math.max(this.#now, Math.floor(now));
      const t = this.#now;
      this.#onInput(t, input);
      this.#onTimers(t);
      this.#manage(t);
      const level = this.maxLevel;
      if (this.#level !== level) {
        this.#level = level;
        this.#out.push({ type: "maxLevel", level });
      }
      this.#watchHealth(t);
    } catch {
      // Unreachable by construction; whatever went wrong, the commands so
      // far stand and the machine keeps going.
    }
    const out = this.#out;
    this.#out = [];
    return out;
  }

  /** When to call {@link Doorbell.handle} with a `tick` next. */
  pollTimeout(): number | undefined {
    let t: number | undefined;
    const at = (x: number): void => {
      t = t === undefined ? x : Math.min(t, x);
    };
    if (this.#ringAt !== undefined) at(this.#ringAt);
    if (this.#retryAt !== undefined) at(this.#retryAt);
    if (this.#attempt !== undefined) at(this.#attempt.until);
    if (this.#lingerUntil > this.#now) at(this.#lingerUntil);
    if (this.#unhealthySince !== undefined && !this.#down) at(this.#unhealthySince + this.config.downAfter);
    const listening = this.listening;
    const c = this.config;
    for (const tr of this.#transports) {
      if (listening && tr.subs.length === 0) at(tr.retryAt);
      for (const s of tr.subs) {
        if (s.state.kind === "pending") {
          at(s.state.since + c.subscribeTimeout);
        } else {
          if (s.state.renews) at(s.state.expires - c.renewAhead);
          at(s.state.expires);
          if (tr.config.keepalive) at(s.state.ping === undefined ? s.state.heard + c.keepalive : s.state.ping + c.keepaliveTimeout);
        }
      }
    }
    return t;
  }

  // -------------------------------------------------------------------------

  #onInput(now: number, input: DoorbellInput): void {
    switch (input.type) {
      case "tick":
        return;
      case "start": {
        const was = this.wanting;
        this.#started = true;
        if (!was && this.wanting) this.#startWanting(now);
        return;
      }
      case "giveUp":
        this.#started = false;
        this.#lingerUntil = 0;
        this.#attempt = undefined;
        this.#ringAt = undefined;
        this.#retryAt = undefined;
        this.#closeAll();
        return;
      case "peerConnection":
        if (input.health === "well" || input.health === "unwell" || input.health === "failed") this.#setHealth(now, input.health);
        return;
      case "handover":
        this.#setHealth(now, "well");
        this.#contact = false;
        this.#attempt = undefined;
        this.#resetQuiet();
        return;
      case "contact":
        this.#contact = input.contact === true;
        if (this.#contact) {
          if (this.#attempt !== undefined) this.#attempt.contact = true;
          this.#ringAt = undefined;
          this.#retryAt = undefined;
          for (const t of this.#transports) t.ringPending = false;
          this.#resetQuiet();
        }
        return;
      case "signaller":
        this.#signaller = input.on === true;
        return;
      case "windowStarted": {
        const ownActive = this.#attempt !== undefined && this.#attempt.until > now;
        if (this.wanting && !this.#contact && input.level <= this.config.ringLevels && !ownActive) {
          for (const t of this.#transports) t.rings = 0;
          this.#ring(now, "all");
        }
        return;
      }
      case "networkChanged":
        this.#closeAll();
        for (const t of this.#transports) {
          t.failures = 0;
          t.retryAt = now;
        }
        return;
      case "transport":
        this.#onTransport(now, input.event);
        return;
    }
  }

  #setHealth(now: number, h: Health): void {
    const was = this.wanting;
    const recovering = h === "well" && this.#health !== undefined && this.#health !== "well";
    this.#health = h;
    if (recovering || (h === "well" && was)) {
      this.#lingerUntil = now + this.config.linger;
      this.#ringAt = undefined;
      this.#retryAt = undefined;
    }
    if (!was && this.wanting) this.#startWanting(now);
  }

  /** §6.3, 1: an own attempt at once, and a ring on every transport. */
  #startWanting(now: number): void {
    this.#contact = false;
    const until = now + this.config.attempt;
    const a = this.#attempt;
    if (a !== undefined && a.until > now) a.until = Math.max(a.until, until);
    else this.#attempt = { until, ringTriggered: false, contact: false };
    this.#out.push({ type: "attemptNow", until: this.#attempt?.until ?? until, reason: "wanting" });
    for (const t of this.#transports) t.rings = 0;
    this.#ring(now, "all");
    this.#retryAt = now + this.config.ringRetry;
  }

  #onTransport(now: number, ev: DoorbellTransportEvent): void {
    const found = this.#find(ev.sub);
    if (found === undefined) return;
    const [ti, si] = found;
    const t = this.#transports[ti] as Transport;
    const s = t.subs[si] as Sub;
    switch (ev.type) {
      case "subscribed": {
        const expires = Number.isSafeInteger(ev.expiresAt) && ev.expiresAt >= 0 ? ev.expiresAt * 1_000 : 0;
        s.state = { kind: "up", expires, heard: now, ping: undefined, renews: expires > now + this.config.renewAhead };
        t.failures = 0;
        // A renewal is complete: close the older subscriptions.
        const older = t.subs.filter((x) => x.id !== ev.sub).map((x) => x.id);
        t.subs = t.subs.filter((x) => x.id === ev.sub);
        for (const id of older) this.#out.push({ type: "close", sub: id });
        if (t.ringPending && this.wanting && !this.#contact && this.attemptActive) this.#ring(now, ti);
        return;
      }
      case "delivered": {
        if (s.state.kind === "up") s.state.heard = now;
        const bytes = ev.bytes instanceof Uint8Array ? ev.bytes : new Uint8Array(0);
        const checked = validateRing(this.#keys, this.role, Math.floor(now / 1_000), this.config.tolerance, bytes, { memory: this.#memory, nowMs: now });
        if (checked.ok) this.#onRing(now);
        return;
      }
      case "keepaliveAnswered":
        if (s.state.kind === "up") {
          s.state.heard = now;
          s.state.ping = undefined;
        }
        return;
      case "closed":
        t.subs.splice(si, 1);
        if (t.subs.length === 0) this.#fail(ti, now);
        return;
    }
  }

  /** §6.4. */
  #onRing(now: number): void {
    if (!this.#started && now >= this.#lingerUntil) return;
    if (now < this.#quietUntil) return;
    const until = now + this.config.attempt;
    const active = this.attemptActive;
    const a = this.#attempt;
    if (a !== undefined && a.until > now) {
      a.until = Math.max(a.until, until);
      a.ringTriggered = true;
    } else {
      this.#attempt = { until, ringTriggered: true, contact: active && this.#contact };
    }
    this.#out.push({ type: "attemptNow", until: this.#attempt?.until ?? until, reason: "ring" });
  }

  #onTimers(now: number): void {
    const a = this.#attempt;
    if (a !== undefined && a.until <= now) {
      if (a.ringTriggered && !a.contact) {
        this.#quietUntil = now + this.#quietStep;
        this.#quietStep = Math.min(this.#quietStep * 2, this.config.quietMax);
      }
      this.#attempt = undefined;
    }
    if (this.#ringAt !== undefined && this.#ringAt <= now) {
      this.#ringAt = undefined;
      if (this.wanting && !this.#contact) this.#ring(now, "all");
    }
    if (this.#retryAt !== undefined && this.#retryAt <= now) {
      this.#retryAt = undefined;
      if (this.wanting && !this.#contact) this.#ring(now, "all");
    }
  }

  /** Sends one ring on the target transports (§5.2, §6.3), deferring to the next second when `created_at` would not increase. */
  #ring(now: number, target: Target): void {
    const createdAt = Math.floor(now / 1_000);
    if (createdAt <= this.#lastCreatedAt) {
      const next = (this.#lastCreatedAt + 1) * 1_000;
      this.#ringAt = this.#ringAt === undefined ? next : Math.min(this.#ringAt, next);
      if (target === "all") for (const t of this.#transports) t.ringPending = true;
      else (this.#transports[target] as Transport).ringPending = true;
      return;
    }
    const bytes = Ring.encode(this.#keys.ring(this.role, createdAt));
    let sent = false;
    this.#transports.forEach((t, i) => {
      if (target !== "all" && i !== target) return;
      if (t.rings >= this.config.ringsPerAttempt) {
        t.ringPending = false;
        return;
      }
      const up = t.subs.some((s) => s.state.kind === "up");
      if (t.config.publishNeedsSubscription && !up) {
        t.ringPending = true;
        return;
      }
      t.ringPending = false;
      t.rings++;
      sent = true;
      this.#out.push({ type: "publish", transport: i, ring: bytes.slice() });
    });
    if (sent) this.#lastCreatedAt = createdAt;
  }

  /**
   * §8 "Back to the schedule": tracks how long it has listened without a
   * healthy subscription, asks for the fallback schedule after `downAfter`,
   * and for its end once a subscription is healthy again.
   */
  #watchHealth(now: number): void {
    if (this.listening && !this.healthy) {
      this.#unhealthySince ??= now;
      if (!this.#down && now >= this.#unhealthySince + this.config.downAfter) {
        this.#down = true;
        this.#out.push({ type: "fallbackSchedule", level: this.config.fallbackLevel });
      }
    } else {
      this.#unhealthySince = undefined;
      if (this.#down) {
        this.#down = false;
        this.#out.push({ type: "fallbackSchedule", level: undefined });
      }
    }
  }

  #manage(now: number): void {
    const listening = this.listening;
    const c = this.config;
    const failed: number[] = [];
    this.#transports.forEach((t, ti) => {
      if (!listening) {
        for (const s of t.subs) this.#out.push({ type: "close", sub: s.id });
        t.subs = [];
        return;
      }
      const dead: number[] = [];
      for (const s of t.subs) {
        const st = s.state;
        if (st.kind === "pending") {
          if (now >= st.since + c.subscribeTimeout) dead.push(s.id);
        } else if (now >= st.expires) {
          dead.push(s.id);
        } else if (t.config.keepalive) {
          if (st.ping !== undefined) {
            if (now >= st.ping + c.keepaliveTimeout) dead.push(s.id);
          } else if (now >= st.heard + c.keepalive) {
            st.ping = now;
            this.#out.push({ type: "keepalive", sub: s.id });
          }
        }
      }
      if (dead.length > 0) {
        t.subs = t.subs.filter((s) => !dead.includes(s.id));
        for (const id of dead) this.#out.push({ type: "close", sub: id });
        if (t.subs.length === 0) failed.push(ti);
      }
    });
    for (const ti of failed) this.#fail(ti, now);
    if (!listening) return;
    this.#transports.forEach((t, ti) => {
      const only = t.subs.length === 1 ? (t.subs[0] as Sub).state : undefined;
      const renew = only !== undefined && only.kind === "up" && only.renews && now >= only.expires - c.renewAhead;
      const fresh = t.subs.length === 0 && now >= t.retryAt;
      if (renew || fresh) {
        const id = this.#nextSub++;
        t.subs.push({ id, state: { kind: "pending", since: now } });
        this.#out.push({ type: "subscribe", transport: ti, sub: id });
      }
    });
  }

  #fail(ti: number, now: number): void {
    const c = this.config;
    const jitter = 800 + Number(this.#random() % 401n); // per mille: 0.8 to 1.2
    const t = this.#transports[ti] as Transport;
    t.failures++;
    const shift = Math.min(t.failures - 1, 16);
    const base = Math.min(c.backoffInitial * 2 ** shift, c.backoffMax);
    t.retryAt = now + Math.floor((base * jitter) / 1_000);
  }

  #closeAll(): void {
    for (const t of this.#transports) {
      for (const s of t.subs) this.#out.push({ type: "close", sub: s.id });
      t.subs = [];
      t.ringPending = false;
    }
  }

  #resetQuiet(): void {
    this.#quietUntil = 0;
    this.#quietStep = this.config.quietMin;
  }

  #find(sub: number): [number, number] | undefined {
    for (let ti = 0; ti < this.#transports.length; ti++) {
      const si = (this.#transports[ti] as Transport).subs.findIndex((s) => s.id === sub);
      if (si >= 0) return [ti, si];
    }
    return undefined;
  }

  /** SplitMix64 over the caller's seed. */
  #random(): bigint {
    this.#rng = (this.#rng + 0x9e3779b97f4a7c15n) & MASK64;
    let z = this.#rng;
    z = ((z ^ (z >> 30n)) * 0xbf58476d1ce4e5b9n) & MASK64;
    z = ((z ^ (z >> 27n)) * 0x94d049bb133111ebn) & MASK64;
    return z ^ (z >> 31n);
  }
}

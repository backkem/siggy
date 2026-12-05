/**
 * The presence schedule convention (specs/presence-schedule.md): when a
 * waiting peer connects so that two peers online at different times meet
 * without an agreed time.
 *
 * @module
 */

import { KeySchedule, type SignalingSecret } from "../e2e/keys.js";
import type { RoomRef } from "../proto/room.js";
import type { UnixTime } from "../proto/types.js";

/** Base period in seconds: level 0 slots are 30 s apart (presence-schedule.md §2). */
export const BASE_PERIOD = 30;
/** Presence window: from 5 s before to 25 s after each slot (presence-schedule.md §3). */
export const WINDOW_BEFORE = 5;
/** Seconds of presence after each slot. */
export const WINDOW_AFTER = 25;
/** Length of a presence window, and of a catch-up window after a late wake-up (presence-schedule.md §3, §6). */
export const WINDOW_LENGTH = WINDOW_BEFORE + WINDOW_AFTER;
/** Slots attended per level before moving up (presence-schedule.md §3). */
export const SLOTS_PER_LEVEL = 2;
/** Default maximum level (presence-schedule.md §3); the highest is {@link HIGHEST_LEVEL}. */
export const DEFAULT_MAX_LEVEL = 5;
/** Highest allowed maximum level (32-minute periods). */
export const HIGHEST_LEVEL = 6;

/** The room's phase in seconds, 0 ≤ phase < 1920 (presence-schedule.md §2). */
export function presencePhase(room: RoomRef, secret: SignalingSecret): number {
  const ks = new KeySchedule(room, secret);
  try {
    return ks.presencePhase();
  } finally {
    ks.destroy();
  }
}

/** The slot period of level `level`: `30 · 2^level` seconds. */
export function slotPeriod(level: number): number {
  if (!Number.isInteger(level) || level < 0 || level > HIGHEST_LEVEL) throw new RangeError("level must be 0..6");
  return BASE_PERIOD * 2 ** level;
}

/** True when `t` is in `slots(level) = { phase + n · 30 · 2^level }`. */
export function isSlot(phase: number, level: number, t: UnixTime): boolean {
  const p = slotPeriod(level);
  return (((t - phase) % p) + p) % p === 0;
}

/** The first slot of `slots(level)` at or after `t` (presence-schedule.md §2). */
export function firstSlot(phase: number, level: number, t: UnixTime): UnixTime {
  const period = slotPeriod(level);
  const offset = phase % period;
  const base = t - (t % period) + offset;
  return base >= t ? base : base + period;
}

/** The slots of `slots(level)` in `[from, to)`. */
export function slotsBetween(phase: number, level: number, from: UnixTime, to: UnixTime): UnixTime[] {
  const out: UnixTime[] = [];
  const period = slotPeriod(level);
  for (let s = firstSlot(phase, level, from); s < to; s += period) out.push(s);
  return out;
}

/** One presence window (presence-schedule.md §3). */
export interface PresenceWindow {
  /** The slot time; for a catch-up window, `start + 5`, which is not a slot of the lattice. */
  readonly slot: UnixTime;
  /** The level the slot was chosen at. */
  readonly level: number;
  /** `slot − 5`: connect and be subscribed from here (earlier when joined early after a late wake-up). */
  readonly start: UnixTime;
  /** `slot + 25`: disconnect here unless contact was made (core §13.4). */
  readonly end: UnixTime;
  /**
   * Set after a late wake-up (presence-schedule.md §6): `"early"` when the
   * next window is joined at once, `"catch-up"` for a full window started
   * at once because the next one is more than a window away.
   */
  readonly late?: "early" | "catch-up" | undefined;
}

function windowOf(slot: UnixTime, level: number): PresenceWindow {
  return { slot, level, start: slot - WINDOW_BEFORE, end: slot + WINDOW_AFTER };
}

/**
 * Tracks a waiting peer's presence (presence-schedule.md §3): level 0 from
 * the start of waiting, one level up after two slots at the current level,
 * up to `maxLevel`.
 *
 * The first window is the one of the earliest level-0 slot whose window has
 * not yet ended at the start time, so a peer that starts inside a window
 * joins it at once.
 */
export class PresenceScheduler {
  readonly phase: number;
  #maxLevel: number;
  #level = 0;
  #attended = 0;
  #current: PresenceWindow;
  /** The lattice window a catch-up window stands in front of. */
  #resume: PresenceWindow | undefined;

  /**
   * A schedule that starts waiting at `start`, at level 0; or, with
   * `atMaxLevel`, at its maximum level: for a listener that returns to the
   * schedule because its doorbell has been down (specs/doorbell.md §8), whose
   * slowest level is all it needs. A {@link reset} starts at level 0 again.
   */
  constructor(phase: number, start: UnixTime, maxLevel: number = DEFAULT_MAX_LEVEL, options: { readonly atMaxLevel?: boolean } = {}) {
    if (!Number.isInteger(maxLevel) || maxLevel < 0 || maxLevel > HIGHEST_LEVEL) throw new RangeError("maxLevel must be 0..6");
    this.phase = phase;
    this.#maxLevel = maxLevel;
    if (options.atMaxLevel === true) this.#level = maxLevel;
    this.#current = this.#firstWindow(start);
  }

  /** The highest level the schedule rises to. */
  get maxLevel(): number {
    return this.#maxLevel;
  }

  /**
   * Changes the maximum level from now on: the doorbell raises it to its
   * fallback level while it is healthy and lowers it again when not
   * (specs/doorbell.md §8). A current level above the new maximum comes down
   * to it from the next window; the window under way or coming stays.
   */
  setMaxLevel(maxLevel: number): void {
    if (!Number.isInteger(maxLevel) || maxLevel < 0 || maxLevel > HIGHEST_LEVEL) throw new RangeError("maxLevel must be 0..6");
    this.#maxLevel = maxLevel;
    if (this.#level > maxLevel) {
      this.#level = maxLevel;
      this.#attended = 0;
    }
  }

  /** The current level. */
  get level(): number {
    return this.#level;
  }

  /** The upcoming or ongoing window. */
  get current(): PresenceWindow {
    return this.#current;
  }

  /** True when `t` is inside the current window. */
  isPresent(t: UnixTime): boolean {
    return t >= this.#current.start && t < this.#current.end;
  }

  /** Marks the current window as attended and returns the next one, applying the level progression. */
  advance(): PresenceWindow {
    if (this.#resume !== undefined) {
      // A catch-up window is extra presence: it does not count towards the progression.
      this.#current = this.#resume;
      this.#resume = undefined;
      return this.#current;
    }
    const last = this.#current.slot;
    this.#attended++;
    if (this.#attended >= SLOTS_PER_LEVEL && this.#level < this.#maxLevel) {
      this.#level++;
      this.#attended = 0;
    }
    this.#current = windowOf(firstSlot(this.phase, this.#level, last + 1), this.#level);
    return this.#current;
  }

  /**
   * After a late wake-up at `now` (a throttled or suspended timer): skips
   * every window that has ended, which count towards the level progression,
   * and returns the window to be in now (presence-schedule.md §3, §6):
   *
   * - a window that is still open, joined late: it is never skipped;
   * - the next window, joined early, when it starts within one window length;
   * - otherwise a catch-up window of one full window length from `now`,
   *   followed by the next window of the lattice.
   */
  wake(now: UnixTime): PresenceWindow {
    while (this.#current.end <= now) this.advance();
    const next = this.#current;
    if (next.start <= now) return next;
    if (next.start - now < WINDOW_LENGTH) {
      this.#current = { ...next, start: now, late: "early" };
      return this.#current;
    }
    this.#resume = next;
    this.#current = { slot: now + WINDOW_BEFORE, level: this.#level, start: now, end: now + WINDOW_LENGTH, late: "catch-up" };
    return this.#current;
  }

  /** Restarts waiting at level 0, for example after an abandoned negotiation (presence-schedule.md §3). */
  reset(start: UnixTime): PresenceWindow {
    this.#level = 0;
    this.#attended = 0;
    this.#resume = undefined;
    this.#current = this.#firstWindow(start);
    return this.#current;
  }

  #firstWindow(start: UnixTime): PresenceWindow {
    // Earliest slot of the current level with slot + 25 > start.
    const t = Math.floor(start) - WINDOW_AFTER + 1;
    return windowOf(firstSlot(this.phase, this.#level, t), this.#level);
  }
}

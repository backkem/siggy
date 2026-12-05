/**
 * The replay memory (specs/doorbell.md §5.4).
 *
 * @module
 */

import type { UnixTime } from "../proto/types.js";

/**
 * The `created_at` values of rings accepted from one sender role, each kept
 * at least `keep` milliseconds after it was inserted, at most `capacity` of
 * them, and a floor: when a full memory evicts its smallest value, the floor
 * rises to it, and rings at or below the floor count as seen.
 */
export class ReplayMemory {
  /** `created_at` → when it was inserted (milliseconds). */
  readonly #seen = new Map<UnixTime, number>();
  #floor: UnixTime | undefined;
  readonly #keep: number;
  readonly #capacity: number;

  /** An empty memory keeping values `keep` milliseconds, at most `capacity` of them (at least 1). */
  constructor(keep: number, capacity: number) {
    this.#keep = keep;
    this.#capacity = Math.max(1, Math.floor(capacity));
  }

  /** Whether a ring at `createdAt` counts as seen (check 5). Reads only. */
  contains(createdAt: UnixTime): boolean {
    return (this.#floor !== undefined && createdAt <= this.#floor) || this.#seen.has(createdAt);
  }

  /** Remembers `createdAt` at `now` (check 7), dropping values older than `keep` first and the smallest value if still full. */
  insert(createdAt: UnixTime, now: number): void {
    this.expire(now);
    if (this.#seen.size >= this.#capacity) {
      let smallest: UnixTime | undefined;
      for (const t of this.#seen.keys()) if (smallest === undefined || t < smallest) smallest = t;
      if (smallest !== undefined) {
        this.#seen.delete(smallest);
        this.#floor = this.#floor === undefined ? smallest : Math.max(this.#floor, smallest);
      }
    }
    this.#seen.set(createdAt, now);
  }

  /** Drops values inserted `keep` milliseconds or more before `now`. */
  expire(now: number): void {
    for (const [t, at] of this.#seen) if (now - at >= this.#keep) this.#seen.delete(t);
  }

  /** How many values it holds. */
  get size(): number {
    return this.#seen.size;
  }
}

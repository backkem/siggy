/**
 * Ring keys, the tag and the receiver's checks (specs/doorbell.md §4.1,
 * §4.2, §5.3).
 *
 * @module
 */

import { expand } from "@noble/hashes/hkdf.js";
import { hmac } from "@noble/hashes/hmac.js";
import { sha256 } from "@noble/hashes/sha2.js";

import type { KeySchedule } from "../e2e/keys.js";
import { RING_TAG_LEN, RING_VERSION, Ring, decodeRingWide, type WideRing } from "../proto/ring.js";
import { Role, type UnixTime } from "../proto/types.js";
import { concatBytes, u64be, utf8, wipe } from "../util/bytes.js";
import type { ReplayMemory } from "./replay.js";

const INSPECT = Symbol.for("nodejs.util.inspect.custom");
const RING_KEY_LABEL = utf8("doorbell ring key");
const TAG_LABEL = utf8("siggy-ring");

/** `tag_input = "siggy-ring" ‖ u8(1) ‖ u8(sender_role) ‖ u64be(created_at)` (specs/doorbell.md §4.2): 20 bytes. */
export function tagInput(senderRole: Role, createdAt: UnixTime | bigint): Uint8Array {
  return concatBytes(TAG_LABEL, Uint8Array.of(RING_VERSION, senderRole), u64be(createdAt));
}

/** Byte equality in time that depends only on the length. */
function constantTimeEqual(a: Uint8Array, b: Uint8Array): boolean {
  if (a.length !== b.length) return false;
  let diff = 0;
  for (let i = 0; i < a.length; i++) diff |= (a[i] as number) ^ (b[i] as number);
  return diff === 0;
}

/**
 * Both ring keys of a room: `K_ring(r) = E("doorbell ring key" ‖ u8(r), 32)`
 * (specs/doorbell.md §4.1), with `E` the HKDF-Expand over the room's E2E
 * master key (core §10.2). Its string and inspector forms are redacted.
 */
export class RingKeys {
  readonly #keys: readonly [Uint8Array, Uint8Array];

  private constructor(initiator: Uint8Array, responder: Uint8Array) {
    this.#keys = [initiator, responder];
  }

  /** Derives both keys from the room's E2E master key (32 bytes). */
  static fromMaster(master: Uint8Array): RingKeys {
    if (master.length !== 32) throw new RangeError("master must be 32 bytes");
    const k = (r: Role): Uint8Array => expand(sha256, master, concatBytes(RING_KEY_LABEL, Uint8Array.of(r)), 32);
    return new RingKeys(k(Role.Initiator), k(Role.Responder));
  }

  /** Derives both keys from a room's key schedule (core §10.2), whose master key never leaves it. */
  static fromKeySchedule(keys: KeySchedule): RingKeys {
    const k = (r: Role): Uint8Array => keys.expand(concatBytes(RING_KEY_LABEL, Uint8Array.of(r)), 32);
    return new RingKeys(k(Role.Initiator), k(Role.Responder));
  }

  /** A copy of `K_ring(role)`. */
  key(role: Role): Uint8Array {
    return this.#keys[role].slice();
  }

  /** The tag of a ring by `senderRole` at `createdAt` (specs/doorbell.md §4.2). */
  tag(senderRole: Role, createdAt: UnixTime | bigint): Uint8Array {
    return hmac(sha256, this.#keys[senderRole], tagInput(senderRole, createdAt)).slice(0, RING_TAG_LEN);
  }

  /** A ring by `senderRole` at `createdAt`. */
  ring(senderRole: Role, createdAt: UnixTime): Ring {
    return { senderRole, createdAt, tag: this.tag(senderRole, createdAt) };
  }

  /** Whether a ring's tag is right, compared in constant time. */
  verify(ring: Ring | WideRing): boolean {
    return constantTimeEqual(this.tag(ring.senderRole, ring.createdAt), ring.tag);
  }

  /** Overwrites both keys. */
  destroy(): void {
    wipe(this.#keys[0]);
    wipe(this.#keys[1]);
  }

  toString(): string {
    return "RingKeys(<redacted>)";
  }

  toJSON(): string {
    return "RingKeys(<redacted>)";
  }

  [INSPECT](): string {
    return "RingKeys(<redacted>)";
  }
}

/**
 * Why a delivered ring was dropped (specs/doorbell.md §5.3), named after the
 * first check that failed, as the vectors' `ring_check` cases name them.
 */
export type Reject =
  /** Checks 1 and 2: too long, or not a canonical version-1 `Ring`. */
  | "malformed"
  /** Check 3: the receiver's own role. */
  | "wrong_role"
  /** Check 4: `created_at` more than the tolerance from now. */
  | "stale"
  /** Check 5: seen before, or at or below the replay memory's floor. */
  | "replay"
  /** Check 6: the tag does not verify. */
  | "bad_tag";

/** The result of {@link validateRing}. */
export type RingCheck = { readonly ok: true; readonly ring: Ring } | { readonly ok: false; readonly reject: Reject };

/**
 * The receiver's checks of specs/doorbell.md §5.3, in order. With a replay
 * memory, check 5 reads it and check 7 writes it at `nowMs`, the latter only
 * after the tag verified; without one, checks 5 and 7 are skipped (the
 * vectors' `ring_check`). Never throws, whatever `bytes` hold.
 */
export function validateRing(
  keys: RingKeys,
  receiver: Role,
  now: UnixTime,
  tolerance: number,
  bytes: Uint8Array,
  memory?: { readonly memory: ReplayMemory; readonly nowMs: number },
): RingCheck {
  let ring: WideRing;
  try {
    ring = decodeRingWide(bytes);
  } catch {
    return { ok: false, reject: "malformed" };
  }
  if (ring.senderRole === receiver) return { ok: false, reject: "wrong_role" };
  const diff = ring.createdAt - BigInt(Math.floor(now));
  if ((diff < 0n ? -diff : diff) > BigInt(tolerance)) return { ok: false, reject: "stale" };
  // Within the tolerance of a safe `now`, so a safe number from here on.
  const createdAt = Number(ring.createdAt);
  if (memory !== undefined && memory.memory.contains(createdAt)) return { ok: false, reject: "replay" };
  if (!keys.verify(ring)) return { ok: false, reject: "bad_tag" };
  memory?.memory.insert(createdAt, memory.nowMs);
  return { ok: true, ring: { senderRole: ring.senderRole, createdAt, tag: ring.tag } };
}

/**
 * The checks of §5.3 without a replay memory, at the default tolerance of
 * 30 s, as the vectors' `ring_check` states them: `"accept"` or the first
 * check that fails.
 */
export function checkRing(master: Uint8Array, receiver: Role, now: UnixTime, bytes: Uint8Array): "accept" | Reject {
  const keys = RingKeys.fromMaster(master);
  try {
    const r = validateRing(keys, receiver, now, 30, bytes);
    return r.ok ? "accept" : r.reject;
  } finally {
    keys.destroy();
  }
}

/**
 * The doorbell's ring (specs/doorbell.md §5.1): the wire structure the relay
 * checks and forwards (specs/doorbell-relay.md §4.3) and the receiving peer
 * verifies. Verifying the tag needs the room's secret and lives in
 * `doorbell/keys`; this module only encodes and decodes.
 *
 * @module
 */

import { DecodeError, Fields, asBigUint, decode as cborDecode, encode as cborEncode } from "./cbor.js";
import { Role, type UnixTime } from "./types.js";

/** The ring's version (specs/doorbell.md §5.1). */
export const RING_VERSION = 1;
/** The tag's length in bytes (specs/doorbell.md §4.2). */
export const RING_TAG_LEN = 16;
/** A receiver drops delivered bytes longer than this before parsing (specs/doorbell.md §5.3, check 1). */
export const MAX_RING_DELIVERY = 64;
/** The relay reads at most this many bytes of a Ring body (specs/doorbell-relay.md §4.3). */
export const MAX_RING_BODY = 32;

/** `Ring = [1, sender_role, created_at, tag]` (specs/doorbell.md §5.1). */
export interface Ring {
  /** The role of the peer that rang. */
  readonly senderRole: Role;
  /** When it rang, in seconds; strictly increasing per sender. */
  readonly createdAt: UnixTime;
  /** `trunc16(HMAC(K_ring(sender_role), tag_input))` (specs/doorbell.md §4.2). */
  readonly tag: Uint8Array;
}

/** Why bytes are not a ring a receiver can use. */
export type RingErrorKind =
  /** Longer than {@link MAX_RING_DELIVERY} (check 1). */
  | "too_large"
  /** Not the canonical encoding of a `Ring` (check 2). */
  | "decode"
  /** A version other than 1 (check 2). */
  | "version";

/** A ring that could not be decoded. */
export class RingError extends Error {
  readonly kind: RingErrorKind;
  constructor(kind: RingErrorKind, message?: string) {
    super(message ?? `not a ring: ${kind}`);
    this.name = "RingError";
    this.kind = kind;
  }
}

/**
 * A decoded ring whose `created_at` may exceed what a JavaScript number holds
 * exactly. Only {@link decodeRingWide} returns it; the receiver's checks use it
 * so that their order (specs/doorbell.md §5.3) holds for every valid encoding.
 */
export interface WideRing {
  readonly senderRole: Role;
  readonly createdAt: bigint;
  readonly tag: Uint8Array;
}

/**
 * Strictly decodes delivered bytes into a {@link WideRing}: at most 64 bytes,
 * canonical, version 1 (specs/doorbell.md §5.3, checks 1 and 2). Throws
 * {@link RingError}; never anything else.
 */
export function decodeRingWide(bytes: Uint8Array): WideRing {
  if (bytes.length > MAX_RING_DELIVERY) throw new RingError("too_large");
  try {
    const f = Fields.of(cborDecode(bytes), 4, "Ring");
    const version = f.next();
    if (version !== RING_VERSION) {
      if (typeof version === "number" || typeof version === "bigint") throw new RingError("version");
      throw DecodeError.shape("Ring.version");
    }
    const senderRole = Role.fromValue(f.next());
    const createdAt = asBigUint(f.next(), "Ring.created_at");
    const tag = f.bytesN(RING_TAG_LEN, "Ring.tag");
    return { senderRole, createdAt, tag };
  } catch (e) {
    if (e instanceof RingError) throw e;
    throw new RingError("decode", e instanceof Error ? e.message : undefined);
  }
}

/** `Ring` codec (specs/doorbell.md §5.1). */
export const Ring = {
  /** The canonical encoding (core §5): 25 bytes while `created_at < 2^32`. */
  encode(r: Ring): Uint8Array {
    if (r.tag.length !== RING_TAG_LEN) throw new RangeError("Ring.tag must be 16 bytes");
    if (!Number.isSafeInteger(r.createdAt) || r.createdAt < 0) throw new RangeError("Ring.created_at must be a non-negative safe integer");
    return cborEncode([RING_VERSION, Role.toValue(r.senderRole), r.createdAt, r.tag]);
  },
  /**
   * Strictly decodes a delivered ring (specs/doorbell.md §5.3, checks 1 and 2).
   * Throws {@link RingError}. A canonical ring whose `created_at` is beyond
   * 2^53 − 1 (285 million years from now) is refused as `decode` here;
   * {@link decodeRingWide} accepts it.
   */
  decode(bytes: Uint8Array): Ring {
    const w = decodeRingWide(bytes);
    if (w.createdAt > BigInt(Number.MAX_SAFE_INTEGER)) throw new RingError("decode", "Ring.created_at beyond 2^53 − 1");
    return { senderRole: w.senderRole, createdAt: Number(w.createdAt), tag: w.tag };
  },
} as const;

/**
 * Ed25519 keys and strict verification (room-pk.md §8).
 *
 * @module
 */

import { ed25519 } from "@noble/curves/ed25519.js";
import { sha512 } from "@noble/hashes/sha2.js";

import { bytesEqual, concatBytes, wipe } from "../util/bytes.js";
import { randomBytes } from "../util/random.js";

const Point = ed25519.Point;
const L = Point.Fn.ORDER;

function leToBigint(b: Uint8Array): bigint {
  let n = 0n;
  for (let i = b.length - 1; i >= 0; i--) n = (n << 8n) | BigInt(b[i] as number);
  return n;
}

type EdPoint = ReturnType<typeof Point.fromBytes>;

/**
 * Parses a point, rejecting non-canonical encodings and small-order points
 * (room-pk.md §7, §8). Returns `undefined` on rejection.
 */
function parseStrictPoint(bytes: Uint8Array): EdPoint | undefined {
  if (bytes.length !== 32) return undefined;
  let p: EdPoint;
  try {
    p = Point.fromBytes(bytes, false);
  } catch {
    return undefined;
  }
  if (!bytesEqual(p.toBytes(), bytes)) return undefined;
  if (p.isSmallOrder()) return undefined;
  return p;
}

/**
 * True when `publicKey` is a canonical Ed25519 point encoding, not of small
 * order (room-pk.md §7).
 */
export function isStrictPublicKey(publicKey: Uint8Array): boolean {
  return parseStrictPoint(publicKey) !== undefined;
}

/**
 * Strict Ed25519 verification (room-pk.md §8): rejects `S ≥ L`, non-canonical
 * `A` or `R`, and small-order `A` or `R`, and uses the cofactorless equation
 * `[S]B = R + [k]A`. Matches ed25519-dalek's `verify_strict`.
 */
export function verifyStrict(publicKey: Uint8Array, message: Uint8Array, signature: Uint8Array): boolean {
  if (signature.length !== 64) return false;
  const A = parseStrictPoint(publicKey);
  if (A === undefined) return false;
  const rBytes = signature.subarray(0, 32);
  const R = parseStrictPoint(rBytes);
  if (R === undefined) return false;
  const s = leToBigint(signature.subarray(32, 64));
  if (s >= L) return false;
  const k = leToBigint(sha512(concatBytes(rBytes, publicKey, message))) % L;
  const sB = s === 0n ? Point.ZERO : Point.BASE.multiplyUnsafe(s);
  const kA = k === 0n ? Point.ZERO : A.multiplyUnsafe(k);
  return sB.equals(R.add(kA));
}

const INSPECT = Symbol.for("nodejs.util.inspect.custom");

/**
 * An Ed25519 signing key (RFC 8032 seed): a `pk` room authority key or peer
 * key. Never logged: `toString`, `toJSON` and Node's inspector show a
 * redacted placeholder.
 */
export class SessionKey {
  readonly #seed: Uint8Array;
  /** The 32-byte public key. */
  readonly publicKey: Uint8Array;

  private constructor(seed: Uint8Array) {
    this.#seed = seed;
    this.publicKey = ed25519.getPublicKey(seed);
  }

  /** A fresh random key. */
  static generate(): SessionKey {
    return new SessionKey(randomBytes(32));
  }

  /** A key from its 32-byte RFC 8032 seed (the bytes are copied). */
  static fromSeed(seed: Uint8Array): SessionKey {
    if (seed.length !== 32) throw new RangeError("Ed25519 seed must be 32 bytes");
    return new SessionKey(seed.slice());
  }

  /** A copy of the 32-byte seed. Treat it as secret. */
  seed(): Uint8Array {
    return this.#seed.slice();
  }

  /** `Ed25519.sign(sk, message)`. */
  sign(message: Uint8Array): Uint8Array {
    return ed25519.sign(message, this.#seed);
  }

  /** Overwrites the seed. The key is unusable afterwards. */
  destroy(): void {
    wipe(this.#seed);
  }

  toString(): string {
    return "SessionKey(<redacted>)";
  }

  toJSON(): string {
    return "SessionKey(<redacted>)";
  }

  [INSPECT](): string {
    return "SessionKey(<redacted>)";
  }
}

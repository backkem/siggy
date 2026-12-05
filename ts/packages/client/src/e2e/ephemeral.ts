/**
 * Ephemeral X25519 key pairs, one per signaling session (spec §10.1).
 *
 * Applications cannot supply a key pair: {@link EphemeralKeyPair.generate}
 * is the only public constructor. Test vectors fix one through
 * `src/testing.ts`, which exists only under the test runner and is not part
 * of the build (spec §10.1).
 *
 * @module
 */

import { x25519 } from "@noble/curves/ed25519.js";

import { TEST_HOOKS } from "../internal/test-hooks.js";
import { wipe } from "../util/bytes.js";
import { randomBytes } from "../util/random.js";

const INSPECT = Symbol.for("nodejs.util.inspect.custom");

/** True when every byte is zero. */
export function isAllZero(b: Uint8Array): boolean {
  let acc = 0;
  for (const x of b) acc |= x;
  return acc === 0;
}

/**
 * `X25519(own secret, other public)` (RFC 7748 §6.1), or `undefined` when the
 * result is all zero because the other key has small order (spec §10.2).
 */
export function x25519Shared(secret: Uint8Array, otherPublic: Uint8Array): Uint8Array | undefined {
  if (otherPublic.length !== 32) return undefined;
  let dh: Uint8Array;
  try {
    // noble refuses small-order inputs, which are exactly those giving an all-zero output.
    dh = x25519.getSharedSecret(secret, otherPublic);
  } catch {
    return undefined;
  }
  if (isAllZero(dh)) return undefined;
  return dh;
}

/**
 * A session's ephemeral X25519 key pair (spec §10.1). The secret stays inside
 * the object; {@link destroy} overwrites it. Never persisted, never reused.
 */
export class EphemeralKeyPair {
  #secret: Uint8Array | undefined;
  readonly #public: Uint8Array;

  private constructor(secret: Uint8Array) {
    this.#secret = secret;
    this.#public = x25519.getPublicKey(secret);
  }

  static {
    // Only under the test runner (src/internal/test-hooks.ts): never in a build.
    if (TEST_HOOKS !== undefined) {
      TEST_HOOKS.ephemeral = {
        fromSecret: (secret) => {
          if (secret.length !== 32) throw new RangeError("an X25519 secret is 32 bytes");
          return new EphemeralKeyPair(secret.slice());
        },
      };
    }
  }

  /** A fresh key pair: 32 bytes from the platform CSPRNG, `public = X25519(secret, 9)`. */
  static generate(): EphemeralKeyPair {
    return new EphemeralKeyPair(randomBytes(32));
  }

  /** The public key, as carried in `sender_ephemeral` (a copy). */
  get publicKey(): Uint8Array {
    return this.#public.slice();
  }

  /** False once {@link destroy} has erased the secret. */
  get usable(): boolean {
    return this.#secret !== undefined;
  }

  /** `dh = X25519(secret, other)`, or `undefined` when all zero or after erasure (spec §10.2). */
  dh(otherPublic: Uint8Array): Uint8Array | undefined {
    if (this.#secret === undefined) return undefined;
    return x25519Shared(this.#secret, otherPublic);
  }

  /** Erases the secret (best effort in JavaScript, spec §10.1). The public key stays readable. */
  destroy(): void {
    if (this.#secret !== undefined) wipe(this.#secret);
    this.#secret = undefined;
  }

  toString(): string {
    return "EphemeralKeyPair(<redacted>)";
  }

  toJSON(): string {
    return "EphemeralKeyPair(<redacted>)";
  }

  [INSPECT](): string {
    return "EphemeralKeyPair(<redacted>)";
  }
}

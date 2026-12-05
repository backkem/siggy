/**
 * Cryptographically secure randomness from the platform (`crypto.getRandomValues`),
 * available in browsers, workers, Node.js and Deno.
 *
 * @module
 */

/** A source of random bytes; injectable for deterministic tests. */
export type RandomSource = (length: number) => Uint8Array;

/** `random(n bytes)` from the platform CSPRNG. */
export const randomBytes: RandomSource = (length: number): Uint8Array => {
  const out = new Uint8Array(length);
  // getRandomValues is limited to 65536 bytes per call.
  for (let off = 0; off < length; off += 65536) {
    globalThis.crypto.getRandomValues(out.subarray(off, Math.min(length, off + 65536)));
  }
  return out;
};

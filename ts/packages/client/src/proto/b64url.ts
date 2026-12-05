/**
 * Strict base64url without padding (spec Conventions, RFC 4648 §5).
 *
 * Decoders reject padding, whitespace, characters outside the alphabet and
 * non-zero trailing bits, so every value has exactly one encoding.
 *
 * @module
 */

const ALPHABET = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";
const LOOKUP: Int16Array = (() => {
  const t = new Int16Array(128).fill(-1);
  for (let i = 0; i < ALPHABET.length; i++) t[ALPHABET.charCodeAt(i)] = i;
  return t;
})();

/** Encodes `bytes` as base64url without padding. */
export function encode(bytes: Uint8Array): string {
  let out = "";
  let i = 0;
  for (; i + 3 <= bytes.length; i += 3) {
    const n = ((bytes[i] as number) << 16) | ((bytes[i + 1] as number) << 8) | (bytes[i + 2] as number);
    out += ALPHABET[n >>> 18]! + ALPHABET[(n >>> 12) & 63]! + ALPHABET[(n >>> 6) & 63]! + ALPHABET[n & 63]!;
  }
  const rest = bytes.length - i;
  if (rest === 1) {
    const n = (bytes[i] as number) << 16;
    out += ALPHABET[n >>> 18]! + ALPHABET[(n >>> 12) & 63]!;
  } else if (rest === 2) {
    const n = ((bytes[i] as number) << 16) | ((bytes[i + 1] as number) << 8);
    out += ALPHABET[n >>> 18]! + ALPHABET[(n >>> 12) & 63]! + ALPHABET[(n >>> 6) & 63]!;
  }
  return out;
}

/**
 * Decodes strict base64url. Returns `undefined` for anything that is not the
 * unique unpadded encoding of some byte string.
 */
export function decode(s: string): Uint8Array | undefined {
  if (s.length % 4 === 1) return undefined;
  const vals = new Uint8Array(s.length);
  for (let i = 0; i < s.length; i++) {
    const c = s.charCodeAt(i);
    const v = c < 128 ? (LOOKUP[c] as number) : -1;
    if (v < 0) return undefined;
    vals[i] = v;
  }
  const full = Math.floor(s.length / 4);
  const rest = s.length % 4;
  const out = new Uint8Array(full * 3 + (rest === 0 ? 0 : rest - 1));
  let o = 0;
  let i = 0;
  for (let k = 0; k < full; k++, i += 4) {
    const n = ((vals[i] as number) << 18) | ((vals[i + 1] as number) << 12) | ((vals[i + 2] as number) << 6) | (vals[i + 3] as number);
    out[o++] = n >>> 16;
    out[o++] = (n >>> 8) & 0xff;
    out[o++] = n & 0xff;
  }
  if (rest === 2) {
    const a = vals[i] as number;
    const b = vals[i + 1] as number;
    if ((b & 0x0f) !== 0) return undefined; // non-zero trailing bits
    out[o++] = (a << 2) | (b >>> 4);
  } else if (rest === 3) {
    const a = vals[i] as number;
    const b = vals[i + 1] as number;
    const c = vals[i + 2] as number;
    if ((c & 0x03) !== 0) return undefined; // non-zero trailing bits
    out[o++] = (a << 2) | (b >>> 4);
    out[o++] = ((b & 0x0f) << 4) | (c >>> 2);
  }
  return out;
}

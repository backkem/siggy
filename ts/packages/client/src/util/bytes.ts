/**
 * Small byte-array helpers shared by every module.
 *
 * @module
 */

/** Concatenates byte arrays (`‖`, spec Conventions). */
export function concatBytes(...parts: readonly Uint8Array[]): Uint8Array {
  let len = 0;
  for (const p of parts) len += p.length;
  const out = new Uint8Array(len);
  let off = 0;
  for (const p of parts) {
    out.set(p, off);
    off += p.length;
  }
  return out;
}

/** Byte-wise equality. Not constant time; never use it to compare secrets or MACs. */
export function bytesEqual(a: Uint8Array, b: Uint8Array): boolean {
  if (a.length !== b.length) return false;
  for (let i = 0; i < a.length; i++) if (a[i] !== b[i]) return false;
  return true;
}

/** ASCII / UTF-8 bytes of a string constant such as `"siggy-req"`. */
export function utf8(s: string): Uint8Array {
  return new TextEncoder().encode(s);
}

/** `u64be(x)`: eight bytes, big-endian (spec Conventions). */
export function u64be(x: number | bigint): Uint8Array {
  const out = new Uint8Array(8);
  new DataView(out.buffer).setBigUint64(0, BigInt(x));
  return out;
}

/** Reads a big-endian unsigned 64-bit integer from the first eight bytes. */
export function readU64be(b: Uint8Array): bigint {
  if (b.length < 8) throw new RangeError("readU64be: need 8 bytes");
  return new DataView(b.buffer, b.byteOffset, 8).getBigUint64(0);
}

/** Lowercase hex encoding (the vector file format). */
export function toHex(b: Uint8Array): string {
  let s = "";
  for (const x of b) s += x.toString(16).padStart(2, "0");
  return s;
}

/** Decodes lowercase or uppercase hex. Throws on odd length or non-hex characters. */
export function fromHex(s: string): Uint8Array {
  if (s.length % 2 !== 0 || !/^[0-9a-fA-F]*$/.test(s)) throw new SyntaxError("fromHex: invalid hex");
  const out = new Uint8Array(s.length / 2);
  for (let i = 0; i < out.length; i++) out[i] = parseInt(s.slice(2 * i, 2 * i + 2), 16);
  return out;
}

/** Overwrites a buffer with zeros (best-effort zeroization of secrets). */
export function wipe(b: Uint8Array): void {
  b.fill(0);
}

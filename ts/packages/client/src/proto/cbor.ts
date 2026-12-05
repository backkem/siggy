/**
 * Canonical CBOR subset (spec §5).
 *
 * Only unsigned integers, byte strings, UTF-8 text strings, arrays and `null`
 * exist. Encoding is canonical by construction: shortest-form heads and
 * definite lengths. Decoding is strict: anything that is not the canonical
 * encoding of a value in this subset is rejected, including trailing bytes.
 * This mirrors `siggy_proto::cbor` byte for byte, including the order in which
 * errors are detected.
 *
 * JavaScript representation of {@link Value}:
 *
 * | CBOR | TypeScript |
 * |---|---|
 * | unsigned integer | `number` (safe integer) or `bigint` (above 2^53 − 1) |
 * | byte string | `Uint8Array` |
 * | text string | `string` |
 * | array | `Value[]` |
 * | null | `null` |
 *
 * @module
 */

/** Maximum array nesting accepted by the decoder (same as the Rust decoder). */
export const MAX_DEPTH = 16;

/** Largest CBOR unsigned integer (u64::MAX). */
export const MAX_UINT = 0xffff_ffff_ffff_ffffn;

/** A value of the canonical CBOR subset (spec §5). */
export type Value = number | bigint | Uint8Array | string | readonly Value[] | null;

/** Why a decode failed. Names match `siggy_proto::cbor::DecodeError`. */
export type DecodeErrorKind =
  | "Truncated"
  | "TrailingBytes"
  | "NonCanonical"
  | "Indefinite"
  | "UnsupportedType"
  | "InvalidUtf8"
  | "TooDeep"
  | "Shape";

/** A decode failure: the input is not the canonical encoding of a valid value (spec §5). */
export class DecodeError extends Error {
  /** The failure class. */
  readonly kind: DecodeErrorKind;
  /** For `Shape` errors: which structure or field had the wrong shape. */
  readonly what: string | undefined;

  constructor(kind: DecodeErrorKind, what?: string) {
    super(what === undefined ? `cbor: ${kind}` : `cbor: ${kind}: ${what}`);
    this.name = "DecodeError";
    this.kind = kind;
    this.what = what;
  }

  /** A `Shape` error for `what`. */
  static shape(what: string): DecodeError {
    return new DecodeError("Shape", what);
  }
}

const MAJOR_UINT = 0;
const MAJOR_BYTES = 2;
const MAJOR_TEXT = 3;
const MAJOR_ARRAY = 4;
const NULL_BYTE = 0xf6;

const LONE_SURROGATE = /[\uD800-\uDBFF](?![\uDC00-\uDFFF])|(?<![\uD800-\uDBFF])[\uDC00-\uDFFF]/;
const textEncoder = new TextEncoder();
const textDecoder = new TextDecoder("utf-8", { fatal: true, ignoreBOM: true });

/** Grows an output buffer as values are appended. */
class Writer {
  private buf = new Uint8Array(64);
  private len = 0;

  private reserve(n: number): void {
    if (this.len + n <= this.buf.length) return;
    let cap = this.buf.length * 2;
    while (cap < this.len + n) cap *= 2;
    const next = new Uint8Array(cap);
    next.set(this.buf.subarray(0, this.len));
    this.buf = next;
  }

  byte(b: number): void {
    this.reserve(1);
    this.buf[this.len++] = b;
  }

  bytes(b: Uint8Array): void {
    this.reserve(b.length);
    this.buf.set(b, this.len);
    this.len += b.length;
  }

  finish(): Uint8Array {
    return this.buf.slice(0, this.len);
  }
}

function toBigUint(n: number | bigint): bigint {
  if (typeof n === "number") {
    if (!Number.isSafeInteger(n) || n < 0) throw new TypeError(`cbor: not an unsigned safe integer: ${n}`);
    return BigInt(n);
  }
  if (n < 0n || n > MAX_UINT) throw new TypeError(`cbor: integer out of u64 range: ${n}`);
  return n;
}

function writeHead(w: Writer, major: number, arg: number | bigint): void {
  const m = major << 5;
  const a = toBigUint(arg);
  if (a < 24n) {
    w.byte(m | Number(a));
  } else if (a <= 0xffn) {
    w.byte(m | 24);
    w.byte(Number(a));
  } else if (a <= 0xffffn) {
    w.byte(m | 25);
    const n = Number(a);
    w.byte(n >>> 8);
    w.byte(n & 0xff);
  } else if (a <= 0xffff_ffffn) {
    w.byte(m | 26);
    const b = new Uint8Array(4);
    new DataView(b.buffer).setUint32(0, Number(a));
    w.bytes(b);
  } else {
    w.byte(m | 27);
    const b = new Uint8Array(8);
    new DataView(b.buffer).setBigUint64(0, a);
    w.bytes(b);
  }
}

function encodeInto(w: Writer, v: Value): void {
  if (v === null) {
    w.byte(NULL_BYTE);
  } else if (typeof v === "number" || typeof v === "bigint") {
    writeHead(w, MAJOR_UINT, v);
  } else if (typeof v === "string") {
    if (LONE_SURROGATE.test(v)) throw new TypeError("cbor: text is not well-formed UTF-16");
    const b = textEncoder.encode(v);
    writeHead(w, MAJOR_TEXT, b.length);
    w.bytes(b);
  } else if (v instanceof Uint8Array) {
    writeHead(w, MAJOR_BYTES, v.length);
    w.bytes(v);
  } else if (Array.isArray(v)) {
    writeHead(w, MAJOR_ARRAY, v.length);
    for (const item of v as readonly Value[]) encodeInto(w, item);
  } else {
    throw new TypeError("cbor: value outside the canonical subset");
  }
}

/** Encodes `value` canonically (spec §5). */
export function encode(value: Value): Uint8Array {
  const w = new Writer();
  encodeInto(w, value);
  return w.finish();
}

class Decoder {
  pos = 0;
  constructor(private readonly data: Uint8Array) {}

  take(n: number): Uint8Array {
    const end = this.pos + n;
    if (!Number.isSafeInteger(end) || end > this.data.length) throw new DecodeError("Truncated");
    const s = this.data.subarray(this.pos, end);
    this.pos = end;
    return s;
  }

  remaining(): number {
    return this.data.length - this.pos;
  }

  /** Returns `[major, info, arg]`; `arg` is a bigint only above 2^53 − 1. */
  head(): [number, number, number | bigint] {
    const b = this.take(1)[0] as number;
    const major = b >> 5;
    const info = b & 0x1f;
    if (major === 7 && info !== 22) {
      // Simple values other than null, and floats, are outside the subset.
      throw new DecodeError("UnsupportedType");
    }
    let arg: number | bigint;
    if (info <= 23) {
      arg = info;
    } else if (info === 24) {
      arg = this.take(1)[0] as number;
      if (arg < 24) throw new DecodeError("NonCanonical");
    } else if (info === 25) {
      const s = this.take(2);
      arg = ((s[0] as number) << 8) | (s[1] as number);
      if (arg <= 0xff) throw new DecodeError("NonCanonical");
    } else if (info === 26) {
      const s = this.take(4);
      arg = new DataView(s.buffer, s.byteOffset, 4).getUint32(0);
      if (arg <= 0xffff) throw new DecodeError("NonCanonical");
    } else if (info === 27) {
      const s = this.take(8);
      const big = new DataView(s.buffer, s.byteOffset, 8).getBigUint64(0);
      if (big <= 0xffff_ffffn) throw new DecodeError("NonCanonical");
      arg = big <= BigInt(Number.MAX_SAFE_INTEGER) ? Number(big) : big;
    } else {
      throw new DecodeError("Indefinite");
    }
    return [major, info, arg];
  }

  /** A length argument; lengths beyond the input are truncation. */
  length(arg: number | bigint): number {
    if (typeof arg === "bigint") throw new DecodeError("Truncated");
    return arg;
  }

  value(depth: number): Value {
    if (depth > MAX_DEPTH) throw new DecodeError("TooDeep");
    const [major, info, arg] = this.head();
    switch (major) {
      case MAJOR_UINT:
        return arg;
      case MAJOR_BYTES:
        return this.take(this.length(arg)).slice();
      case MAJOR_TEXT: {
        const raw = this.take(this.length(arg));
        try {
          return textDecoder.decode(raw);
        } catch {
          throw new DecodeError("InvalidUtf8");
        }
      }
      case MAJOR_ARRAY: {
        const len = this.length(arg);
        // Every element takes at least one byte; reject impossible lengths early.
        if (len > this.remaining()) throw new DecodeError("Truncated");
        const items: Value[] = [];
        for (let i = 0; i < len; i++) items.push(this.value(depth + 1));
        return items;
      }
      case 7:
        if (info === 22) return null;
        throw new DecodeError("UnsupportedType");
      default:
        throw new DecodeError("UnsupportedType");
    }
  }
}

/** Decodes exactly one canonical value from `bytes` (spec §5). Throws {@link DecodeError}. */
export function decode(bytes: Uint8Array): Value {
  const d = new Decoder(bytes);
  const v = d.value(0);
  if (d.pos !== bytes.length) throw new DecodeError("TrailingBytes");
  return v;
}

// ---------------------------------------------------------------------------
// Typed access helpers used by the structure codecs.

/** True when `v` is a CBOR unsigned integer. */
export function isUint(v: Value): v is number | bigint {
  return typeof v === "number" || typeof v === "bigint";
}

/** A CBOR unsigned integer that fits a safe JS number; larger values are a `Shape` error. */
export function asUint(v: Value, what: string): number {
  if (typeof v === "number") return v;
  throw DecodeError.shape(what);
}

/** Any CBOR unsigned integer, as a bigint. */
export function asBigUint(v: Value, what: string): bigint {
  if (typeof v === "number") return BigInt(v);
  if (typeof v === "bigint") return v;
  throw DecodeError.shape(what);
}

/** A byte string. */
export function asBytes(v: Value, what: string): Uint8Array {
  if (v instanceof Uint8Array) return v;
  throw DecodeError.shape(what);
}

/** A byte string of exactly `n` bytes. */
export function asBytesN(v: Value, n: number, what: string): Uint8Array {
  const b = asBytes(v, what);
  if (b.length !== n) throw DecodeError.shape(what);
  return b;
}

/** A text string. */
export function asText(v: Value, what: string): string {
  if (typeof v === "string") return v;
  throw DecodeError.shape(what);
}

/** An array. */
export function asArray(v: Value, what: string): readonly Value[] {
  if (Array.isArray(v)) return v as readonly Value[];
  throw DecodeError.shape(what);
}

/** `null` becomes `undefined`; anything else goes through `f`. */
export function asOptional<T>(v: Value, f: (v: Value) => T): T | undefined {
  return v === null ? undefined : f(v);
}

/** Destructures a decoded array into its elements, front to back. */
export class Fields {
  private i = 0;

  private constructor(
    private readonly items: readonly Value[],
    private readonly what: string,
  ) {}

  /** Expects an array of exactly `n` elements. */
  static of(v: Value, n: number, what: string): Fields {
    const a = asArray(v, what);
    if (a.length !== n) throw DecodeError.shape(what);
    return new Fields(a, what);
  }

  /** Expects an array of `n` elements starting with context string `context` and version 1. */
  static versioned(v: Value, n: number, context: string, what: string): Fields {
    const f = Fields.of(v, n, what);
    if (asText(f.next(), what) !== context) throw DecodeError.shape(what);
    if (f.next() !== 1) throw DecodeError.shape(what);
    return f;
  }

  /** The next element. */
  next(): Value {
    if (this.i >= this.items.length) throw DecodeError.shape(`${this.what}: missing field`);
    return this.items[this.i++] as Value;
  }

  uint(what: string): number {
    return asUint(this.next(), what);
  }

  bytes(what: string): Uint8Array {
    return asBytes(this.next(), what);
  }

  bytesN(n: number, what: string): Uint8Array {
    return asBytesN(this.next(), n, what);
  }

  text(what: string): string {
    return asText(this.next(), what);
  }

  array(what: string): readonly Value[] {
    return asArray(this.next(), what);
  }

  optional<T>(f: (v: Value) => T): T | undefined {
    return asOptional(this.next(), f);
  }
}

/** Optional value to CBOR: `undefined` becomes `null`. */
export function orNull<T>(v: T | undefined, f: (v: T) => Value): Value {
  return v === undefined ? null : f(v);
}

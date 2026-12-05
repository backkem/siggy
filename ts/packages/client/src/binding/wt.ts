/**
 * Wire codecs for the WebTransport binding, id 1 (specs/binding-webtransport.md).
 *
 * @module
 */

import { Admission } from "../proto/admission.js";
import { DecodeError, Fields, asText, decode as cborDecode, encode as cborEncode, orNull } from "../proto/cbor.js";
import type { UnixTime } from "../proto/types.js";
import { concatBytes } from "../util/bytes.js";
import { BindingError } from "./errors.js";

/** Binding id (binding-webtransport.md). */
export const BINDING_ID = 1;
/** Delivery stream frame types (binding-webtransport.md §5, §7). */
export const FRAME_SUBSCRIBED = 0x00;
/** Delivery stream frame: one envelope, byte for byte. */
export const FRAME_DELIVER = 0x01;
/** Delivery stream frame: canonical `[code]`, sent before the relay closes an established session (binding-webtransport.md §5). */
export const FRAME_CLOSING = 0x02;
/** Info session frame: a canonical `Info`. */
export const FRAME_INFO = 0x10;
/** The relay closes a session whose first message is late, in seconds (binding-webtransport.md §2). */
export const AUTH_TIMEOUT_SECS = 10;
/** Largest `RequestAuth` on the auth stream: the raw equivalent of the 12 KiB `Siggy-Auth` limit (binding-webtransport.md §5). */
export const MAX_CONNECT_AUTH = 9216;
/** A send may exceed the maximum envelope size by this much (binding-webtransport.md §6). */
export const SEND_OVERHEAD = 8448;
/** Default frame size limit for the {@link FrameReader} (64 KiB, as in `siggy-binding`). */
export const DEFAULT_MAX_FRAME = 64 * 1024;
/** Largest QUIC variable-length integer, 2^62 − 1 (RFC 9000 §16). */
export const MAX_VARINT = (1n << 62n) - 1n;

function wrap<T>(what: string, f: () => T): T {
  try {
    return f();
  } catch (e) {
    if (e instanceof DecodeError) throw new BindingError(`${what}: ${e.message}`);
    throw e;
  }
}

/** The shortest QUIC variable-length encoding of `v` (RFC 9000 §16). */
export function encodeVarint(v: number | bigint): Uint8Array {
  const n = BigInt(v);
  if (n < 0n || n > MAX_VARINT) throw new RangeError("varint out of range");
  if (n < 64n) return new Uint8Array([Number(n)]);
  if (n < 16384n) return new Uint8Array([0x40 | Number(n >> 8n), Number(n & 0xffn)]);
  if (n < 1073741824n) {
    const out = new Uint8Array(4);
    new DataView(out.buffer).setUint32(0, Number(n) + 0x8000_0000);
    return out;
  }
  const out = new Uint8Array(8);
  new DataView(out.buffer).setBigUint64(0, n | (0xc0n << 56n));
  return out;
}

/**
 * Reads a QUIC variable-length integer from the start of `buf`. Returns
 * `[value, bytesRead]`, or `undefined` when `buf` is too short. Values above
 * 2^53 − 1 are returned as bigint.
 */
export function readVarint(buf: Uint8Array): [number | bigint, number] | undefined {
  const first = buf[0];
  if (first === undefined) return undefined;
  const len = 1 << (first >> 6);
  if (buf.length < len) return undefined;
  let v = BigInt(first & 0x3f);
  for (let i = 1; i < len; i++) v = (v << 8n) | BigInt(buf[i] as number);
  return [v <= BigInt(Number.MAX_SAFE_INTEGER) ? Number(v) : v, len];
}

/** `type ‖ length ‖ value` (binding-webtransport.md §1). */
export function encodeFrame(type: number, value: Uint8Array): Uint8Array {
  return concatBytes(encodeVarint(type), encodeVarint(value.length), value);
}

/** One frame from a unidirectional stream. */
export interface Frame {
  readonly type: number | bigint;
  readonly value: Uint8Array;
}

/** Incremental frame parser: push stream chunks, pop complete frames (binding-webtransport.md §1). */
export class FrameReader {
  #buf: Uint8Array = new Uint8Array(0);
  readonly #maxFrame: number;

  /** @param maxFrame - largest accepted frame value; larger frames throw {@link BindingError}. */
  constructor(maxFrame: number = DEFAULT_MAX_FRAME) {
    this.#maxFrame = maxFrame;
  }

  /** Appends received bytes. */
  push(chunk: Uint8Array): void {
    this.#buf = this.#buf.length === 0 ? chunk.slice() : concatBytes(this.#buf, chunk);
  }

  /** The next complete frame, or `undefined` if more bytes are needed. */
  next(): Frame | undefined {
    const t = readVarint(this.#buf);
    if (t === undefined) return undefined;
    const l = readVarint(this.#buf.subarray(t[1]));
    if (l === undefined) return undefined;
    const [len, lenBytes] = l;
    if (typeof len === "bigint" || len > this.#maxFrame) throw new BindingError("frame too large");
    const start = t[1] + lenBytes;
    if (this.#buf.length < start + len) return undefined;
    const value = this.#buf.slice(start, start + len);
    this.#buf = this.#buf.slice(start + len);
    return { type: t[0], value };
  }

  /** Bytes buffered but not yet returned as frames. */
  get buffered(): number {
    return this.#buf.length;
  }
}

/** `ConnectReply = [code]`: 0 = success, otherwise a close code (binding-webtransport.md §5). */
export interface ConnectReply {
  readonly code: number;
}

/** `ConnectReply` codec. */
export const ConnectReply = {
  encode(r: ConnectReply): Uint8Array {
    return cborEncode([r.code]);
  },
  decode(bytes: Uint8Array): ConnectReply {
    return wrap("ConnectReply", () => ({ code: Fields.of(cborDecode(bytes), 1, "ConnectReply").uint("ConnectReply.code") }));
  },
} as const;

/** `SendRequest` (binding-webtransport.md §6): a Send on the Connect session, inheriting its credential. */
export interface SendRequest {
  readonly timestamp: UnixTime;
  readonly requestNonce: Uint8Array;
  readonly proof: Uint8Array;
  readonly admission?: Admission | undefined;
  /** Canonical `Envelope` bytes. */
  readonly envelope: Uint8Array;
}

/** `SendRequest` codec. */
export const SendRequest = {
  encode(r: SendRequest): Uint8Array {
    if (r.requestNonce.length !== 16) throw new RangeError("SendRequest.request_nonce must be 16 bytes");
    return cborEncode([r.timestamp, r.requestNonce, r.proof, orNull(r.admission, Admission.toValue), r.envelope]);
  },
  decode(bytes: Uint8Array): SendRequest {
    return wrap("SendRequest", () => {
      const f = Fields.of(cborDecode(bytes), 5, "SendRequest");
      const timestamp = f.uint("SendRequest.timestamp");
      const requestNonce = f.bytesN(16, "SendRequest.request_nonce");
      const proof = f.bytes("SendRequest.proof");
      const admission = f.optional(Admission.fromValue);
      const envelope = f.bytes("SendRequest.envelope");
      return admission === undefined
        ? { timestamp, requestNonce, proof, envelope }
        : { timestamp, requestNonce, proof, admission, envelope };
    });
  },
} as const;

/** `SendResponse = [code, message_id]` (binding-webtransport.md §6). */
export interface SendResponse {
  /** 0 = accepted, otherwise a close code. */
  readonly code: number;
  /** Present when accepted. */
  readonly messageId?: string | undefined;
}

/** `SendResponse` codec. */
export const SendResponse = {
  encode(r: SendResponse): Uint8Array {
    return cborEncode([r.code, r.messageId ?? null]);
  },
  decode(bytes: Uint8Array): SendResponse {
    return wrap("SendResponse", () => {
      const f = Fields.of(cborDecode(bytes), 2, "SendResponse");
      const code = f.uint("SendResponse.code");
      const messageId = f.optional((v) => asText(v, "SendResponse.message_id"));
      return messageId === undefined ? { code } : { code, messageId };
    });
  },
} as const;

/** The value of a Subscribed frame: canonical `[expires_at]` (binding-webtransport.md §5). */
export function encodeSubscribed(expiresAt: UnixTime): Uint8Array {
  return cborEncode([expiresAt]);
}

/** Decodes a Subscribed frame value. Throws {@link BindingError}. */
export function decodeSubscribed(value: Uint8Array): UnixTime {
  return wrap("Subscribed", () => Fields.of(cborDecode(value), 1, "Subscribed").uint("Subscribed.expires_at"));
}

/** The value of a Closing frame: canonical `[code]`, a core §12.2 close code (binding-webtransport.md §5). */
export function encodeClosing(code: number): Uint8Array {
  return cborEncode([code]);
}

/** Decodes a Closing frame value. Throws {@link BindingError}. */
export function decodeClosing(value: Uint8Array): number {
  return wrap("Closing", () => Fields.of(cborDecode(value), 1, "Closing").uint("Closing.code"));
}

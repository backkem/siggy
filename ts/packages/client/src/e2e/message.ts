/**
 * The E2E plaintext: `SignalMessage` (spec §11.3) with padding (spec §11.4).
 *
 * @module
 */

import {
  DecodeError,
  Fields,
  asArray,
  asBytes,
  asBytesN,
  asText,
  asUint,
  decode as cborDecode,
  encode as cborEncode,
  type Value,
} from "../proto/cbor.js";
import type { UnixTime } from "../proto/types.js";

/** Minimum length of an encoded `SignalMessage` (spec §11.4). */
export const MIN_PLAINTEXT = 128;
/** Largest encoded `SignalMessage`: the maximum ciphertext less the tag (spec §11.5). */
export const MAX_PLAINTEXT = 49_136;
/**
 * The default padding buckets (spec §11.4): every encoded `SignalMessage`,
 * fragments included, is padded to the smallest of these sizes that fits.
 */
export const PADDING_BUCKETS: readonly number[] = Object.freeze([256, 1024, 4096, 16_384, 49_136]);
/** Smallest fragment count (spec §11.5). */
export const MIN_FRAGMENTS = 2;
/** Largest fragment count (spec §11.5). */
export const MAX_FRAGMENTS = 16;
/** Length of a `sas` step value (spec §10.6). */
export const SAS_VALUE_LENGTH = 32;

/**
 * An ICE candidate (spec §11.3). Field names follow `RTCIceCandidateInit`, so
 * values pass straight to and from `RTCPeerConnection`.
 */
export interface Candidate {
  /** `""` marks end-of-candidates. */
  readonly candidate: string;
  readonly sdpMid?: string | null | undefined;
  readonly sdpMLineIndex?: number | null | undefined;
  readonly usernameFragment?: string | null | undefined;
}

/** Message type numbers (spec §11.3). */
export const MessageType = {
  hello: 0,
  offer: 1,
  answer: 2,
  candidates: 3,
  application: 4,
  handover: 5,
  close: 6,
  fragment: 7,
  sas: 8,
} as const;

/** A short-authentication-string step (spec §10.6): 0 commitment, 1 `r_r`, 2 `r_i`. */
export type SasStep = 0 | 1 | 2;

/** `SignalMessage` (spec §11.3), without its padding. */
export type SignalMessage =
  /** `hello = [0, sent_at, padding]`: the sender's clock when it sealed the `hello` (spec §10.1). */
  | { readonly type: "hello"; readonly sentAt: UnixTime }
  | { readonly type: "offer"; readonly sdp: string }
  | { readonly type: "answer"; readonly sdp: string }
  | { readonly type: "candidates"; readonly candidates: readonly Candidate[] }
  | { readonly type: "application"; readonly data: Uint8Array }
  | { readonly type: "handover" }
  | { readonly type: "close"; readonly code: number; readonly reason: string }
  | {
      readonly type: "fragment";
      readonly id: number;
      readonly index: number;
      readonly count: number;
      readonly data: Uint8Array;
    }
  /** `sas = [8, [step, value], padding]` (spec §10.6); `value` is 32 bytes. */
  | { readonly type: "sas"; readonly step: SasStep; readonly value: Uint8Array };

/** The `type` field of a {@link SignalMessage}. */
export type SignalMessageType = SignalMessage["type"];

function candidateToValue(c: Candidate): Value {
  return [c.candidate, c.sdpMid ?? null, c.sdpMLineIndex ?? null, c.usernameFragment ?? null];
}

function candidateFromValue(v: Value): Candidate {
  const f = Fields.of(v, 4, "Candidate");
  return {
    candidate: f.text("Candidate.candidate"),
    sdpMid: f.optional((x) => asText(x, "Candidate.sdp_mid")) ?? null,
    sdpMLineIndex: f.optional((x) => asUint(x, "Candidate.sdp_mline_index")) ?? null,
    usernameFragment: f.optional((x) => asText(x, "Candidate.username_fragment")) ?? null,
  };
}

function bodyToValue(m: SignalMessage): Value {
  switch (m.type) {
    case "hello":
      if (!Number.isSafeInteger(m.sentAt) || m.sentAt < 0) throw new RangeError("hello.sent_at must be a Unix time");
      return m.sentAt;
    case "handover":
      return null;
    case "offer":
    case "answer":
      return m.sdp;
    case "candidates":
      return m.candidates.map(candidateToValue);
    case "application":
      return m.data;
    case "close":
      return [m.code, m.reason];
    case "fragment":
      return [m.id, m.index, m.count, m.data];
    case "sas":
      if (m.value.length !== SAS_VALUE_LENGTH) throw new RangeError("sas.value must be 32 bytes");
      return [m.step, m.value];
  }
}

function headLength(len: number): number {
  if (len < 24) return 1;
  if (len <= 0xff) return 2;
  if (len <= 0xffff) return 3;
  if (len <= 0xffff_ffff) return 5;
  return 9;
}

/**
 * The number of zero padding bytes that brings an encoding whose padding is
 * the empty byte string (`unpadded` bytes long) to at least `minLength`.
 * The result is the smallest such count (spec §11.4).
 */
export function paddingLength(unpadded: number, minLength: number = MIN_PLAINTEXT): number {
  const body = unpadded - 1; // without the empty padding's 1-byte head
  let p = 0;
  while (body + headLength(p) + p < minLength) p++;
  return p;
}

/**
 * The padding that brings an encoding whose padding is empty (`unpadded`
 * bytes long) to exactly `target` bytes, or to `target − 1` where the
 * padding's length prefix makes `target` unreachable (spec §11.4). Returns
 * `undefined` when `unpadded > target`.
 */
export function bucketPaddingLength(unpadded: number, target: number): number | undefined {
  if (unpadded > target) return undefined;
  const body = unpadded - 1;
  for (const t of [target, target - 1]) {
    // Padding of p bytes adds headLength(p) + p bytes; try each head size.
    for (const head of [1, 2, 3, 5]) {
      const p = t - body - head;
      if (p >= 0 && headLength(p) === head) return p;
    }
  }
  return undefined;
}

/**
 * The size a message of `length` encoded bytes (with minimal padding) is
 * padded to: the smallest bucket that fits, capped at `maxPlaintext`
 * (spec §11.4). Returns `length` when no bucket fits or `buckets` is empty.
 */
export function bucketFor(length: number, buckets: readonly number[] = PADDING_BUCKETS, maxPlaintext: number = MAX_PLAINTEXT): number {
  let best: number | undefined;
  for (const b of buckets) if (b >= length && (best === undefined || b < best)) best = b;
  if (best === undefined) return length;
  return Math.max(length, Math.min(best, maxPlaintext));
}

/**
 * `canonical(SignalMessage)` with zero padding up to at least `minLength`
 * bytes (spec §11.3, §11.4). `minLength` defaults to 128.
 */
export function encodeSignalMessage(m: SignalMessage, minLength: number = MIN_PLAINTEXT): Uint8Array {
  const type = MessageType[m.type];
  const body = bodyToValue(m);
  const unpadded = cborEncode([type, body, new Uint8Array(0)]);
  if (unpadded.length >= minLength) return unpadded;
  return cborEncode([type, body, new Uint8Array(paddingLength(unpadded.length, minLength))]);
}

/**
 * `canonical(SignalMessage)` padded to a bucket (spec §11.4): at least 128
 * bytes, then the smallest of `buckets` that fits, capped at `maxPlaintext`.
 * An empty `buckets` pads to the 128-byte minimum only.
 */
export function encodePadded(m: SignalMessage, buckets: readonly number[] = PADDING_BUCKETS, maxPlaintext: number = MAX_PLAINTEXT): Uint8Array {
  const minimal = encodeSignalMessage(m);
  const target = bucketFor(minimal.length, buckets, maxPlaintext);
  if (target === minimal.length) return minimal;
  const unpadded = cborEncode([MessageType[m.type], bodyToValue(m), new Uint8Array(0)]);
  const p = bucketPaddingLength(unpadded.length, target);
  if (p === undefined) return minimal;
  const out = encodeSignalMessageWithPadding(m, p);
  return out.length >= minimal.length ? out : minimal;
}

/** `canonical(SignalMessage)` with exactly `paddingLength` zero bytes of padding. */
export function encodeSignalMessageWithPadding(m: SignalMessage, paddingLength: number): Uint8Array {
  return cborEncode([MessageType[m.type], bodyToValue(m), new Uint8Array(paddingLength)]);
}

/**
 * Decodes a `SignalMessage` strictly; the padding content is ignored
 * (spec §11.3, §11.4). Throws {@link DecodeError} for unknown types and
 * malformed bodies.
 */
export function decodeSignalMessage(bytes: Uint8Array): SignalMessage {
  const f = Fields.of(cborDecode(bytes), 3, "SignalMessage");
  const type = f.uint("SignalMessage.type");
  const body = f.next();
  asBytes(f.next(), "SignalMessage.padding");
  switch (type) {
    case 0:
      return { type: "hello", sentAt: asUint(body, "hello.sent_at") };
    case 1:
      return { type: "offer", sdp: asText(body, "offer.sdp") };
    case 2:
      return { type: "answer", sdp: asText(body, "answer.sdp") };
    case 3:
      return { type: "candidates", candidates: asArray(body, "candidates").map(candidateFromValue) };
    case 4:
      return { type: "application", data: asBytes(body, "application.data") };
    case 5:
      if (body !== null) throw DecodeError.shape("handover");
      return { type: "handover" };
    case 6: {
      const c = Fields.of(body, 2, "close");
      return { type: "close", code: c.uint("close.code"), reason: c.text("close.reason") };
    }
    case 7: {
      const g = Fields.of(body, 4, "fragment");
      const id = g.uint("fragment.fragment_id");
      const index = g.uint("fragment.index");
      const count = g.uint("fragment.count");
      const data = g.bytes("fragment.data");
      if (count < MIN_FRAGMENTS || count > MAX_FRAGMENTS) throw DecodeError.shape("fragment.count");
      return { type: "fragment", id, index, count, data };
    }
    case 8: {
      const s = Fields.of(body, 2, "sas");
      const step = s.uint("sas.step");
      if (step !== 0 && step !== 1 && step !== 2) throw DecodeError.shape("sas.step");
      return { type: "sas", step, value: asBytesN(s.next(), SAS_VALUE_LENGTH, "sas.value") };
    }
    default:
      throw DecodeError.shape("SignalMessage.type");
  }
}

/**
 * Request authentication structures (spec §6).
 *
 * @module
 */

import { Admission } from "./admission.js";
import { DecodeError, Fields, decode as cborDecode, encode as cborEncode, orNull, type Value } from "./cbor.js";
import { sha256 } from "./hash.js";
import { VERSION, type UnixTime } from "./types.js";

/**
 * Logical relay operations that carry request authentication (spec §6.2,
 * §12.1), with the doorbell's Listen and Ring (specs/doorbell-relay.md §4.1).
 */
export type Op = "admit" | "connect" | "send" | "listen" | "ring";

/** HTTP-style method bound into the request proof (spec §6.2). */
export type Method = "GET" | "POST";

/** Operation helpers. */
export const Op = {
  Admit: "admit" as Op,
  Connect: "connect" as Op,
  Send: "send" as Op,
  /** The doorbell's Listen (specs/doorbell-relay.md §4.2). */
  Listen: "listen" as Op,
  /** The doorbell's Ring (specs/doorbell-relay.md §4.3). */
  Ring: "ring" as Op,
  /** The method bound into the proof: Connect and Listen are `GET`; Admit, Send and Ring are `POST`. */
  method(op: Op): Method {
    return op === "connect" || op === "listen" ? "GET" : "POST";
  },
  /** Parses the last path segment. */
  fromSegment(s: string): Op | undefined {
    return s === "admit" || s === "connect" || s === "send" || s === "listen" || s === "ring" ? s : undefined;
  },
  /**
   * `/v1/r/{scheme}/{op}`: the canonical path. It names the room security
   * scheme, never the room (spec §3.2, §6.2).
   */
  canonicalPath(op: Op, scheme: string): string {
    return `/v1/r/${scheme}/${op}`;
  },
} as const;

/** `RequestAuth` (spec §6.1): everything a request carries besides its body. */
export interface RequestAuth {
  /** Scheme-defined room credential (`pk`: `SignedCapability`). */
  readonly credential: Uint8Array;
  readonly timestamp: UnixTime;
  /** 16 random bytes, fresh per request. */
  readonly requestNonce: Uint8Array;
  /** Scheme-defined proof over `canonical(RequestProof)` (`pk`: Ed25519 signature). */
  readonly proof: Uint8Array;
  /** Inline admission credential (spec §7.3). */
  readonly admission?: Admission | undefined;
}

/** `RequestAuth` codec. */
export const RequestAuth = {
  toValue(a: RequestAuth): Value {
    return [a.credential, a.timestamp, a.requestNonce, a.proof, orNull(a.admission, Admission.toValue)];
  },
  fromValue(v: Value): RequestAuth {
    const f = Fields.of(v, 5, "RequestAuth");
    const credential = f.bytes("RequestAuth.credential");
    const timestamp = f.uint("RequestAuth.timestamp");
    const requestNonce = f.bytesN(16, "RequestAuth.request_nonce");
    const proof = f.bytes("RequestAuth.proof");
    const admission = f.optional(Admission.fromValue);
    return admission === undefined
      ? { credential, timestamp, requestNonce, proof }
      : { credential, timestamp, requestNonce, proof, admission };
  },
  /** `canonical(RequestAuth)`. */
  encode(a: RequestAuth): Uint8Array {
    if (a.requestNonce.length !== 16) throw new RangeError("RequestAuth.request_nonce must be 16 bytes");
    return cborEncode(RequestAuth.toValue(a));
  },
  decode(bytes: Uint8Array): RequestAuth {
    return RequestAuth.fromValue(cborDecode(bytes));
  },
} as const;

/** `RequestProof` (spec §6.2): what the room security scheme authenticates. */
export interface RequestProof {
  readonly method: Method;
  readonly canonicalPath: string;
  readonly timestamp: UnixTime;
  readonly requestNonce: Uint8Array;
  /** SHA-256 of the request body. */
  readonly bodyHash: Uint8Array;
  /** SHA-256 of `RequestAuth.credential`. */
  readonly credentialHash: Uint8Array;
}

/** `RequestProof` constructor and codec. */
export const RequestProof = {
  /** Builds the proof for `op` on `scheme` with the given body and auth fields (spec §6.2). */
  of(op: Op, scheme: string, credential: Uint8Array, timestamp: UnixTime, requestNonce: Uint8Array, body: Uint8Array): RequestProof {
    return {
      method: Op.method(op),
      canonicalPath: Op.canonicalPath(op, scheme),
      timestamp,
      requestNonce,
      bodyHash: sha256(body),
      credentialHash: sha256(credential),
    };
  },
  toValue(p: RequestProof): Value {
    return ["siggy-req", VERSION, p.method, p.canonicalPath, p.timestamp, p.requestNonce, p.bodyHash, p.credentialHash];
  },
  /** `canonical(RequestProof)`: the bytes a proof signs. */
  encode(p: RequestProof): Uint8Array {
    if (p.requestNonce.length !== 16) throw new RangeError("RequestProof.request_nonce must be 16 bytes");
    return cborEncode(RequestProof.toValue(p));
  },
  decode(bytes: Uint8Array): RequestProof {
    const f = Fields.versioned(cborDecode(bytes), 8, "siggy-req", "RequestProof");
    const method = f.text("RequestProof.method");
    if (method !== "GET" && method !== "POST") throw DecodeError.shape("RequestProof.method");
    return {
      method,
      canonicalPath: f.text("RequestProof.canonical_path"),
      timestamp: f.uint("RequestProof.timestamp"),
      requestNonce: f.bytesN(16, "RequestProof.request_nonce"),
      bodyHash: f.bytesN(32, "RequestProof.body_hash"),
      credentialHash: f.bytesN(32, "RequestProof.credential_hash"),
    };
  },
} as const;

/** A binding-independent request (plan §3): what a transport carries to the relay. */
export interface LogicalRequest {
  readonly op: Op;
  /** Room security scheme identifier from the path. */
  readonly scheme: string;
  readonly auth: RequestAuth;
  readonly body: Uint8Array;
}

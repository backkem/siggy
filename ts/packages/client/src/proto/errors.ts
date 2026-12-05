/**
 * Error codes (spec §12.2).
 *
 * @module
 */

import type { AdmissionChallenge } from "./admission.js";

/** Stable protocol error codes (spec §12.2). */
export type ErrorCode =
  | "bad_request"
  | "unauthorized"
  | "clock_skew"
  | "admission_required"
  | "admission_rejected"
  | "forbidden"
  | "not_found"
  | "too_large"
  | "plaintext_suspected"
  | "rate_limited"
  | "internal"
  | "admission_unavailable"
  | "unavailable"
  | "session_expired"
  | "slow_consumer";

interface CodeInfo {
  readonly http: number | undefined;
  readonly close: number;
}

const TABLE: Readonly<Record<ErrorCode, CodeInfo>> = {
  bad_request: { http: 400, close: 4400 },
  unauthorized: { http: 401, close: 4401 },
  clock_skew: { http: 401, close: 4408 },
  admission_required: { http: 402, close: 4402 },
  admission_rejected: { http: 402, close: 4412 },
  forbidden: { http: 403, close: 4403 },
  not_found: { http: 404, close: 4404 },
  too_large: { http: 413, close: 4413 },
  plaintext_suspected: { http: 422, close: 4422 },
  rate_limited: { http: 429, close: 4429 },
  internal: { http: 500, close: 4500 },
  admission_unavailable: { http: 502, close: 4502 },
  unavailable: { http: 503, close: 4503 },
  session_expired: { http: undefined, close: 4001 },
  slow_consumer: { http: undefined, close: 4002 },
};

/** Error code helpers (spec §12.2). */
export const ErrorCode = {
  /** Every code, in spec order. */
  ALL: Object.keys(TABLE) as readonly ErrorCode[],
  /** HTTP status, where the code can occur on an HTTP response. */
  httpStatus(code: ErrorCode): number | undefined {
    return TABLE[code].http;
  },
  /** WebSocket close code / WebTransport application error code. */
  closeCode(code: ErrorCode): number {
    return TABLE[code].close;
  },
  /** The code for a close code; `undefined` for normal closes and unknown codes. */
  fromCloseCode(close: number): ErrorCode | undefined {
    return ErrorCode.ALL.find((c) => TABLE[c].close === close);
  },
  /** Parses a code name, for example from a `text/plain` error body. */
  fromName(name: string): ErrorCode | undefined {
    return Object.prototype.hasOwnProperty.call(TABLE, name) ? (name as ErrorCode) : undefined;
  },
  /**
   * Best-effort code for an HTTP status. Ambiguous statuses (401, 402) map to
   * the more general code; prefer the response body where available.
   */
  fromHttpStatus(status: number): ErrorCode | undefined {
    return ErrorCode.ALL.find((c) => TABLE[c].http === status);
  },
} as const;

/** WebSocket normal closure (spec §12.2). */
export const WS_NORMAL_CLOSE = 1000;

/** A request or connection that failed with a protocol error code (spec §12.2). */
export class SiggyError extends Error {
  /** The protocol code. */
  readonly code: ErrorCode;
  /** The offers returned with `admission_required` / `admission_rejected`, where the binding carries them. */
  readonly challenge: AdmissionChallenge | undefined;

  constructor(code: ErrorCode, message?: string, challenge?: AdmissionChallenge) {
    super(message ?? code);
    this.name = "SiggyError";
    this.code = code;
    this.challenge = challenge;
  }
}

/**
 * A Connect whose binding handshake failed without an error code from the
 * relay (spec §13), for example a browser WebSocket closed with 1006 before
 * opening, or a WebTransport session that never became ready. It is either a
 * connection failure or a refusal the platform hides; the HTTPS + WebSocket
 * binding tells them apart with `GET /v1/info` (binding-https-ws.md §5).
 * Its `code` is `unavailable`.
 */
export class HandshakeError extends SiggyError {
  /** The platform's close code, for example 1006; 0 when there is none. */
  readonly closeCode: number;
  constructor(message: string, closeCode = 0) {
    super("unavailable", message);
    this.name = "HandshakeError";
    this.closeCode = closeCode;
  }
}

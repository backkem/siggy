/**
 * Builds authenticated requests (spec §6) from a {@link ClientRoomScheme} and
 * an optional {@link AdmissionProvider}.
 *
 * @module
 */

import type { AdmissionProvider } from "../admission/provider.js";
import type { Offer } from "../proto/admission.js";
import { RequestProof, type LogicalRequest, type Op, type RequestAuth } from "../proto/request.js";
import type { UnixTime } from "../proto/types.js";
import type { ClientRoomScheme } from "../room/scheme.js";
import { randomBytes, type RandomSource } from "../util/random.js";

/**
 * How long the admission step may run before the request is rebuilt with a
 * fresh timestamp, in milliseconds: about half of the recommended timestamp
 * window `W` of 30 s (spec §9; admission-pow.md §5).
 */
export const ADMISSION_RESTART_AFTER = 15_000;
/** How many times the admission step is restarted before {@link AdmissionTimeoutError}. */
export const ADMISSION_RESTARTS = 3;

/** Inputs for {@link buildRequestAuth}. */
export interface BuildRequestOptions {
  readonly scheme: ClientRoomScheme;
  readonly op: Op;
  /** The request body: empty for Connect, the envelope for Send (spec §6.2). */
  readonly body?: Uint8Array | undefined;
  readonly admission?: AdmissionProvider | undefined;
  /** The relay's offers for `op`, when known (spec §7.2). */
  readonly offers?: readonly Offer[] | undefined;
  /** Unix time in seconds; defaults to the OS clock (spec §9). */
  readonly now?: (() => UnixTime) | undefined;
  readonly random?: RandomSource | undefined;
  readonly signal?: AbortSignal | undefined;
  /**
   * Milliseconds after which a running admission step (a `pow` solve) is
   * aborted and the request rebuilt with a fresh timestamp and nonce, since
   * the relay accepts a timestamp only within its window (spec §9;
   * admission-pow.md §5). Default {@link ADMISSION_RESTART_AFTER}.
   */
  readonly admissionRestartAfter?: number | undefined;
  /** Restarts before giving up with {@link AdmissionTimeoutError}. Default {@link ADMISSION_RESTARTS}. */
  readonly admissionRestarts?: number | undefined;
}

/** The admission step outlived the timestamp window on every attempt (admission-pow.md §5). */
export class AdmissionTimeoutError extends Error {
  constructor(message: string) {
    super(message);
    this.name = "AdmissionTimeoutError";
  }
}

/** The OS clock in Unix seconds (spec §9). */
export const systemClock = (): UnixTime => Math.floor(Date.now() / 1000);

const RESTART = Symbol("siggy.admission-restart");

function anySignal(signals: readonly (AbortSignal | undefined)[]): AbortSignal | undefined {
  const present = signals.filter((s): s is AbortSignal => s !== undefined);
  if (present.length <= 1) return present[0];
  const any = (AbortSignal as { any?: (s: AbortSignal[]) => AbortSignal }).any;
  if (typeof any === "function") return any(present);
  const c = new AbortController();
  for (const s of present) {
    if (s.aborted) c.abort(s.reason);
    else s.addEventListener("abort", () => c.abort(s.reason), { once: true });
  }
  return c.signal;
}

/**
 * Builds a `RequestAuth` (spec §6.1): a fresh 16-byte nonce, the scheme's
 * proof over `canonical(RequestProof)` (§6.2), and the provider's inline
 * admission credential (§7.3), which may bind to the proof (`pow`).
 *
 * A proof carries its timestamp, which the relay accepts only within its
 * window (§9). When the admission step runs longer than
 * `admissionRestartAfter` (for example a solve in a throttled background
 * tab), it is aborted and restarted with a fresh timestamp and nonce
 * (admission-pow.md §5).
 */
export async function buildRequestAuth(options: BuildRequestOptions): Promise<RequestAuth> {
  const body = options.body ?? new Uint8Array(0);
  const now = options.now ?? systemClock;
  const scheme = options.scheme;
  const restartAfter = options.admissionRestartAfter ?? ADMISSION_RESTART_AFTER;
  const restarts = options.admissionRestarts ?? ADMISSION_RESTARTS;
  for (let attempt = 0; ; attempt++) {
    const timestamp = now();
    const requestNonce = (options.random ?? randomBytes)(16);
    const proofBytes = RequestProof.encode(RequestProof.of(options.op, scheme.id, scheme.credential, timestamp, requestNonce, body));
    const proof = await scheme.prove(proofBytes);
    const auth: RequestAuth = { credential: scheme.credential, timestamp, requestNonce, proof };
    const provider = options.admission;
    if (provider === undefined) return auth;

    const timer = new AbortController();
    const handle = setTimeout(() => timer.abort(RESTART), restartAfter);
    let admission;
    try {
      admission = await provider.inline({
        op: options.op,
        requestProof: proofBytes,
        offers: options.offers,
        signal: anySignal([options.signal, timer.signal]),
      });
    } catch (e) {
      if (!(timer.signal.aborted && options.signal?.aborted !== true)) throw e;
      admission = RESTART;
    } finally {
      clearTimeout(handle);
    }
    // A step that could not be aborted (a synchronous solve) and still outlived the budget restarts too.
    if (admission === RESTART || (now() - timestamp) * 1000 >= restartAfter) {
      if (attempt >= restarts) throw new AdmissionTimeoutError(`admission took longer than ${restartAfter} ms on ${attempt + 1} attempts`);
      continue;
    }
    return admission === undefined ? auth : { ...auth, admission };
  }
}

/** Builds a complete {@link LogicalRequest}. */
export async function buildRequest(options: BuildRequestOptions): Promise<LogicalRequest> {
  const body = options.body ?? new Uint8Array(0);
  return { op: options.op, scheme: options.scheme.id, auth: await buildRequestAuth({ ...options, body }), body };
}

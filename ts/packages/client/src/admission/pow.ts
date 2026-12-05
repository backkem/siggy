/**
 * The `pow` admission scheme, client side (specs/admission-pow.md).
 *
 * @module
 */

import { sha256 } from "@noble/hashes/sha2.js";

import type { Admission } from "../proto/admission.js";
import { DecodeError, Fields, decode as cborDecode, encode as cborEncode } from "../proto/cbor.js";
import type { Op } from "../proto/request.js";
import { u64be, utf8 } from "../util/bytes.js";
import { PowWorkerSolver, webWorkersAvailable, type PowWorkerSolverOptions } from "./pow-worker.js";
import { findOffer, type AdmissionProvider, type InlineContext } from "./provider.js";

/** Scheme identifier. */
export const POW_SCHEME = "pow";
/** Allowed difficulty range (admission-pow.md §1). */
export const MIN_BITS = 1;
/** Largest allowed difficulty. */
export const MAX_BITS = 32;
/**
 * The highest difficulty a client solves by default: 24 bits, about 16
 * million hashes (admission-pow.md §5: `Info` is unsigned, so a relay could
 * ask for any difficulty). Matches the Rust SDK's `PowProvider::DEFAULT_MAX_BITS`.
 */
export const DEFAULT_MAX_BITS = 24;

/** A `pow` difficulty above the client's configured maximum (admission-pow.md §5). */
export class PowDifficultyError extends Error {
  /** The difficulty asked for. */
  readonly bits: number;
  /** The client's maximum. */
  readonly maxBits: number;
  constructor(bits: number, maxBits: number) {
    super(`pow: the relay asks for ${bits} bits, above this client's maximum of ${maxBits}`);
    this.name = "PowDifficultyError";
    this.bits = bits;
    this.maxBits = maxBits;
  }
}

const INLINE_PREFIX = utf8("siggy-pow");
const GRANT_PREFIX = utf8("siggy-pow-grant");

/** `canonical(PowParams)` = `canonical([bits])` (admission-pow.md §1). */
export function encodePowParams(bits: number): Uint8Array {
  if (!Number.isInteger(bits) || bits < MIN_BITS || bits > MAX_BITS) throw new RangeError("pow bits must be 1..32");
  return cborEncode([bits]);
}

/** Decodes `PowParams`; throws {@link DecodeError} outside 1..32. */
export function decodePowParams(params: Uint8Array): number {
  const f = Fields.of(cborDecode(params), 1, "PowParams");
  const bits = f.uint("PowParams.bits");
  if (bits < MIN_BITS || bits > MAX_BITS) throw DecodeError.shape("PowParams.bits");
  return bits;
}

/** Number of leading zero bits, counted from the most significant bit of the first byte. */
export function leadingZeroBits(hash: Uint8Array): number {
  let n = 0;
  for (const b of hash) {
    if (b === 0) {
      n += 8;
      continue;
    }
    return n + Math.clz32(b) - 24;
  }
  return n;
}

/** The grant-form input fields (admission-pow.md §3), from the Admit request. */
export interface PowGrantInput {
  readonly credentialHash: Uint8Array;
  readonly timestamp: number;
  readonly requestNonce: Uint8Array;
  readonly scope: 0 | 1;
}

function grantPrefix(g: PowGrantInput): Uint8Array {
  const out = new Uint8Array(GRANT_PREFIX.length + 32 + 8 + 16 + 1);
  out.set(GRANT_PREFIX, 0);
  out.set(g.credentialHash, GRANT_PREFIX.length);
  out.set(u64be(g.timestamp), GRANT_PREFIX.length + 32);
  out.set(g.requestNonce, GRANT_PREFIX.length + 40);
  out[out.length - 1] = g.scope;
  return out;
}

function inlinePrefix(requestProof: Uint8Array): Uint8Array {
  const out = new Uint8Array(INLINE_PREFIX.length + requestProof.length);
  out.set(INLINE_PREFIX, 0);
  out.set(requestProof, INLINE_PREFIX.length);
  return out;
}

function check(prefix: Uint8Array, credential: Uint8Array, bits: number): boolean {
  // Difficulties outside 1..32 are refused whatever the credential (admission-pow.md §1).
  if (credential.length !== 8 || !Number.isInteger(bits) || bits < MIN_BITS || bits > MAX_BITS) return false;
  return leadingZeroBits(sha256.create().update(prefix).update(credential).digest()) >= bits;
}

/** `SHA-256("siggy-pow" ‖ canonical(RequestProof) ‖ credential)` (admission-pow.md §3). */
export function powInlineHash(requestProof: Uint8Array, credential: Uint8Array): Uint8Array {
  return sha256.create().update(inlinePrefix(requestProof)).update(credential).digest();
}

/** Inline verification: `SHA-256("siggy-pow" ‖ canonical(RequestProof) ‖ credential)` has ≥ `bits` leading zeros. */
export function verifyPow(requestProof: Uint8Array, credential: Uint8Array, bits: number): boolean {
  return check(inlinePrefix(requestProof), credential, bits);
}

/** Grant verification (admission-pow.md §3). */
export function verifyPowGrant(input: PowGrantInput, credential: Uint8Array, bits: number): boolean {
  return check(grantPrefix(input), credential, bits);
}

/**
 * Searches credentials `u64be(start)`, `u64be(start + 1)`, … for up to `limit`
 * candidates. Returns the first solution, or `undefined`.
 */
function search(prefix: Uint8Array, bits: number, start: number, limit: number): Uint8Array | undefined {
  const base = sha256.create().update(prefix);
  const cred = new Uint8Array(8);
  const view = new DataView(cred.buffer);
  for (let i = 0; i < limit; i++) {
    const n = start + i;
    view.setUint32(0, Math.floor(n / 0x1_0000_0000));
    view.setUint32(4, n >>> 0);
    const h = base.clone().update(cred).digest();
    if (leadingZeroBits(h) >= bits) return cred.slice();
  }
  return undefined;
}

function validateBits(bits: number): void {
  if (!Number.isInteger(bits) || bits < MIN_BITS || bits > MAX_BITS) throw new RangeError("pow bits must be 1..32");
}

/**
 * Synchronous inline solver: the first counter `u64be(n)`, n = 0, 1, …,
 * whose hash meets `bits`. Expected work `2^bits` hashes. Browsers should
 * call it from a Web Worker, or use {@link solvePowAsync}.
 */
export function solvePow(requestProof: Uint8Array, bits: number): Uint8Array {
  validateBits(bits);
  const prefix = inlinePrefix(requestProof);
  for (let start = 0; ; start += 1 << 20) {
    const found = search(prefix, bits, start, 1 << 20);
    if (found !== undefined) return found;
  }
}

/** Synchronous grant-form solver (admission-pow.md §3). */
export function solvePowGrant(input: PowGrantInput, bits: number): Uint8Array {
  validateBits(bits);
  const prefix = grantPrefix(input);
  for (let start = 0; ; start += 1 << 20) {
    const found = search(prefix, bits, start, 1 << 20);
    if (found !== undefined) return found;
  }
}

/** Options for {@link solvePowAsync}. */
export interface AsyncSolveOptions {
  /** Hashes per slice between yields to the event loop. Default 4096. */
  readonly chunk?: number | undefined;
  readonly signal?: AbortSignal | undefined;
  /** How to yield; defaults to a macrotask (`setTimeout(0)`). */
  readonly yieldFn?: (() => Promise<void>) | undefined;
}

const defaultYield = (): Promise<void> => new Promise((resolve) => setTimeout(resolve, 0));

/**
 * Inline solver that yields to the event loop every `chunk` hashes, so it can
 * run on a page's main thread. Finds the same solution as {@link solvePow}.
 */
export async function solvePowAsync(requestProof: Uint8Array, bits: number, options: AsyncSolveOptions = {}): Promise<Uint8Array> {
  validateBits(bits);
  const chunk = options.chunk ?? 4096;
  const yieldFn = options.yieldFn ?? defaultYield;
  const prefix = inlinePrefix(requestProof);
  for (let start = 0; ; start += chunk) {
    options.signal?.throwIfAborted();
    const found = search(prefix, bits, start, chunk);
    if (found !== undefined) return found;
    await yieldFn();
  }
}

/** Options for a {@link PowProvider}. */
export interface PowProviderOptions {
  /**
   * Fixed difficulty per operation, from configuration. When absent, the
   * difficulty comes from the relay's `pow` offer for the operation. Without
   * a value of their own, a Listen takes Connect's and a Ring takes Send's
   * (specs/doorbell-relay.md §5.1 admits them with the same schemes).
   */
  readonly bits?: Partial<Record<Op, number>> | undefined;
  /**
   * The highest difficulty this client agrees to solve, from 1 to 32; default
   * 24 (admission-pow.md §5). A higher offer or configured difficulty fails
   * with {@link PowDifficultyError} instead of being solved.
   */
  readonly maxBits?: number | undefined;
  /**
   * Where to solve:
   *
   * - `"async"` (default): on the calling thread with {@link solvePowAsync},
   *   yielding to the event loop. Throttled in hidden tabs.
   * - `"worker"`: in a dedicated Web Worker ({@link PowWorkerSolver}),
   *   RECOMMENDED in browsers (admission-pow.md §5); falls back to `"async"`
   *   where workers are unavailable.
   * - `"sync"`: synchronously; blocks the thread and cannot be restarted.
   */
  readonly mode?: "async" | "sync" | "worker" | undefined;
  /** Options for the `"worker"` mode's {@link PowWorkerSolver}. */
  readonly worker?: PowWorkerSolverOptions | undefined;
  /** A custom solver, for example one that runs in a Web Worker. */
  readonly solver?: ((requestProof: Uint8Array, bits: number, signal?: AbortSignal) => Promise<Uint8Array>) | undefined;
}

/**
 * `pow` admission (admission-pow.md): solves over each request's proof. Sends
 * no credential when neither configuration nor an offer asks for work, and
 * refuses difficulties above `maxBits`.
 */
export class PowProvider implements AdmissionProvider {
  readonly scheme = POW_SCHEME;
  /** The highest difficulty this provider solves. */
  readonly maxBits: number;
  readonly #options: PowProviderOptions;
  #worker: PowWorkerSolver | undefined;

  constructor(options: PowProviderOptions = {}) {
    const maxBits = options.maxBits ?? DEFAULT_MAX_BITS;
    if (!Number.isInteger(maxBits) || maxBits < MIN_BITS || maxBits > MAX_BITS) throw new RangeError("maxBits must be 1..32");
    this.#options = options;
    this.maxBits = maxBits;
  }

  /** The difficulty a request asks for: configured bits first, then the relay's offer. Not capped. */
  bitsFor(ctx: Pick<InlineContext, "op" | "offers">): number | undefined {
    const bits = this.#options.bits;
    const fallback = ctx.op === "listen" ? "connect" : ctx.op === "ring" ? "send" : undefined;
    const configured = bits?.[ctx.op] ?? (fallback === undefined ? undefined : bits?.[fallback]);
    if (configured !== undefined) return configured;
    const offer = findOffer(ctx.offers, POW_SCHEME);
    return offer === undefined ? undefined : decodePowParams(offer.params);
  }

  /** Solves for the request, or throws {@link PowDifficultyError} above `maxBits`. */
  async inline(ctx: InlineContext): Promise<Admission | undefined> {
    const bits = this.bitsFor(ctx);
    if (bits === undefined) return undefined;
    if (bits > this.maxBits) throw new PowDifficultyError(bits, this.maxBits);
    let credential: Uint8Array;
    const mode = this.#options.mode ?? "async";
    const worker = this.#options.worker;
    if (this.#options.solver !== undefined) credential = await this.#options.solver(ctx.requestProof, bits, ctx.signal);
    else if (mode === "sync") credential = solvePow(ctx.requestProof, bits);
    else if (mode === "worker" && (worker?.createWorker !== undefined || worker?.workerUrl !== undefined || webWorkersAvailable())) {
      this.#worker ??= new PowWorkerSolver(worker);
      credential = await this.#worker.solve(ctx.requestProof, bits, ctx.signal);
    } else credential = await solvePowAsync(ctx.requestProof, bits, { signal: ctx.signal });
    return { scheme: POW_SCHEME, credential };
  }
}

/**
 * A `pow` solver that runs in a dedicated Web Worker, off the page's main
 * thread (admission-pow.md §5: "Browser clients SHOULD solve in a Web
 * Worker"). Worker timers and loops are not throttled like a hidden tab's
 * main thread, so a solve stays well inside the timestamp window.
 *
 * The worker is self-contained: {@link POW_WORKER_SOURCE} holds a plain
 * JavaScript SHA-256 with a precomputed midstate, and finds the same
 * solution as {@link solvePow}: the first counter `u64be(n)`, n = 0, 1, …
 *
 * @module
 */

import { utf8 } from "../util/bytes.js";

/**
 * The worker script. It answers `{ prefix: Uint8Array, bits: number }` with
 * `{ credential: Uint8Array }`, where `prefix` is `"siggy-pow" ‖
 * canonical(RequestProof)` (or the grant-form prefix). Pages whose Content
 * Security Policy forbids `blob:` workers can serve this text as a
 * same-origin script and pass its URL as {@link PowWorkerSolverOptions.workerUrl}.
 */
export const POW_WORKER_SOURCE = String.raw`"use strict";
(function (scope) {
  var K = new Int32Array([
    0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4, 0xab1c5ed5,
    0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe, 0x9bdc06a7, 0xc19bf174,
    0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f, 0x4a7484aa, 0x5cb0a9dc, 0x76f988da,
    0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7, 0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967,
    0x27b70a85, 0x2e1b2138, 0x4d2c6dfc, 0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85,
    0xa2bfe8a1, 0xa81a664b, 0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070,
    0x19a4c116, 0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
    0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7, 0xc67178f2
  ]);
  var W = new Int32Array(64);
  function compress(H, b, off) {
    var i, x, y, t1, t2;
    for (i = 0; i < 16; i++) W[i] = (b[off + 4 * i] << 24) | (b[off + 4 * i + 1] << 16) | (b[off + 4 * i + 2] << 8) | b[off + 4 * i + 3];
    for (i = 16; i < 64; i++) {
      x = W[i - 15];
      y = W[i - 2];
      W[i] = (W[i - 16] + (((x >>> 7) | (x << 25)) ^ ((x >>> 18) | (x << 14)) ^ (x >>> 3)) + W[i - 7] + (((y >>> 17) | (y << 15)) ^ ((y >>> 19) | (y << 13)) ^ (y >>> 10))) | 0;
    }
    var a = H[0], c1 = H[1], c = H[2], d = H[3], e = H[4], f = H[5], g = H[6], h = H[7];
    for (i = 0; i < 64; i++) {
      t1 = (h + (((e >>> 6) | (e << 26)) ^ ((e >>> 11) | (e << 21)) ^ ((e >>> 25) | (e << 7))) + ((e & f) ^ (~e & g)) + K[i] + W[i]) | 0;
      t2 = ((((a >>> 2) | (a << 30)) ^ ((a >>> 13) | (a << 19)) ^ ((a >>> 22) | (a << 10))) + ((a & c1) ^ (a & c) ^ (c1 & c))) | 0;
      h = g; g = f; f = e; e = (d + t1) | 0; d = c; c = c1; c1 = a; a = (t1 + t2) | 0;
    }
    H[0] = (H[0] + a) | 0; H[1] = (H[1] + c1) | 0; H[2] = (H[2] + c) | 0; H[3] = (H[3] + d) | 0;
    H[4] = (H[4] + e) | 0; H[5] = (H[5] + f) | 0; H[6] = (H[6] + g) | 0; H[7] = (H[7] + h) | 0;
  }
  var IV = [0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a, 0x510e527f, 0x9b05688c, 0x1f83d9ab, 0x5be0cd19];
  function solve(prefix, bits) {
    var len = prefix.length, full = Math.floor(len / 64), r = len - full * 64;
    var mid = new Int32Array(IV);
    for (var blk = 0; blk < full; blk++) compress(mid, prefix, blk * 64);
    // Tail: the rest of the prefix, the 8-byte credential, 0x80, zeros, and the bit length.
    var tailLen = r + 8 + 1 + 8 <= 64 ? 64 : 128;
    var tail = new Uint8Array(tailLen);
    tail.set(prefix.subarray(full * 64), 0);
    tail[r + 8] = 0x80;
    var bitLen = (len + 8) * 8;
    var hi = Math.floor(bitLen / 4294967296), lo = bitLen >>> 0;
    tail[tailLen - 8] = hi >>> 24; tail[tailLen - 7] = hi >>> 16; tail[tailLen - 6] = hi >>> 8; tail[tailLen - 5] = hi;
    tail[tailLen - 4] = lo >>> 24; tail[tailLen - 3] = lo >>> 16; tail[tailLen - 2] = lo >>> 8; tail[tailLen - 1] = lo;
    var H = new Int32Array(8);
    for (var n = 0; n <= 9007199254740991; n++) {
      var nh = Math.floor(n / 4294967296), nl = n >>> 0;
      tail[r] = nh >>> 24; tail[r + 1] = nh >>> 16; tail[r + 2] = nh >>> 8; tail[r + 3] = nh;
      tail[r + 4] = nl >>> 24; tail[r + 5] = nl >>> 16; tail[r + 6] = nl >>> 8; tail[r + 7] = nl;
      H.set(mid);
      compress(H, tail, 0);
      if (tailLen === 128) compress(H, tail, 64);
      if (Math.clz32(H[0]) >= bits) return tail.slice(r, r + 8);
    }
    throw new Error("pow: search space exhausted");
  }
  scope.onmessage = function (ev) {
    var m = ev.data;
    try {
      scope.postMessage({ credential: solve(new Uint8Array(m.prefix), m.bits) });
    } catch (err) {
      scope.postMessage({ error: String(err && err.message || err) });
    }
  };
})(typeof self !== "undefined" ? self : this);
`;

/** The part of the Web `Worker` interface the solver uses. */
export interface WorkerLike {
  postMessage(message: unknown): void;
  terminate(): void;
  onmessage: ((ev: { readonly data: unknown }) => void) | null;
  onerror: ((ev: unknown) => void) | null;
}

/** Options for a {@link PowWorkerSolver}. */
export interface PowWorkerSolverOptions {
  /**
   * URL of a same-origin script whose content is {@link POW_WORKER_SOURCE},
   * for pages whose Content Security Policy forbids `blob:` workers. By
   * default the source runs from a `blob:` URL.
   */
  readonly workerUrl?: string | URL | undefined;
  /** Creates the worker; defaults to `new Worker(url)`. For tests and other runtimes. */
  readonly createWorker?: ((url: string | URL) => WorkerLike) | undefined;
}

const INLINE_PREFIX = utf8("siggy-pow");

/** True when this platform can start a dedicated Web Worker from a `blob:` URL. */
export function webWorkersAvailable(): boolean {
  const g = globalThis as { Worker?: unknown; Blob?: unknown; URL?: { createObjectURL?: unknown } };
  return typeof g.Worker === "function" && typeof g.Blob === "function" && typeof g.URL?.createObjectURL === "function";
}

/**
 * Solves `pow` in a dedicated Web Worker. Each solve runs in a fresh worker,
 * which is terminated when the solve ends or its `AbortSignal` fires, so an
 * abandoned solve stops burning CPU. Use it as
 * `new PowProvider({ solver: new PowWorkerSolver().solve })`, or with
 * `mode: "worker"`.
 */
export class PowWorkerSolver {
  readonly #options: PowWorkerSolverOptions;
  #blobUrl: string | undefined;

  constructor(options: PowWorkerSolverOptions = {}) {
    this.#options = options;
  }

  /**
   * Solves the inline form over `requestProof` (admission-pow.md §3). The
   * result equals {@link solvePow}'s. Rejects when `signal` aborts.
   */
  readonly solve = (requestProof: Uint8Array, bits: number, signal?: AbortSignal): Promise<Uint8Array> => {
    const prefix = new Uint8Array(INLINE_PREFIX.length + requestProof.length);
    prefix.set(INLINE_PREFIX, 0);
    prefix.set(requestProof, INLINE_PREFIX.length);
    return this.solvePrefix(prefix, bits, signal);
  };

  /** Solves over an arbitrary prefix (for example the grant form of admission-pow.md §3). */
  solvePrefix(prefix: Uint8Array, bits: number, signal?: AbortSignal): Promise<Uint8Array> {
    if (!Number.isInteger(bits) || bits < 1 || bits > 32) return Promise.reject(new RangeError("pow bits must be 1..32"));
    if (signal?.aborted === true) return Promise.reject(signal.reason);
    let worker: WorkerLike;
    try {
      worker = this.#spawn();
    } catch (e) {
      return Promise.reject(e instanceof Error ? e : new Error(String(e)));
    }
    return new Promise<Uint8Array>((resolve, reject) => {
      let done = false;
      const finish = (): void => {
        done = true;
        worker.onmessage = null;
        worker.onerror = null;
        signal?.removeEventListener("abort", onAbort);
        worker.terminate();
      };
      const onAbort = (): void => {
        if (done) return;
        finish();
        reject(signal?.reason instanceof Error ? signal.reason : new DOMExceptionLike("the pow solve was aborted"));
      };
      signal?.addEventListener("abort", onAbort, { once: true });
      worker.onmessage = (ev) => {
        if (done) return;
        finish();
        const data = ev.data as { credential?: unknown; error?: unknown } | null;
        if (data !== null && data.credential instanceof Uint8Array && data.credential.length === 8) resolve(data.credential.slice());
        else reject(new Error(`pow worker failed: ${String(data?.error ?? "no credential")}`));
      };
      worker.onerror = (ev) => {
        if (done) return;
        finish();
        reject(new Error(`pow worker failed: ${ev instanceof Error ? ev.message : "error event"}`));
      };
      worker.postMessage({ prefix: prefix.slice(), bits });
    });
  }

  /** Releases the `blob:` URL. Solves in progress are not affected. */
  dispose(): void {
    if (this.#blobUrl !== undefined) URL.revokeObjectURL(this.#blobUrl);
    this.#blobUrl = undefined;
  }

  #spawn(): WorkerLike {
    const create = this.#options.createWorker ?? ((url: string | URL): WorkerLike => new Worker(url) as unknown as WorkerLike);
    if (this.#options.workerUrl !== undefined) return create(this.#options.workerUrl);
    if (this.#options.createWorker === undefined && !webWorkersAvailable()) throw new Error("Web Workers are not available on this platform");
    this.#blobUrl ??= URL.createObjectURL(new Blob([POW_WORKER_SOURCE], { type: "text/javascript" }));
    return create(this.#blobUrl);
  }
}

/** An `AbortError`, where `DOMException` is not available. */
class DOMExceptionLike extends Error {
  constructor(message: string) {
    super(message);
    this.name = "AbortError";
  }
}

/**
 * Timers that run in a dedicated Web Worker, for running the presence
 * schedule from a Worker (presence-schedule.md §6). Browsers throttle timers
 * of hidden tabs, down to one wake-up a minute; a dedicated worker's timers
 * are not subject to that throttling, so a waiting peer keeps its windows.
 *
 * WebRTC is not available in workers, so the driver itself stays on the
 * page: only its timers move. Pass the result as `DriverOptions.timers`.
 *
 * @module
 */

import type { WorkerLike } from "../admission/pow-worker.js";
import type { TimerPort } from "./driver.js";

/**
 * The timer worker script: it answers `{ id, ms }` with `id` once `ms` have
 * passed, and `{ cancel: id }` cancels. Pages whose Content Security Policy
 * forbids `blob:` workers can serve it as a same-origin script and pass its
 * URL as {@link WorkerTimerOptions.workerUrl}.
 */
export const TIMER_WORKER_SOURCE = `"use strict";
(function (scope) {
  var timers = new Map();
  scope.onmessage = function (ev) {
    var m = ev.data;
    if (m && m.cancel !== undefined) {
      clearTimeout(timers.get(m.cancel));
      timers.delete(m.cancel);
      return;
    }
    timers.set(m.id, setTimeout(function () {
      timers.delete(m.id);
      scope.postMessage(m.id);
    }, m.ms));
  };
})(typeof self !== "undefined" ? self : this);
`;

/** Options for {@link workerTimers}. */
export interface WorkerTimerOptions {
  /** URL of a same-origin script whose content is {@link TIMER_WORKER_SOURCE}; a `blob:` URL by default. */
  readonly workerUrl?: string | URL | undefined;
  /** Creates the worker; defaults to `new Worker(url)`. For tests and other runtimes. */
  readonly createWorker?: ((url: string | URL) => WorkerLike) | undefined;
}

/** A {@link TimerPort} backed by a worker; {@link dispose} terminates the worker. */
export interface WorkerTimerPort extends TimerPort {
  /** True when the timers run in a worker; false when this platform has none and they fall back to the page. */
  readonly inWorker: boolean;
  /** Terminates the worker. Pending timers never fire. */
  dispose(): void;
}

function canSpawn(): boolean {
  const g = globalThis as { Worker?: unknown; Blob?: unknown; URL?: { createObjectURL?: unknown } };
  return typeof g.Worker === "function" && typeof g.Blob === "function" && typeof g.URL?.createObjectURL === "function";
}

/**
 * Timers that fire from a dedicated Web Worker (presence-schedule.md §6).
 * Where workers are unavailable, falls back to the page's own timers, and
 * `inWorker` is false.
 */
export function workerTimers(options: WorkerTimerOptions = {}): WorkerTimerPort {
  const hasWorker = typeof (globalThis as { Worker?: unknown }).Worker === "function";
  if (options.createWorker === undefined && (!hasWorker || (options.workerUrl === undefined && !canSpawn()))) {
    return {
      inWorker: false,
      setTimeout: (fn, ms) => setTimeout(fn, ms),
      clearTimeout: (h) => clearTimeout(h as ReturnType<typeof setTimeout>),
      dispose: () => undefined,
    };
  }
  const create = options.createWorker ?? ((url: string | URL): WorkerLike => new Worker(url) as unknown as WorkerLike);
  let blobUrl: string | undefined;
  let url: string | URL;
  if (options.workerUrl !== undefined) url = options.workerUrl;
  else url = blobUrl = URL.createObjectURL(new Blob([TIMER_WORKER_SOURCE], { type: "text/javascript" }));
  const worker = create(url);
  const callbacks = new Map<number, () => void>();
  let next = 0;
  worker.onmessage = (ev) => {
    const id = ev.data;
    if (typeof id !== "number") return;
    const fn = callbacks.get(id);
    callbacks.delete(id);
    fn?.();
  };
  return {
    inWorker: true,
    setTimeout(fn, ms) {
      const id = ++next;
      callbacks.set(id, fn);
      worker.postMessage({ id, ms: Math.max(0, ms) });
      return id;
    },
    clearTimeout(handle) {
      if (typeof handle !== "number" || !callbacks.delete(handle)) return;
      worker.postMessage({ cancel: handle });
    },
    dispose() {
      callbacks.clear();
      worker.terminate();
      if (blobUrl !== undefined) URL.revokeObjectURL(blobUrl);
    },
  };
}

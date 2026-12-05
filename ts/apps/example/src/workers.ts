/**
 * Web Workers for the SDK: `pow` is solved in one (admission-pow.md §5), and
 * the driver's timers, the presence schedule's included, fire from one
 * (presence-schedule.md §6), so neither is throttled in a hidden tab.
 *
 * The scripts are the SDK's own (`POW_WORKER_SOURCE`, `TIMER_WORKER_SOURCE`),
 * served from this origin (`vite.config.ts`), so the Content Security Policy
 * needs only `worker-src 'self'` and no `blob:`. Under
 * `require-trusted-types-for 'script'` the `Worker` constructor takes only a
 * `TrustedScriptURL`: the one policy, {@link WORKER_POLICY}, passes exactly
 * these two URLs and throws for anything else.
 *
 * @module
 */

import type { PowWorkerSolverOptions, WorkerLike, WorkerTimerOptions } from "@siggy/client";

import { POW_WORKER_FILE, TIMER_WORKER_FILE, WORKER_POLICY } from "./worker-urls.js";

/** The part of the Trusted Types API used here (not in TypeScript's DOM library yet). */
interface ScriptUrlPolicy {
  createScriptURL(input: string): unknown;
}

interface TrustedTypePolicyFactory {
  createPolicy(name: string, rules: { createScriptURL(input: string): string }): ScriptUrlPolicy;
}

/** The absolute URL of one of the worker scripts. */
function scriptUrl(file: string): string {
  return new URL(import.meta.env.BASE_URL + file, document.baseURI).href;
}

/** Created once; `null` where the browser has no Trusted Types. */
let policy: ScriptUrlPolicy | null | undefined;

function workerPolicy(): ScriptUrlPolicy | null {
  if (policy === undefined) {
    const factory = (globalThis as { trustedTypes?: TrustedTypePolicyFactory }).trustedTypes;
    const allowed = [scriptUrl(POW_WORKER_FILE), scriptUrl(TIMER_WORKER_FILE)];
    policy =
      factory === undefined
        ? null
        : factory.createPolicy(WORKER_POLICY, {
            createScriptURL: (input) => {
              if (allowed.includes(input)) return input;
              throw new TypeError(`the ${WORKER_POLICY} policy allows only the SDK's worker scripts`);
            },
          });
  }
  return policy;
}

/** Starts a dedicated worker from one of the SDK's scripts, through the policy. */
function createWorker(url: string | URL): WorkerLike {
  const href = String(url);
  const p = workerPolicy();
  // A TrustedScriptURL where Trusted Types exist; TypeScript's `Worker` type does not know it yet.
  const script = (p === null ? href : p.createScriptURL(href)) as string;
  return new Worker(script) as unknown as WorkerLike;
}

/** Options for `PowProvider({ mode: "worker", worker })`: the SDK's solver in a worker. */
export function powWorker(): PowWorkerSolverOptions {
  return { workerUrl: scriptUrl(POW_WORKER_FILE), createWorker };
}

/** Options for `workerTimers(…)`: the driver's timers in a worker. */
export function timerWorker(): WorkerTimerOptions {
  return { workerUrl: scriptUrl(TIMER_WORKER_FILE), createWorker };
}

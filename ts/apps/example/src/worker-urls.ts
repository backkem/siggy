/**
 * The SDK's worker scripts, which this app serves from its own origin, and
 * the one Trusted Types policy allowed to turn their URLs into script URLs.
 * Shared by the app (`workers.ts`) and the build (`vite.config.ts`), which
 * emits the scripts and names the policy in the Content Security Policy. No
 * imports: it also runs in Node when Vite loads its config.
 *
 * @module
 */

/** `POW_WORKER_SOURCE`, served as a same-origin script (admission-pow.md §5). */
export const POW_WORKER_FILE = "siggy-pow-worker.js";
/** `TIMER_WORKER_SOURCE`, served as a same-origin script (presence-schedule.md §6). */
export const TIMER_WORKER_FILE = "siggy-timer-worker.js";
/** The Trusted Types policy that creates the workers' script URLs, and nothing else. */
export const WORKER_POLICY = "siggy-workers";

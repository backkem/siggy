/**
 * Reference ciphertext conformance test (spec Appendix B, §11.6).
 *
 * Three fixed probability models score how many bits they save over the
 * uniform distribution. A ciphertext is rejected when any score reaches
 * {@link THRESHOLD} bits. For uniformly random input the false-positive
 * probability is below 2⁻¹²⁸, so a rejection shows the sender did not encrypt
 * as spec §10 requires. Clients run it on their own output as a self-check.
 *
 * Mirrors `siggy-guard`.
 *
 * @module
 */

import { lgamma } from "./lgamma.js";

/** Rejection threshold τ in bits: 128 + log2(3), plus a 2-bit numeric margin (spec App. B). */
export const THRESHOLD = 132.0;

/** The model that produced a score. */
export type GuardModel = "text" | "base64" | "sparse";

/** Scores of the three models, in bits saved over uniform. */
export interface GuardScores {
  readonly text: number;
  readonly base64: number;
  readonly sparse: number;
}

/** Outcome of the test. */
export type GuardVerdict =
  | { readonly pass: true }
  | { readonly pass: false; readonly model: GuardModel; readonly score: number };

const EPS = 1.0 / 64.0;
const ALPHA = 1.0 / 16.0;

function isText(b: number): boolean {
  return b === 0x09 || b === 0x0a || b === 0x0d || (b >= 0x20 && b <= 0x7e);
}

function isBase64(b: number): boolean {
  return (
    (b >= 0x30 && b <= 0x39) || (b >= 0x41 && b <= 0x5a) || (b >= 0x61 && b <= 0x7a) || b === 0x2b || b === 0x2f || b === 0x2d || b === 0x5f || b === 0x3d
  );
}

/** log2 Γ(x), for x > 0. */
function lg2(x: number): number {
  return lgamma(x) / Math.LN2;
}

/** Computes all three model scores for `c` (spec App. B). */
export function guardScores(c: Uint8Array): GuardScores {
  const h = new Float64Array(256);
  for (const b of c) h[b]! += 1;
  const n = c.length;

  let textIn = 0;
  let b64In = 0;
  for (let b = 0; b < 256; b++) {
    if (isText(b)) textIn += h[b]!;
    if (isBase64(b)) b64In += h[b]!;
  }

  // Fixed i.i.d. models: savings per in-set byte, cost per out-of-set byte.
  const fixed = (inside: number, set: number): number => {
    const save = 8.0 - Math.log2(set / (1.0 - EPS));
    const cost = Math.log2((256.0 - set) / EPS) - 8.0;
    return inside * save - (n - inside) * cost;
  };
  const text = fixed(textIn, 98.0);
  const base64 = fixed(b64In, 67.0);

  // Dirichlet(α = 1/16) over 256 symbols: Kα = 16.
  let log2M = lg2(16.0) - lg2(n + 16.0);
  const lgAlpha = lg2(ALPHA);
  for (let b = 0; b < 256; b++) {
    const count = h[b]!;
    if (count > 0) log2M += lg2(count + ALPHA) - lgAlpha;
  }
  const sparse = 8.0 * n + log2M;

  return { text, base64, sparse };
}

/** The highest-scoring model and its score (ties keep the earlier model: text, base64, sparse). */
export function maxScore(s: GuardScores): { model: GuardModel; score: number } {
  let best: { model: GuardModel; score: number } = { model: "text", score: s.text };
  if (s.base64 > best.score) best = { model: "base64", score: s.base64 };
  if (s.sparse > best.score) best = { model: "sparse", score: s.sparse };
  return best;
}

/** Runs the conformance test on a ciphertext (spec §11.6, App. B). */
export function guardCheck(ciphertext: Uint8Array): GuardVerdict {
  const { model, score } = maxScore(guardScores(ciphertext));
  // Round down so numeric error never raises a score (spec Appendix B).
  return Math.floor(score) >= THRESHOLD ? { pass: false, model, score } : { pass: true };
}

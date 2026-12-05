/**
 * The short authentication string (spec §10.6): the commitment, the
 * exchange's rules, and the code's rendering in Crockford's base32.
 *
 * @module
 */

import { sha256 } from "@noble/hashes/sha2.js";

import { TEST_HOOKS } from "../internal/test-hooks.js";
import { encode as cborEncode } from "../proto/cbor.js";
import { VERSION, type Role } from "../proto/types.js";
import { bytesEqual } from "../util/bytes.js";
import { randomBytes } from "../util/random.js";
import type { SasStep } from "./message.js";

/** Length of the code in bytes: 40 bits (spec §10.6). */
export const SAS_CODE_LENGTH = 5;
/** Crockford's base32 alphabet (spec §10.6, App. A). */
export const CROCKFORD_ALPHABET = "0123456789ABCDEFGHJKMNPQRSTVWXYZ";

/** `SHA-256(canonical(["siggy-sas-commit", 1, th, r_i]))` (spec §10.6). */
export function sasCommitment(th: Uint8Array, ri: Uint8Array): Uint8Array {
  if (th.length !== 32 || ri.length !== 32) throw new RangeError("th and r_i must be 32 bytes");
  return sha256(cborEncode(["siggy-sas-commit", VERSION, th, ri]));
}

/**
 * Renders a 5-byte code as 8 Crockford base32 characters in two groups of
 * four (spec §10.6): `h'0123456789'` is `"04HM ASW9"`.
 */
export function renderSasCode(code: Uint8Array): string {
  if (code.length !== SAS_CODE_LENGTH) throw new RangeError("a SAS code is 5 bytes");
  let bits = 0n;
  for (const b of code) bits = (bits << 8n) | BigInt(b);
  let out = "";
  for (let i = 7; i >= 0; i--) out += CROCKFORD_ALPHABET[Number((bits >> BigInt(5 * i)) & 31n)];
  return `${out.slice(0, 4)} ${out.slice(4)}`;
}

/**
 * Decodes a typed code as Crockford's base32 does (spec §10.6): case, spaces
 * and hyphens are ignored, `O` reads as `0`, and `I` and `L` read as `1`.
 * Returns `undefined` for anything that is not 8 such characters.
 */
export function parseSasCode(text: string): Uint8Array | undefined {
  const clean = text.replace(/[\s-]/g, "").toUpperCase().replace(/O/g, "0").replace(/[IL]/g, "1");
  if (clean.length !== 8) return undefined;
  let bits = 0n;
  for (const ch of clean) {
    const v = CROCKFORD_ALPHABET.indexOf(ch);
    if (v < 0) return undefined;
    bits = (bits << 5n) | BigInt(v);
  }
  const out = new Uint8Array(SAS_CODE_LENGTH);
  for (let i = SAS_CODE_LENGTH - 1; i >= 0; i--) {
    out[i] = Number(bits & 0xffn);
    bits >>= 8n;
  }
  return out;
}

/** Why the short authentication string failed (spec §10.6; `SasFailure` in Rust). */
export type SasFailure =
  /** A step arrived before the step it follows, or before the responder had both sent and received `handover`. */
  | "out_of_order"
  /** A step of this peer's own role: step 1 at the responder, step 0 or 2 at the initiator. */
  | "wrong_role"
  /** A step repeated with a different value. */
  | "conflict"
  /** Step 2 does not match the commitment of step 0. */
  | "commitment_mismatch"
  /** The exchange did not complete within the SDK's limit. */
  | "timeout"
  /** Responder: step 0 did not arrive in time after both handovers, with the exchange enabled (spec §10.6). No code will appear. */
  | "not_started"
  /** The session's `S` was not available. */
  | "no_keys";

/** What the exchange needs from its session (spec §10.6): `th`, and the code from `S`. */
export interface SasKeys {
  /** The session's transcript hash. */
  readonly th: Uint8Array;
  /** `HKDF-Expand(S, "siggy-sas" ‖ th ‖ r_i ‖ r_r, 5)`. */
  code(ri: Uint8Array, rr: Uint8Array): Uint8Array;
}

/** A `sas` message to send on the data channel. */
export type SasMessage = { readonly type: "sas"; readonly step: SasStep; readonly value: Uint8Array };

/** What a received step does (`SasOutcome` in Rust). */
export type SasOutcome =
  /** A step repeated with the same value, or any step after a failure. */
  | { readonly kind: "ignored" }
  /** Send this message (the responder's step 1). */
  | { readonly kind: "send"; readonly message: SasMessage }
  /** Send this message (the initiator's step 2); the code is known. */
  | { readonly kind: "send_and_complete"; readonly message: SasMessage; readonly code: Uint8Array }
  /** The commitment matched; the code is known (the responder). */
  | { readonly kind: "complete"; readonly code: Uint8Array }
  /** The exchange failed: show no code for this session. */
  | { readonly kind: "failed"; readonly reason: SasFailure };

type SasState = "idle" | "waiting" | "complete" | "failed";

/**
 * One peer's short-authentication-string exchange for one session (spec
 * §10.6; `Sas` in Rust). Each step happens at most once, in order; only
 * digests of the values seen are kept, to tell a repeat from a conflict. The
 * random value and the keys are dropped (and the value overwritten) as soon
 * as the exchange completes or fails (spec §10.1).
 */
export class SasExchange {
  readonly role: Role;
  #keys: SasKeys | undefined;
  #own: Uint8Array | undefined;
  #state: SasState = "idle";
  #code: Uint8Array | undefined;
  #failure: SasFailure | undefined;
  #commitment: Uint8Array | undefined;
  readonly #seen: (Uint8Array | undefined)[] = [undefined, undefined, undefined];

  static {
    // Only under the test runner (src/internal/test-hooks.ts): never in a build.
    if (TEST_HOOKS !== undefined) {
      TEST_HOOKS.sas = {
        setOwn: (s, v) => {
          s.#own = v.slice();
        },
      };
    }
  }

  /**
   * The exchange of `role` for the session of `keys` (`undefined`: every step
   * fails with `no_keys`), with a fresh random value from the platform CSPRNG.
   */
  constructor(role: Role, keys: SasKeys | undefined) {
    this.role = role;
    this.#keys = keys;
    this.#own = randomBytes(32);
  }

  /** The code, once the exchange completed. */
  get code(): Uint8Array | undefined {
    return this.#code?.slice();
  }

  /** The failure, once the exchange failed. */
  get failure(): SasFailure | undefined {
    return this.#failure;
  }

  /** True once the exchange completed or failed. */
  get finished(): boolean {
    return this.#state === "complete" || this.#state === "failed";
  }

  /** True once the initiator sent step 0, or the responder received it. */
  get started(): boolean {
    return this.#state !== "idle";
  }

  /**
   * Initiator: commits to a fresh `r_i` and returns step 0 (spec §10.6 step
   * 1). Does nothing (`ignored`) once the exchange has started or finished, so
   * a repeated handover cannot disturb it.
   */
  start():
    | { readonly kind: "send"; readonly message: SasMessage }
    | { readonly kind: "failed"; readonly reason: SasFailure }
    | { readonly kind: "ignored" } {
    if (this.role !== 0) return { kind: "failed", reason: "wrong_role" };
    if (this.#state !== "idle") return { kind: "ignored" };
    if (this.#keys === undefined || this.#own === undefined) return this.#failed("no_keys");
    const c = sasCommitment(this.#keys.th, this.#own);
    this.#commitment = c;
    this.#seen[0] = sha256(c);
    this.#state = "waiting";
    return { kind: "send", message: { type: "sas", step: 0, value: c } };
  }

  /** Fails the exchange, for example after a timeout; a finished exchange stays as it is. */
  fail(reason: SasFailure): SasFailure {
    if (!this.finished) this.#failed(reason);
    return this.#failure ?? reason;
  }

  /**
   * Handles a received step (spec §10.6). A step repeated with the same value
   * is ignored; one with a different value, one out of order, one from the
   * wrong role, or a reveal that does not match the commitment fails the
   * exchange. After a failure every step is ignored.
   */
  receive(step: SasStep, value: Uint8Array): SasOutcome {
    if (this.#state === "failed") return { kind: "ignored" };
    const fromInitiator = step !== 1;
    if (fromInitiator !== (this.role === 1)) return this.#failed("wrong_role");
    const digest = sha256(value);
    const seen = this.#seen[step];
    if (seen !== undefined) return bytesEqual(seen, digest) ? { kind: "ignored" } : this.#failed("conflict");
    const keys = this.#keys;
    const own = this.#own;
    if (this.role === 1 && step === 0 && this.#state === "idle") {
      if (keys === undefined || own === undefined) return this.#failed("no_keys");
      this.#commitment = value.slice();
      this.#seen[0] = digest;
      this.#seen[1] = sha256(own);
      this.#state = "waiting";
      return { kind: "send", message: { type: "sas", step: 1, value: own.slice() } };
    }
    if (this.role === 1 && step === 2 && this.#state === "waiting") {
      if (keys === undefined || own === undefined || this.#commitment === undefined) return this.#failed("no_keys");
      if (!bytesEqual(sasCommitment(keys.th, value), this.#commitment)) return this.#failed("commitment_mismatch");
      const code = keys.code(value, own);
      this.#seen[2] = digest;
      this.#complete(code);
      return { kind: "complete", code: code.slice() };
    }
    if (this.role === 0 && step === 1 && this.#state === "waiting") {
      if (keys === undefined || own === undefined) return this.#failed("no_keys");
      const code = keys.code(own, value);
      const reveal: SasMessage = { type: "sas", step: 2, value: own.slice() };
      this.#seen[1] = digest;
      this.#seen[2] = sha256(own);
      this.#complete(code);
      return { kind: "send_and_complete", message: reveal, code: code.slice() };
    }
    return this.#failed("out_of_order");
  }

  #complete(code: Uint8Array): void {
    this.#state = "complete";
    this.#code = code;
    this.#erase();
  }

  #failed(reason: SasFailure): SasOutcome & { readonly kind: "failed" } {
    this.#state = "failed";
    this.#failure = reason;
    this.#erase();
    return { kind: "failed", reason };
  }

  #erase(): void {
    this.#keys = undefined;
    if (this.#own !== undefined) this.#own.fill(0);
    this.#own = undefined;
  }
}

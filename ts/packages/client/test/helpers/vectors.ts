/** Loads the shared test vectors in `vectors/v1/` (docs/implementation.md "Test vectors"). */

import { existsSync, readFileSync } from "node:fs";
import { dirname, resolve } from "node:path";
import { fileURLToPath } from "node:url";

import { fromHex } from "../../src/util/bytes.js";

export const VECTOR_DIR = resolve(dirname(fileURLToPath(import.meta.url)), "../../../../../vectors/v1");

/** Every vector file the TS SDK must reproduce. */
export const VECTOR_FILES = [
  "cbor.json",
  "request.json",
  "room-pk.json",
  "passkey-keys.json",
  "e2e.json",
  "bundle.json",
  "message-id.json",
  "guard.json",
  "pow.json",
  "binding.json",
  "schedule.json",
  "doorbell.json",
] as const;

// eslint-disable-next-line @typescript-eslint/no-explicit-any
export type Case = Record<string, any>;

/** The cases of `file`, or `undefined` when the file does not exist yet. */
export function loadVectors(file: string): Case[] | undefined {
  const p = resolve(VECTOR_DIR, file);
  if (!existsSync(p)) return undefined;
  return JSON.parse(readFileSync(p, "utf8")) as Case[];
}

/** Hex to bytes. */
export const hx = (s: string): Uint8Array => fromHex(s);

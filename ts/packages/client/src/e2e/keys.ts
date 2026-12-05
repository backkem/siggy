/**
 * The E2E key schedule (spec §10.2, §10.3, §11.2).
 *
 * @module
 */

import { expand, extract } from "@noble/hashes/hkdf.js";
import { sha256 } from "@noble/hashes/sha2.js";

import { encode as cborEncode } from "../proto/cbor.js";
import { RoomRef } from "../proto/room.js";
import { VERSION, type Role } from "../proto/types.js";
import { concatBytes, readU64be, u64be, utf8, wipe } from "../util/bytes.js";
import { randomBytes } from "../util/random.js";

const INSPECT = Symbol.for("nodejs.util.inspect.custom");

/**
 * `signaling_secret = random(32 bytes)` (spec §4, §10). Shared by the two
 * peers of a room and never sent to the relay. Its string, JSON and inspector
 * forms are redacted.
 */
export class SignalingSecret {
  readonly #bytes: Uint8Array;

  private constructor(bytes: Uint8Array) {
    this.#bytes = bytes;
  }

  /** A fresh random secret. */
  static generate(): SignalingSecret {
    return new SignalingSecret(randomBytes(32));
  }

  /** A secret from its 32 bytes (copied). */
  static fromBytes(bytes: Uint8Array): SignalingSecret {
    if (bytes.length !== 32) throw new RangeError("signaling_secret must be 32 bytes");
    return new SignalingSecret(bytes.slice());
  }

  /** A copy of the secret bytes. */
  bytes(): Uint8Array {
    return this.#bytes.slice();
  }

  /** Overwrites the secret (best effort in JavaScript, spec §10.1). */
  destroy(): void {
    wipe(this.#bytes);
  }

  toString(): string {
    return "SignalingSecret(<redacted>)";
  }

  toJSON(): string {
    return "SignalingSecret(<redacted>)";
  }

  [INSPECT](): string {
    return "SignalingSecret(<redacted>)";
  }
}

/** An AEAD key and nonce prefix for one direction (spec §10.2). */
export interface DirectionKeys {
  /** `K`, 32 bytes. */
  readonly key: Uint8Array;
  /** `P`, 4 bytes. */
  readonly noncePrefix: Uint8Array;
}

/** Overwrites both parts of a {@link DirectionKeys} (spec §10.1 erasure). */
export function wipeKeys(k: DirectionKeys): void {
  wipe(k.key);
  wipe(k.noncePrefix);
}

const MASTER_INFO = utf8("webrtc-signaling-v1");
const PHASE_INFO = utf8("rendezvous phase");
const SAS_INFO = utf8("siggy-sas");

/** The direction label of a sender role (spec §10.2). */
export function directionLabel(sender: Role): string {
  return sender === 0 ? "initiator-to-responder" : "responder-to-initiator";
}

/** Number of distinct presence-schedule phases (presence-schedule.md §2). */
export const PHASE_MODULUS = 1920n;

/**
 * The room's key schedule (spec §10.2):
 *
 * ```text
 * master = HKDF-SHA256(salt = canonical(RoomRef), IKM = signaling_secret, info = "webrtc-signaling-v1", L = 32)
 * ```
 */
export class KeySchedule {
  readonly #master: Uint8Array;

  constructor(room: RoomRef, secret: SignalingSecret) {
    const ikm = secret.bytes();
    const prk = extract(sha256, ikm, RoomRef.encode(room));
    this.#master = expand(sha256, prk, MASTER_INFO, 32);
    wipe(ikm);
    wipe(prk);
  }

  /** `HKDF-Expand(PRK = master, info, L)`: used by conventions (spec §10.2). */
  expand(info: Uint8Array, length: number): Uint8Array {
    return expand(sha256, this.#master, info, length);
  }

  /**
   * Hello keys for an envelope whose `receiver_ephemeral` is null (spec §10.2):
   * `K = HKDF-Expand(master, label ‖ " hello key" ‖ e_s, 32)` and
   * `P = HKDF-Expand(master, label ‖ " hello nonce" ‖ e_s, 4)`.
   */
  helloKeys(sender: Role, senderEphemeral: Uint8Array): DirectionKeys {
    if (senderEphemeral.length !== 32) throw new RangeError("sender_ephemeral must be 32 bytes");
    const label = directionLabel(sender);
    return {
      key: this.expand(concatBytes(utf8(`${label} hello key`), senderEphemeral), 32),
      noncePrefix: this.expand(concatBytes(utf8(`${label} hello nonce`), senderEphemeral), 4),
    };
  }

  /** `S = HKDF-Extract(salt = master, IKM = dh)` (spec §10.2). */
  sessionSecret(dh: Uint8Array): Uint8Array {
    if (dh.length !== 32) throw new RangeError("dh must be 32 bytes");
    return extract(sha256, dh, this.#master);
  }

  /**
   * `phase = u64be(HKDF-Expand(master, "rendezvous phase", 8)) mod 1920`
   * (presence-schedule.md §2), in seconds.
   */
  presencePhase(): number {
    return Number(readU64be(this.expand(PHASE_INFO, 8)) % PHASE_MODULUS);
  }

  /** Overwrites the master key. */
  destroy(): void {
    wipe(this.#master);
  }

  toString(): string {
    return "KeySchedule(<redacted>)";
  }

  [INSPECT](): string {
    return "KeySchedule(<redacted>)";
  }
}

/**
 * Session keys for one direction (spec §10.2), from `S` and `th`:
 * `K = HKDF-Expand(S, label ‖ " key" ‖ th, 32)` and `P = HKDF-Expand(S, label ‖ " nonce" ‖ th, 4)`.
 */
export function sessionKeys(sessionSecret: Uint8Array, sender: Role, transcriptHash: Uint8Array): DirectionKeys {
  if (sessionSecret.length !== 32 || transcriptHash.length !== 32) throw new RangeError("S and th must be 32 bytes");
  const label = directionLabel(sender);
  return {
    key: expand(sha256, sessionSecret, concatBytes(utf8(`${label} key`), transcriptHash), 32),
    noncePrefix: expand(sha256, sessionSecret, concatBytes(utf8(`${label} nonce`), transcriptHash), 4),
  };
}

/**
 * `canonical(SessionTranscript)` = `canonical(["siggy-session", 1, room, e_i, e_r])` (spec §10.2),
 * with `e_i` the initiator's and `e_r` the responder's ephemeral public key.
 */
export function sessionTranscript(room: RoomRef, initiatorEphemeral: Uint8Array, responderEphemeral: Uint8Array): Uint8Array {
  if (initiatorEphemeral.length !== 32 || responderEphemeral.length !== 32) throw new RangeError("ephemeral keys must be 32 bytes");
  return cborEncode(["siggy-session", VERSION, RoomRef.toValue(room), initiatorEphemeral, responderEphemeral]);
}

/** `th = SHA-256(canonical(SessionTranscript))` (spec §10.2). */
export function transcriptHash(room: RoomRef, initiatorEphemeral: Uint8Array, responderEphemeral: Uint8Array): Uint8Array {
  return sha256(sessionTranscript(room, initiatorEphemeral, responderEphemeral));
}

/** `code = HKDF-Expand(S, "siggy-sas" ‖ th ‖ r_i ‖ r_r, 5)` (spec §10.6): 40 bits. */
export function sasCode(sessionSecret: Uint8Array, transcriptHash: Uint8Array, ri: Uint8Array, rr: Uint8Array): Uint8Array {
  if (sessionSecret.length !== 32 || transcriptHash.length !== 32 || ri.length !== 32 || rr.length !== 32) {
    throw new RangeError("S, th, r_i and r_r must be 32 bytes");
  }
  return expand(sha256, sessionSecret, concatBytes(SAS_INFO, transcriptHash, ri, rr), 5);
}

/** `nonce = P ‖ u64be(sequence)` (spec §10.3): 12 bytes. */
export function nonceFor(noncePrefix: Uint8Array, sequence: number | bigint): Uint8Array {
  return concatBytes(noncePrefix, u64be(sequence));
}

/**
 * `canonical(AAD)` = `canonical(["siggy-aad", 1, room, sender_role, sender_ephemeral,
 * receiver_ephemeral, sequence])` (spec §11.2).
 */
export function aadFor(
  room: RoomRef,
  senderRole: Role,
  senderEphemeral: Uint8Array,
  receiverEphemeral: Uint8Array | null,
  sequence: number,
): Uint8Array {
  return cborEncode(["siggy-aad", VERSION, RoomRef.toValue(room), senderRole, senderEphemeral, receiverEphemeral, sequence]);
}

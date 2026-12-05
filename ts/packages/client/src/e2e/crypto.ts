/**
 * The E2E state of one peer (spec §9, §10, §11): its own signaling session
 * (an ephemeral X25519 key pair and one sequence counter) and its receiving
 * state about the other peer (the pinned key, 64 retired keys, a replay
 * window, the pinned key's reference time and fragment sets).
 *
 * @module
 */

import { gcm } from "@noble/ciphers/aes.js";

import { guardCheck } from "../guard/index.js";
import { DecodeError } from "../proto/cbor.js";
import { EPHEMERAL_LENGTH, Envelope, EnvelopeError, MAX_CIPHERTEXT, MIN_CIPHERTEXT } from "../proto/envelope.js";
import type { RoomRef } from "../proto/room.js";
import { Role, type UnixTime } from "../proto/types.js";
import { bytesEqual, concatBytes, toHex, wipe } from "../util/bytes.js";
import { EphemeralKeyPair } from "./ephemeral.js";
import {
  KeySchedule,
  aadFor,
  nonceFor,
  sasCode as deriveSasCode,
  sessionKeys,
  transcriptHash,
  wipeKeys,
  type DirectionKeys,
  type SignalingSecret,
} from "./keys.js";
import {
  MAX_FRAGMENTS,
  MIN_PLAINTEXT,
  PADDING_BUCKETS,
  decodeSignalMessage,
  encodePadded,
  encodeSignalMessage,
  type SignalMessage,
} from "./message.js";
import { TEST_HOOKS, type CryptoTestState } from "../internal/test-hooks.js";
import { sasCommitment } from "./sas.js";

const INSPECT = Symbol.for("nodejs.util.inspect.custom");

/** AES-GCM tag length (spec §10.4). */
export const TAG_LENGTH = 16;
/** Replay window size: at least the 64 highest sequence numbers (spec §9). */
export const REPLAY_WINDOW = 64;
/** Retired peer keys kept and rejected (spec §9, §10.1). */
export const RETIRED_KEYS = 64;
/** A `hello` more than this many seconds from the receiver's clock is discarded (spec §10.1). */
export const HELLO_FRESHNESS = 600;
/** Incomplete fragment sets are discarded after this many seconds (spec §11.5). */
export const FRAGMENT_TIMEOUT = 30;
/** Concurrent incomplete fragment sets kept; the oldest is dropped beyond this. */
export const MAX_FRAGMENT_SETS = 8;
/** Largest sequence number: 2^53 − 1, a `safe-uint` (spec §10.3); the next seal fails. */
export const MAX_SEQUENCE = Number.MAX_SAFE_INTEGER;
/**
 * Key agreements with new sender keys, before any authentication, that a
 * responder that is not negotiating computes per second; the excess is
 * discarded (spec §10.5 "Cost of new keys").
 */
export const NEW_KEY_AGREEMENTS_PER_SECOND = 16;
/** Recent new sender keys whose envelopes failed decryption, skipped without a key agreement (spec §10.5). */
export const FAILED_KEYS = 8;

/** A signaling path: the relay, or the signaling data channel (spec §14). */
export type SignalingPath = "relay" | "data-channel";

/**
 * Which messages may pin a new peer key, one that is neither pinned nor
 * retired (spec §10.5 "New keys"). The session sets it for each envelope.
 *
 * - `"hello-only"`: at the initiator, and at a responder that is negotiating.
 *   A session envelope under a new key is discarded before any key agreement.
 * - `"hello-or-offer"`: at a responder that is not negotiating. An `offer`
 *   (also one in fragments) may pin a new key; any other message under a new
 *   key is discarded after decryption. An initiator treats it as
 *   `"hello-only"`: it never pins a key from a session envelope.
 */
export type Pinning = "hello-only" | "hello-or-offer";

/**
 * Whether `key` is the canonical encoding of an X25519 public key
 * (spec §10.1, RFC 7748 §5): 32 bytes, bit 255 clear, and the little-endian
 * value below 2^255 − 19. Receivers discard envelopes with other key fields
 * (spec §10.5 step 1).
 */
export function isCanonicalKey(key: Uint8Array): boolean {
  if (key.length !== EPHEMERAL_LENGTH) return false;
  const top = key[31] as number;
  if ((top & 0x80) !== 0) return false;
  if (top !== 0x7f || (key[0] as number) < 0xed) return true;
  for (let i = 1; i < 31; i++) if (key[i] !== 0xff) return true;
  return false;
}

/** Why sealing failed. */
export type SealErrorKind =
  /** The message does not fit one envelope (use `sealAll`), or needs more than 16 fragments. */
  | "TooLarge"
  /** The sequence space of this session is exhausted; start a new session (spec §10.3). */
  | "Exhausted"
  /** No peer key is pinned yet: only `hello` may be sent (spec §10.5). */
  | "NotPinned"
  /** The ephemeral secret or session keys were erased (spec §10.1). */
  | "Erased"
  /** The conformance self-check rejected the ciphertext (spec §11.6); should never happen. */
  | "GuardRejected";

/** A sealing failure. */
export class SealError extends Error {
  readonly kind: SealErrorKind;
  constructor(kind: SealErrorKind, message?: string) {
    super(message ?? `seal: ${kind}`);
    this.name = "SealError";
    this.kind = kind;
  }
}

/**
 * Why an envelope was discarded, in the order of the receive steps of
 * spec §10.5 (`step` on {@link OpenError}).
 */
export type OpenErrorKind =
  /** Step 1: not a canonical envelope (spec §11.1). */
  | "Malformed"
  /** Step 1: `sender_role` is not the other peer's role. */
  | "WrongRole"
  /** Step 2: sealed to another key than this peer's current one; or a null receiver key on the data channel. */
  | "WrongReceiver"
  /** Step 2: on the data channel, a sender key other than the pinned one. */
  | "NotPinned"
  /** Step 3: under one of the last 64 retired peer keys (spec §9). */
  | "RetiredKey"
  /** Step 3: a duplicate or stale sequence number (spec §9). */
  | "Replay"
  /**
   * Step 4 or 6: a session envelope under a new key that it cannot pin
   * (spec §10.5 "New keys"): with `"hello-only"` before the key agreement,
   * otherwise after decryption, for any message but an `offer`.
   */
  | "CannotPin"
  /** Step 4: a key agreement with a new key was skipped: over 16 per second, or the key recently failed decryption (spec §10.5). */
  | "Throttled"
  /** Steps 4 and 8: the key agreement gives an all-zero `dh`: the sender key has small order (spec §10.2). */
  | "SmallOrder"
  /** Step 4: the ephemeral secret was erased after handover, so no session keys can be derived (spec §10.1). */
  | "NoSecret"
  /** Step 5: authentication failed (spec §11.6). */
  | "Decrypt"
  /** Step 6: authenticated, but not a valid `SignalMessage`, or a reassembled message that does not decode (spec §11.3). */
  | "BadPlaintext"
  /** Step 6: a `hello` under session keys, or another type under hello keys. */
  | "WrongKind"
  /** Step 6: `index ≥ count`, a `count` differing within its set, or a reassembled `fragment`, `hello` or `handover` (spec §11.5). */
  | "Fragment"
  /**
   * Step 6: a fragment under a new key, held in its set without pinning the
   * key or marking its sequence number until the set completes (spec §10.5).
   * Not accepted yet: nothing to act on.
   */
  | "Held"
  /** Step 7: a `hello` whose `sent_at` is more than 600 s from this peer's clock. */
  | "Stale"
  /** Step 7: a `hello` under a new key sent before the pinned key's reference time (spec §10.1). */
  | "BeforeReference";

const STEP: Readonly<Record<OpenErrorKind, number>> = {
  Malformed: 1,
  WrongRole: 1,
  WrongReceiver: 2,
  NotPinned: 2,
  RetiredKey: 3,
  Replay: 3,
  CannotPin: 4,
  Throttled: 4,
  SmallOrder: 4,
  NoSecret: 4,
  Decrypt: 5,
  BadPlaintext: 6,
  WrongKind: 6,
  Fragment: 6,
  Held: 6,
  Stale: 7,
  BeforeReference: 7,
};

/** An envelope discarded by {@link SignalingCrypto.open}. */
export class OpenError extends Error {
  readonly kind: OpenErrorKind;
  /** The receive step of spec §10.5 that failed (1 to 8). */
  readonly step: number;
  constructor(kind: OpenErrorKind, message?: string, step: number = STEP[kind]) {
    super(message ?? `open: ${kind}`);
    this.name = "OpenError";
    this.kind = kind;
    this.step = step;
  }
}

/** How an accepted envelope affected the pinned peer key (spec §10.1). */
export type PinChange =
  /** The first key pinned. */
  | "first"
  /** Under the key already pinned. */
  | "unchanged"
  /** A new key replaced the pinned one: the peer restarted, or a second party holds its role. */
  | "replaced";

/** A successfully opened message. */
export interface Opened {
  /** The message; reassembled when it arrived in fragments. */
  readonly message: SignalMessage;
  /** The peer's ephemeral key the envelope came under (now the pinned key). */
  readonly senderEphemeral: Uint8Array;
  /** The envelope's sequence number; for a reassembled message, its `fragment_id` (spec §11.5). */
  readonly sequence: number;
  /** What the envelope that completed the message did to the pin. */
  readonly pinned: PinChange;
}

/** Sliding replay window over one `(sender_role, sender_ephemeral)` (spec §9). */
export class ReplayWindow {
  #highest = -1;
  #bits = 0n; // bit i: sequence (highest - i) was seen
  static readonly #MASK = (1n << BigInt(REPLAY_WINDOW)) - 1n;

  /** True if `sequence` is above the highest seen, or inside the window and unseen. */
  check(sequence: number): boolean {
    if (sequence > this.#highest) return true;
    const diff = this.#highest - sequence;
    if (diff >= REPLAY_WINDOW) return false;
    return ((this.#bits >> BigInt(diff)) & 1n) === 0n;
  }

  /** Marks `sequence` seen; call only once the envelope is accepted. */
  commit(sequence: number): void {
    if (sequence > this.#highest) {
      const shift = sequence - this.#highest;
      this.#bits = shift >= REPLAY_WINDOW ? 1n : ((this.#bits << BigInt(shift)) | 1n) & ReplayWindow.#MASK;
      this.#highest = sequence;
    } else {
      this.#bits |= 1n << BigInt(this.#highest - sequence);
    }
  }

  /** The highest sequence number seen, or -1. */
  get highest(): number {
    return this.#highest;
  }
}

/** Options for a {@link SignalingCrypto}. */
export interface SignalingCryptoOptions {
  /**
   * The deployment's ciphertext limit, 144 to 49 152 (spec §11.5, §12.3):
   * sealing pads and fragments against it. Opening accepts up to 49 152
   * bytes on both paths, whatever this limit (spec §11.5).
   */
  readonly maxCiphertext?: number | undefined;
  /**
   * Padding sizes (spec §11.4). By default {@link PADDING_BUCKETS}: 256,
   * 1 024, 4 096, 16 384 and 49 136 bytes. An empty list pads to the
   * 128-byte minimum only.
   */
  readonly paddingBuckets?: readonly number[] | undefined;
}

/** Session keys derived for one peer key (spec §10.2). */
interface PeerSession {
  readonly hex: string;
  /** `S`; wiped once the short authentication string completes or fails (spec §10.1). */
  readonly sessionSecret: Uint8Array;
  sessionSecretErased: boolean;
  readonly transcriptHash: Uint8Array;
  readonly send: DirectionKeys;
  readonly recv: DirectionKeys;
}

function wipeSession(p: PeerSession | undefined): void {
  if (p === undefined) return;
  wipe(p.sessionSecret);
  p.sessionSecretErased = true;
  wipeKeys(p.send);
  wipeKeys(p.recv);
}

interface Pinned {
  readonly key: Uint8Array;
  readonly hex: string;
  readonly window: ReplayWindow;
}

/** What one fragment does to its set (spec §11.5). */
type FragmentOutcome = { readonly kind: "incomplete" } | { readonly kind: "duplicate" } | { readonly kind: "complete"; readonly message: SignalMessage };

interface FragmentSet {
  readonly sender: string;
  readonly id: number;
  readonly count: number;
  readonly parts: (Uint8Array | undefined)[];
  /** The sequence number of each part's envelope; a set held under a new key marks them all once it completes (spec §10.5). */
  readonly sequences: number[];
  received: number;
  readonly started: UnixTime;
}


/**
 * The E2E layer of one peer (spec §9–§11).
 *
 * - **Own session.** A fresh ephemeral X25519 key pair and a sequence counter
 *   from 0, generated internally (spec §10.1): applications cannot choose
 *   either. {@link newSession} starts the next one.
 * - **Sealing.** `hello` under hello keys with a null receiver key; every
 *   other type under session keys for the pinned peer key (spec §10.5).
 *   Plaintexts are padded to size buckets by default (spec §11.4).
 * - **Opening.** The receive steps of spec §10.5, in order, each with its own
 *   {@link OpenErrorKind}; pinning, 64 retired keys, one replay window for the
 *   pinned key, hello freshness and fragment reassembly by
 *   `(sender_ephemeral, fragment_id)`.
 * - **Erasure.** Secrets are overwritten when no longer needed (spec §10.1);
 *   in JavaScript that is best effort.
 */
export class SignalingCrypto {
  readonly #room: RoomRef;
  readonly #role: Role;
  readonly #peerRole: Role;
  readonly #schedule: KeySchedule;
  #maxCiphertext: number;
  readonly #buckets: readonly number[];
  #destroyed = false;

  // Own session.
  #own: EphemeralKeyPair;
  #ownPublic: Uint8Array;
  #ownHello: DirectionKeys | undefined;
  #sequence = 0;
  #peer: PeerSession | undefined;

  // Receiving state.
  #pinned: Pinned | undefined;
  readonly #retired: string[] = [];
  readonly #retiredSet = new Set<string>();
  #reference: UnixTime | undefined;
  #sets: FragmentSet[] = [];

  // Cost bounds of key agreements with new keys (spec §10.5).
  #agreementSecond = Number.NaN;
  #agreements = 0;
  readonly #failedKeys: string[] = [];

  static {
    // Only under the test runner (src/internal/test-hooks.ts): never in a build.
    if (TEST_HOOKS !== undefined) TEST_HOOKS.crypto = { fix: (c, s) => c.#fix(s), peekOwn: (c, e) => c.#peekOwn(e) };
  }

  constructor(room: RoomRef, secret: SignalingSecret, role: Role, options: SignalingCryptoOptions = {}) {
    const maxCiphertext = options.maxCiphertext ?? MAX_CIPHERTEXT;
    if (!Number.isInteger(maxCiphertext) || maxCiphertext < MIN_CIPHERTEXT || maxCiphertext > MAX_CIPHERTEXT) {
      throw new RangeError("maxCiphertext out of range");
    }
    const buckets = options.paddingBuckets ?? PADDING_BUCKETS;
    for (const b of buckets) {
      if (!Number.isInteger(b) || b < MIN_PLAINTEXT || b > MAX_CIPHERTEXT - TAG_LENGTH) throw new RangeError("padding bucket out of range");
    }
    this.#room = room;
    this.#role = role;
    this.#peerRole = Role.peer(role);
    this.#schedule = new KeySchedule(room, secret);
    this.#maxCiphertext = maxCiphertext;
    this.#buckets = [...buckets];
    this.#own = EphemeralKeyPair.generate();
    this.#ownPublic = this.#own.publicKey;
  }

  // -------------------------------------------------------------------------
  // Observers.

  /** This peer's role. */
  get role(): Role {
    return this.#role;
  }

  /** This session's ephemeral public key, carried as `sender_ephemeral` (spec §10.1). */
  get publicKey(): Uint8Array {
    return this.#ownPublic.slice();
  }

  /** The pinned peer key, once an envelope from the peer was accepted (spec §10.1). */
  get pinnedKey(): Uint8Array | undefined {
    return this.#pinned?.key.slice();
  }

  /** The pinned key's reference time: the `sent_at` of its first accepted `hello` in this session (spec §10.1). */
  get referenceTime(): UnixTime | undefined {
    return this.#reference;
  }

  /** The number of retired peer keys remembered, at most 64. */
  get retiredKeyCount(): number {
    return this.#retired.length;
  }

  /** The sequence number the next envelope will carry (spec §10.3). */
  get nextSequence(): number {
    return this.#sequence;
  }

  /** Largest encoded `SignalMessage` that fits one sealed envelope. */
  get maxPlaintext(): number {
    return this.#maxCiphertext - TAG_LENGTH;
  }

  /** The ciphertext limit of sealing (spec §11.5). */
  get maxCiphertext(): number {
    return this.#maxCiphertext;
  }

  /**
   * Lowers the ciphertext limit of later envelopes, for example to the
   * deployment's `Info.max_ciphertext` (spec §11.5, §12.3); clamped to 144 to
   * 49 152.
   */
  setMaxCiphertext(maxCiphertext: number): void {
    if (!Number.isInteger(maxCiphertext)) throw new RangeError("maxCiphertext must be an integer");
    this.#maxCiphertext = Math.min(MAX_CIPHERTEXT, Math.max(MIN_CIPHERTEXT, maxCiphertext));
  }

  /** True while the session's ephemeral secret is held (spec §10.1). */
  get hasEphemeralSecret(): boolean {
    return this.#own.usable;
  }

  /** True while `S` for the pinned key is held (spec §10.6). */
  get hasSessionSecret(): boolean {
    const p = this.#peerForPinned(false);
    return p !== undefined && !p.sessionSecretErased;
  }

  // -------------------------------------------------------------------------
  // Own session.

  /**
   * Starts a new signaling session (spec §10.1, §13.2): erases the ephemeral
   * secret and session keys, generates a fresh key pair and restarts the
   * sequence at 0. The receiving state carries over, except the reference time.
   */
  newSession(): void {
    this.#alive();
    this.#own.destroy();
    this.#own = EphemeralKeyPair.generate();
    this.#ownPublic = this.#own.publicKey;
    this.#sequence = 0;
    if (this.#ownHello !== undefined) wipeKeys(this.#ownHello);
    this.#ownHello = undefined;
    wipeSession(this.#peer);
    // The pinned key's session keys for the new key pair, derived once here
    // and cached, as siggy-e2e does: every later envelope under the pinned key
    // reuses them, even one that fails to decrypt (spec §10.5 "Cost of new keys").
    this.#peer = this.#pinned === undefined ? undefined : this.#derive(this.#pinned.key);
    this.#reference = undefined;
    // Fragments sealed to the old key can no longer arrive (spec §10.5 step 2).
    this.#sets = [];
  }

  /**
   * Erases the ephemeral secret (spec §10.1: allowed once `handover` was both
   * sent and received). Session keys for the pinned key stay usable.
   */
  eraseEphemeralSecret(): void {
    if (this.#peer === undefined && this.#pinned !== undefined && this.#own.usable) this.#peer = this.#derive(this.#pinned.key);
    this.#own.destroy();
    if (this.#ownHello !== undefined) wipeKeys(this.#ownHello);
    this.#ownHello = undefined;
  }

  /** Erases `S` (spec §10.1: once the short authentication string completes or fails). */
  eraseSessionSecret(): void {
    const p = this.#peer;
    if (p !== undefined && !p.sessionSecretErased) {
      wipe(p.sessionSecret);
      p.sessionSecretErased = true;
    }
  }

  /** Erases every secret and key; the object is unusable afterwards (spec §10.1). */
  destroy(): void {
    if (this.#destroyed) return;
    this.#destroyed = true;
    this.#own.destroy();
    if (this.#ownHello !== undefined) wipeKeys(this.#ownHello);
    this.#ownHello = undefined;
    wipeSession(this.#peer);
    this.#peer = undefined;
    this.#schedule.destroy();
    this.#sets = [];
  }

  // -------------------------------------------------------------------------
  // Sealing (spec §10.5, §11).

  /** Seals a `hello` with `sent_at` (spec §10.1, §10.5). */
  sealHello(sentAt: UnixTime): Uint8Array {
    return this.seal({ type: "hello", sentAt });
  }

  /**
   * Seals one message into one envelope: `hello` under hello keys, anything
   * else under session keys for the pinned peer key (spec §10.5). Pads to
   * the size buckets (spec §11.4). Throws {@link SealError}.
   */
  seal(msg: SignalMessage): Uint8Array {
    this.#alive();
    const plaintext = encodePadded(msg, this.#buckets, this.maxPlaintext);
    if (plaintext.length > this.maxPlaintext) throw new SealError("TooLarge", "seal: message needs fragmentation");
    return this.#sealPlaintext(msg, plaintext);
  }

  /**
   * Seals `msg`, splitting it into `fragment` messages when it does not fit
   * one envelope (spec §11.5). Returns one envelope per fragment, in order.
   */
  sealAll(msg: SignalMessage): Uint8Array[] {
    this.#alive();
    const plan = this.#fragmentPlan(msg);
    if (plan === undefined) return [this.seal(msg)];
    // Fragments travel under session keys: check before consuming sequence numbers.
    this.#sendKeys();
    const id = this.#sequence;
    if (id + plan.count - 1 > MAX_SEQUENCE) throw new SealError("Exhausted");
    const out: Uint8Array[] = [];
    for (let index = 0; index < plan.count; index++) {
      const data = plan.whole.subarray(index * plan.chunk, Math.min(plan.whole.length, (index + 1) * plan.chunk));
      out.push(this.seal({ type: "fragment", id, index, count: plan.count, data }));
    }
    return out;
  }

  /**
   * Throws {@link SealError} `TooLarge` when `msg` cannot be sent: more than
   * 16 fragments, or a `hello` or `fragment` that does not fit one envelope
   * (spec §11.5). Seals nothing.
   */
  checkSize(msg: SignalMessage): void {
    this.#fragmentPlan(msg);
  }

  /** How `msg` is split (spec §11.5), or `undefined` when it fits one envelope. */
  #fragmentPlan(msg: SignalMessage): { whole: Uint8Array; count: number; chunk: number } | undefined {
    const whole = encodeSignalMessage(msg);
    if (whole.length <= this.maxPlaintext) return undefined;
    if (msg.type === "fragment") throw new SealError("TooLarge", "seal: a fragment is never fragmented again");
    if (msg.type === "hello") throw new SealError("TooLarge", "seal: a hello is never fragmented");
    // Overhead of a fragment with empty data and padding, plus two bytes for the
    // 3-byte head of a 256..65535-byte chunk (matches siggy-e2e).
    const overhead =
      encodeSignalMessage({ type: "fragment", id: this.#sequence, index: MAX_FRAGMENTS - 1, count: MAX_FRAGMENTS, data: new Uint8Array(0) }, 0).length + 2;
    let count = Math.ceil(whole.length / (this.maxPlaintext - overhead));
    if (count > MAX_FRAGMENTS) throw new SealError("TooLarge", "seal: message needs more than 16 fragments");
    const chunk = Math.ceil(whole.length / count);
    count = Math.ceil(whole.length / chunk);
    return { whole, count, chunk };
  }

  #sealPlaintext(msg: SignalMessage, plaintext: Uint8Array): Uint8Array {
    let keys: DirectionKeys;
    let receiver: Uint8Array | null;
    if (msg.type === "hello") {
      if (!this.#own.usable) throw new SealError("Erased");
      this.#ownHello ??= this.#schedule.helloKeys(this.#role, this.#ownPublic);
      keys = this.#ownHello;
      receiver = null;
    } else {
      keys = this.#sendKeys();
      receiver = (this.#pinned as Pinned).key;
    }
    const sequence = this.#sequence;
    if (sequence > MAX_SEQUENCE) throw new SealError("Exhausted");
    // Consume the sequence number before anything can fail: a nonce is never reused.
    this.#sequence = sequence + 1;
    const aad = aadFor(this.#room, this.#role, this.#ownPublic, receiver, sequence);
    const ciphertext = gcm(keys.key, nonceFor(keys.noncePrefix, sequence), aad).encrypt(plaintext);
    if (!guardCheck(ciphertext).pass) throw new SealError("GuardRejected");
    return Envelope.encode({ senderRole: this.#role, senderEphemeral: this.#ownPublic, receiverEphemeral: receiver, sequence, ciphertext });
  }

  /** The sending session keys for the pinned key, derived on first use. */
  #sendKeys(): DirectionKeys {
    if (this.#pinned === undefined) throw new SealError("NotPinned", "seal: only hello may be sent before a peer key is pinned");
    const p = this.#peerForPinned(true);
    if (p === undefined) throw new SealError("Erased");
    return p.send;
  }

  /** The session for the pinned key; derives and caches it when `derive` and the secret is still held. */
  #peerForPinned(derive: boolean): PeerSession | undefined {
    const pinned = this.#pinned;
    if (pinned === undefined) return undefined;
    if (this.#peer !== undefined && this.#peer.hex === pinned.hex) return this.#peer;
    if (!derive) return undefined;
    const p = this.#derive(pinned.key);
    if (p === undefined) return undefined;
    wipeSession(this.#peer);
    this.#peer = p;
    return p;
  }

  /** `dh`, `S`, `th` and both directions' session keys with `peerKey` (spec §10.2); `undefined` for an all-zero `dh` or an erased secret. */
  #derive(peerKey: Uint8Array): PeerSession | undefined {
    const dh = this.#own.dh(peerKey);
    if (dh === undefined) return undefined;
    const sessionSecret = this.#schedule.sessionSecret(dh);
    wipe(dh);
    const [ei, er] = this.#role === 0 ? [this.#ownPublic, peerKey] : [peerKey, this.#ownPublic];
    const th = transcriptHash(this.#room, ei, er);
    return {
      hex: toHex(peerKey),
      sessionSecret,
      sessionSecretErased: false,
      transcriptHash: th,
      send: sessionKeys(sessionSecret, this.#role, th),
      recv: sessionKeys(sessionSecret, this.#peerRole, th),
    };
  }

  // -------------------------------------------------------------------------
  // Opening: the receive steps of spec §10.5.

  /**
   * Processes one envelope from `path` received at `now` (Unix seconds),
   * following the receive steps of spec §10.5 in order. `pinning` says which
   * messages may pin a new peer key; the session sets it from its state
   * (spec §10.5 "New keys"). Returns `null` when a fragment was absorbed
   * without completing a message. Throws {@link OpenError} at the first
   * failed step; the receiving state changes only once an envelope is
   * accepted (step 8). Two bounded exceptions: the cost bounds of step 4
   * count discarded envelopes, and a fragment under a new key is held
   * (`Held`).
   */
  open(envelope: Uint8Array, now: UnixTime, path: SignalingPath = "relay", pinning: Pinning = "hello-only"): Opened | null {
    this.#alive();
    this.#expire(now);

    // 1. Structure: up to 49 152 bytes on both paths, whatever the sealing limit (spec §11.5).
    let env: Envelope;
    try {
      env = Envelope.decode(envelope, MAX_CIPHERTEXT);
    } catch (e) {
      if (e instanceof EnvelopeError) throw new OpenError("Malformed", `open: ${e.message}`);
      throw e;
    }
    if (env.senderRole !== this.#peerRole) throw new OpenError("WrongRole");
    if (!isCanonicalKey(env.senderEphemeral) || (env.receiverEphemeral !== null && !isCanonicalKey(env.receiverEphemeral))) {
      throw new OpenError("Malformed", "open: a key field is not a canonical X25519 encoding");
    }

    // 2. Receiver key.
    const receiver = env.receiverEphemeral;
    if (receiver !== null && !bytesEqual(receiver, this.#ownPublic)) throw new OpenError("WrongReceiver");
    const sender = env.senderEphemeral;
    const senderHex = toHex(sender);
    const pinned = this.#pinned !== undefined && this.#pinned.hex === senderHex ? this.#pinned : undefined;
    if (path === "data-channel") {
      if (receiver === null) throw new OpenError("WrongReceiver", "open: a hello on the data channel");
      if (pinned === undefined) throw new OpenError("NotPinned");
    }

    // 3. Replay.
    if (this.#retiredSet.has(senderHex)) throw new OpenError("RetiredKey");
    if (pinned !== undefined && !pinned.window.check(env.sequence)) throw new OpenError("Replay");

    // 4. Keys. A session envelope under a new key (neither pinned nor
    // retired) gets a key agreement only where an offer may pin the key,
    // within the cost bounds (spec §10.5 "New keys", "Cost of new keys").
    const newSessionKey = pinned === undefined && receiver !== null;
    if (newSessionKey) {
      if (pinning !== "hello-or-offer" || this.#role !== 1) throw new OpenError("CannotPin", "open: a session envelope cannot pin a new key here");
      if (this.#failedKeys.includes(senderHex) || !this.#takeAgreement(now)) throw new OpenError("Throttled");
    }
    let keys: DirectionKeys;
    let helloKeys: DirectionKeys | undefined;
    let derived: PeerSession | undefined;
    if (receiver === null) {
      helloKeys = this.#schedule.helloKeys(this.#peerRole, sender);
      keys = helloKeys;
    } else if (this.#peer !== undefined && this.#peer.hex === senderHex) {
      keys = this.#peer.recv;
    } else {
      if (!this.#own.usable) throw new OpenError("NoSecret");
      if (pinned !== undefined) {
        // The pinned key's session keys are derived once and cached, not per envelope (spec §10.5 "Cost of new keys").
        const cached = this.#peerForPinned(true);
        if (cached === undefined) throw new OpenError("SmallOrder");
        keys = cached.recv;
      } else {
        derived = this.#derive(sender);
        if (derived === undefined) throw new OpenError("SmallOrder");
        keys = derived.recv;
      }
    }

    try {
      // 5. Decryption.
      const aad = aadFor(this.#room, env.senderRole, sender, receiver, env.sequence);
      let plaintext: Uint8Array;
      try {
        plaintext = gcm(keys.key, nonceFor(keys.noncePrefix, env.sequence), aad).decrypt(env.ciphertext);
      } catch {
        if (newSessionKey) this.#rememberFailure(senderHex);
        throw new OpenError("Decrypt");
      }

      // 6. Kind.
      let message: SignalMessage;
      try {
        message = decodeSignalMessage(plaintext);
      } catch (e) {
        if (e instanceof DecodeError) throw new OpenError("BadPlaintext", `open: ${e.message}`);
        throw e;
      }
      const isHello = message.type === "hello";
      if (isHello !== (receiver === null)) throw new OpenError("WrongKind");
      // A fragment is checked against its set without changing anything (spec §11.5).
      const fragment = message.type === "fragment" ? this.#checkFragment(senderHex, message, now) : undefined;
      // Under a new key, only an offer pins it; a fragment is held until its set completes into one (spec §10.5).
      if (newSessionKey && message.type !== "offer") {
        if (message.type === "fragment" && fragment !== undefined && fragment.kind !== "complete") {
          this.#commitFragment(senderHex, message, fragment, now, env.sequence);
          throw new OpenError("Held", "open: a fragment under a new key is held until its set completes");
        }
        if (fragment === undefined || fragment.kind !== "complete" || fragment.message.type !== "offer") {
          throw new OpenError("CannotPin", "open: only an offer pins a new key here", 6);
        }
      }

      // 7. Freshness.
      if (message.type === "hello") {
        if (Math.abs(message.sentAt - now) > HELLO_FRESHNESS) throw new OpenError("Stale", "open: hello outside 600 s of this clock");
        if (pinned === undefined && this.#reference !== undefined && message.sentAt < this.#reference) {
          throw new OpenError("BeforeReference", "open: hello older than the pinned key's reference time");
        }
      }

      // 8. Acceptance: a new key from a hello must give a usable dh.
      if (message.type === "hello" && pinned === undefined) {
        if (!this.#own.usable) throw new OpenError("NoSecret", undefined, 8);
        derived = this.#derive(sender);
        if (derived === undefined) throw new OpenError("SmallOrder", "open: a hello under a small-order key", 8);
      }
      const change = this.#accept(sender, senderHex, env.sequence, derived);
      derived = undefined; // owned by the pin now, or wiped
      if (message.type === "hello" && this.#reference === undefined) this.#reference = message.sentAt;

      if (message.type !== "fragment" || fragment === undefined) return { message, senderEphemeral: sender.slice(), sequence: env.sequence, pinned: change };
      const done = this.#commitFragment(senderHex, message, fragment, now, env.sequence);
      if (done === undefined) return null;
      // A completed set marks every fragment's sequence number, also those held before its key was pinned (spec §10.5).
      for (const seq of done.sequences) (this.#pinned as Pinned).window.commit(seq);
      return { message: done.message, senderEphemeral: sender.slice(), sequence: message.id, pinned: change };
    } finally {
      if (helloKeys !== undefined) wipeKeys(helloKeys);
      wipeSession(derived);
    }
  }

  /** Step 8: marks the sequence seen and applies pinning (spec §10.1). */
  #accept(sender: Uint8Array, hex: string, sequence: number, derived: PeerSession | undefined): PinChange {
    let change: PinChange;
    const current = this.#pinned;
    if (current !== undefined && current.hex === hex) {
      change = "unchanged";
      if (derived !== undefined) {
        wipeSession(this.#peer);
        this.#peer = derived;
      }
    } else {
      if (current !== undefined) {
        this.#retire(current.hex);
        change = "replaced";
      } else {
        change = "first";
      }
      this.#pinned = { key: sender.slice(), hex, window: new ReplayWindow() };
      this.#reference = undefined;
      wipeSession(this.#peer);
      this.#peer = derived;
    }
    (this.#pinned as Pinned).window.commit(sequence);
    return change;
  }

  /** One more key agreement with a new key within the bound for `now` (spec §10.5); false when it is used up. */
  #takeAgreement(now: UnixTime): boolean {
    if (this.#agreementSecond !== now) {
      this.#agreementSecond = now;
      this.#agreements = 0;
    }
    if (this.#agreements >= NEW_KEY_AGREEMENTS_PER_SECOND) return false;
    this.#agreements++;
    return true;
  }

  #rememberFailure(hex: string): void {
    if (this.#failedKeys.length === FAILED_KEYS) this.#failedKeys.shift();
    this.#failedKeys.push(hex);
  }

  #retire(hex: string): void {
    if (this.#retired.length === RETIRED_KEYS) {
      const old = this.#retired.shift();
      if (old !== undefined) this.#retiredSet.delete(old);
    }
    this.#retired.push(hex);
    this.#retiredSet.add(hex);
    // Sets under a retired key can never complete (spec §11.5).
    this.#sets = this.#sets.filter((s) => s.sender !== hex);
    if (this.#peer?.hex === hex) {
      wipeSession(this.#peer);
      this.#peer = undefined;
    }
  }

  #expire(now: UnixTime): void {
    this.#sets = this.#sets.filter((s) => now - s.started < FRAGMENT_TIMEOUT);
  }

  /**
   * Checks a fragment against its set without changing anything (spec §11.5,
   * receive step 6): `index ≥ count`, a `count` differing within the set,
   * and, for the last missing piece, a reassembled message that does not
   * decode (`BadPlaintext`) or is a `fragment`, `hello` or `handover`.
   */
  #checkFragment(sender: string, frag: Extract<SignalMessage, { type: "fragment" }>, now: UnixTime): FragmentOutcome {
    if (frag.index >= frag.count) throw new OpenError("Fragment", "open: fragment index ≥ count");
    const set = this.#sets.find((s) => s.sender === sender && s.id === frag.id && now - s.started < FRAGMENT_TIMEOUT);
    if (set === undefined) return { kind: "incomplete" }; // count ≥ 2: one fragment never completes a new set
    if (set.count !== frag.count) throw new OpenError("Fragment", "open: fragment count differs within a set");
    if (set.parts[frag.index] !== undefined) return { kind: "duplicate" }; // duplicates are ignored
    if (set.received + 1 < set.count) return { kind: "incomplete" };
    const whole = concatBytes(...set.parts.map((p, i) => (i === frag.index ? frag.data : (p as Uint8Array))));
    let inner: SignalMessage;
    try {
      inner = decodeSignalMessage(whole);
    } catch (e) {
      if (e instanceof DecodeError) throw new OpenError("BadPlaintext", `open: reassembled message: ${e.message}`);
      throw e;
    }
    if (inner.type === "fragment" || inner.type === "hello" || inner.type === "handover") {
      throw new OpenError("Fragment", `open: reassembled ${inner.type} is not allowed`);
    }
    return { kind: "complete", message: inner };
  }

  /**
   * Applies a fragment that {@link #checkFragment} accepted, carried by the
   * envelope with `sequence`; returns the message when its set completes,
   * with the sequence numbers of all its fragments.
   */
  #commitFragment(
    sender: string,
    frag: Extract<SignalMessage, { type: "fragment" }>,
    outcome: FragmentOutcome,
    now: UnixTime,
    sequence: number,
  ): { message: SignalMessage; sequences: number[] } | undefined {
    if (outcome.kind === "duplicate") return undefined;
    if (outcome.kind === "complete") {
      const set = this.#sets.find((s) => s.sender === sender && s.id === frag.id);
      this.#sets = this.#sets.filter((s) => s.sender !== sender || s.id !== frag.id);
      return { message: outcome.message, sequences: [sequence, ...(set?.sequences ?? [])] };
    }
    let set = this.#sets.find((s) => s.sender === sender && s.id === frag.id);
    if (set === undefined) {
      if (this.#sets.length === MAX_FRAGMENT_SETS) this.#sets.shift();
      set = {
        sender,
        id: frag.id,
        count: frag.count,
        parts: new Array<Uint8Array | undefined>(frag.count).fill(undefined),
        sequences: [],
        received: 0,
        started: now,
      };
      this.#sets.push(set);
    }
    if (set.parts[frag.index] === undefined) {
      set.parts[frag.index] = frag.data;
      set.sequences.push(sequence);
      set.received++;
    }
    return undefined;
  }

  // -------------------------------------------------------------------------
  // Short authentication string (spec §10.6).

  /**
   * The session's transcript hash `th` with the pinned key (spec §10.2), or
   * `undefined` before a key is pinned or after erasure.
   */
  transcriptHash(): Uint8Array | undefined {
    return this.#peerForPinned(true)?.transcriptHash.slice();
  }

  /** `c = SHA-256(canonical(["siggy-sas-commit", 1, th, r_i]))` for this session (spec §10.6). */
  sasCommitment(ri: Uint8Array): Uint8Array {
    const th = this.transcriptHash();
    if (th === undefined) throw new SealError("NotPinned", "sas: no session");
    return sasCommitment(th, ri);
  }

  /** The 5-byte code `HKDF-Expand(S, "siggy-sas" ‖ th ‖ r_i ‖ r_r, 5)` (spec §10.6). Throws once `S` is erased. */
  sasCode(ri: Uint8Array, rr: Uint8Array): Uint8Array {
    const p = this.#peerForPinned(true);
    if (p === undefined || p.sessionSecretErased) throw new SealError("Erased", "sas: S was erased");
    return deriveSasCode(p.sessionSecret, p.transcriptHash, ri, rr);
  }

  // -------------------------------------------------------------------------

  #alive(): void {
    if (this.#destroyed) throw new SealError("Erased", "the E2E state was destroyed");
  }

  /** Decrypts an envelope this peer sealed, without touching any state (tests only). */
  #peekOwn(envelope: Uint8Array): SignalMessage | undefined {
    try {
      const env = Envelope.decode(envelope, MAX_CIPHERTEXT);
      if (env.senderRole !== this.#role || !bytesEqual(env.senderEphemeral, this.#ownPublic)) return undefined;
      let keys: DirectionKeys | undefined;
      let temp: PeerSession | undefined;
      if (env.receiverEphemeral === null) {
        keys = this.#ownHello ?? this.#schedule.helloKeys(this.#role, this.#ownPublic);
      } else if (this.#peer !== undefined && this.#peer.hex === toHex(env.receiverEphemeral)) {
        keys = this.#peer.send;
      } else {
        temp = this.#derive(env.receiverEphemeral);
        keys = temp?.send;
      }
      if (keys === undefined) return undefined;
      const aad = aadFor(this.#room, env.senderRole, env.senderEphemeral, env.receiverEphemeral, env.sequence);
      const plaintext = gcm(keys.key, nonceFor(keys.noncePrefix, env.sequence), aad).decrypt(env.ciphertext);
      wipeSession(temp);
      return decodeSignalMessage(plaintext);
    } catch {
      return undefined;
    }
  }

  #fix(s: CryptoTestState): void {
    if (s.keyPair !== undefined) {
      this.#own.destroy();
      this.#own = s.keyPair;
      this.#ownPublic = s.keyPair.publicKey;
      if (this.#ownHello !== undefined) wipeKeys(this.#ownHello);
      this.#ownHello = undefined;
      wipeSession(this.#peer);
      this.#peer = undefined;
    }
    if (s.sequence !== undefined) {
      if (!Number.isSafeInteger(s.sequence) || s.sequence < 0) throw new RangeError("sequence out of range");
      this.#sequence = s.sequence;
    }
    if (s.pinned !== undefined) {
      if (s.pinned.length !== EPHEMERAL_LENGTH) throw new RangeError("a peer key is 32 bytes");
      this.#pinned = { key: s.pinned.slice(), hex: toHex(s.pinned), window: new ReplayWindow() };
      this.#reference = undefined;
      wipeSession(this.#peer);
      this.#peer = undefined;
    }
  }

  toString(): string {
    return "SignalingCrypto(<redacted>)";
  }

  toJSON(): string {
    return "SignalingCrypto(<redacted>)";
  }

  [INSPECT](): string {
    return "SignalingCrypto(<redacted>)";
  }
}

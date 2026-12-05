/**
 * The sans-IO rendezvous state machine (spec §13, §14) and the short
 * authentication string exchange (spec §10.6).
 *
 * A {@link Session} consumes inputs (relay events, data channel messages,
 * peer connection results, timeouts) and produces {@link SessionOutput}s
 * (envelopes to send, peer connection actions, events). It performs no I/O
 * and reads time only through the injected clock, so tests drive it
 * deterministically.
 *
 * Rules implemented:
 *
 * - Greeting (§13.1): `hello` on every `Subscribed` while not negotiating,
 *   and at once when a new session starts while subscribed; the identical
 *   envelope once more 2 s later. The initiator starts negotiation on every
 *   responder `hello` it accepts while not negotiating (a new key, a
 *   replacement, or the key already pinned); duplicates do not start it. The
 *   responder replies with a new `hello` to every initiator `hello` while not
 *   negotiating, including duplicates the replay window rejects, at most
 *   once per second.
 * - Negotiation (§13.2): the initiator offers, sealed to the responder's
 *   pinned key; the responder answers, sealed to the initiator's; trickle
 *   candidates are coalesced for 50 ms. An attempt that does not reach
 *   handover within 60 s of first contact is abandoned and the session
 *   restarts under a new ephemeral key pair (spec §10.1).
 * - Restarts (§10.1, §13.2): a replaced pin abandons the attempt and returns
 *   to greeting, keeping this peer's own key pair. Three replacements within
 *   one `rendezvous_timeout` are role contention: reported as an event of its
 *   own, followed by leaving the relay for one `rendezvous_timeout`. Only
 *   fresh replacements count: by a `hello` sealed within 60 s of this clock,
 *   or by an `offer`.
 * - Waiting (§13.2): without contact, a new session under a new key pair
 *   once the key pair is 600 s old, greeting at once when subscribed.
 * - Deadlines first (§13.2, §18): every time-based transition already due
 *   (key age, rendezvous timeout, back-off end, SAS deadline) is applied
 *   before an input, so the first input after a long suspend meets the state
 *   the spec requires.
 * - New keys (§10.5): only a `hello`, or an `offer` while the responder is
 *   not negotiating, pins a new peer key; the session tells the E2E layer
 *   which applies.
 * - Retransmission (§13.3): the offer is resent (identical bytes), with the
 *   candidates sent since, after 1, 2, 4, 8, 8, … s until the answer
 *   arrives; a responder `hello` under the pinned key resends the offer and a
 *   duplicate offer resends the answer, each at most once per second.
 * - Handover (§14): `handover` on the data channel once it opens; nothing via
 *   the relay afterwards; `closeRelay` after both handovers. The data channel
 *   accepts only the pinned key.
 * - Short authentication string (§10.6): by default the initiator starts the
 *   commit-reveal exchange after handover; the responder always answers, and
 *   with the exchange enabled reports `not_started` when step 0 does not
 *   come within `sasTimeout`.
 *
 * @module
 */

import { OpenError, SignalingCrypto, type Opened, type Pinning, type SignalingPath } from "../e2e/crypto.js";
import type { SignalingSecret } from "../e2e/keys.js";
import type { Candidate, SignalMessage, SignalMessageType } from "../e2e/message.js";
import { SasExchange, renderSasCode, type SasFailure, type SasOutcome } from "../e2e/sas.js";
import { TEST_HOOKS } from "../internal/test-hooks.js";
import type { RoomRef } from "../proto/room.js";
import type { Role, UnixTime } from "../proto/types.js";
import { bytesEqual, toHex, wipe } from "../util/bytes.js";

export type { SignalingPath } from "../e2e/crypto.js";

/** Timing parameters, in milliseconds (spec §13). */
export interface SessionTiming {
  /** Delay of the single `hello` resend (§13.1). Default 2000. */
  readonly helloResend: number;
  /** Minimum interval of responsive resends and responder `hello` replies (§13.1, §13.3). Default 1000. */
  readonly responsiveInterval: number;
  /** First offer retransmission delay (§13.3). Default 1000. */
  readonly offerBackoffInitial: number;
  /** Offer retransmission cap (§13.3). Default 8000. */
  readonly offerBackoffMax: number;
  /**
   * `rendezvous_timeout`, from first contact (§13.2). Default 60 000. Also
   * the role-contention window and back-off (§13.2).
   */
  readonly rendezvousTimeout: number;
  /** Local candidate coalescing window (§13.2). Default 50. */
  readonly candidateCoalesce: number;
  /**
   * How long a started short-authentication-string exchange may take before
   * it fails (§10.6). With the exchange enabled, also how long a responder
   * waits for step 0 after both handovers before it reports `not_started`.
   * Default 30 000.
   */
  readonly sasTimeout: number;
}

/** Default timing (spec §13). */
export const DEFAULT_TIMING: SessionTiming = {
  helloResend: 2000,
  responsiveInterval: 1000,
  offerBackoffInitial: 1000,
  offerBackoffMax: 8000,
  rendezvousTimeout: 60_000,
  candidateCoalesce: 50,
  sasTimeout: 30_000,
};

/** Pin replacements within one `rendezvous_timeout` that count as role contention (spec §13.2). */
export const ROLE_CONTENTION_REPLACEMENTS = 3;
/** A replacement by a `hello` counts toward role contention only when its `sent_at` is within this many seconds of this clock (spec §13.2). */
export const ROLE_CONTENTION_FRESHNESS = 60;
/** A peer without contact starts a new session once its key pair is this old, in milliseconds (spec §13.2 "Waiting"). */
export const WAITING_KEY_LIFETIME = 600_000;

/** Session configuration. */
export interface SessionConfig {
  readonly room: RoomRef;
  readonly role: Role;
  readonly secret: SignalingSecret;
  /** Milliseconds since the Unix epoch. Defaults to `Date.now`. */
  readonly clock?: (() => number) | undefined;
  /** The deployment's ciphertext limit (spec §12.3). */
  readonly maxCiphertext?: number | undefined;
  /** Padding sizes (spec §11.4); the default buckets when absent, the 128-byte minimum only when empty. */
  readonly paddingBuckets?: readonly number[] | undefined;
  readonly timing?: Partial<SessionTiming> | undefined;
  /**
   * Start the short-authentication-string exchange after handover, as the
   * initiator (spec §10.6). Default true. A responder always answers.
   */
  readonly sas?: boolean | undefined;
}

/** Session phase. */
export type SessionPhase =
  /** Not negotiating: greeting whenever subscribed (§13.1). */
  | "greeting"
  /** Offer/answer and candidate exchange in progress (§13.2). */
  | "negotiating"
  /** `handover` sent on the data channel; waiting for the peer's (§14). */
  | "handover"
  /** Both handovers done; the relay is no longer used (§14). */
  | "connected"
  /** Ended by `close()`, a peer `close`, or the end of the peer connection. */
  | "closed";

/** Why a negotiation was abandoned. */
export type AbandonReason = "timeout" | "peer-restarted" | "peer-connection-failed" | "role-contention" | "key-age";

export type { SasFailure } from "../e2e/sas.js";

/**
 * Protocol-level events, for protocol logs and diagnostics. Message bodies
 * (SDP, candidates, application data) are never included.
 */
export type ProtocolEvent =
  /** A message was sent (or queued until `Subscribed`); `count` is the number of candidates. */
  | {
      readonly kind: "sent";
      readonly message: SignalMessageType;
      readonly path: SignalingPath;
      readonly retransmission: boolean;
      readonly count?: number | undefined;
    }
  /** A message was received and accepted; `duplicate` marks a byte-identical repeat (§13.3). */
  | {
      readonly kind: "received";
      readonly message: SignalMessageType;
      readonly path: SignalingPath;
      readonly duplicate: boolean;
      readonly count?: number | undefined;
    }
  /** First contact of an attempt (§13.2). */
  | { readonly kind: "contact" }
  /** The signaling data channel of this generation opened (§14). */
  | { readonly kind: "dataChannelOpen"; readonly generation: number }
  /** `handover` sent or received on the data channel (§14). */
  | { readonly kind: "handover"; readonly direction: "sent" | "received" }
  /** An envelope under a new key replaced the pinned peer key: the peer restarted (§10.1). */
  | { readonly kind: "peerRestarted" }
  /** The attempt was abandoned; `newSession` is true when this peer starts a new session under a new key pair (§13.2). */
  | { readonly kind: "abandoned"; readonly reason: AbandonReason; readonly newSession: boolean }
  /** The pinned peer key was replaced three times within one `rendezvous_timeout` (§13.2). */
  | { readonly kind: "roleContention"; readonly backOffUntil: number };

/** Diagnostic and lifecycle events. */
export type SessionEvent =
  | { readonly type: "phase"; readonly phase: SessionPhase }
  /** The first accepted envelope from the peer since the last abandonment; starts `rendezvous_timeout` (§13.2, §13.4). */
  | { readonly type: "contact" }
  | { readonly type: "abandoned"; readonly reason: AbandonReason }
  /** An envelope was dropped. `reason` is an `OpenError` kind or a path/type rule. */
  | { readonly type: "discarded"; readonly path: SignalingPath; readonly reason: string }
  /**
   * Role contention (§13.2): another party seems to hold the peer's role, for
   * example through a forwarded invitation. Not a failure: the session backs
   * off until `backOffUntil` (ms since the epoch) and then greets again.
   */
  | { readonly type: "roleContention"; readonly backOffUntil: number }
  /** The short authentication string of this session (§10.6), for example `"04HM ASW9"`. */
  | { readonly type: "sas"; readonly code: string }
  /** The short authentication string failed (§10.6); never show a code for this session. */
  | { readonly type: "sasFailed"; readonly reason: SasFailure }
  /** A protocol step, for protocol logs (see {@link ProtocolEvent}). */
  | { readonly type: "protocol"; readonly event: ProtocolEvent };

/** What the session asks its driver to do. */
export type SessionOutput =
  /** Send one envelope through the relay (spec §12.1 Send). */
  | { readonly type: "relaySend"; readonly envelope: Uint8Array }
  /** Send one envelope on the signaling data channel (spec §14). */
  | { readonly type: "signalingSend"; readonly envelope: Uint8Array }
  /** Create an `RTCPeerConnection` and the signaling data channel (spec §14). */
  | { readonly type: "createPeerConnection"; readonly generation: number }
  /** `createOffer()` + `setLocalDescription()`; report with `handleLocalOffer`. */
  | { readonly type: "createOffer"; readonly generation: number }
  /** `setRemoteDescription(offer)` + `createAnswer()` + `setLocalDescription()`; report with `handleLocalAnswer`. */
  | { readonly type: "acceptOffer"; readonly generation: number; readonly sdp: string }
  /** `setRemoteDescription(answer)`. */
  | { readonly type: "acceptAnswer"; readonly generation: number; readonly sdp: string }
  /** `addIceCandidate()` for each, after the remote description is set. */
  | { readonly type: "addCandidates"; readonly generation: number; readonly candidates: readonly Candidate[] }
  /** Close the peer connection of this generation. */
  | { readonly type: "closePeerConnection"; readonly generation: number }
  /** Close every relay connection; the session no longer needs the relay. */
  | { readonly type: "closeRelay" }
  /** Leave the relay until `until` (ms since the epoch), then connect again (§13.2 role contention). */
  | { readonly type: "pauseRelay"; readonly until: number }
  /** An `application` message from the peer. */
  | { readonly type: "application"; readonly data: Uint8Array }
  /** The peer sent `close`. */
  | { readonly type: "peerClosed"; readonly code: number; readonly reason: string }
  | { readonly type: "event"; readonly event: SessionEvent };

type Path = SignalingPath;

const NEVER = Number.NEGATIVE_INFINITY;
const MAX_PENDING_CANDIDATES = 256;
const MAX_PENDING_MESSAGES = 64;
const REMEMBERED_HELLOS = 8;


/**
 * The rendezvous state machine for one peer (spec §13, §14). See the module
 * documentation for the rules.
 */
export class Session {
  readonly role: Role;
  readonly #clock: () => number;
  readonly #t: SessionTiming;
  readonly #sasEnabled: boolean;
  readonly #outputs: SessionOutput[] = [];
  readonly #crypto: SignalingCrypto;

  #phase: SessionPhase = "greeting";
  #subscribed = false;
  /** When the own key pair was created (spec §13.2 "Waiting"). */
  #keyCreatedAt: number;
  #pendingRelay: Uint8Array[] = [];
  #pendingMessages: SignalMessage[] = [];
  #contact = false;

  // Pinning, as last seen, and role contention (§13.2).
  #knownPin: string | undefined;
  #replacements: number[] = [];
  #backOffUntil: number | undefined;

  // Peer connection generation; bumps on every new negotiation and abandonment.
  #generation = 0;
  #pcActive = false;

  // Greeting.
  #helloEnvelope: Uint8Array | undefined;
  #helloResendAt: number | undefined;
  #peerHellos: Uint8Array[] = [];
  #lastHelloReply = NEVER;

  // Negotiation.
  #negotiationDeadline: number | undefined;
  #offerEnvelopes: Uint8Array[] | undefined;
  #offerRetransmitAt: number | undefined;
  #offerBackoff = 0;
  /** Candidate envelopes sent via the relay since the offer, resent with it (spec §13.3). */
  #offerCandidates: Uint8Array[] = [];
  #answered = false;
  #lastOfferResend = NEVER;
  #receivedOffer: Uint8Array | undefined;
  #answerEnvelopes: Uint8Array[] | undefined;
  #lastAnswerResend = NEVER;
  #pendingRemoteCandidates: Candidate[] = [];
  #localCandidates: Candidate[] = [];
  #candidateFlushAt: number | undefined;

  // Handover.
  #handoverSent = false;
  #handoverReceived = false;

  // Short authentication string.
  /** Created once both handovers are done (spec §10.6); a failed placeholder when a step comes earlier. */
  #sas: SasExchange | undefined;
  #sasDeadline: number | undefined;

  static {
    // Only under the test runner (src/internal/test-hooks.ts): never in a build.
    if (TEST_HOOKS !== undefined) TEST_HOOKS.session = { crypto: (s) => s.#crypto };
  }

  constructor(config: SessionConfig) {
    this.role = config.role;
    this.#clock = config.clock ?? Date.now;
    this.#t = { ...DEFAULT_TIMING, ...config.timing };
    this.#sasEnabled = config.sas ?? true;
    this.#crypto = new SignalingCrypto(config.room, config.secret, config.role, {
      maxCiphertext: config.maxCiphertext,
      paddingBuckets: config.paddingBuckets,
    });
    this.#keyCreatedAt = this.#clock();
  }

  // -------------------------------------------------------------------------
  // Observers.

  /** The current phase. */
  get phase(): SessionPhase {
    return this.#phase;
  }

  /** This session's ephemeral public key (spec §10.1). */
  get publicKey(): Uint8Array {
    return this.#crypto.publicKey;
  }

  /** The pinned peer key, once one is pinned (spec §10.1). */
  get pinnedKey(): Uint8Array | undefined {
    return this.#crypto.pinnedKey;
  }

  /** True while at least one relay connection is subscribed. */
  get subscribed(): boolean {
    return this.#subscribed;
  }

  /** The current peer connection generation. */
  get generation(): number {
    return this.#generation;
  }

  /** Until when (ms since the epoch) the session backs off after role contention, if it does (§13.2). */
  get backOffUntil(): number | undefined {
    return this.#backOffUntil;
  }

  /**
   * True from first contact until handover or abandonment: the peer MUST stay
   * connected, rolling over before `expires_at` (spec §13.4).
   */
  get mustStayConnected(): boolean {
    return this.#contact && this.#backOffUntil === undefined && (this.#phase === "greeting" || this.#phase === "negotiating" || this.#phase === "handover");
  }

  /** True once this peer has sent `handover`: signaling uses the data channel only. */
  get handoverSent(): boolean {
    return this.#handoverSent;
  }

  /** The ciphertext limit of sealing (spec §11.5). */
  get maxCiphertext(): number {
    return this.#crypto.maxCiphertext;
  }

  /**
   * Lowers the ciphertext limit of later envelopes to `maxCiphertext`, for
   * example the deployment's `Info.max_ciphertext` (spec §11.5, §12.3). Never
   * raises it above the configured limit.
   */
  setMaxCiphertext(maxCiphertext: number): void {
    if (this.#phase === "closed") return;
    this.#crypto.setMaxCiphertext(Math.min(maxCiphertext, this.#crypto.maxCiphertext));
  }

  /** The next queued output, or `undefined`. */
  pollOutput(): SessionOutput | undefined {
    return this.#outputs.shift();
  }

  /** All queued outputs, in order. */
  drainOutputs(): SessionOutput[] {
    return this.#outputs.splice(0);
  }

  /** The earliest pending timer (ms since epoch), or `undefined`. Call {@link handleTimeout} then. */
  pollTimeout(): number | undefined {
    let t: number | undefined;
    const sasDeadline = this.#sasDeadline;
    const keyExpiry = this.#waiting() ? this.#keyCreatedAt + WAITING_KEY_LIFETIME : undefined;
    for (const x of [this.#helloResendAt, this.#offerRetransmitAt, this.#candidateFlushAt, this.#negotiationDeadline, this.#backOffUntil, sasDeadline, keyExpiry]) {
      if (x !== undefined && (t === undefined || x < t)) t = x;
    }
    return t;
  }

  // -------------------------------------------------------------------------
  // Inputs.

  /** Runs every timer that is due. */
  handleTimeout(): void {
    const now = this.#clock();
    this.#applyDeadlines(now);
    if (this.#helloResendAt !== undefined && now >= this.#helloResendAt) {
      this.#helloResendAt = undefined;
      if (this.#phase === "greeting" && this.#helloEnvelope !== undefined) this.#dispatch("hello", [this.#helloEnvelope], false, true);
    }
    if (this.#offerRetransmitAt !== undefined && now >= this.#offerRetransmitAt) {
      if (this.#phase === "negotiating" && !this.#answered && this.#offerEnvelopes !== undefined) {
        this.#dispatchOffer();
        this.#offerBackoff = Math.min(this.#offerBackoff * 2, this.#t.offerBackoffMax);
        this.#offerRetransmitAt = now + this.#offerBackoff;
      } else {
        this.#offerRetransmitAt = undefined;
      }
    }
    if (this.#candidateFlushAt !== undefined && now >= this.#candidateFlushAt) {
      this.#flushCandidates();
    }
    this.#expireWaitingKey(now);
  }

  /** A relay connection reported `Subscribed` (spec §12.1). */
  handleSubscribed(_expiresAt?: UnixTime): void {
    if (this.#phase === "connected" || this.#phase === "closed") return;
    this.#applyDeadlines(this.#clock());
    this.#subscribed = true;
    const pending = this.#pendingRelay.splice(0);
    for (const e of pending) this.#emit({ type: "relaySend", envelope: e });
    if (this.#phase === "greeting" && this.#backOffUntil === undefined) this.#sendHello();
  }

  /** No relay connection is subscribed any more. */
  handleRelayClosed(): void {
    this.#applyDeadlines(this.#clock());
    this.#subscribed = false;
  }

  /** An envelope delivered by the relay. */
  handleRelayEnvelope(envelope: Uint8Array): void {
    if (this.#phase === "connected" || this.#phase === "closed") return;
    this.#receive(envelope, "relay");
  }

  /** An envelope received on the signaling data channel (spec §14). */
  handleSignalingMessage(envelope: Uint8Array): void {
    if (this.#phase === "closed") return;
    this.#receive(envelope, "data-channel");
  }

  /** The signaling data channel of `generation` opened (spec §14): sends `handover`. */
  handleSignalingOpen(generation: number): void {
    this.#applyDeadlines(this.#clock());
    if (generation !== this.#generation || this.#handoverSent || this.#phase === "closed" || this.#phase === "greeting") return;
    this.#handoverSent = true;
    this.#helloResendAt = undefined;
    this.#offerRetransmitAt = undefined;
    this.#pendingRelay = [];
    this.#protocol({ kind: "dataChannelOpen", generation });
    this.#dispatch("handover", [this.#crypto.seal({ type: "handover" })], false, false);
    this.#protocol({ kind: "handover", direction: "sent" });
    if (this.#localCandidates.length > 0) this.#flushCandidates();
    if (this.#handoverReceived) this.#complete();
    else this.#setPhase("handover");
  }

  /** The local offer SDP of `generation` (after `setLocalDescription`). */
  handleLocalOffer(generation: number, sdp: string): void {
    this.#applyDeadlines(this.#clock());
    if (generation !== this.#generation || this.#phase === "closed" || this.#phase === "greeting") return;
    if (!this.#handoverSent && this.role !== 0) return; // only the initiator offers via the relay
    const envelopes = this.#crypto.sealAll({ type: "offer", sdp });
    this.#dispatch("offer", envelopes, true, false);
    if (this.#handoverSent) return;
    this.#offerEnvelopes = envelopes;
    const now = this.#clock();
    this.#lastOfferResend = now; // responsive resends at most once per second, counting the original
    this.#offerBackoff = this.#t.offerBackoffInitial;
    this.#offerRetransmitAt = now + this.#offerBackoff;
  }

  /** The local answer SDP of `generation` (after `setLocalDescription`). */
  handleLocalAnswer(generation: number, sdp: string): void {
    this.#applyDeadlines(this.#clock());
    if (generation !== this.#generation || this.#phase === "closed" || this.#phase === "greeting") return;
    if (!this.#handoverSent && this.role !== 1) return; // only the responder answers via the relay
    const envelopes = this.#crypto.sealAll({ type: "answer", sdp });
    this.#dispatch("answer", envelopes, true, false);
    if (this.#handoverSent) return;
    this.#answerEnvelopes = envelopes;
    this.#lastAnswerResend = this.#clock();
  }

  /** A local ICE candidate of `generation`; `candidate: ""` marks the end. Coalesced for 50 ms. */
  handleLocalCandidate(generation: number, candidate: Candidate): void {
    this.#applyDeadlines(this.#clock());
    if (generation !== this.#generation || this.#phase === "greeting" || this.#phase === "closed") return;
    this.#localCandidates.push(candidate);
    this.#candidateFlushAt ??= this.#clock() + this.#t.candidateCoalesce;
  }

  /**
   * The peer connection of `generation` failed or closed. Before handover the
   * negotiation is abandoned; after it, the session ends (spec §10.1, §14).
   */
  handlePeerConnectionFailed(generation: number): void {
    this.#applyDeadlines(this.#clock());
    if (generation !== this.#generation) return;
    if (this.#phase === "negotiating" || this.#phase === "handover") this.#abandon("peer-connection-failed", true);
    else if (this.#phase === "connected") this.#end();
  }

  /**
   * Sends an `application` message: via the relay before handover, on the
   * data channel after. Before a peer key is pinned it is queued (spec §10.5:
   * only `hello` may be sent before). Throws `SealError` for data that needs
   * more than 16 fragments (spec §11.5).
   */
  sendApplication(data: Uint8Array): void {
    this.#applyDeadlines(this.#clock());
    const msg: SignalMessage = { type: "application", data };
    if (this.#phase !== "closed") this.#crypto.checkSize(msg);
    this.#sendMessage(msg);
  }

  /** Sends `close` and ends the session (spec §11.3). The peer connection is left to the caller. */
  close(code = 0, reason = ""): void {
    if (this.#phase === "closed") return;
    this.#applyDeadlines(this.#clock());
    if ((this.#handoverSent || this.#subscribed) && this.#knownPin !== undefined) this.#sendMessage({ type: "close", code, reason });
    const wasConnected = this.#phase === "connected";
    this.#end();
    if (!wasConnected) this.#emit({ type: "closeRelay" });
  }

  // -------------------------------------------------------------------------
  // Internals.

  #emit(o: SessionOutput): void {
    this.#outputs.push(o);
  }

  #event(e: SessionEvent): void {
    this.#emit({ type: "event", event: e });
  }

  #setPhase(p: SessionPhase): void {
    if (this.#phase === p) return;
    this.#phase = p;
    this.#event({ type: "phase", phase: p });
  }

  /** Ends the session: phase `closed`, timers cleared, every secret erased (spec §10.1). */
  #end(): void {
    this.#clearNegotiationTimers();
    this.#backOffUntil = undefined;
    this.#pendingMessages = [];
    this.#pendingRelay = [];
    this.#clearSas();
    this.#setPhase("closed");
    this.#crypto.destroy();
  }

  /** Sends via the relay, queueing until subscribed when `queue` is set (spec §13.1: nothing before `Subscribed`). */
  #relaySend(envelope: Uint8Array, queue: boolean): boolean {
    if (this.#handoverSent) return false; // §14: nothing via the relay after handover
    if (this.#subscribed) this.#emit({ type: "relaySend", envelope });
    else if (queue) this.#pendingRelay.push(envelope);
    else return false;
    return true;
  }

  /** Sends one message's envelopes (data channel after handover, relay before) and reports it. */
  #dispatch(message: SignalMessageType, envelopes: readonly Uint8Array[], queue: boolean, retransmission: boolean, count?: number): void {
    let sent = false;
    const path: SignalingPath = this.#handoverSent ? "data-channel" : "relay";
    for (const e of envelopes) {
      if (this.#handoverSent) {
        this.#emit({ type: "signalingSend", envelope: e });
        sent = true;
      } else if (this.#relaySend(e, queue)) {
        sent = true;
      }
    }
    if (sent) this.#protocol({ kind: "sent", message, path, retransmission, ...(count === undefined ? {} : { count }) });
  }

  #protocol(event: ProtocolEvent): void {
    this.#event({ type: "protocol", event });
  }

  #sendMessage(msg: SignalMessage): void {
    if (this.#phase === "closed") return;
    if (this.#knownPin === undefined) {
      // Only hello before a peer key is pinned (spec §10.5); the rest waits.
      if (this.#pendingMessages.length < MAX_PENDING_MESSAGES) this.#pendingMessages.push(msg);
      return;
    }
    this.#dispatch(msg.type, this.#crypto.sealAll(msg), true, false, msg.type === "candidates" ? msg.candidates.length : undefined);
  }

  #sendHello(): void {
    const env = this.#crypto.sealHello(Math.floor(this.#clock() / 1000));
    this.#helloEnvelope = env;
    this.#dispatch("hello", [env], false, false);
    this.#helloResendAt = this.#clock() + this.#t.helloResend;
  }

  /**
   * The time-based transitions, applied before every input as well as in
   * {@link handleTimeout}: the age of a waiting key pair and the rendezvous
   * timeout (spec §13.2), the end of a role-contention back-off, and the
   * short authentication string's deadline (spec §10.6). An input after a
   * long suspend therefore meets the state the spec requires: envelopes
   * sealed to a key pair that is already due for replacement are never
   * opened with it (spec §18).
   */
  #applyDeadlines(now: number): void {
    if (this.#phase === "closed") return;
    this.#expireWaitingKey(now);
    if (this.#backOffUntil !== undefined && now >= this.#backOffUntil) {
      this.#backOffUntil = undefined;
      if (this.#subscribed && this.#phase === "greeting") this.#sendHello();
    }
    if (this.#negotiationDeadline !== undefined && now >= this.#negotiationDeadline) {
      this.#abandon("timeout", true);
    }
    if (this.#sasDeadline !== undefined && now >= this.#sasDeadline) {
      this.#sasDeadline = undefined;
      // Spec §10.6: a responder whose step 0 never came reports a failure of its own kind.
      if (this.#sas !== undefined && !this.#sas.finished) this.#sasFailed(this.#sas.fail(this.#sas.started ? "timeout" : "not_started"));
    }
  }

  /** Waiting without contact, before handover (spec §13.2 "Waiting"). */
  #waiting(): boolean {
    return !this.#contact && this.#phase === "greeting";
  }

  /**
   * Spec §13.2 "Waiting": a key pair without contact lives at most 600 s,
   * which bounds how long envelopes sealed to it, recorded ones included,
   * stay usable, and how long its reference time lasts (spec §10.1). Checked
   * before every input (see `#applyDeadlines`), so a late wake-up replaces
   * the key pair before anything is opened with it. The new session greets
   * at once when subscribed.
   */
  #expireWaitingKey(now: number): void {
    if (!this.#waiting() || now < this.#keyCreatedAt + WAITING_KEY_LIFETIME) return;
    this.#crypto.newSession();
    this.#keyCreatedAt = now;
    this.#helloEnvelope = undefined;
    this.#helloResendAt = undefined;
    this.#protocol({ kind: "abandoned", reason: "key-age", newSession: true });
    if (this.#subscribed && this.#backOffUntil === undefined) this.#sendHello();
  }

  /** Compares the crypto layer's pin with the last one seen; returns true when it was replaced. */
  #pinReplaced(): boolean {
    const pin = this.#crypto.pinnedKey;
    const hex = pin === undefined ? undefined : toHex(pin);
    if (hex === this.#knownPin) return false;
    const replaced = this.#knownPin !== undefined;
    this.#knownPin = hex;
    if (!replaced) {
      // The first pin: messages queued until now can be sealed (spec §10.5).
      const pending = this.#pendingMessages.splice(0);
      for (const m of pending) this.#sendMessage(m);
    }
    return replaced;
  }

  /** Records a pin replacement; returns true when it makes role contention (§13.2). Only fresh replacements count. */
  #contention(now: number, fresh: boolean): boolean {
    this.#replacements = this.#replacements.filter((t) => now - t < this.#t.rendezvousTimeout);
    if (!fresh) return false;
    this.#replacements.push(now);
    return this.#replacements.length >= ROLE_CONTENTION_REPLACEMENTS;
  }

  #receive(envelope: Uint8Array, path: Path): void {
    const nowMs = this.#clock();
    this.#applyDeadlines(nowMs);
    // Spec §10.5 "New keys": an offer may pin a new key only at a responder that is not negotiating.
    const pinning: Pinning = this.role === 1 && this.#phase === "greeting" ? "hello-or-offer" : "hello-only";
    let opened: Opened | null = null;
    let error: OpenError | undefined;
    try {
      opened = this.#crypto.open(envelope, Math.floor(nowMs / 1000), path, pinning);
    } catch (e) {
      if (!(e instanceof OpenError)) throw e;
      error = e;
    }
    // An accepted envelope can change the pin even when it completes nothing, or fails later (spec §10.5 step 8).
    if (this.#backOffUntil !== undefined) {
      // Role contention (§13.2): the receiving state stays up to date, but nothing is negotiated until the back-off ends.
      const pin = this.#crypto.pinnedKey;
      this.#knownPin = pin === undefined ? undefined : toHex(pin);
      if (error === undefined) this.#event({ type: "discarded", path, reason: "backing off" });
      return;
    }
    const replaced = this.#pinReplaced();
    if (replaced) {
      // Spec §13.2: only a fresh replacement counts toward role contention: by a hello sealed
      // within 60 s of this clock, or by an offer. Acceptance is the same either way.
      const m = opened?.message;
      const fresh = m?.type === "offer" || (m?.type === "hello" && Math.abs(m.sentAt - Math.floor(nowMs / 1000)) <= ROLE_CONTENTION_FRESHNESS);
      if (this.#onRestart(nowMs, fresh)) return;
    }
    if (error !== undefined) {
      if (error.kind === "Replay" && path === "relay") this.#onDuplicate(envelope, nowMs);
      else if (error.kind !== "Held") this.#event({ type: "discarded", path, reason: error.kind });
      return;
    }
    if (opened !== null) {
      const m = opened.message;
      this.#protocol({ kind: "received", message: m.type, path, duplicate: false, ...(m.type === "candidates" ? { count: m.candidates.length } : {}) });
    }
    if (path === "relay" && !this.#contact) this.#markContact(nowMs);
    if (opened === null) return; // fragment absorbed

    const msg = opened.message;
    if (path === "relay") {
      switch (msg.type) {
        case "hello":
          this.#onHello(envelope, nowMs);
          return;
        case "offer":
          if (this.role === 1) this.#onOffer(envelope, msg.sdp);
          else this.#event({ type: "discarded", path, reason: "offer from responder" });
          return;
        case "answer":
          if (this.role === 0) this.#onAnswer(msg.sdp);
          else this.#event({ type: "discarded", path, reason: "answer from initiator" });
          return;
        case "handover":
          this.#event({ type: "discarded", path, reason: "handover via relay" });
          return;
        case "sas":
          this.#event({ type: "discarded", path, reason: "sas via relay" });
          return;
        default:
          this.#onCommon(msg);
          return;
      }
    }
    // Data channel (spec §14): renegotiation, late ICE, application signaling, SAS.
    switch (msg.type) {
      case "hello":
        this.#event({ type: "discarded", path, reason: "hello on data channel" });
        return;
      case "handover":
        // Once per session (spec §14): a repeat, after the connection or not, changes nothing.
        if (this.#handoverReceived || this.#phase === "connected") {
          this.#event({ type: "discarded", path, reason: "repeated handover" });
          return;
        }
        this.#handoverReceived = true;
        this.#protocol({ kind: "handover", direction: "received" });
        if (this.#handoverSent) this.#complete();
        return;
      case "offer":
        this.#emit({ type: "acceptOffer", generation: this.#generation, sdp: msg.sdp });
        return;
      case "answer":
        this.#emit({ type: "acceptAnswer", generation: this.#generation, sdp: msg.sdp });
        return;
      case "sas":
        this.#onSas(msg.step, msg.value, nowMs);
        return;
      default:
        this.#onCommon(msg);
        return;
    }
  }

  /**
   * The pinned key was replaced (spec §10.1): the peer restarted, or another
   * party holds its role. Abandons the attempt, keeping this peer's key pair
   * (§13.2); on the third replacement within one `rendezvous_timeout`,
   * reports role contention and backs off. Returns true when the envelope
   * must not be acted on.
   */
  #onRestart(now: number, fresh: boolean): boolean {
    this.#protocol({ kind: "peerRestarted" });
    if (this.#contention(now, fresh)) {
      this.#replacements = [];
      const until = now + this.#t.rendezvousTimeout;
      // Leave the relay first, so that nothing reacting to the abandonment reconnects.
      this.#backOffUntil = until;
      this.#subscribed = false;
      this.#emit({ type: "pauseRelay", until });
      this.#abandon("role-contention", false);
      this.#protocol({ kind: "roleContention", backOffUntil: until });
      this.#event({ type: "roleContention", backOffUntil: until });
      return true;
    }
    // The attempt with the old key is over, whatever the phase; the revealing envelope is the next attempt's first contact.
    this.#abandon("peer-restarted", false);
    return false;
  }

  #onCommon(msg: SignalMessage): void {
    switch (msg.type) {
      case "candidates":
        if (this.#pcActive) {
          this.#emit({ type: "addCandidates", generation: this.#generation, candidates: msg.candidates });
        } else if (this.#phase !== "closed") {
          for (const c of msg.candidates) if (this.#pendingRemoteCandidates.length < MAX_PENDING_CANDIDATES) this.#pendingRemoteCandidates.push(c);
        }
        return;
      case "application":
        this.#emit({ type: "application", data: msg.data });
        return;
      case "close": {
        this.#emit({ type: "peerClosed", code: msg.code, reason: msg.reason });
        const wasConnected = this.#phase === "connected";
        this.#end();
        if (!wasConnected) this.#emit({ type: "closeRelay" });
        return;
      }
      default:
        return;
    }
  }

  #isPeerHello(envelope: Uint8Array): boolean {
    return this.#peerHellos.some((h) => bytesEqual(h, envelope));
  }

  #rememberPeerHello(envelope: Uint8Array): void {
    this.#peerHellos.push(envelope);
    if (this.#peerHellos.length > REMEMBERED_HELLOS) this.#peerHellos.shift();
  }

  /** An identical envelope arrived again (the replay window caught it): responsive resends (§13.1, §13.3). */
  #onDuplicate(envelope: Uint8Array, now: number): void {
    if (this.role === 1 && this.#phase === "greeting" && this.#isPeerHello(envelope)) {
      // A duplicate initiator hello: our reply may have been lost (§13.1).
      this.#protocol({ kind: "received", message: "hello", path: "relay", duplicate: true });
      this.#replyHello(now);
      return;
    }
    if (this.#phase !== "negotiating") return;
    if (this.role === 0 && this.#isPeerHello(envelope)) {
      this.#protocol({ kind: "received", message: "hello", path: "relay", duplicate: true });
      this.#resendOffer(now);
    } else if (this.role === 1 && this.#receivedOffer !== undefined && bytesEqual(envelope, this.#receivedOffer)) {
      this.#protocol({ kind: "received", message: "offer", path: "relay", duplicate: true });
      this.#resendAnswer(now);
    }
  }

  #resendOffer(now: number): void {
    if (this.#answered || this.#offerEnvelopes === undefined) return;
    if (now - this.#lastOfferResend < this.#t.responsiveInterval) return;
    this.#lastOfferResend = now;
    this.#dispatchOffer();
  }

  /**
   * Resends the offer, and the candidates sent since it: a responder that
   * has not pinned this peer's key discards candidates that overtook the
   * offer (spec §10.5, §13.3).
   */
  #dispatchOffer(): void {
    if (this.#offerEnvelopes === undefined) return;
    this.#dispatch("offer", this.#offerEnvelopes, false, true);
    if (this.#offerCandidates.length > 0) this.#dispatch("candidates", this.#offerCandidates, false, true);
  }

  #resendAnswer(now: number): void {
    if (this.#answerEnvelopes === undefined) return;
    if (now - this.#lastAnswerResend < this.#t.responsiveInterval) return;
    this.#lastAnswerResend = now;
    this.#dispatch("answer", this.#answerEnvelopes, false, true);
  }

  #onHello(envelope: Uint8Array, now: number): void {
    this.#rememberPeerHello(envelope);
    if (this.role === 0) {
      // Every accepted responder hello starts negotiation while greeting (§13.1);
      // while negotiating it means the offer has not arrived (§13.3).
      if (this.#phase === "greeting") this.#startNegotiation();
      else if (this.#phase === "negotiating") this.#resendOffer(now);
      return;
    }
    // Responder: reply to any initiator hello while not negotiating, at most once per second (§13.1).
    this.#replyHello(now);
  }

  /** The responder's hello reply (§13.1): a new envelope, rate limited to once per second. */
  #replyHello(now: number): void {
    if (this.#phase !== "greeting" || this.#backOffUntil !== undefined) return;
    if (now - this.#lastHelloReply < this.#t.responsiveInterval) return;
    this.#lastHelloReply = now;
    this.#dispatch("hello", [this.#crypto.sealHello(Math.floor(now / 1000))], false, false);
  }

  /** First contact of an attempt: starts `rendezvous_timeout` (§13.2, §13.4). */
  #markContact(now: number): void {
    this.#contact = true;
    this.#negotiationDeadline = now + this.#t.rendezvousTimeout;
    this.#event({ type: "contact" });
    this.#protocol({ kind: "contact" });
  }

  #beginNegotiation(): number {
    this.#setPhase("negotiating");
    this.#helloResendAt = undefined;
    this.#generation++;
    this.#pcActive = true;
    this.#emit({ type: "createPeerConnection", generation: this.#generation });
    return this.#generation;
  }

  #startNegotiation(): void {
    const gen = this.#beginNegotiation();
    this.#emit({ type: "createOffer", generation: gen });
    this.#flushRemoteCandidates();
  }

  #onOffer(envelope: Uint8Array, sdp: string): void {
    if (this.#phase !== "greeting") {
      this.#event({ type: "discarded", path: "relay", reason: "offer while negotiating" });
      return;
    }
    this.#receivedOffer = envelope;
    const gen = this.#beginNegotiation();
    this.#emit({ type: "acceptOffer", generation: gen, sdp });
    this.#flushRemoteCandidates();
  }

  #onAnswer(sdp: string): void {
    if (this.#phase !== "negotiating" || this.#answered || this.#offerEnvelopes === undefined) {
      this.#event({ type: "discarded", path: "relay", reason: "unexpected answer" });
      return;
    }
    this.#answered = true;
    this.#offerRetransmitAt = undefined;
    this.#offerCandidates = [];
    this.#emit({ type: "acceptAnswer", generation: this.#generation, sdp });
  }

  #flushRemoteCandidates(): void {
    if (this.#pendingRemoteCandidates.length === 0) return;
    const candidates = this.#pendingRemoteCandidates.splice(0);
    this.#emit({ type: "addCandidates", generation: this.#generation, candidates });
  }

  #flushCandidates(): void {
    this.#candidateFlushAt = undefined;
    if (this.#localCandidates.length === 0) return;
    const candidates = this.#localCandidates.splice(0);
    const msg: SignalMessage = { type: "candidates", candidates };
    if (this.role === 0 && this.#phase === "negotiating" && !this.#answered && !this.#handoverSent && this.#offerEnvelopes !== undefined && this.#knownPin !== undefined) {
      // Spec §13.3: kept, and resent with the offer until the answer.
      const envelopes = this.#crypto.sealAll(msg);
      this.#dispatch("candidates", envelopes, true, false, candidates.length);
      this.#offerCandidates.push(...envelopes);
      return;
    }
    this.#sendMessage(msg);
  }

  #clearNegotiationTimers(): void {
    this.#helloResendAt = undefined;
    this.#offerRetransmitAt = undefined;
    this.#candidateFlushAt = undefined;
    this.#negotiationDeadline = undefined;
  }

  #complete(): void {
    this.#clearNegotiationTimers();
    this.#pendingRelay = [];
    this.#subscribed = false;
    this.#setPhase("connected");
    this.#emit({ type: "closeRelay" });
    // Both handovers are done: the peer's key can no longer change (spec §10.1).
    this.#crypto.eraseEphemeralSecret();
    if (this.#sas === undefined) this.#sas = this.#newSas();
    if (this.role === 0) {
      if (this.#sasEnabled) this.#sasStart();
      else this.#crypto.eraseSessionSecret();
    } else if (this.#sasEnabled && !this.#sas.finished) {
      // Spec §10.6: expect step 0 within sasTimeout; otherwise `not_started`.
      this.#sasDeadline = this.#clock() + this.#t.sasTimeout;
    }
  }

  /** Abandons the negotiation and returns to greeting (§13.2, §10.1). */
  #abandon(reason: AbandonReason, newSession: boolean): void {
    if (this.#pcActive) this.#emit({ type: "closePeerConnection", generation: this.#generation });
    this.#pcActive = false;
    this.#generation++;
    this.#clearNegotiationTimers();
    this.#peerHellos = [];
    this.#lastHelloReply = NEVER;
    this.#offerEnvelopes = undefined;
    this.#offerCandidates = [];
    this.#answered = false;
    this.#lastOfferResend = NEVER;
    this.#receivedOffer = undefined;
    this.#answerEnvelopes = undefined;
    this.#lastAnswerResend = NEVER;
    this.#pendingRemoteCandidates = [];
    this.#localCandidates = [];
    this.#handoverSent = false;
    this.#handoverReceived = false;
    this.#pendingRelay = [];
    this.#contact = false;
    this.#clearSas();
    this.#event({ type: "abandoned", reason });
    this.#protocol({ kind: "abandoned", reason, newSession });
    this.#setPhase("greeting");
    if (newSession) {
      // A new session under a new key pair (§10.1); its hello tells the peer to return to greeting too.
      this.#crypto.newSession();
      this.#keyCreatedAt = this.#clock();
      this.#helloEnvelope = undefined;
      if (this.#subscribed) this.#sendHello();
    }
  }

  // -------------------------------------------------------------------------
  // Short authentication string (spec §10.6).

  /** The exchange for this session, once both handovers are done (spec §10.6). */
  #newSas(): SasExchange {
    const th = this.#crypto.transcriptHash();
    const crypto = this.#crypto;
    return new SasExchange(this.role, th === undefined || !crypto.hasSessionSecret ? undefined : { th, code: (ri, rr) => crypto.sasCode(ri, rr) });
  }

  /** Initiator, after both handovers: step 0 with the commitment to a fresh `r_i`. */
  #sasStart(): void {
    const sas = this.#sas;
    if (sas === undefined) return;
    const out = sas.start();
    if (out.kind === "ignored") return; // already started: a repeated handover changes nothing
    if (out.kind === "failed") return this.#sasFailed(out.reason);
    this.#sasDeadline = this.#clock() + this.#t.sasTimeout;
    this.#dispatch("sas", [this.#crypto.seal(out.message)], false, false);
  }

  #onSas(step: 0 | 1 | 2, value: Uint8Array, now: number): void {
    if (this.#sas === undefined) {
      // A step before both handovers (spec §10.6): the exchange of this session fails.
      this.#sas = new SasExchange(this.role, undefined);
      return this.#sasFailed(this.#sas.fail("out_of_order"));
    }
    this.#sasOutcome(this.#sas.receive(step, value), now);
  }

  #sasOutcome(o: SasOutcome, now: number): void {
    switch (o.kind) {
      case "ignored":
        return;
      case "send":
        // The responder answered step 0: the exchange has started.
        this.#sasDeadline = now + this.#t.sasTimeout;
        this.#dispatch("sas", [this.#crypto.seal(o.message)], false, false);
        return;
      case "send_and_complete":
        this.#dispatch("sas", [this.#crypto.seal(o.message)], false, false);
        return this.#sasDone(o.code);
      case "complete":
        return this.#sasDone(o.code);
      case "failed":
        return this.#sasFailed(o.reason);
    }
  }

  #sasDone(code: Uint8Array): void {
    this.#sasDeadline = undefined;
    this.#crypto.eraseSessionSecret();
    const text = renderSasCode(code);
    wipe(code);
    this.#event({ type: "sas", code: text });
  }

  #sasFailed(reason: SasFailure): void {
    this.#sasDeadline = undefined;
    this.#crypto.eraseSessionSecret();
    this.#event({ type: "sasFailed", reason });
  }

  #clearSas(): void {
    if (this.#sas !== undefined && !this.#sas.finished) this.#sas.fail("no_keys");
    this.#sas = undefined;
    this.#sasDeadline = undefined;
  }
}

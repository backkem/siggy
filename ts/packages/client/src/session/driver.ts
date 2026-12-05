/**
 * The driver: runs a {@link Session} against a {@link RelayTransport} and a
 * {@link PeerConnectionPort} (plan §8.3 `driver::run`), plus the browser
 * `RTCPeerConnection` adapter.
 *
 * The driver owns relay connections:
 *
 * - it connects continuously, on the presence schedule, or only when the
 *   doorbell asks, and rolls over
 *   15 s before `expires_at` while the session must stay connected
 *   (spec §13.4);
 * - it authenticates every request (spec §6) with optional admission
 *   (spec §7), and closes the relay after handover (spec §14);
 * - it reads `Info` once after the first subscription, where it has not read
 *   it before connecting, and holds deliveries until it answers, for at most
 *   {@link INFO_WAIT}: nothing but `hello` is sealed before the deployment's
 *   ciphertext limit is known (spec §11.5, §12.3);
 * - after a connection failure, and only then, it tries the next hint of the
 *   same deployment (spec §13), telling a refused handshake from an
 *   unreachable relay with `GET /v1/info` (binding-https-ws.md §5);
 * - it backs off on role contention (spec §13.2), stops with a terminal
 *   `expired` event when the capability or ticket expires, and reports the
 *   clock offset the relay's `Date` shows after `clock_skew` (device minus
 *   relay, positive when the device is ahead), without ever adjusting a
 *   timestamp (spec §9).
 *
 * With a doorbell ({@link DriverOptions.doorbell}), the driver runs the
 * doorbell machine beside the session (specs/doorbell.md) on doorbell
 * transports (specs/transports.md), by default the relay's own doorbell
 * ({@link RelayDoorbell}). It ties the two machines together: the doorbell's
 * attempts keep the driver on the signaller and its maximum level goes to the
 * presence schedule; the driver's connections, contact, windows, handover and
 * the peer connection's health go to the doorbell (specs/doorbell.md §6, §8).
 *
 * @module
 */

import { TicketProvider, type AdmissionProvider } from "../admission/provider.js";
import { Doorbell, type DoorbellCommand, type DoorbellConfig, type DoorbellInput, type Health } from "../doorbell/machine.js";
import { Binding, type CredentialBundle } from "../e2e/bundle.js";
import { KeySchedule, type SignalingSecret } from "../e2e/keys.js";
import type { Candidate } from "../e2e/message.js";
import { PROTOCOL_DOORBELL } from "../proto/doorbell.js";
import { HandshakeError, SiggyError } from "../proto/errors.js";
import type { Info } from "../proto/info.js";
import type { UnixTime } from "../proto/types.js";
import type { ClientRoomScheme } from "../room/scheme.js";
import { Ed25519Client } from "../room/session-key.js";
import { RelayDoorbell } from "../transport/relay-doorbell.js";
import type { DoorbellEvent, DoorbellSubscription, DoorbellTransport } from "../transport/seam.js";
import { assertSecureContext } from "../transport/security.js";
import { selectRelays, type SelectRelayOptions } from "../transport/select.js";
import type { RelayClose, RelayConnection, RelayEvent, RelayTransport } from "../transport/transport.js";
import { WebSocketTransport } from "../transport/websocket.js";
import { randomBytes } from "../util/random.js";
import { SIGNALING_CHANNEL, type PeerConnectionFactory, type PeerConnectionHandlers, type PeerConnectionPort } from "./peer.js";
import { buildRequestAuth } from "./request.js";
import { DEFAULT_MAX_LEVEL, PresenceScheduler, presencePhase, type PresenceWindow } from "./schedule.js";
import { Session, type ProtocolEvent, type SasFailure, type SessionEvent, type SessionOutput, type SessionPhase, type SessionTiming } from "./session.js";

/** Seconds before `expires_at` at which a connection is rolled over (spec §13.4). */
export const ROLLOVER_LEAD = 15;
/**
 * A refused handshake reports clock skew when the relay's `Date` is at least
 * this many seconds from the device's clock: the recommended future skew `F`
 * of spec §9.
 */
export const CLOCK_SKEW_REPORT = 10;
/** Longest delay a platform timer takes (2^31 − 1 ms); longer waits are re-armed. */
const MAX_TIMER = 2_147_483_647;
/** Explicit `clock_skew` errors are reported at most this often, in milliseconds. */
const CLOCK_REPORT_INTERVAL = 30_000;
/**
 * How long, in milliseconds, deliveries wait for the first `Info` read after
 * `Subscribed`, so that nothing but `hello` is sealed before the deployment's
 * ciphertext limit is known (spec §11.5, §12.3).
 */
export const INFO_WAIT = 2000;

/**
 * When the driver keeps a relay connection open.
 *
 * **Cost of continuous presence.** Connections are short (spec §15), so a
 * continuously present peer reconnects about once a minute until handover:
 * with the recommended 60-second connection age that is 1 440 connections a
 * day, each admitted anew. Under `pow` that is a solve per rollover, roughly
 * every 45 s, on the user's CPU and battery. Continuous presence suits a peer
 * whose admission is paid and confers a long connection age, or one that
 * waits only briefly. A peer that may wait long should use the presence
 * schedule, which connects for 30 s per window, less often the longer it
 * waits: 3.1 % of the time at the default maximum level
 * (presence-schedule.md §5).
 */
export type PresenceMode =
  /** Always connected until handover. See the cost above. */
  | { readonly mode: "continuous" }
  /** The presence schedule convention (specs/presence-schedule.md). */
  | { readonly mode: "schedule"; readonly maxLevel?: number | undefined }
  /**
   * Connected only for the attempts the doorbell asks for and while in
   * contact: the doorbell alone, without the schedule (specs/doorbell.md §8).
   * Waiting then costs the signaller nothing, and a ring lost for good is a
   * meeting lost; use it only with a doorbell and a peer known to ring. A
   * driver whose relay turns out to offer no doorbell falls back to the
   * schedule at the doorbell's normal level (specs/doorbell-relay.md §4.5).
   */
  | { readonly mode: "onDemand" };

/** The doorbell beside the session (specs/doorbell.md). */
export interface DriverDoorbellOptions {
  /**
   * The doorbell transports. Default: the relay's own doorbell
   * ({@link RelayDoorbell}) at the signaller's relay when that is reached over
   * HTTPS + WebSocket, or, for {@link SignalingDriver.fromBundle}, at the
   * bundle's first HTTPS + WebSocket hint (specs/doorbell-relay.md §7.5: no
   * doorbell on WebTransport).
   */
  readonly transports?: readonly DoorbellTransport[] | undefined;
  /**
   * The machine's timers and limits; default the specification's
   * (specs/doorbell.md §9). Set `peerRings` when the other peer is known to
   * ring, to let the schedule rise to the fallback level while the doorbell
   * is healthy (§8).
   */
  readonly config?: Partial<DoorbellConfig> | undefined;
  /** Seed for the reconnect backoff's jitter. Default: random. */
  readonly seed?: number | undefined;
}

/** Timer functions; injectable for tests, or `workerTimers()` to run them from a Web Worker. */
export interface TimerPort {
  setTimeout(fn: () => void, ms: number): unknown;
  clearTimeout(handle: unknown): void;
}

const defaultTimers: TimerPort = {
  setTimeout: (fn, ms) => setTimeout(fn, ms),
  clearTimeout: (h) => clearTimeout(h as ReturnType<typeof setTimeout>),
};

/** One way to reach the relay deployment: a transport, and the admission to use with it (spec §13). */
export interface RelayRoute {
  readonly transport: RelayTransport;
  /** Admission for this route, for example the hint's ticket; defaults to `DriverOptions.admission`. */
  readonly admission?: AdmissionProvider | undefined;
}

/** What expired (presence-schedule.md §3: "stops when its authorization or ticket expires"). */
export type ExpiryReason = "capability" | "ticket";

/**
 * Protocol log events of a driver: the session's {@link ProtocolEvent}s plus
 * relay connection and doorbell steps.
 */
export type DriverProtocolEvent =
  | ProtocolEvent
  /** An authenticated Connect is being opened (spec §12.1). */
  | { readonly kind: "relayConnecting"; readonly rollover: boolean }
  /** A relay connection is subscribed until `expiresAt` (spec §12.1, §15). */
  | { readonly kind: "relaySubscribed"; readonly expiresAt: number }
  /** A relay connection ended; `afterHandover` when the session no longer needs the relay (spec §14). */
  | { readonly kind: "relayClosed"; readonly close: RelayClose; readonly afterHandover: boolean }
  /** A new connection is opened 15 s before `expiresAt` of the current one (spec §13.4). */
  | { readonly kind: "rollover"; readonly expiresAt: number }
  /** A doorbell subscription is being opened on doorbell transport number `transport` (specs/doorbell.md §6.2, §6.8). */
  | { readonly kind: "listenConnecting"; readonly transport: number }
  /** A doorbell subscription holds until `expiresAt` (seconds). */
  | { readonly kind: "listenSubscribed"; readonly transport: number; readonly expiresAt: number }
  /** A doorbell subscription ended or could not be made; `close.local` when the driver closed it (renewed, or no longer listening). */
  | { readonly kind: "listenClosed"; readonly transport: number; readonly close: RelayClose }
  /** A ring was accepted by a doorbell transport (specs/doorbell.md §6.3). */
  | { readonly kind: "ringSent"; readonly transport: number }
  /** A ring was refused or could not be sent. */
  | { readonly kind: "ringFailed"; readonly transport: number; readonly error: unknown }
  /**
   * The doorbell asks for an attempt on the signaller until `until`
   * (milliseconds): on wanting, or on a valid ring (specs/doorbell.md §6.3,
   * §6.4). After handover the session is done and nothing connects: an
   * application that wants to meet the peer again starts a new driver.
   */
  | { readonly kind: "attempt"; readonly reason: "wanting" | "ring"; readonly until: number }
  /**
   * After a refused Listen and its retry, `GET /v1/doorbell` said what the
   * relay offers (specs/doorbell-relay.md §4.5): `notOffered` (404; that
   * transport is given up), `up` (the refusal was the relay's own), or
   * `unavailable` (no answer from siggy, or `unavailable`).
   */
  | { readonly kind: "doorbellInfo"; readonly transport: number; readonly state: "notOffered" | "up" | "unavailable" }
  /**
   * Waiting on the doorbell alone, no doorbell subscription has been healthy
   * for five minutes: the presence schedule runs at `level`, its slowest,
   * until one is healthy again (`level` undefined) (specs/doorbell.md §8).
   */
  | { readonly kind: "fallbackSchedule"; readonly level: number | undefined }
  /** After a connection failure, the next hint of the same deployment is tried (spec §13). */
  | { readonly kind: "relayFallback"; readonly binding: number; readonly baseUrl: string };

/** The driver's presence schedule state (specs/presence-schedule.md). */
export interface PresenceStatus {
  /** The room's phase in seconds (presence-schedule.md §2). */
  readonly phase: number;
  /** The current level. */
  readonly level: number;
  /** The highest level; the doorbell may raise or lower it (specs/doorbell.md §8). */
  readonly maxLevel: number;
  /** The upcoming or ongoing window; `start`/`end` are Unix seconds. `late` marks a late wake-up. */
  readonly window: PresenceWindow;
  /** True while inside `window`. */
  readonly inWindow: boolean;
}

/** Events reported by the driver. */
export type DriverEvent =
  | { readonly type: "session"; readonly event: SessionEvent }
  | { readonly type: "relay"; readonly state: "connecting" | "subscribed" | "closed"; readonly close?: RelayClose | undefined }
  /** Both handovers are done; signaling continues on the data channel (spec §14). */
  | { readonly type: "connected"; readonly peer: PeerConnectionPort }
  | { readonly type: "application"; readonly data: Uint8Array }
  | { readonly type: "peerClosed"; readonly code: number; readonly reason: string }
  | { readonly type: "error"; readonly context: string; readonly error: unknown }
  /** A protocol step, for protocol logs (session steps, relay connection and doorbell steps). */
  | { readonly type: "protocol"; readonly event: DriverProtocolEvent }
  /** The presence window or level changed, or the window was entered or left. */
  | { readonly type: "presence"; readonly status: PresenceStatus }
  /**
   * Role contention (spec §13.2): another party seems to hold the peer's
   * role, for example through a forwarded invitation. Not a failure: the
   * driver leaves the relay until `backOffUntil` (ms since the epoch), then
   * greets again. Applications can tell the user the invitation is in use
   * elsewhere.
   */
  | { readonly type: "roleContention"; readonly backOffUntil: number }
  /**
   * The short authentication string of this connection (spec §10.6), for
   * example `"04HM ASW9"`. Show it, and let the users compare it over another
   * channel.
   */
  | { readonly type: "sas"; readonly code: string }
  /** The short authentication string failed (spec §10.6): show no code for this connection. */
  | { readonly type: "sasFailed"; readonly reason: SasFailure }
  /**
   * The device clock seems off (spec §9): after `clock_skew` from the relay,
   * or a refused handshake whose relay `Date` is at least 10 s away.
   * `offset` is device clock minus relay clock in seconds, where the binding
   * exposes `Date`: positive when the device is ahead, negative when it is
   * behind, as in the Rust SDK. Diagnostic only: the driver never adjusts a
   * timestamp.
   */
  | { readonly type: "clockSkew"; readonly offset: number | undefined; readonly cause: "clock_skew" | "refused" }
  /**
   * Terminal (W3C-F8, presence-schedule.md §3): the capability or the ticket
   * expired before handover. The driver has stopped and ended the session.
   */
  | { readonly type: "expired"; readonly reason: ExpiryReason; readonly at: UnixTime };

/** Options for a {@link SignalingDriver}. */
export interface DriverOptions {
  /** The request signer, for example `Ed25519Client.fromBundle(bundle)`. Its `expiry`, when known, ends the driver. */
  readonly client: ClientRoomScheme;
  readonly secret: SignalingSecret;
  /**
   * One transport, or the routes of one deployment in preference order: after
   * a connection failure the driver tries the next one (spec §13 hint
   * fallback). `SignalingDriver.fromBundle` builds them from the bundle.
   */
  readonly transport: RelayTransport | readonly RelayRoute[];
  readonly peerConnections: PeerConnectionFactory;
  /** Admission for every route without its own. A ticket's expiry ends the driver. */
  readonly admission?: AdmissionProvider | undefined;
  /**
   * Default: continuous, which is expensive for a peer that waits long; see
   * {@link PresenceMode} for the cost, and prefer `{ mode: "schedule" }` for
   * waiting peers.
   */
  readonly presence?: PresenceMode | undefined;
  /** Runs the doorbell beside the session (specs/doorbell.md). Default: none. `onDemand` presence needs one. */
  readonly doorbell?: DriverDoorbellOptions | undefined;
  /** Read `Info` before each connection for the admission offers (spec §12.3). Default: when admission is set. */
  readonly useInfo?: boolean | undefined;
  /** Milliseconds since the epoch. Default `Date.now`. */
  readonly clock?: (() => number) | undefined;
  /** Timers; `workerTimers()` runs them from a Web Worker, unthrottled in hidden tabs (presence-schedule.md §6). */
  readonly timers?: TimerPort | undefined;
  readonly timing?: Partial<SessionTiming> | undefined;
  /** Run the short authentication string after handover as the initiator (spec §10.6). Default true. */
  readonly sas?: boolean | undefined;
  /** Padding sizes (spec §11.4); the default buckets when absent. */
  readonly paddingBuckets?: readonly number[] | undefined;
  /**
   * The deployment's ciphertext limit, where the relay offers no `Info` or to
   * go lower (spec §11.5). Default 49 152, lowered to `Info.max_ciphertext`
   * once the driver has read it.
   */
  readonly maxCiphertext?: number | undefined;
  /** Restart an admission step (a `pow` solve) with a fresh timestamp after this many ms (admission-pow.md §5). Default 15 000. */
  readonly admissionRestartAfter?: number | undefined;
  readonly onEvent?: ((event: DriverEvent) => void) | undefined;
}

/** Options for {@link SignalingDriver.fromBundle}: everything but what the bundle provides. */
export type BundleDriverOptions = Omit<DriverOptions, "client" | "secret" | "transport"> & {
  /** Overrides relay selection from the bundle's hints. */
  readonly transport?: RelayTransport | readonly RelayRoute[] | undefined;
  readonly relaySelection?: SelectRelayOptions | undefined;
};

interface Handle {
  conn: RelayConnection | undefined;
  /** The pending Connect: `Subscribed` can arrive before it resolves. */
  connecting: Promise<RelayConnection> | undefined;
  subscribed: boolean;
  closing: boolean;
  rollover: unknown;
  readonly opened: number;
  readonly route: number;
}

/** One doorbell subscription the driver holds. */
interface BellSub {
  readonly transport: number;
  readonly sub: DoorbellSubscription;
  subscribed: boolean;
}

/** The doorbell beside the session: the machine, its transports and subscriptions, and what the driver last told it. */
interface Bell {
  readonly machine: Doorbell;
  readonly transports: readonly DoorbellTransport[];
  readonly subs: Map<number, BellSub>;
  readonly queue: DoorbellInput[];
  /** Listens refused in a row, per transport, before any was subscribed. */
  readonly refused: number[];
  /** Transports whose relay offers no doorbell. */
  readonly notOffered: Set<number>;
  draining: boolean;
  timer: unknown;
  signaller: boolean;
  contact: boolean;
  handover: boolean;
  stopped: boolean;
}

/** A 48-bit random seed. */
function randomSeed(): number {
  const b = randomBytes(6);
  let n = 0;
  for (const x of b) n = n * 256 + x;
  return n;
}

type Visibility = { addEventListener(t: string, f: () => void): void; removeEventListener(t: string, f: () => void): void; visibilityState?: string };

/**
 * Connects a {@link Session}, a {@link RelayTransport} and peer connections,
 * and a doorbell when asked for. Call {@link start}; observe progress through
 * `onEvent`.
 */
export class SignalingDriver {
  readonly session: Session;
  readonly #o: DriverOptions;
  readonly #clock: () => number;
  readonly #timers: TimerPort;
  readonly #routes: readonly RelayRoute[];
  readonly #handles = new Set<Handle>();
  readonly #peers = new Map<number, PeerConnectionPort>();
  readonly #bell: Bell | undefined;
  #mode: PresenceMode["mode"];
  #route = 0;
  #failuresInRow = 0;
  #timer: unknown;
  #scheduleTimer: unknown;
  #reconnectTimer: unknown;
  #attemptTimer: unknown;
  #expiryTimer: unknown;
  #pauseTimer: unknown;
  #reconnectDelay = 1000;
  #attemptUntil = 0;
  #started = false;
  #stopped = false;
  #relayDone = false;
  #expired = false;
  #pausedUntil: number | undefined;
  #lastClockReport = Number.NEGATIVE_INFINITY;
  #sendChain: Promise<void> = Promise.resolve();
  #scheduler: PresenceScheduler | undefined;
  /** Whether `#scheduler` is the doorbell's fallback (specs/doorbell.md §8), which its `maxLevel` leaves alone. */
  #fallback = false;
  #inWindow = false;
  #presencePhase = 0;
  #lastPresence: string | undefined;
  #info: Info | undefined;
  /** Whether `Info.max_ciphertext` was read (spec §11.5, §12.3). */
  #limitKnown = false;
  /** Deliveries held while the first `Info` read is pending, at most {@link INFO_WAIT} (spec §11.5). */
  #held: Uint8Array[] | undefined;
  #infoWaitTimer: unknown;
  #visibility: { doc: Visibility; fn: () => void } | undefined;

  /** Throws `InsecureTransportError` in a non-secure browser context (spec §19.5). */
  constructor(options: DriverOptions) {
    assertSecureContext();
    const routes: readonly RelayRoute[] = isRouteList(options.transport) ? options.transport : [{ transport: options.transport }];
    if (routes.length === 0) throw new SiggyError("unavailable", "no relay transport");
    this.#o = options;
    this.#routes = routes;
    this.#clock = options.clock ?? Date.now;
    this.#timers = options.timers ?? defaultTimers;
    this.#mode = (options.presence ?? { mode: "continuous" }).mode;
    this.session = new Session({
      room: options.client.room,
      role: options.client.role,
      secret: options.secret,
      clock: this.#clock,
      timing: options.timing,
      sas: options.sas,
      paddingBuckets: options.paddingBuckets,
      maxCiphertext: options.maxCiphertext,
    });
    const d = options.doorbell;
    if (d !== undefined) {
      const transports =
        d.transports ??
        (options.transport instanceof WebSocketTransport
          ? [
              new RelayDoorbell(options.transport.baseUrl, {
                client: options.client,
                admission: options.admission,
                clock: this.#clock,
                // The transport already refused a plain URL unless it was allowed.
                allowPlain: options.transport.baseUrl.startsWith("http:"),
              }),
            ]
          : []);
      const keys = new KeySchedule(options.client.room, options.secret);
      let machine: Doorbell;
      try {
        machine = new Doorbell(keys, options.client.role, d.config ?? {}, d.seed ?? randomSeed());
      } finally {
        keys.destroy();
      }
      for (const t of transports) {
        const k = t.capabilities.keepalive.kind;
        machine.addTransport({ publishNeedsSubscription: t.capabilities.publishNeedsSubscription, keepalive: k === "protocolPing" || k === "answeredMessage" });
      }
      this.#bell = {
        machine,
        transports: [...transports],
        subs: new Map(),
        queue: [],
        refused: transports.map(() => 0),
        notOffered: new Set(),
        draining: false,
        timer: undefined,
        signaller: false,
        contact: false,
        handover: false,
        stopped: false,
      };
    }
    if (this.#mode === "onDemand" && (this.#bell === undefined || this.#bell.transports.length === 0)) {
      throw new RangeError("presence onDemand needs a doorbell with at least one transport");
    }
  }

  /**
   * A driver for a credential bundle (spec §4.1): validates the client
   * credential and uses the first relay hint whose binding this platform
   * supports and whose URL it accepts (spec §4.1, §13), with the later hints
   * of the same deployment for fallback. Each hint's ticket (spec §7.5) is
   * its admission unless another admission provider is given. With a doorbell
   * and no transports of its own, the doorbell is the relay's at the
   * deployment's HTTPS + WebSocket hint, with that hint's admission.
   */
  static fromBundle(bundle: CredentialBundle, options: BundleDriverOptions): SignalingDriver {
    const client = Ed25519Client.fromBundle(bundle);
    let transport = options.transport;
    if (transport === undefined) {
      const selected = selectRelays(bundle.relays, options.relaySelection);
      if (selected.length === 0) throw new SiggyError("unavailable", "no relay hint with a supported binding and an acceptable URL");
      transport = selected.map((s) => ({
        transport: s.transport,
        admission: options.admission ?? (s.hint.ticket === undefined ? undefined : new TicketProvider(s.hint.ticket)),
      }));
    }
    let doorbell = options.doorbell;
    if (doorbell !== undefined && doorbell.transports === undefined) {
      // The deployment's HTTPS + WebSocket hint (specs/doorbell-relay.md §7.5: no doorbell on WebTransport).
      const routes = isRouteList(transport) ? transport : [{ transport }];
      const ws = options.relaySelection?.webSocket;
      const route = routes.find((r) => r.transport.binding === Binding.HttpsWs);
      const transports =
        route === undefined
          ? []
          : [
              new RelayDoorbell(route.transport.baseUrl, {
                client,
                admission: route.admission ?? options.admission,
                clock: options.clock,
                fetch: ws?.fetch,
                webSocket: ws?.webSocket,
                allowPlain: ws?.allowPlain,
              }),
            ];
      doorbell = { ...doorbell, transports };
    }
    return new SignalingDriver({ ...options, client, secret: bundle.signalingSecret, transport, doorbell });
  }

  /** The presence schedule state, or `undefined` without a schedule or before `start()`. */
  get presence(): PresenceStatus | undefined {
    const sched = this.#scheduler;
    if (sched === undefined) return undefined;
    return { phase: this.#presencePhase, level: sched.level, maxLevel: sched.maxLevel, window: sched.current, inWindow: this.#inWindow };
  }

  /** The doorbell machine, when the driver runs one. */
  get doorbell(): Doorbell | undefined {
    return this.#bell?.machine;
  }

  /** The session phase. */
  get phase(): SessionPhase {
    return this.session.phase;
  }

  /** The transport of the route in use (spec §13). */
  get transport(): RelayTransport {
    return this.#routes[this.#route]!.transport;
  }

  /** True once the driver stopped because the capability or ticket expired. */
  get expired(): boolean {
    return this.#expired;
  }

  /** Starts connecting, and with a doorbell, listening and ringing. */
  start(): void {
    if (this.#started) return;
    this.#started = true;
    this.#watchVisibility();
    if (this.#checkExpiry()) return;
    this.#armExpiry();
    const presence = this.#o.presence ?? { mode: "continuous" };
    if (presence.mode === "schedule") this.#startSchedule(presence.maxLevel ?? DEFAULT_MAX_LEVEL);
    // The doorbell first: its own attempt and its rings go out at once (specs/doorbell.md §6.3).
    if (this.#bell !== undefined) this.#feedBell({ type: "start" });
    if (this.#scheduler !== undefined) this.#planWindow();
    else this.#reconcile();
  }

  /** Sends application data to the peer (relay before handover, data channel after). */
  sendApplication(data: Uint8Array): void {
    this.session.sendApplication(data);
    this.#pump();
  }

  /** Sends `close` to the peer and stops. The peer connection stays open for the caller. */
  close(code = 0, reason = ""): void {
    this.session.close(code, reason);
    this.#pump();
    this.stop();
  }

  /** Stops all relay and doorbell activity and timers without notifying the peer. */
  stop(): void {
    this.#stopped = true;
    this.#closeRelay();
    for (const t of [this.#timer, this.#scheduleTimer, this.#reconnectTimer, this.#expiryTimer, this.#pauseTimer, this.#infoWaitTimer, this.#attemptTimer]) if (t !== undefined) this.#timers.clearTimeout(t);
    this.#timer = this.#scheduleTimer = this.#reconnectTimer = this.#expiryTimer = this.#pauseTimer = this.#infoWaitTimer = this.#attemptTimer = undefined;
    this.#held = undefined;
    if (this.#visibility !== undefined) {
      this.#visibility.doc.removeEventListener("visibilitychange", this.#visibility.fn);
      this.#visibility.doc.removeEventListener("resume", this.#visibility.fn);
      this.#visibility = undefined;
    }
    const b = this.#bell;
    if (b !== undefined && !b.stopped) {
      this.#feedBell({ type: "giveUp" });
      b.stopped = true;
      for (const s of b.subs.values()) s.sub.close();
      b.subs.clear();
      if (b.timer !== undefined) this.#timers.clearTimeout(b.timer);
      b.timer = undefined;
    }
  }

  /**
   * Tells the doorbell that the device woke from sleep or its network
   * changed: it closes its subscriptions and subscribes again at once
   * (specs/doorbell.md §6.8). A browser page can call it on `online` and on
   * `visibilitychange` back to visible.
   */
  networkChanged(): void {
    this.#feedBell({ type: "networkChanged" });
  }

  // -------------------------------------------------------------------------
  // Relay connections.

  #emit(event: DriverEvent): void {
    try {
      this.#o.onEvent?.(event);
    } catch {
      // Listener errors never break the driver.
    }
  }

  #protocol(event: DriverProtocolEvent): void {
    this.#emit({ type: "protocol", event });
  }

  #admissionFor(index: number): AdmissionProvider | undefined {
    return this.#routes[index]?.admission ?? this.#o.admission;
  }

  /**
   * Runs a session call from a platform callback (a data channel's
   * `onmessage`, a relay event, a timer, a promise): nothing it throws
   * escapes into the platform; it becomes an `error` event.
   */
  #safely(context: string, fn: () => void): void {
    try {
      fn();
    } catch (e) {
      this.#emit({ type: "error", context, error: e });
    }
  }

  /** Relay connections that are not closing: a closing one stays in `#handles` until its `closed` event. */
  #openHandles(): number {
    let n = 0;
    for (const h of this.#handles) if (!h.closing) n++;
    return n;
  }

  /** Applies the deployment's ciphertext limit from `Info` (spec §11.5). */
  #applyInfo(info: Info | undefined): void {
    if (info === undefined) return;
    this.#limitKnown = true;
    this.session.setMaxCiphertext(info.maxCiphertext);
  }

  /**
   * Reads `Info` once, after the first subscription, for the ciphertext limit
   * (spec §11.5, §12.3). Until it answers, for at most {@link INFO_WAIT},
   * deliveries are held: every seal but `hello` follows one, so none happens
   * before the limit is known. Without `Info` the configured limit stays,
   * 49 152 by default.
   */
  #readLimit(route: number): void {
    if (this.#limitKnown) return;
    this.#limitKnown = true;
    this.#held = [];
    this.#infoWaitTimer = this.#timers.setTimeout(() => {
      this.#infoWaitTimer = undefined;
      this.#releaseHeld();
    }, INFO_WAIT);
    const transport = this.#routes[route]?.transport;
    void (async () => {
      try {
        this.#applyInfo(await transport?.info());
      } catch {
        // No Info: the configured limit stays.
      }
      this.#releaseHeld();
    })();
  }

  /** Hands the deliveries held for the `Info` read to the session, in order. */
  #releaseHeld(): void {
    const held = this.#held;
    if (held === undefined) return;
    this.#held = undefined;
    if (this.#infoWaitTimer !== undefined) this.#timers.clearTimeout(this.#infoWaitTimer);
    this.#infoWaitTimer = undefined;
    if (this.#stopped) return;
    for (const envelope of held) this.#safely("deliver", () => this.session.handleRelayEnvelope(envelope));
    this.#pump();
  }

  #relayWanted(): boolean {
    if (this.#stopped || this.#relayDone || this.#expired || this.#pausedUntil !== undefined || !this.#started) return false;
    const p = this.session.phase;
    if (p === "connected" || p === "closed") return false;
    if (this.session.mustStayConnected) return true;
    if (this.#clock() < this.#attemptUntil) return true;
    switch (this.#mode) {
      case "continuous":
        return true;
      case "schedule":
        return this.#inWindow;
      case "onDemand":
        // On demand, the schedule runs only as the doorbell's fallback (specs/doorbell.md §8).
        return this.#fallback && this.#inWindow;
    }
  }

  /** Whether presence continues past `expiresAt` (seconds), so that a connection is rolled over (spec §13.4). */
  #wantedBeyond(expiresAt: number): boolean {
    if (!this.#relayWanted()) return false;
    if (this.session.mustStayConnected || this.#mode === "continuous" || ((this.#mode === "schedule" || this.#fallback) && this.#inWindow)) return true;
    return this.#attemptUntil > expiresAt * 1000;
  }

  /** Opens a connection when one is wanted and none is live; closes them when none is wanted. */
  #reconcile(): void {
    if (this.#stopped) return;
    const live = this.#openHandles();
    if (this.#relayWanted()) {
      if (live === 0 && this.#reconnectTimer === undefined) this.#openConnection();
    } else if (live > 0 && !this.#relayDone) {
      this.#closeRelay();
      this.#syncBell();
    }
  }

  #openConnection(rollover = false): void {
    if (!this.#relayWanted() || this.#checkExpiry()) return;
    const handle: Handle = { conn: undefined, connecting: undefined, subscribed: false, closing: false, rollover: undefined, opened: this.#clock(), route: this.#route };
    this.#handles.add(handle);
    this.#emit({ type: "relay", state: "connecting" });
    this.#protocol({ kind: "relayConnecting", rollover });
    this.#syncBell();
    void this.#connect(handle);
  }

  #gone(handle: Handle): boolean {
    return handle.closing || this.#stopped || this.#relayDone || this.#expired || this.#pausedUntil !== undefined;
  }

  async #connect(handle: Handle): Promise<void> {
    const client = this.#o.client;
    const route = this.#routes[handle.route]!;
    const admission = this.#admissionFor(handle.route);
    try {
      if (this.#o.useInfo ?? admission !== undefined) {
        try {
          this.#info = await route.transport.info();
          this.#applyInfo(this.#info);
        } catch (e) {
          this.#info = undefined;
          this.#emit({ type: "error", context: "info", error: e });
        }
      }
      const auth = await buildRequestAuth({
        scheme: client,
        op: "connect",
        admission,
        offers: this.#info?.admission.connect,
        now: () => Math.floor(this.#clock() / 1000),
        admissionRestartAfter: this.#o.admissionRestartAfter,
      });
      if (this.#gone(handle)) {
        this.#handles.delete(handle);
        return;
      }
      handle.connecting = route.transport.connect(client.id, auth, { onEvent: (e) => this.#onRelayEvent(handle, e) });
      const conn = await handle.connecting;
      handle.conn = conn;
      if (this.#gone(handle)) conn.close();
    } catch (e) {
      this.#handles.delete(handle);
      if (this.#stopped || this.#expired) return;
      this.#emit({ type: "error", context: "connect", error: e });
      await this.#onConnectFailure(handle.route, e);
      this.#syncBell();
    }
  }

  /**
   * After a failed Connect (spec §13): an error code is never a connection
   * failure; a failed handshake is probed (binding-https-ws.md §5), and only
   * an unreachable relay moves on to the next hint of the deployment.
   */
  async #onConnectFailure(index: number, e: unknown): Promise<void> {
    if (!(e instanceof HandshakeError)) {
      if (e instanceof SiggyError && e.code === "clock_skew") void this.#reportClock(index, "clock_skew");
      this.#scheduleReconnect();
      return;
    }
    const transport = this.#routes[index]!.transport;
    const probe = transport.probe === undefined ? { reachable: false } : await transport.probe();
    if (this.#stopped || this.#expired) return;
    if (!probe.reachable) {
      // A connection failure: the next hint of the same deployment (spec §13).
      this.#failuresInRow++;
      const n = this.#routes.length;
      this.#route = (index + 1) % n;
      if (n > 1 && this.#failuresInRow < n) {
        const next = this.#routes[this.#route]!.transport;
        this.#emit({ type: "protocol", event: { kind: "relayFallback", binding: next.binding, baseUrl: next.baseUrl } });
        if (this.#openHandles() === 0) this.#openConnection();
        return;
      }
      this.#failuresInRow = 0;
      this.#scheduleReconnect();
      return;
    }
    // The relay answered, so it refused the handshake: every hint would give the same answer (spec §13).
    this.#failuresInRow = 0;
    if (probe.date !== undefined) {
      const offset = Math.round((this.#clock() - probe.date) / 1000);
      if (Math.abs(offset) >= CLOCK_SKEW_REPORT) this.#emit({ type: "clockSkew", offset, cause: "refused" });
    }
    this.#scheduleReconnect();
  }

  /** Reads the relay's `Date` after `clock_skew` and reports the offset (spec §9; binding-https-ws.md §8). Never adjusts time. */
  async #reportClock(index: number, cause: "clock_skew" | "refused"): Promise<void> {
    const now = this.#clock();
    if (now - this.#lastClockReport < CLOCK_REPORT_INTERVAL) return;
    this.#lastClockReport = now;
    const probe = await this.#routes[index]?.transport.probe?.();
    const offset = probe?.date === undefined ? undefined : Math.round((this.#clock() - probe.date) / 1000);
    this.#emit({ type: "clockSkew", offset, cause });
  }

  #onRelayEvent(handle: Handle, e: RelayEvent): void {
    switch (e.type) {
      case "subscribed": {
        // A connection being closed (for example at a window's end) must not
        // close the one that replaced it.
        if (handle.closing) break;
        handle.subscribed = true;
        this.#reconnectDelay = 1000;
        this.#failuresInRow = 0;
        // Rollover complete: close older connections (spec §13.4).
        for (const h of this.#handles) if (h !== handle) this.#closeHandle(h);
        this.#emit({ type: "relay", state: "subscribed" });
        this.#protocol({ kind: "relaySubscribed", expiresAt: e.expiresAt });
        const lead = (e.expiresAt - ROLLOVER_LEAD) * 1000 - this.#clock();
        const expiresAt = e.expiresAt;
        handle.rollover = this.#timers.setTimeout(() => {
          handle.rollover = undefined;
          if (this.#handles.has(handle) && this.#wantedBeyond(expiresAt)) {
            this.#protocol({ kind: "rollover", expiresAt });
            this.#openConnection(true);
          }
        }, Math.min(Math.max(0, lead), MAX_TIMER));
        this.#safely("subscribed", () => this.session.handleSubscribed(e.expiresAt));
        if (!this.#limitKnown) this.#readLimit(handle.route);
        break;
      }
      case "deliver":
        if (!handle.subscribed) break;
        if (this.#held !== undefined) this.#held.push(e.envelope);
        else this.#safely("deliver", () => this.session.handleRelayEnvelope(e.envelope));
        break;
      case "closed": {
        this.#handles.delete(handle);
        if (handle.rollover !== undefined) this.#timers.clearTimeout(handle.rollover);
        this.#emit({ type: "relay", state: "closed", close: e.close });
        this.#protocol({ kind: "relayClosed", close: e.close, afterHandover: this.#relayDone });
        if (![...this.#handles].some((h) => h.subscribed)) this.session.handleRelayClosed();
        if (!e.close.local && this.#openHandles() === 0) this.#scheduleReconnect();
        break;
      }
    }
    this.#pump();
  }

  #scheduleReconnect(): void {
    if (!this.#relayWanted() || this.#reconnectTimer !== undefined || this.#openHandles() > 0) return;
    const delay = this.#reconnectDelay;
    this.#reconnectDelay = Math.min(this.#reconnectDelay * 2, 30_000);
    this.#reconnectTimer = this.#timers.setTimeout(() => {
      this.#reconnectTimer = undefined;
      if (this.#openHandles() === 0) this.#openConnection();
    }, delay);
  }

  #closeHandle(h: Handle): void {
    h.closing = true;
    if (h.rollover !== undefined) this.#timers.clearTimeout(h.rollover);
    h.rollover = undefined;
    h.conn?.close();
  }

  #closeRelay(): void {
    for (const h of this.#handles) this.#closeHandle(h);
  }

  #relaySend(envelope: Uint8Array): void {
    // Serialize sends so envelopes leave in order even when admission is slow.
    this.#sendChain = this.#sendChain.then(async () => {
      const handle = [...this.#handles].reverse().find((h) => h.subscribed && !h.closing);
      if (handle === undefined) return;
      try {
        const conn = handle.conn ?? (await handle.connecting);
        if (conn === undefined) return;
        const auth = await buildRequestAuth({
          scheme: this.#o.client,
          op: "send",
          body: envelope,
          admission: this.#admissionFor(handle.route),
          offers: this.#info?.admission.send,
          now: () => Math.floor(this.#clock() / 1000),
          admissionRestartAfter: this.#o.admissionRestartAfter,
        });
        await conn.send(auth, envelope);
      } catch (e) {
        this.#emit({ type: "error", context: "send", error: e });
        if (e instanceof SiggyError && e.code === "clock_skew") void this.#reportClock(handle.route, "clock_skew");
      }
    });
  }

  // -------------------------------------------------------------------------
  // Expiry (W3C-F8; presence-schedule.md §3).

  /** The earliest of the capability's expiry and the route's ticket expiry. */
  #deadline(): { at: UnixTime; reason: ExpiryReason } | undefined {
    const capability = this.#o.client.expiry;
    const ticket = this.#admissionFor(this.#route)?.expiresAt;
    if (capability === undefined && ticket === undefined) return undefined;
    if (ticket !== undefined && (capability === undefined || ticket < capability)) return { at: ticket, reason: "ticket" };
    return { at: capability as UnixTime, reason: "capability" };
  }

  /** Stops with `expired` when the deadline has passed before handover; returns true when expired. */
  #checkExpiry(): boolean {
    if (this.#expired) return true;
    const p = this.session.phase;
    if (p === "connected" || p === "closed") return false;
    const d = this.#deadline();
    if (d === undefined || this.#clock() < d.at * 1000) return false;
    this.#expire(d);
    return true;
  }

  #armExpiry(): void {
    if (this.#expiryTimer !== undefined) this.#timers.clearTimeout(this.#expiryTimer);
    this.#expiryTimer = undefined;
    const d = this.#deadline();
    if (d === undefined || this.#stopped) return;
    const ms = d.at * 1000 - this.#clock();
    this.#expiryTimer = this.#timers.setTimeout(() => {
      this.#expiryTimer = undefined;
      if (!this.#checkExpiry()) this.#armExpiry();
    }, Math.min(Math.max(0, ms), MAX_TIMER));
  }

  #expire(d: { at: UnixTime; reason: ExpiryReason }): void {
    this.#expired = true;
    this.stop();
    // End the session without sending anything: the relay would refuse it now.
    this.session.handleRelayClosed();
    this.session.close();
    for (const pc of this.#peers.values()) pc.close();
    this.#peers.clear();
    this.#pump();
    this.#emit({ type: "expired", reason: d.reason, at: d.at });
  }

  // -------------------------------------------------------------------------
  // Presence schedule.

  #startSchedule(maxLevel: number, atMaxLevel = false): void {
    const phase = presencePhase(this.#o.client.room, this.#o.secret);
    this.#presencePhase = phase;
    this.#scheduler = new PresenceScheduler(phase, this.#clock() / 1000, maxLevel, { atMaxLevel });
  }

  /**
   * The doorbell's fallback (specs/doorbell.md §8 "Back to the schedule"):
   * on demand, the schedule at `level`, from that level, while no doorbell
   * subscription has been healthy for five minutes; `undefined` ends it.
   * A driver on the schedule anyway ignores it.
   */
  #setFallback(level: number | undefined): void {
    if (this.#mode !== "onDemand" || this.#stopped) return;
    if (level !== undefined && !this.#fallback) {
      this.#fallback = true;
      this.#startSchedule(level, true);
      this.#protocol({ kind: "fallbackSchedule", level });
      this.#planWindow();
    } else if (level === undefined && this.#fallback) {
      this.#fallback = false;
      if (this.#scheduleTimer !== undefined) this.#timers.clearTimeout(this.#scheduleTimer);
      this.#scheduleTimer = undefined;
      this.#scheduler = undefined;
      this.#inWindow = false;
      this.#protocol({ kind: "fallbackSchedule", level: undefined });
      this.#leaveRelayUnlessWanted();
      this.#reconcile();
    }
  }

  #watchVisibility(): void {
    const doc = (globalThis as { document?: Partial<Visibility> }).document;
    if (typeof doc?.addEventListener !== "function" || typeof doc.removeEventListener !== "function") return;
    const d = doc as Visibility;
    // A tab that becomes visible again re-plans at once instead of waiting for a throttled timer.
    const fn = (): void => {
      if (d.visibilityState === "hidden" || this.#stopped) return;
      if (this.#checkExpiry()) return;
      if (this.#scheduler !== undefined) this.#planWindow();
      this.#pump();
    };
    d.addEventListener("visibilitychange", fn);
    d.addEventListener("resume", fn);
    this.#visibility = { doc: d, fn };
  }

  #reportPresence(): void {
    const status = this.presence;
    if (status === undefined) return;
    const key = `${status.window.slot}:${status.window.start}:${status.level}:${status.maxLevel}:${status.inWindow}`;
    if (key === this.#lastPresence) return;
    this.#lastPresence = key;
    this.#emit({ type: "presence", status });
  }

  /** Closes the relay when nothing wants it: no contact, no window, no doorbell attempt. */
  #leaveRelayUnlessWanted(): void {
    if (this.#relayWanted() || this.#openHandles() === 0) return;
    this.#closeRelay();
    this.#syncBell();
  }

  /**
   * Connects for the current window (presence-schedule.md §3). A timer that
   * fires late still joins a window that is open, and after a window was
   * missed entirely the peer connects at once for a full window (§6).
   */
  #planWindow(): void {
    const sched = this.#scheduler;
    if (sched === undefined || this.#stopped || this.#expired) return;
    const p = this.session.phase;
    if (p === "connected" || p === "closed") return; // no longer waiting
    if (this.#scheduleTimer !== undefined) this.#timers.clearTimeout(this.#scheduleTimer);
    this.#scheduleTimer = undefined;
    const now = this.#clock() / 1000;
    if (now >= sched.current.end) {
      if (this.#inWindow) {
        // The window ended: disconnect unless contact was made (§3), or the
        // doorbell's attempt runs on (specs/doorbell.md §6.5). Each window is
        // one connection (§5).
        this.#inWindow = false;
        this.#leaveRelayUnlessWanted();
        sched.advance();
      }
      // Woken after one or more windows ended: join an open one, or connect at once (§6).
      if (now >= sched.current.end) sched.wake(now);
    }
    const w = sched.current;
    if (now < w.start) {
      this.#inWindow = false;
      this.#leaveRelayUnlessWanted();
      this.#reportPresence();
      this.#scheduleTimer = this.#timers.setTimeout(() => this.#planWindow(), Math.min((w.start - now) * 1000, MAX_TIMER));
      return;
    }
    if (!this.#inWindow) {
      this.#inWindow = true;
      this.#reportPresence();
      // A connection closed at the previous window's end may still be closing: it does not count.
      if (this.#openHandles() === 0) this.#openConnection();
      if (this.#bell !== undefined) this.#feedBell({ type: "windowStarted", level: w.level });
    }
    this.#scheduleTimer = this.#timers.setTimeout(() => this.#planWindow(), Math.min((w.end - now) * 1000, MAX_TIMER));
  }

  // -------------------------------------------------------------------------
  // The doorbell.

  /**
   * Arms the end of the doorbell's attempt. A platform timer may fire a
   * millisecond before the wall clock reaches its time (timers run on a
   * monotonic clock, `Date.now` is rounded); the attempt would then still be
   * wanted, nothing would look again, and the relay would stay open. So the
   * timer re-arms until the clock has passed the end.
   */
  #armAttemptEnd(): void {
    if (this.#attemptTimer !== undefined) this.#timers.clearTimeout(this.#attemptTimer);
    this.#attemptTimer = this.#timers.setTimeout(
      () => {
        this.#attemptTimer = undefined;
        if (this.#clock() < this.#attemptUntil) this.#armAttemptEnd();
        else this.#reconcile();
      },
      Math.min(Math.max(1, this.#attemptUntil - this.#clock()), MAX_TIMER),
    );
  }

  /** Feeds the doorbell machine and executes its commands, inputs queued while it runs. */
  #feedBell(input: DoorbellInput): void {
    const b = this.#bell;
    if (b === undefined || b.stopped) return;
    b.queue.push(input);
    if (b.draining) return;
    b.draining = true;
    try {
      for (let i = b.queue.shift(); i !== undefined; i = b.queue.shift()) {
        for (const cmd of b.machine.handle(this.#clock(), i)) this.#bellCommand(b, cmd);
      }
    } finally {
      b.draining = false;
    }
    this.#armBellTimer(b);
  }

  #armBellTimer(b: Bell): void {
    if (b.timer !== undefined) this.#timers.clearTimeout(b.timer);
    b.timer = undefined;
    const t = b.machine.pollTimeout();
    if (t === undefined || this.#stopped || b.stopped) return;
    b.timer = this.#timers.setTimeout(
      () => {
        b.timer = undefined;
        this.#feedBell({ type: "tick" });
      },
      Math.max(0, t - this.#clock()),
    );
  }

  /** Tells the doorbell what changed on the driver's side (specs/doorbell.md §6): the signaller, contact, handover. */
  #syncBell(): void {
    const b = this.#bell;
    if (b === undefined || b.stopped || !this.#started) return;
    const signaller = this.#openHandles() > 0;
    if (signaller !== b.signaller) {
      b.signaller = signaller;
      this.#feedBell({ type: "signaller", on: signaller });
    }
    const contact = this.session.mustStayConnected;
    if (contact !== b.contact) {
      b.contact = contact;
      this.#feedBell({ type: "contact", contact });
    }
    if (this.session.phase === "connected" && !b.handover) {
      b.handover = true;
      this.#feedBell({ type: "handover" });
    }
  }

  #bellCommand(b: Bell, cmd: DoorbellCommand): void {
    switch (cmd.type) {
      case "subscribe": {
        const ti = cmd.transport;
        const t = b.transports[ti];
        if (t === undefined || b.notOffered.has(ti)) {
          b.queue.push({ type: "transport", event: { type: "closed", sub: cmd.sub } });
          return;
        }
        this.#protocol({ kind: "listenConnecting", transport: ti });
        const id = cmd.sub;
        let sub: DoorbellSubscription;
        try {
          sub = t.listen((e) => this.#onBellEvent(b, id, ti, e));
        } catch (e) {
          this.#emit({ type: "error", context: "listen", error: e });
          b.queue.push({ type: "transport", event: { type: "closed", sub: id } });
          return;
        }
        b.subs.set(id, { transport: ti, sub, subscribed: false });
        return;
      }
      case "keepalive":
        b.subs.get(cmd.sub)?.sub.keepalive();
        return;
      case "close": {
        const s = b.subs.get(cmd.sub);
        b.subs.delete(cmd.sub);
        if (s === undefined) return;
        s.sub.close();
        this.#protocol({ kind: "listenClosed", transport: s.transport, close: { code: 1000, error: undefined, local: true, reason: "" } });
        return;
      }
      case "publish": {
        const ti = cmd.transport;
        const t = b.transports[ti];
        if (t === undefined || b.notOffered.has(ti)) return;
        let sent: Promise<void> | undefined;
        if (t.capabilities.publishNeedsSubscription) {
          const on = [...b.subs.values()].find((s) => s.transport === ti && s.subscribed && s.sub.ring !== undefined);
          sent = on?.sub.ring?.(cmd.ring);
        } else {
          sent = t.ring(cmd.ring);
        }
        sent?.then(
          () => this.#protocol({ kind: "ringSent", transport: ti }),
          (error: unknown) => this.#protocol({ kind: "ringFailed", transport: ti, error }),
        );
        return;
      }
      case "attemptNow": {
        this.#protocol({ kind: "attempt", reason: cmd.reason, until: cmd.until });
        if (cmd.until > this.#attemptUntil) {
          this.#attemptUntil = cmd.until;
          this.#armAttemptEnd();
        }
        this.#reconcile();
        return;
      }
      case "fallbackSchedule":
        this.#setFallback(cmd.level);
        return;
      case "maxLevel": {
        const sched = this.#scheduler;
        if (sched === undefined || this.#fallback) return;
        try {
          sched.setMaxLevel(cmd.level);
        } catch {
          return;
        }
        this.#reportPresence();
        return;
      }
    }
  }

  #onBellEvent(b: Bell, sub: number, ti: number, e: DoorbellEvent): void {
    if (b.stopped) return;
    const s = b.subs.get(sub);
    switch (e.type) {
      case "subscribed":
        if (s !== undefined) s.subscribed = true;
        b.refused[ti] = 0;
        this.#protocol({ kind: "listenSubscribed", transport: ti, expiresAt: e.expiresAt });
        this.#feedBell({ type: "transport", event: { type: "subscribed", sub, expiresAt: e.expiresAt } });
        return;
      case "delivered":
        this.#feedBell({ type: "transport", event: { type: "delivered", sub, bytes: e.bytes } });
        return;
      case "keepaliveAnswered":
        this.#feedBell({ type: "transport", event: { type: "keepaliveAnswered", sub } });
        return;
      case "closed": {
        b.subs.delete(sub);
        this.#protocol({ kind: "listenClosed", transport: ti, close: e.close });
        if (s !== undefined && !s.subscribed && !e.close.local) {
          b.refused[ti] = (b.refused[ti] ?? 0) + 1;
          // A browser cannot read why a handshake failed: after a refused
          // Listen and its retry, ask the relay what it offers (§4.5).
          if (b.refused[ti] === 2) this.#askDoorbellInfo(b, ti);
        }
        this.#feedBell({ type: "transport", event: { type: "closed", sub } });
        return;
      }
    }
  }

  #askDoorbellInfo(b: Bell, ti: number): void {
    const t = b.transports[ti];
    if (!(t instanceof RelayDoorbell)) return;
    t.info().then(
      (info) => {
        if (b.stopped) return;
        if (info !== undefined && info.protocols.includes(PROTOCOL_DOORBELL)) {
          this.#protocol({ kind: "doorbellInfo", transport: ti, state: "up" });
          return;
        }
        this.#protocol({ kind: "doorbellInfo", transport: ti, state: "notOffered" });
        b.notOffered.add(ti);
        if (b.notOffered.size < b.transports.length) return;
        // No transport left: the doorbell is given up. On demand, nothing
        // would bring the peers together any more: fall back to the schedule.
        this.#feedBell({ type: "giveUp" });
        if (this.#mode === "onDemand" && !this.#stopped) {
          if (this.#scheduleTimer !== undefined) this.#timers.clearTimeout(this.#scheduleTimer);
          this.#scheduleTimer = undefined;
          this.#fallback = false;
          this.#inWindow = false;
          this.#mode = "schedule";
          this.#startSchedule(b.machine.config.normalLevel);
          this.#planWindow();
        }
      },
      () => {
        if (!b.stopped) this.#protocol({ kind: "doorbellInfo", transport: ti, state: "unavailable" });
      },
    );
  }

  /** The peer connection's health, told to the doorbell once handover is done (specs/doorbell.md §6.7). */
  #onHealth(generation: number, health: Health): void {
    const b = this.#bell;
    if (b === undefined || !b.handover || generation !== this.session.generation) return;
    this.#feedBell({ type: "peerConnection", health });
  }

  // -------------------------------------------------------------------------
  // Session outputs.

  #pump(): void {
    for (let o = this.session.pollOutput(); o !== undefined; o = this.session.pollOutput()) this.#act(o);
    if (this.#timer !== undefined) this.#timers.clearTimeout(this.#timer);
    this.#timer = undefined;
    const t = this.session.pollTimeout();
    if (t !== undefined && !this.#stopped) {
      this.#timer = this.#timers.setTimeout(() => {
        this.#timer = undefined;
        this.#safely("timeout", () => this.session.handleTimeout());
        this.#pump();
      }, Math.min(Math.max(0, t - this.#clock()), MAX_TIMER));
    }
    this.#reconcile();
    this.#syncBell();
  }

  #fail(generation: number, context: string, error: unknown): void {
    this.#emit({ type: "error", context, error });
    this.#safely(context, () => this.session.handlePeerConnectionFailed(generation));
    this.#pump();
  }

  /** Leaves the relay until `until` after role contention (spec §13.2), then connects again. */
  #pause(until: number): void {
    this.#pausedUntil = until;
    this.#closeRelay();
    if (this.#reconnectTimer !== undefined) this.#timers.clearTimeout(this.#reconnectTimer);
    this.#reconnectTimer = undefined;
    if (this.#pauseTimer !== undefined) this.#timers.clearTimeout(this.#pauseTimer);
    this.#pauseTimer = this.#timers.setTimeout(() => {
      this.#pauseTimer = undefined;
      this.#pausedUntil = undefined;
      if (this.#stopped) return;
      this.#safely("timeout", () => this.session.handleTimeout()); // the session leaves its back-off
      this.#pump();
      if (this.#scheduler !== undefined) this.#planWindow();
      else if (this.#openHandles() === 0) this.#openConnection();
    }, Math.min(Math.max(0, until - this.#clock()), MAX_TIMER));
  }

  #act(o: SessionOutput): void {
    switch (o.type) {
      case "relaySend":
        this.#relaySend(o.envelope);
        return;
      case "signalingSend":
        this.#safely("signaling-send", () => this.#peers.get(this.session.generation)?.sendSignaling(o.envelope));
        return;
      case "createPeerConnection": {
        const gen = o.generation;
        // Nothing thrown here may escape into the data channel's or the peer connection's callbacks.
        const handlers: PeerConnectionHandlers = {
          onLocalCandidate: (c) => {
            this.#safely("local-candidate", () => this.session.handleLocalCandidate(gen, c));
            this.#pump();
          },
          onSignalingOpen: () => {
            this.#safely("signaling-open", () => this.session.handleSignalingOpen(gen));
            this.#pump();
          },
          onSignalingMessage: (b) => {
            this.#safely("signaling-message", () => this.session.handleSignalingMessage(b));
            this.#pump();
          },
          onFailed: (reason) => this.#fail(gen, "peer-connection", new Error(reason)),
          onHealth: (health) => this.#onHealth(gen, health),
        };
        try {
          this.#peers.set(gen, this.#o.peerConnections(handlers));
        } catch (e) {
          this.#fail(gen, "peer-connection", e);
        }
        return;
      }
      case "createOffer": {
        const gen = o.generation;
        const pc = this.#peers.get(gen);
        pc?.createOffer().then(
          (sdp) => {
            this.#safely("local-offer", () => this.session.handleLocalOffer(gen, sdp));
            this.#pump();
          },
          (e: unknown) => this.#fail(gen, "create-offer", e),
        );
        return;
      }
      case "acceptOffer": {
        const gen = o.generation;
        const pc = this.#peers.get(gen);
        pc?.setRemote({ type: "offer", sdp: o.sdp })
          .then(() => pc.createAnswer())
          .then(
            (sdp) => {
              this.#safely("local-answer", () => this.session.handleLocalAnswer(gen, sdp));
              this.#pump();
            },
            (e: unknown) => this.#fail(gen, "accept-offer", e),
          );
        return;
      }
      case "acceptAnswer": {
        const gen = o.generation;
        this.#peers
          .get(gen)
          ?.setRemote({ type: "answer", sdp: o.sdp })
          .catch((e: unknown) => this.#fail(gen, "accept-answer", e));
        return;
      }
      case "addCandidates":
        this.#peers
          .get(o.generation)
          ?.addCandidates(o.candidates)
          .catch((e: unknown) => this.#emit({ type: "error", context: "add-candidates", error: e }));
        return;
      case "closePeerConnection":
        this.#peers.get(o.generation)?.close();
        this.#peers.delete(o.generation);
        return;
      case "closeRelay":
        this.#relayDone = true;
        this.#closeRelay();
        if (this.session.phase === "connected") {
          const pc = this.#peers.get(this.session.generation);
          if (pc !== undefined) this.#emit({ type: "connected", peer: pc });
        }
        return;
      case "pauseRelay":
        this.#pause(o.until);
        return;
      case "application":
        this.#emit({ type: "application", data: o.data });
        return;
      case "peerClosed":
        this.#emit({ type: "peerClosed", code: o.code, reason: o.reason });
        return;
      case "event": {
        const ev = o.event;
        this.#emit({ type: "session", event: ev });
        if (ev.type === "protocol") this.#emit({ type: "protocol", event: ev.event });
        else if (ev.type === "roleContention") this.#emit({ type: "roleContention", backOffUntil: ev.backOffUntil });
        else if (ev.type === "sas") this.#emit({ type: "sas", code: ev.code });
        else if (ev.type === "sasFailed") this.#emit({ type: "sasFailed", reason: ev.reason });
        if (ev.type === "abandoned" && this.#scheduler !== undefined) {
          // Waiting restarts at level 0 after an abandoned negotiation (presence-schedule.md §3).
          this.#scheduler.reset(this.#clock() / 1000);
          this.#inWindow = false;
          this.#planWindow();
        }
        return;
      }
    }
  }
}

function isRouteList(t: RelayTransport | readonly RelayRoute[]): t is readonly RelayRoute[] {
  return Array.isArray(t);
}

// ---------------------------------------------------------------------------
// Browser adapter.

/** Options for {@link rtcPeerConnectionFactory}. */
export interface RtcAdapterOptions {
  /** Configuration for `new RTCPeerConnection(configuration)` (ICE servers: siggy provides no TURN). */
  readonly configuration?: RTCConfiguration | undefined;
  /** Creates the connection instead, for example with a polyfill. */
  readonly create?: (() => RTCPeerConnection) | undefined;
  /** Called with each new connection before negotiation: add tracks and data channels here. */
  readonly onCreate?: ((pc: RTCPeerConnection) => void) | undefined;
}

/** The doorbell's reading of an ICE connection state (specs/doorbell.md §6.7). */
export function healthOfIceState(state: RTCIceConnectionState): Health | undefined {
  switch (state) {
    case "connected":
    case "completed":
      return "well";
    case "disconnected":
      return "unwell";
    case "failed":
    case "closed":
      return "failed";
    default:
      return undefined;
  }
}

/** A {@link PeerConnectionPort} over a browser `RTCPeerConnection`. */
export class RtcPeerConnectionPort implements PeerConnectionPort {
  readonly pc: RTCPeerConnection;
  readonly channel: RTCDataChannel;
  #queued: Candidate[] = [];
  #closed = false;

  constructor(pc: RTCPeerConnection, handlers: PeerConnectionHandlers) {
    this.pc = pc;
    this.channel = pc.createDataChannel(SIGNALING_CHANNEL.label, {
      negotiated: SIGNALING_CHANNEL.negotiated,
      id: SIGNALING_CHANNEL.id,
      ordered: SIGNALING_CHANNEL.ordered,
    });
    this.channel.binaryType = "arraybuffer";
    pc.onicecandidate = (ev) => {
      const c = ev.candidate?.toJSON();
      handlers.onLocalCandidate(
        c === undefined
          ? { candidate: "" }
          : { candidate: c.candidate ?? "", sdpMid: c.sdpMid ?? null, sdpMLineIndex: c.sdpMLineIndex ?? null, usernameFragment: c.usernameFragment ?? null },
      );
    };
    this.channel.onopen = () => handlers.onSignalingOpen();
    // The session ends with the signaling data channel (spec §10.1, §14).
    this.channel.onclose = () => {
      if (!this.#closed) handlers.onFailed("signaling data channel closed");
    };
    this.channel.onmessage = (ev: MessageEvent) => {
      const data: unknown = ev.data;
      if (data instanceof ArrayBuffer) handlers.onSignalingMessage(new Uint8Array(data));
    };
    pc.onconnectionstatechange = () => {
      if ((pc.connectionState === "failed" || pc.connectionState === "closed") && !this.#closed) handlers.onFailed(`peer connection ${pc.connectionState}`);
    };
    // ICE `disconnected` comes seconds before `failed`: the doorbell listens
    // and rings again on it (specs/doorbell.md §6.7).
    pc.addEventListener("iceconnectionstatechange", () => {
      const health = healthOfIceState(pc.iceConnectionState);
      if (health !== undefined && !this.#closed) handlers.onHealth?.(health);
    });
  }

  async createOffer(): Promise<string> {
    const offer = await this.pc.createOffer();
    await this.pc.setLocalDescription(offer);
    return this.pc.localDescription?.sdp ?? offer.sdp ?? "";
  }

  async createAnswer(): Promise<string> {
    const answer = await this.pc.createAnswer();
    await this.pc.setLocalDescription(answer);
    return this.pc.localDescription?.sdp ?? answer.sdp ?? "";
  }

  async setRemote(description: { readonly type: "offer" | "answer"; readonly sdp: string }): Promise<void> {
    await this.pc.setRemoteDescription({ type: description.type, sdp: description.sdp });
    const queued = this.#queued.splice(0);
    await this.addCandidates(queued);
  }

  async addCandidates(candidates: readonly Candidate[]): Promise<void> {
    if (this.pc.remoteDescription === null) {
      this.#queued.push(...candidates);
      return;
    }
    for (const c of candidates) {
      try {
        if (c.candidate === "") await this.pc.addIceCandidate();
        else
          await this.pc.addIceCandidate({
            candidate: c.candidate,
            sdpMid: c.sdpMid ?? null,
            sdpMLineIndex: c.sdpMLineIndex ?? null,
            usernameFragment: c.usernameFragment ?? null,
          });
      } catch {
        // A candidate the browser rejects is skipped.
      }
    }
  }

  sendSignaling(envelope: Uint8Array): void {
    if (this.channel.readyState === "open") this.channel.send(new Uint8Array(envelope));
  }

  close(): void {
    this.#closed = true;
    try {
      this.channel.close();
      this.pc.close();
    } catch {
      // Already closed.
    }
  }
}

/** A {@link PeerConnectionFactory} creating browser `RTCPeerConnection`s with the signaling channel (spec §14). */
export function rtcPeerConnectionFactory(options: RtcAdapterOptions = {}): PeerConnectionFactory {
  return (handlers) => {
    const pc = options.create?.() ?? new RTCPeerConnection(options.configuration);
    const port = new RtcPeerConnectionPort(pc, handlers);
    options.onCreate?.(pc);
    return port;
  };
}

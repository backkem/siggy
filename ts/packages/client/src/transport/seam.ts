/**
 * The seam between protocols and what carries them (specs/transports.md).
 *
 * siggy has two protocols, the signaller and the doorbell, and neither
 * depends on what carries it. A transport declares what it can do in
 * {@link Capabilities} (§3). The signaller's transports are the
 * {@link RelayTransport}s of `transport.ts`, unchanged on the wire; the
 * doorbell's are {@link DoorbellTransport}s, here. The sans-IO machines
 * (`Session`, `Doorbell`) never call a transport: the driver executes their
 * outputs through these interfaces.
 *
 * The shape follows TypeScript's habits rather than the Rust trait's
 * (`siggy-client`, `transport::seam`): events arrive through a callback, as
 * for {@link RelayTransport.connect}, instead of a stream to poll.
 *
 * @module
 */

import type { UnixTime } from "../proto/types.js";
import type { RelayClose } from "./transport.js";

/** Which protocols a transport carries (specs/transports.md §3 "protocols"). */
export interface Protocols {
  /** The signaller (core §12): Connect and Send. */
  readonly signaller: boolean;
  /** The doorbell (specs/doorbell.md): Listen and Ring, or their mapping. */
  readonly doorbell: boolean;
}

/** How long one subscription may be held (specs/transports.md §3 "hold"). */
export type Hold =
  /** Granted per subscription by admission: at least `min` seconds; `expiresAt` says how long. */
  | { readonly kind: "granted"; readonly min: number }
  /** No stated limit; the service may close at any time. */
  | { readonly kind: "unstated" };

/** Who keeps an idle subscription alive and finds out that it died (specs/transports.md §3 "keepalive"). */
export type Keepalive =
  /** WebSocket ping frames from the client (native clients). */
  | { readonly kind: "protocolPing" }
  /** A message the service answers, at most once per `minInterval` seconds (`{"type":"ping"}` → `{"type":"pong"}`). */
  | { readonly kind: "answeredMessage"; readonly minInterval: number }
  /** The transport itself (QUIC). */
  | { readonly kind: "transportManaged" }
  /** None: subscriptions are short. */
  | { readonly kind: "none" };

/** What holding a subscription costs whoever runs the transport (specs/transports.md §3 "wait cost"). */
export interface WaitCost {
  /** Each subscription is admitted, and paid for, separately. */
  readonly perSubscription: boolean;
  /** Holding an idle subscription costs by the hour. */
  readonly perHourHeld: boolean;
  /** Each keepalive costs. */
  readonly perKeepalive: boolean;
}

/** What a transport declares (specs/transports.md §3). */
export interface Capabilities {
  readonly protocols: Protocols;
  readonly hold: Hold;
  /** It confirms when a subscription is active (`subscribed`). */
  readonly confirmsSubscription: boolean;
  /** A publish needs a confirmed subscription on the same connection (WebTransport Send, Nostr); otherwise it is a request of its own. */
  readonly publishNeedsSubscription: boolean;
  /** The largest message it takes, in bytes. */
  readonly maxPayload: number;
  readonly keepalive: Keepalive;
  readonly waitCost: WaitCost;
}

/** Events of one doorbell subscription, in order; `closed` is always the last. */
export type DoorbellEvent =
  /** The subscription is active until `expiresAt` (seconds). */
  | { readonly type: "subscribed"; readonly expiresAt: UnixTime }
  /** Bytes delivered: a ring, or anything else; the receiver checks them (specs/doorbell.md §5.3). */
  | { readonly type: "delivered"; readonly bytes: Uint8Array }
  /** A keepalive was answered. */
  | { readonly type: "keepaliveAnswered" }
  /** The subscription ended, or could not be made. */
  | { readonly type: "closed"; readonly close: RelayClose };

/** One subscription on a doorbell transport, held for as long as the transport grants. */
export interface DoorbellSubscription {
  /** Sends one keepalive; its answer comes as `keepaliveAnswered`. */
  keepalive(): void;
  /** A ring on this subscription's connection, for transports that need one (`publishNeedsSubscription`). */
  ring?(ring: Uint8Array): Promise<void>;
  /** Closes the subscription. Idempotent; no `closed` event follows a local close. */
  close(): void;
}

/** A transport that carries rings (specs/transports.md §5). */
export interface DoorbellTransport {
  readonly capabilities: Capabilities;
  /**
   * Subscribes with a long hold. Returns at once; every outcome, a refusal
   * included, arrives through `onEvent`.
   */
  listen(onEvent: (event: DoorbellEvent) => void): DoorbellSubscription;
  /** Publishes one ring as a request of its own (`publishNeedsSubscription` false). Rejects with a `SiggyError` when refused. */
  ring(ring: Uint8Array): Promise<void>;
}

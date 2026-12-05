/**
 * The client's relay transport port (spec §12.1; plan §4 `RelayTransport`).
 *
 * A transport speaks one binding. The session and driver only see logical
 * operations: Info, Connect (an event stream) and Send.
 *
 * @module
 */

import type { ErrorCode } from "../proto/errors.js";
import type { Info } from "../proto/info.js";
import type { RequestAuth } from "../proto/request.js";
import type { UnixTime } from "../proto/types.js";

/** Events of one Connect (spec §12.1). */
export type RelayEvent =
  /** The subscription is active; the relay closes the connection at `expiresAt` (spec §15). */
  | { readonly type: "subscribed"; readonly expiresAt: UnixTime }
  /** An envelope published to this connection's channel, byte for byte. */
  | { readonly type: "deliver"; readonly envelope: Uint8Array }
  /** The connection ended. Always the last event. */
  | { readonly type: "closed"; readonly close: RelayClose };

/** How a connection ended. */
export interface RelayClose {
  /**
   * The close code: 1000 (WebSocket) or 0 (WebTransport) for a normal close,
   * a spec §12.2 close code, or a platform code such as 1006 when the handshake
   * failed and the platform hides the reason (binding-https-ws.md §5).
   */
  readonly code: number;
  /** The protocol error, when the close code maps to one (spec §12.2). */
  readonly error: ErrorCode | undefined;
  /** True when the client closed the connection itself. */
  readonly local: boolean;
  /** Free-form reason, for diagnostics only. */
  readonly reason: string;
}

/** Callbacks for connection events, as an alternative to iterating {@link RelayConnection.events}. */
export type RelayEventHandler = (event: RelayEvent) => void;

/** One Connect: a subscription to the peer's inbound channel (spec §12.1). */
export interface RelayConnection {
  /** Connection events, in order; the iteration ends after `closed`. Single consumer. */
  readonly events: AsyncIterable<RelayEvent>;
  /** Resolves when the connection has ended. */
  readonly closed: Promise<RelayClose>;
  /**
   * Sends one envelope (spec §12.1 Send). `auth` authenticates a Send of
   * exactly these bytes. Resolves to the relay's `message_id`; rejects with
   * a `SiggyError` carrying the error code.
   */
  send(auth: RequestAuth, envelope: Uint8Array): Promise<string>;
  /** Closes the connection. Idempotent. */
  close(): void;
}

/** Options for {@link RelayTransport.connect}. */
export interface ConnectOptions {
  /** Called for every event, before it is queued on `events`. */
  readonly onEvent?: RelayEventHandler | undefined;
  readonly signal?: AbortSignal | undefined;
}

/**
 * The outcome of {@link RelayTransport.probe}: whether the relay answered at
 * all, and its clock where the binding exposes it (binding-https-ws.md §5, §8).
 */
export interface RelayProbe {
  /** False when the relay could not be reached: a connection failure (spec §13). */
  readonly reachable: boolean;
  /** The HTTP status of the answer, where the binding is HTTP. */
  readonly status?: number | undefined;
  /** The relay's `Date`, in milliseconds since the epoch, where the binding carries it. Diagnostic only (spec §9). */
  readonly date?: number | undefined;
}

/** A relay reachable over one binding (spec §12.4). */
export interface RelayTransport {
  /** Binding id (spec §2.1). */
  readonly binding: number;
  /** The relay base URL, for example `"https://relay.example"`. */
  readonly baseUrl: string;
  /** `Info` (spec §12.3), or `undefined` when the relay does not offer it. */
  info(): Promise<Info | undefined>;
  /**
   * Connect (spec §12.1). `auth` authenticates a Connect for the room security
   * scheme `scheme`. Resolves once the connection is established at the
   * transport level; `subscribed` follows as an event.
   */
  connect(scheme: string, auth: RequestAuth, options?: ConnectOptions): Promise<RelayConnection>;
  /**
   * Checks whether the relay is reachable, after a Connect failed without an
   * error code (spec §13; binding-https-ws.md §5: `GET /v1/info`, where any
   * HTTP answer, even 404, shows the relay is up). Optional; without it, a
   * failed handshake counts as a connection failure. Never throws.
   */
  probe?(): Promise<RelayProbe>;
}

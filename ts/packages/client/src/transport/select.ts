/**
 * Picks the relay a client uses from its bundle's hints (spec §13).
 *
 * @module
 */

import { Binding, type RelayHint } from "../e2e/bundle.js";
import { InsecureTransportError } from "./security.js";
import type { RelayTransport } from "./transport.js";
import { WebSocketTransport, type WebSocketTransportOptions } from "./websocket.js";
import { WebTransportTransport, type WebTransportTransportOptions } from "./webtransport.js";

/** Options for {@link selectRelay} and {@link selectRelays}. */
export interface SelectRelayOptions {
  /** Bindings this client supports; by default detected from the platform's globals. */
  readonly bindings?: readonly number[] | undefined;
  readonly webSocket?: WebSocketTransportOptions | undefined;
  readonly webTransport?: WebTransportTransportOptions | undefined;
  /** Called for each hint refused because of its URL (spec §4.1), for diagnostics. */
  readonly onRefused?: ((hint: RelayHint, error: InsecureTransportError) => void) | undefined;
}

/** A usable hint and its transport. */
export interface SelectedRelay {
  readonly hint: RelayHint;
  readonly transport: RelayTransport;
}

/** The bindings the current platform supports: WebTransport (1) and HTTPS + WebSocket (0). */
export function supportedBindings(): number[] {
  const g = globalThis as { WebTransport?: unknown; WebSocket?: unknown; fetch?: unknown };
  const out: number[] = [];
  if (typeof g.WebTransport === "function") out.push(Binding.WebTransport);
  if (typeof g.WebSocket === "function" && typeof g.fetch === "function") out.push(Binding.HttpsWs);
  return out;
}

/**
 * True when two hints belong to the same deployment: their `base_url`s are
 * equal, ignoring one trailing slash (spec §13 "Hints with the same
 * `base_url` belong to the same deployment").
 */
export function sameDeployment(a: string, b: string): boolean {
  return a.replace(/\/$/, "") === b.replace(/\/$/, "");
}

function transportFor(hint: RelayHint, options: SelectRelayOptions): RelayTransport | undefined {
  try {
    if (hint.binding === Binding.HttpsWs) return new WebSocketTransport(hint.baseUrl, options.webSocket);
    if (hint.binding === Binding.WebTransport) return new WebTransportTransport(hint.baseUrl, options.webTransport);
  } catch (e) {
    if (!(e instanceof InsecureTransportError)) throw e;
    if (e.reason === "insecure-context") throw e;
    options.onRefused?.(hint, e);
  }
  return undefined;
}

/**
 * Every usable hint of the deployment a client uses (spec §13), in bundle
 * order: the first hint whose binding this client supports and whose URL it
 * accepts, followed by the later hints with the same `base_url`, for hint
 * fallback. Hints of other deployments are never included. Hints with a
 * refused URL are skipped (spec §4.1).
 */
export function selectRelays(hints: readonly RelayHint[], options: SelectRelayOptions = {}): SelectedRelay[] {
  const supported = options.bindings ?? supportedBindings();
  const out: SelectedRelay[] = [];
  for (const hint of hints) {
    if (!supported.includes(hint.binding)) continue;
    if (out.length > 0 && !sameDeployment(out[0]!.hint.baseUrl, hint.baseUrl)) continue;
    const transport = transportFor(hint, options);
    if (transport !== undefined) out.push({ hint, transport });
  }
  return out;
}

/**
 * The first hint whose binding this client supports, with a transport for it
 * (spec §13: "Each client uses the first `RelayHint` whose binding it
 * supports"). `undefined` when none fits.
 */
export function selectRelay(hints: readonly RelayHint[], options: SelectRelayOptions = {}): SelectedRelay | undefined {
  return selectRelays(hints, options)[0];
}

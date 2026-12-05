/**
 * Relay configuration: where the relay's bindings live and which one this
 * browser uses.
 *
 * - `VITE_SIGGY_WS_URL`: HTTPS + WebSocket base URL. Default
 *   `http://127.0.0.1:4443`, the standalone relay's plain loopback listener
 *   (`siggy-relay --trust-proxy loopback`); browsers allow `ws://` to
 *   loopback from a `http://localhost` page.
 * - `VITE_SIGGY_WT_URL`: WebTransport base URL. Default
 *   `https://127.0.0.1:4433` (the relay's `--wt-listen` default), used only
 *   when a certificate hash is known or the URL was set explicitly.
 * - `VITE_SIGGY_CERT_HASH`: hex SHA-256 of a self-signed development
 *   certificate, as printed by `siggy-relay --dev-cert`, passed as
 *   `serverCertificateHashes`.
 *
 * In development builds only (`import.meta.env.DEV`), the query parameters
 * `?binding=auto|ws|wt` and `?certHash=<hex>` override the stored binding
 * choice and the build-time hash, which helps when the relay restarts with a
 * fresh certificate. Production builds ignore both (W3C-F11): a crafted link
 * must not pin a certificate or pick a binding.
 *
 * @module
 */

import { Binding, sameDeployment, selectRelay, supportedBindings, type CertificateHash, type RelayHint, type SelectRelayOptions } from "@siggy/client";

import { fromHex } from "./bytes.js";
import { configuredRelayUrls, nonEmpty } from "./relay-urls.js";

/** Which relay binding this browser uses. */
export type BindingChoice = "auto" | "ws" | "wt";

/** Where the relay is reachable. */
export interface RelayConfig {
  /** HTTPS + WebSocket base URL (binding 0). */
  readonly wsUrl: string;
  /** WebTransport base URL (binding 1), when usable from this page. */
  readonly wtUrl: string | undefined;
  /** Pinned certificate hash for a self-signed WebTransport relay. */
  readonly certHash: Uint8Array<ArrayBuffer> | undefined;
}

const BINDING_KEY = "siggy.example.binding";

/** Query parameters are honored in development builds only (W3C-F11). */
function devParam(search: string, name: string): string | undefined {
  if (!import.meta.env.DEV) return undefined;
  return nonEmpty(new URLSearchParams(search).get(name));
}

function parseHash(hex: string | undefined): Uint8Array<ArrayBuffer> | undefined {
  const clean = hex?.trim().replace(/[:\s]/g, "").toLowerCase();
  if (clean === undefined || clean === "") return undefined;
  if (!/^[0-9a-f]{64}$/.test(clean)) {
    console.warn("siggy example: ignoring a certificate hash that is not 64 hex digits");
    return undefined;
  }
  const bytes = fromHex(clean);
  const out = new Uint8Array(new ArrayBuffer(bytes.length));
  out.set(bytes);
  return out;
}

/** The relay configuration from Vite env variables (and, in development, query overrides). */
export function relayConfig(search: string = location.search): RelayConfig {
  const env = import.meta.env;
  const certHash = parseHash(devParam(search, "certHash") ?? env.VITE_SIGGY_CERT_HASH);
  return { ...configuredRelayUrls(env, certHash !== undefined), certHash };
}

function isChoice(s: string | null | undefined): s is BindingChoice {
  return s === "auto" || s === "ws" || s === "wt";
}

/** The binding choice: `?binding=` first (development only), then the stored choice, then `auto`. */
export function bindingChoice(search: string = location.search): BindingChoice {
  const fromQuery = devParam(search, "binding");
  if (isChoice(fromQuery)) return fromQuery;
  try {
    const stored = localStorage.getItem(BINDING_KEY);
    if (isChoice(stored)) return stored;
  } catch {
    // Storage unavailable: use the default.
  }
  return "auto";
}

/** Remembers the binding choice for later visits. It is not a secret. */
export function storeBindingChoice(choice: BindingChoice): void {
  try {
    localStorage.setItem(BINDING_KEY, choice);
  } catch {
    // Not persisted; the choice still applies to this page.
  }
}

/**
 * The relay hints both bundles carry, in preference order (spec §13): the
 * WebTransport listener first when configured, then HTTPS + WebSocket, which
 * works in every browser. Both are the same standalone relay, so peers on
 * different bindings still meet (host-standalone.md §4).
 */
export function relayHints(config: RelayConfig): RelayHint[] {
  const hints: RelayHint[] = [];
  if (config.wtUrl !== undefined) hints.push({ binding: Binding.WebTransport, baseUrl: config.wtUrl });
  hints.push({ binding: Binding.HttpsWs, baseUrl: config.wsUrl });
  return hints;
}

/** Relay selection options for `SignalingDriver.fromBundle` honoring the binding choice. */
export function relaySelection(config: RelayConfig, choice: BindingChoice): SelectRelayOptions {
  const platform = supportedBindings();
  let bindings: number[];
  switch (choice) {
    case "ws":
      bindings = [Binding.HttpsWs];
      break;
    case "wt":
      bindings = [Binding.WebTransport];
      break;
    case "auto":
      // WebTransport only when this page can reach it (a hash or a real certificate).
      bindings = platform.filter((b) => b !== Binding.WebTransport || config.wtUrl !== undefined);
      break;
  }
  const hashes: CertificateHash[] | undefined = config.certHash === undefined ? undefined : [{ algorithm: "sha-256", value: config.certHash }];
  // Plain http: only when this build's own relay is the plain loopback listener;
  // the SDK refuses plain HTTP to any other host anyway (spec §4.1).
  const allowPlain = new URL(config.wsUrl).protocol === "http:";
  return { bindings, webSocket: { allowPlain }, webTransport: { serverCertificateHashes: hashes } };
}

/** The relay a bundle's hints lead to in this browser, if any. */
export interface RelayChoice {
  /** "HTTPS + WebSocket" or "WebTransport". */
  readonly binding: string;
  readonly baseUrl: string;
  /** `host[:port]`, what the UI shows. */
  readonly host: string;
  /** True when it is one of this app's configured relays (spec §19.5, TM-F-07). */
  readonly configured: boolean;
}

/** Which relay a bundle's hints lead to, and whether it is this app's own. Builds no connection. */
export function chosenRelay(hints: readonly RelayHint[], selection: SelectRelayOptions, config: RelayConfig): RelayChoice | undefined {
  const picked = selectRelay(hints, selection);
  if (picked === undefined) return undefined;
  const baseUrl = picked.hint.baseUrl;
  const own = [config.wsUrl, config.wtUrl].filter((u): u is string => u !== undefined);
  return {
    binding: picked.hint.binding === Binding.WebTransport ? "WebTransport" : "HTTPS + WebSocket",
    baseUrl,
    host: new URL(baseUrl).host,
    configured: own.some((u) => sameDeployment(u, baseUrl)),
  };
}

/** A short, non-secret description of the relay a bundle's hints lead to. */
export function describeRelay(hints: readonly RelayHint[], selection: SelectRelayOptions): string {
  const picked = selectRelay(hints, selection);
  if (picked === undefined) return "no usable relay hint for this browser and binding choice";
  return `${picked.hint.binding === Binding.WebTransport ? "WebTransport" : "HTTPS + WebSocket"} ${picked.hint.baseUrl}`;
}

/** Whether this browser uses the doorbell (specs/doorbell.md). */
export type DoorbellChoice = "on" | "off";

const DOORBELL_KEY = "siggy.example.doorbell";

/**
 * The doorbell choice: `?doorbell=on|off` in development builds only, as
 * `?binding=` (W3C-F11: a link must not change how the app connects), then the
 * stored choice, then off. Both peers choose it on the start page; the
 * invitation carries nothing in its query.
 */
export function doorbellChoice(search: string = location.search): DoorbellChoice {
  const fromQuery = devParam(search, "doorbell");
  if (fromQuery === "on" || fromQuery === "off") return fromQuery;
  try {
    const stored = localStorage.getItem(DOORBELL_KEY);
    if (stored === "on" || stored === "off") return stored;
  } catch {
    // Storage unavailable: use the default.
  }
  return "off";
}

/** Remembers the doorbell choice for later visits. */
export function storeDoorbellChoice(choice: DoorbellChoice): void {
  try {
    localStorage.setItem(DOORBELL_KEY, choice);
  } catch {
    // Not persisted; the choice still applies to this page.
  }
}

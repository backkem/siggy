/**
 * Transport safety (spec §4.1, §19.5; binding-https-ws.md §1): relay base
 * URLs must be `https:`, plain HTTP is allowed only for a loopback relay in
 * development, and browser clients refuse to run in a non-secure context.
 *
 * @module
 */

/** Why a relay URL or the runtime was refused. */
export type InsecureTransportReason =
  /** `globalThis.isSecureContext` is false: the page itself can be rewritten on the wire (spec §19.5). */
  | "insecure-context"
  /** An `http:` base URL for a host other than loopback, or for loopback without `allowPlain`. */
  | "plain-url"
  /** Not an `https:` (or `http:`) URL of the form `scheme://host[:port][/prefix]`. */
  | "invalid-url";

/** A relay URL or runtime that the SDK refuses to use (spec §4.1, §19.5). */
export class InsecureTransportError extends Error {
  readonly reason: InsecureTransportReason;
  constructor(reason: InsecureTransportReason, message: string) {
    super(message);
    this.name = "InsecureTransportError";
    this.reason = reason;
  }
}

/**
 * True for the loopback hosts that may use plain HTTP during development
 * (spec §4.1, binding-https-ws.md §1): `localhost`, `127.0.0.0/8` and `[::1]`.
 * `hostname` is as `URL.hostname` gives it (IPv6 in brackets).
 */
export function isLoopbackHost(hostname: string): boolean {
  const h = hostname.toLowerCase().replace(/\.$/, "");
  if (h === "localhost" || h === "[::1]") return true;
  const m = /^(\d{1,3})\.(\d{1,3})\.(\d{1,3})\.(\d{1,3})$/.exec(h);
  if (m === null) return false;
  const octets = m.slice(1).map(Number);
  return octets.every((o) => o <= 255) && octets[0] === 127;
}

/** Options for {@link checkRelayUrl}. */
export interface RelayUrlOptions {
  /**
   * Accept `http:` for a loopback relay (development and tests only). Default
   * false. Plain HTTP to any other host is always refused.
   */
  readonly allowPlain?: boolean | undefined;
  /** False for bindings without a plaintext form, such as WebTransport: `https:` only. Default true. */
  readonly plainPossible?: boolean | undefined;
}

/**
 * Validates a relay hint's `base_url` (spec §4.1, binding-https-ws.md §1):
 * `https://host[:port][/prefix]`, without credentials, query or fragment;
 * `http:` only for a loopback host with `allowPlain`. Returns the parsed URL.
 * Throws {@link InsecureTransportError}.
 */
export function checkRelayUrl(baseUrl: string, options: RelayUrlOptions = {}): URL {
  let u: URL;
  try {
    u = new URL(baseUrl);
  } catch {
    throw new InsecureTransportError("invalid-url", "relay base URL is not a URL");
  }
  if (u.protocol !== "https:" && u.protocol !== "http:") {
    throw new InsecureTransportError("invalid-url", `relay base URL must be https:, not ${u.protocol}`);
  }
  if (u.hostname === "" || u.username !== "" || u.password !== "" || u.search !== "" || u.hash !== "" || /[?#]/.test(baseUrl)) {
    throw new InsecureTransportError("invalid-url", "relay base URL must be scheme://host[:port][/prefix]");
  }
  if (u.protocol === "http:") {
    if (options.plainPossible === false) throw new InsecureTransportError("plain-url", "this binding needs an https: relay URL");
    if (!isLoopbackHost(u.hostname)) throw new InsecureTransportError("plain-url", "plain http: relay URLs are refused except for loopback");
    if (options.allowPlain !== true) throw new InsecureTransportError("plain-url", "plain http: to a loopback relay needs allowPlain (development only)");
  }
  return u;
}

/**
 * Refuses to run in a non-secure browser context (spec §19.5). Runtimes
 * without `isSecureContext` (Node.js) pass.
 */
export function assertSecureContext(): void {
  if ((globalThis as { isSecureContext?: unknown }).isSecureContext === false) {
    throw new InsecureTransportError("insecure-context", "siggy refuses to run in a non-secure context: serve the page over https");
  }
}

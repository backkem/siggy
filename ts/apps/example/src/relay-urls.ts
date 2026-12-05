/**
 * The relay URLs this build is configured for, from its `VITE_SIGGY_*`
 * variables. Shared by the app (`relay.ts`) and the build's Content Security
 * Policy (`vite.config.ts`), so `connect-src` always names exactly the relays
 * the app uses. No imports: it also runs in Node when Vite loads its config.
 *
 * @module
 */

/** The standalone relay's plain loopback listener (`siggy-relay --trust-proxy loopback`). */
export const DEFAULT_WS_URL = "http://127.0.0.1:4443";
/** The relay's `--wt-listen` default. */
export const DEFAULT_WT_URL = "https://127.0.0.1:4433";

/** The build variables that name relays. */
export interface RelayEnv {
  readonly VITE_SIGGY_WS_URL?: string | undefined;
  readonly VITE_SIGGY_WT_URL?: string | undefined;
  readonly VITE_SIGGY_CERT_HASH?: string | undefined;
}

/** `s` trimmed, or `undefined` when empty. */
export function nonEmpty(s: string | null | undefined): string | undefined {
  const t = s?.trim();
  return t === undefined || t === "" ? undefined : t;
}

/**
 * The relay base URLs: HTTPS + WebSocket always, WebTransport when its URL
 * is set or a certificate hash is known (a self-signed relay is unreachable
 * over WebTransport without its hash).
 */
export function configuredRelayUrls(env: RelayEnv, certHashKnown = nonEmpty(env.VITE_SIGGY_CERT_HASH) !== undefined): { wsUrl: string; wtUrl: string | undefined } {
  const wsUrl = nonEmpty(env.VITE_SIGGY_WS_URL) ?? DEFAULT_WS_URL;
  const wtUrl = nonEmpty(env.VITE_SIGGY_WT_URL) ?? (certHashKnown ? DEFAULT_WT_URL : undefined);
  return { wsUrl, wtUrl };
}

/**
 * The CSP `connect-src` sources for the configured relays: each relay's
 * origin, and for the WebSocket binding also its `ws:`/`wss:` origin, which
 * an `http:`/`https:` source does not cover (CSP 3 scheme matching).
 */
export function relayConnectSources(env: RelayEnv): string[] {
  const { wsUrl, wtUrl } = configuredRelayUrls(env);
  const ws = new URL(wsUrl);
  const out = [ws.origin, `${ws.protocol === "https:" ? "wss:" : "ws:"}//${ws.host}`];
  if (wtUrl !== undefined) out.push(new URL(wtUrl).origin);
  return [...new Set(out)];
}

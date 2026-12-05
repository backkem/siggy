import { fileURLToPath } from "node:url";

import { POW_WORKER_SOURCE, TIMER_WORKER_SOURCE } from "@siggy/client";
import { defineConfig, loadEnv, type Plugin } from "vite";

import { relayConnectSources, type RelayEnv } from "./src/relay-urls.ts";
import { POW_WORKER_FILE, TIMER_WORKER_FILE, WORKER_POLICY } from "./src/worker-urls.ts";

/**
 * The Content Security Policy of production builds (W3C-F20, TM-F-07): only
 * this app's own script, connections only to itself and its configured
 * relays, workers only from its own origin, and no way to inject script
 * through DOM sinks (Trusted Types; the app never uses `innerHTML` or
 * similar). The one Trusted Types policy creates the URLs of the SDK's two
 * worker scripts and nothing else (`src/workers.ts`). `frame-ancestors` works
 * only as a response header, so the `<meta>` copy leaves it out. README.md
 * shows the header for real deployments.
 */
function contentSecurityPolicy(env: RelayEnv, forMeta: boolean): string {
  const directives = [
    "default-src 'self'",
    "script-src 'self'",
    "worker-src 'self'",
    `connect-src 'self' ${relayConnectSources(env).join(" ")}`,
    "object-src 'none'",
    "base-uri 'none'",
    "form-action 'none'",
    "require-trusted-types-for 'script'",
    `trusted-types ${WORKER_POLICY}`,
  ];
  if (!forMeta) directives.push("frame-ancestors 'self'");
  return directives.join("; ");
}

/** Puts the policy into `index.html` of production builds; the dev server needs inline styles and scripts for hot reload. */
function cspMeta(env: RelayEnv): Plugin {
  return {
    name: "siggy-example-csp",
    apply: "build",
    transformIndexHtml: () => [{ tag: "meta", attrs: { "http-equiv": "Content-Security-Policy", content: contentSecurityPolicy(env, true) }, injectTo: "head-prepend" }],
  };
}

/**
 * Serves the SDK's worker scripts from this origin: emitted into production
 * builds, and answered by the dev server. Same-origin scripts need no `blob:`
 * in `worker-src`.
 */
function sdkWorkers(): Plugin {
  const files: Record<string, string> = { [POW_WORKER_FILE]: POW_WORKER_SOURCE, [TIMER_WORKER_FILE]: TIMER_WORKER_SOURCE };
  return {
    name: "siggy-example-workers",
    configureServer(server) {
      server.middlewares.use((req, res, next) => {
        const source = files[(req.url ?? "").split("?")[0]?.replace(/^\//, "") ?? ""];
        if (source === undefined) return next();
        res.setHeader("content-type", "text/javascript");
        res.end(source);
      });
    },
    generateBundle() {
      for (const [fileName, source] of Object.entries(files)) this.emitFile({ type: "asset", fileName, source });
    },
  };
}

// Plain static app: no framework plugin. `localhost` (not 127.0.0.1) because
// WebAuthn needs a domain as RP ID.
export default defineConfig(({ mode }) => {
  // Includes VITE_* variables already set in the environment, as the e2e harness sets them.
  const all = loadEnv(mode, fileURLToPath(new URL(".", import.meta.url)), "VITE_");
  const env: RelayEnv = all;
  return {
    plugins: [cspMeta(env), sdkWorkers()],
    // The end-to-end test's second build only (`VITE_SIGGY_TEST_HOOKS=on`): `?passkeyRoot=` stands in for a
    // passkey that two browser profiles share. A build-time constant, so every other build drops that code.
    define: { __SIGGY_TEST_HOOKS__: JSON.stringify(all["VITE_SIGGY_TEST_HOOKS"] === "on") },
    server: { host: "localhost", port: 5173 },
    // `vite preview` serves the production build with the full policy as a header.
    preview: { host: "localhost", port: 4173, headers: { "Content-Security-Policy": contentSecurityPolicy(env, false) } },
    build: { target: "es2022", sourcemap: true },
  };
});

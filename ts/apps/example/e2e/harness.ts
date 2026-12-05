/**
 * End-to-end harness: the standalone relay (or the Workers host), the built app behind
 * `vite preview`, and the system Chromium driven by playwright-core.
 */

import { execFileSync, spawn, type ChildProcess } from "node:child_process";
import { randomBytes } from "node:crypto";
import { appendFileSync, mkdirSync, mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { createServer } from "node:net";
import { tmpdir } from "node:os";
import { dirname, join, resolve } from "node:path";
import { createInterface } from "node:readline";
import { fileURLToPath } from "node:url";

import { chromium, type Browser } from "playwright-core";
import { build, preview, type PreviewServer } from "vite";

export const APP_DIR = resolve(fileURLToPath(new URL("..", import.meta.url)));
export const REPO_ROOT = resolve(APP_DIR, "../../..");
export const CHROMIUM = process.env["CHROMIUM_PATH"] ?? "/usr/bin/chromium";

/** A free TCP port on loopback (also used for the relay's UDP port: a race-free guarantee is not needed here). */
export function freePort(): Promise<number> {
  return new Promise((ok, fail) => {
    const srv = createServer();
    srv.unref();
    srv.on("error", fail);
    srv.listen(0, "127.0.0.1", () => {
      const addr = srv.address();
      const port = typeof addr === "object" && addr !== null ? addr.port : 0;
      srv.close(() => ok(port));
    });
  });
}

export interface Relay {
  readonly wsUrl: string;
  readonly wtUrl: string;
  readonly certHash: string;
  stop(): Promise<void>;
}

/**
 * Builds (if needed) and starts `siggy-relay`: plain ws on loopback plus
 * WebTransport with a dev certificate. `extra` adds flags, for example
 * `--pow-bits 8` for a relay that requires proof of work.
 */
export async function startRelay(extra: readonly string[] = []): Promise<Relay> {
  const targetDir = process.env["CARGO_TARGET_DIR"] ?? join(REPO_ROOT, "target");
  execFileSync("cargo", ["build", "--quiet", "-p", "siggy-host-standalone", "--bin", "siggy-relay"], { cwd: REPO_ROOT, stdio: "inherit" });
  const wsPort = await freePort();
  const wtPort = await freePort();
  const child: ChildProcess = spawn(
    join(targetDir, "debug", "siggy-relay"),
    [
      "--trust-proxy",
      "loopback",
      "--ws-listen",
      `127.0.0.1:${wsPort}`,
      "--wt-listen",
      `127.0.0.1:${wtPort}`,
      "--dev-cert",
      // The doorbell (specs/doorbell-relay.md), for the doorbell flow.
      "--doorbell",
      // Several browser contexts share one source address in the test.
      "--connect-rate",
      "20",
      ...extra,
    ],
    { cwd: REPO_ROOT, stdio: ["ignore", "pipe", "pipe"], env: { ...process.env, RUST_LOG: process.env["RUST_LOG"] ?? "warn", NO_COLOR: "1" } },
  );
  const output: string[] = [];
  const certHash = await new Promise<string>((ok, fail) => {
    const timer = setTimeout(() => fail(new Error(`relay did not start:\n${output.join("\n")}`)), 30_000);
    child.once("exit", (code) => {
      clearTimeout(timer);
      fail(new Error(`relay exited with ${code}:\n${output.join("\n")}`));
    });
    child.stderr?.on("data", (d: Buffer) => output.push(d.toString()));
    createInterface({ input: child.stdout! }).on("line", (line) => {
      output.push(line);
      if (process.env["SIGGY_E2E_VERBOSE"] !== undefined) console.log(`[relay] ${line}`);
      const m = /^Certificate SHA-256: ([0-9a-f]{64})/.exec(line);
      if (m?.[1] !== undefined) {
        clearTimeout(timer);
        ok(m[1]);
      }
    });
  });
  child.removeAllListeners("exit");
  return {
    wsUrl: `http://127.0.0.1:${wsPort}`,
    wtUrl: `https://127.0.0.1:${wtPort}`,
    certHash,
    stop: () =>
      new Promise((ok) => {
        if (child.exitCode !== null) return ok();
        child.once("exit", () => ok());
        child.kill("SIGTERM");
      }),
  };
}

const E2E_RELAY = process.env["SIGGY_E2E_RELAY"] ?? "standalone";

/**
 * Which relay the end-to-end test runs against, from `SIGGY_E2E_RELAY`:
 * `standalone` (the default, both bindings); `cloudflare`, the Workers host
 * (`hosts/cloudflare`) under its local runtime, which serves HTTPS +
 * WebSocket only; or an `https://` base URL, a relay already deployed
 * (`remote`), HTTPS + WebSocket only, with whatever admission its offers ask.
 */
export const RELAY_HOST: "standalone" | "cloudflare" | "remote" = E2E_RELAY.startsWith("https://")
  ? "remote"
  : E2E_RELAY === "cloudflare"
    ? "cloudflare"
    : "standalone";

/** Starts the relay that `SIGGY_E2E_RELAY` names, or names the one deployed there. */
export function startAnyRelay(): Promise<Relay> {
  if (RELAY_HOST === "remote") return Promise.resolve(remoteRelay(E2E_RELAY));
  return RELAY_HOST === "cloudflare" ? startWorker() : startRelay();
}

/** A relay deployed at `base`: nothing to start or stop. */
function remoteRelay(base: string): Relay {
  return { wsUrl: base.replace(/\/+$/, ""), wtUrl: "", certHash: "", stop: () => Promise.resolve() };
}

/**
 * Builds the Workers host and runs it under `wrangler dev` (workerd) on
 * loopback. Needs worker-build and wasm-bindgen-cli (hosts/cloudflare/README.md);
 * no Cloudflare account. `.dev.vars`, which git ignores, is written on every
 * run: a made-up `K_CHANNEL`, and `POW_BITS` and `SEND_POW_BITS` at 0.
 */
export async function startWorker(): Promise<Relay> {
  const dir = join(REPO_ROOT, "hosts", "cloudflare");
  // A pnpm project of its own (its own lockfile and store): without the
  // settings this run of pnpm passes down to its scripts (npm_config_*).
  const env: NodeJS.ProcessEnv = Object.fromEntries(Object.entries(process.env).filter(([k]) => !k.toLowerCase().startsWith("npm_config_")));
  env["NO_COLOR"] = "1";
  env["CI"] = "true";
  env["WASM_BINDGEN_BIN"] ??= execFileSync("sh", ["-c", "command -v wasm-bindgen"]).toString().trim();
  execFileSync("pnpm", ["install", "--frozen-lockfile", "--silent"], { cwd: dir, stdio: "inherit", env });
  // Written on every run: a made-up K_CHANNEL, the objects' event log, and no proof of work, whatever
  // wrangler.toml ships (16 and 10 bits): the flows that test pow do it against a standalone relay.
  const devVars = join(dir, ".dev.vars");
  writeFileSync(devVars, `K_CHANNEL=${randomBytes(32).toString("hex")}\nLOG_OBJECT_EVENTS=on\nPOW_BITS=0\nSEND_POW_BITS=0\n`, { mode: 0o600 });
  const port = await freePort();
  // A fresh state directory: alarms left by an earlier run would fire in this one.
  const state = mkdtempSync(join(tmpdir(), "siggy-worker-state-"));
  const child: ChildProcess = spawn(
    "pnpm",
    ["exec", "wrangler", "dev", "--ip", "127.0.0.1", "--port", String(port), "--persist-to", state, "--show-interactive-dev-session=false"],
    {
      cwd: dir,
      stdio: ["ignore", "pipe", "pipe"],
      env,
      // Its own process group, so that stopping it stops workerd too.
      detached: true,
    },
  );
  // The local runtime's log (requests, and the channel objects' events), kept for
  // counting what a rendezvous costs: hosts/cloudflare/.wrangler/e2e.log.
  const logFile = join(dir, ".wrangler", "e2e.log");
  mkdirSync(dirname(logFile), { recursive: true });
  writeFileSync(logFile, "");
  const output: string[] = [];
  const keep = (d: Buffer): void => {
    output.push(d.toString());
    appendFileSync(logFile, d);
    if (process.env["SIGGY_E2E_VERBOSE"] !== undefined) process.stdout.write(`[worker] ${d.toString()}`);
  };
  child.stdout?.on("data", keep);
  child.stderr?.on("data", keep);
  const wsUrl = `http://127.0.0.1:${port}`;
  const deadline = Date.now() + 300_000;
  for (;;) {
    if (child.exitCode !== null) throw new Error(`wrangler dev exited with ${child.exitCode}:\n${output.join("")}`);
    const up = await fetch(`${wsUrl}/v1/info`).then(
      (r) => r.ok,
      () => false,
    );
    if (up) break;
    if (Date.now() > deadline) throw new Error(`the Worker did not start:\n${output.join("")}`);
    await new Promise((ok) => setTimeout(ok, 500));
  }
  return {
    wsUrl,
    wtUrl: "",
    certHash: "",
    stop: () =>
      new Promise((ok) => {
        if (child.exitCode !== null || child.pid === undefined) return ok();
        child.once("exit", () => {
          rmSync(state, { recursive: true, force: true });
          ok();
        });
        process.kill(-child.pid, "SIGTERM");
      }),
  };
}

export interface App {
  /** `http://localhost:<port>`: WebAuthn needs a domain, not an IP address. */
  readonly url: string;
  stop(): Promise<void>;
}

/**
 * Builds the app against the relay into a temporary directory and serves it
 * with `vite preview`: a production build, with its Content Security Policy
 * as a header (vite.config.ts). With `testHooks`, the build takes a passkey's
 * root from `?passkeyRoot=` (`src/profiles/passkey-pair.ts`).
 */
export async function startApp(relay: Relay, options: { readonly testHooks?: boolean } = {}): Promise<App> {
  process.env["VITE_SIGGY_WS_URL"] = relay.wsUrl;
  process.env["VITE_SIGGY_WT_URL"] = relay.wtUrl;
  process.env["VITE_SIGGY_CERT_HASH"] = relay.certHash;
  // The test hooks (vite.config.ts `__SIGGY_TEST_HOOKS__`), for this build only.
  if (options.testHooks === true) process.env["VITE_SIGGY_TEST_HOOKS"] = "on";
  else delete process.env["VITE_SIGGY_TEST_HOOKS"];
  const outDir = mkdtempSync(join(tmpdir(), "siggy-example-e2e-"));
  try {
    await build({ root: APP_DIR, logLevel: "warn", build: { outDir, emptyOutDir: true } });
  } finally {
    delete process.env["VITE_SIGGY_TEST_HOOKS"];
  }
  const port = await freePort();
  const server: PreviewServer = await preview({ root: APP_DIR, logLevel: "warn", build: { outDir }, preview: { host: "localhost", port, strictPort: true } });
  return {
    url: `http://localhost:${port}`,
    stop: async () => {
      await server.close();
      rmSync(outDir, { recursive: true, force: true });
    },
  };
}

/** Launches the system Chromium, headless. */
export function launchBrowser(): Promise<Browser> {
  return chromium.launch({
    executablePath: CHROMIUM,
    headless: true,
    args: [
      // Two peers on one machine: allow loopback candidates and plain host IPs instead of mDNS names.
      "--allow-loopback-in-peer-connection",
      "--disable-features=WebRtcHideLocalIpsWithMdns",
    ],
  });
}

/** The Rust client waiting on the doorbell, from `dev/integration`, for interoperability. */
export interface RustWaiter {
  /** Resolves once it holds the doorbell alone, past its own first attempt. */
  readonly waiting: Promise<void>;
  /** Resolves with its line once the page's offer reached it. */
  readonly offer: Promise<string>;
  /** Resolves with its exit code. */
  readonly exited: Promise<number | null>;
  stop(): void;
}

/**
 * Builds and starts the Rust SDK's doorbell waiter
 * (`dev/integration`, `doorbell::a_rust_waiter_is_rung_by_a_typescript_page`)
 * against the relay at `relayUrl`, holding the credential bundle `bundleText`.
 * The bundle travels in the child's environment, never on a command line.
 */
export function startRustWaiter(relayUrl: string, bundleText: string): RustWaiter {
  const args = ["test", "-q", "-p", "siggy-integration-tests", "--test", "suite"];
  const filter = ["doorbell::a_rust_waiter_is_rung_by_a_typescript_page", "--", "--ignored", "--exact", "--nocapture"];
  execFileSync("cargo", [...args, "--no-run"], { cwd: REPO_ROOT, stdio: "inherit" });
  const child = spawn("cargo", [...args, ...filter], {
    cwd: REPO_ROOT,
    stdio: ["ignore", "pipe", "pipe"],
    env: { ...process.env, SIGGY_DOORBELL_RELAY: relayUrl, SIGGY_INTEROP_BUNDLE: bundleText, NO_COLOR: "1" },
  });
  const output: string[] = [];
  let onWaiting: () => void = () => undefined;
  let onOffer: (line: string) => void = () => undefined;
  let fail: (e: Error) => void = () => undefined;
  const waiting = new Promise<void>((ok, no) => {
    onWaiting = ok;
    fail = no;
  });
  const offer = new Promise<string>((ok, no) => {
    onOffer = ok;
    const prev = fail;
    fail = (e) => {
      prev(e);
      no(e);
    };
  });
  // Callers await one of the two; the other must not reject unhandled.
  waiting.catch(() => undefined);
  offer.catch(() => undefined);
  const exited = new Promise<number | null>((ok) =>
    child.once("exit", (code) => {
      fail(new Error(`the Rust waiter exited with ${code}:\n${output.join("\n")}`));
      ok(code);
    }),
  );
  child.stderr?.on("data", (d: Buffer) => output.push(d.toString()));
  createInterface({ input: child.stdout! }).on("line", (line) => {
    output.push(line);
    if (process.env["SIGGY_E2E_VERBOSE"] !== undefined) console.log(`[rust] ${line}`);
    if (line.startsWith("INTEROP waiting")) onWaiting();
    if (line.startsWith("INTEROP offer")) onOffer(line);
  });
  return {
    waiting,
    offer,
    exited,
    stop: () => {
      if (child.exitCode === null) child.kill("SIGTERM");
    },
  };
}

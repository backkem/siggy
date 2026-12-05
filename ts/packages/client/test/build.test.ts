/**
 * The package build carries no test hook (spec §10.1: only test builds may
 * fix a key pair). Builds the package with `tsconfig.build.json` into a
 * scratch directory and inspects what an application would get.
 */
import { execFileSync } from "node:child_process";
import { mkdirSync, readFileSync, readdirSync, rmSync, statSync, writeFileSync } from "node:fs";
import { createRequire } from "node:module";
import { dirname, join } from "node:path";
import { fileURLToPath, pathToFileURL } from "node:url";

import { describe, expect, it } from "vitest";

const pkg = dirname(fileURLToPath(new URL("../package.json", import.meta.url)));

function walk(dir: string): string[] {
  return readdirSync(dir).flatMap((name) => {
    const p = join(dir, name);
    return statSync(p).isDirectory() ? walk(p) : [p];
  });
}

describe("the built package", () => {
  it("exposes no test hook, ships no testing module, and registers no hook at run time", () => {
    // Inside the package's node_modules, so the build resolves its dependencies like dist/ does.
    const out = join(pkg, "node_modules", ".cache", `siggy-build-test-${process.pid}`);
    rmSync(out, { recursive: true, force: true });
    mkdirSync(out, { recursive: true });
    try {
      const tsc = join(dirname(createRequire(import.meta.url).resolve("typescript/package.json")), "bin", "tsc");
      execFileSync(process.execPath, [tsc, "-p", join(pkg, "tsconfig.build.json"), "--outDir", out, "--declaration", "false", "--declarationMap", "false", "--sourceMap", "false"], {
        stdio: "pipe",
      });
      writeFileSync(join(out, "package.json"), JSON.stringify({ type: "module" }));
      const files = walk(out).filter((f) => f.endsWith(".js"));
      expect(files.length).toBeGreaterThan(20);
      expect(files.some((f) => f.endsWith("testing.js"))).toBe(false);
      for (const f of files) expect(readFileSync(f, "utf8"), f).not.toMatch(/ForTesting|unsafeFix|unsafeSignalingCrypto|unsafeEphemeralKeyPair/);
      // Plain Node, without the test runner's alias: what an application imports.
      const script = `
        const api = await import(${JSON.stringify(pathToFileURL(join(out, "index.js")).href)});
        const hooks = await import(${JSON.stringify(pathToFileURL(join(out, "internal", "test-hooks.js")).href)});
        console.log(JSON.stringify({ names: Object.keys(api), hooks: hooks.TEST_HOOKS === undefined }));`;
      const result = JSON.parse(execFileSync(process.execPath, ["--input-type=module", "-e", script], { encoding: "utf8" })) as { names: string[]; hooks: boolean };
      expect(result.names).toContain("SignalingDriver");
      expect(result.names).toContain("PasskeyRoot");
      // What an application uses, and nothing else: no codecs, no relay-side
      // verifiers, no vector helpers, no dead names (docs: the SDK's README).
      for (const internal of ["cbor", "wspost", "wt", "b64url", "claimPk", "verifyPkRequest", "verifyPow", "checkRing", "RingKeys", "SignalingCrypto", "KeySchedule", "buildRequest", "buildRequestAuth", "encodeSignalMessageWithPadding", "MAX_ENVELOPE", "createRoom", "bytesEqual", "toHex", "channelInput"]) {
        expect(result.names, internal).not.toContain(internal);
      }
      for (const name of result.names) expect(name).not.toMatch(/ForTesting|^unsafe|testing|hook|peekOwn|sessionCrypto/i);
      expect(result.hooks, "the registry is undefined in a build").toBe(true);
    } finally {
      rmSync(out, { recursive: true, force: true });
    }
  }, 120_000);
});

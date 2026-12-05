import { describe, expect, it } from "vitest";

import {
  DEFAULT_MAX_BITS,
  PowDifficultyError,
  PowProvider,
  decodePowParams,
  encodePowParams,
  leadingZeroBits,
  solvePow,
  solvePowAsync,
  solvePowGrant,
  verifyPow,
  verifyPowGrant,
  type PowGrantInput,
} from "../src/admission/pow.js";
import { POW_WORKER_SOURCE, PowWorkerSolver, webWorkersAvailable, type WorkerLike } from "../src/admission/pow-worker.js";
import { TicketProvider, type AdmissionProvider } from "../src/admission/provider.js";
import { BindingError } from "../src/binding/errors.js";
import * as wspost from "../src/binding/wspost.js";
import * as wt from "../src/binding/wt.js";
import { encode as cborEncode } from "../src/proto/cbor.js";
import { RequestAuth, RequestProof } from "../src/proto/request.js";
import { sha256 } from "../src/proto/hash.js";
import { createPkRoom } from "../src/room/pk.js";
import { Ed25519Client } from "../src/room/session-key.js";
import { ADMISSION_RESTART_AFTER, AdmissionTimeoutError, buildRequestAuth } from "../src/session/request.js";
import { concatBytes, toHex, u64be, utf8 } from "../src/util/bytes.js";

const proof = RequestProof.encode(RequestProof.of("connect", "pk", new Uint8Array(40).fill(1), 1_700_000_000, new Uint8Array(16).fill(0xa0), new Uint8Array()));

describe("pow (admission-pow.md)", () => {
  it("counts leading zero bits from the MSB", () => {
    expect(leadingZeroBits(Uint8Array.of(0x80))).toBe(0);
    expect(leadingZeroBits(Uint8Array.of(0x01))).toBe(7);
    expect(leadingZeroBits(Uint8Array.of(0x00, 0x20))).toBe(10);
    expect(leadingZeroBits(new Uint8Array(4))).toBe(32);
  });

  it("solves and verifies inline over the request proof", () => {
    for (const bits of [1, 4, 8, 12, 14]) {
      const c = solvePow(proof, bits);
      expect(c).toHaveLength(8);
      expect(verifyPow(proof, c, bits)).toBe(true);
      const h = sha256(concatBytes(utf8("siggy-pow"), proof, c));
      expect(leadingZeroBits(h)).toBeGreaterThanOrEqual(bits);
      // The solution is bound to this proof.
      const other = proof.slice();
      other[other.length - 1] = (other[other.length - 1] as number) ^ 1;
      if (bits >= 8) expect(verifyPow(other, c, bits)).toBe(false);
    }
    expect(verifyPow(proof, new Uint8Array(7), 1)).toBe(false);
  });

  it("finds a near miss that fails one bit harder", () => {
    const c = solvePow(proof, 10);
    const h = sha256(concatBytes(utf8("siggy-pow"), proof, c));
    const exact = leadingZeroBits(h);
    expect(verifyPow(proof, c, exact)).toBe(true);
    expect(verifyPow(proof, c, exact + 1)).toBe(false);
  });

  it("async solving finds the same solution and can be aborted", async () => {
    const sync = solvePow(proof, 12);
    let yields = 0;
    const async = await solvePowAsync(proof, 12, { chunk: 64, yieldFn: async () => void yields++ });
    expect(async).toEqual(sync);
    expect(yields).toBeGreaterThan(0);
    const ctrl = new AbortController();
    ctrl.abort();
    await expect(solvePowAsync(proof, 30, { signal: ctrl.signal })).rejects.toThrow();
  });

  it("grant form", () => {
    const input = { credentialHash: new Uint8Array(32).fill(2), timestamp: 1_700_000_000, requestNonce: new Uint8Array(16).fill(3), scope: 0 as const };
    const c = solvePowGrant(input, 10);
    expect(verifyPowGrant(input, c, 10)).toBe(true);
    const h = sha256(concatBytes(utf8("siggy-pow-grant"), input.credentialHash, Uint8Array.of(0, 0, 0, 0, 0x65, 0x53, 0xf1, 0x00), input.requestNonce, Uint8Array.of(0), c));
    expect(leadingZeroBits(h)).toBeGreaterThanOrEqual(10);
    expect(verifyPowGrant({ ...input, scope: 1 }, c, 10) && verifyPowGrant({ ...input, scope: 1 }, c, 16)).toBe(false);
  });

  it("params are canonical [bits] within 1..32", () => {
    expect(toHex(encodePowParams(18))).toBe("8112");
    expect(decodePowParams(Uint8Array.of(0x81, 0x12))).toBe(18);
    expect(() => decodePowParams(Uint8Array.of(0x81, 0x00))).toThrow();
    expect(() => decodePowParams(cborEncode([33]))).toThrow();
    expect(() => decodePowParams(cborEncode([1, 2]))).toThrow();
    expect(() => encodePowParams(0)).toThrow(RangeError);
    expect(() => solvePow(proof, 33)).toThrow(RangeError);
  });

  it("provider takes difficulty from configuration, then from the offer", async () => {
    const p = new PowProvider();
    expect(await p.inline({ op: "connect", requestProof: proof, offers: undefined })).toBeUndefined();
    expect(await p.inline({ op: "connect", requestProof: proof, offers: [{ scheme: "ticket", params: new Uint8Array() }] })).toBeUndefined();
    const fromOffer = await p.inline({ op: "connect", requestProof: proof, offers: [{ scheme: "pow", params: encodePowParams(8) }] });
    expect(fromOffer?.scheme).toBe("pow");
    expect(verifyPow(proof, fromOffer!.credential, 8)).toBe(true);
    const configured = new PowProvider({ bits: { send: 6 }, mode: "sync" });
    expect(configured.bitsFor({ op: "send", offers: [{ scheme: "pow", params: encodePowParams(20) }] })).toBe(6);
    const a = await configured.inline({ op: "send", requestProof: proof, offers: undefined });
    expect(verifyPow(proof, a!.credential, 6)).toBe(true);
    const custom = new PowProvider({ bits: { connect: 3 }, solver: async () => new Uint8Array(8).fill(9) });
    expect((await custom.inline({ op: "connect", requestProof: proof, offers: undefined }))?.credential).toEqual(new Uint8Array(8).fill(9));
  });

  it("ticket provider passes the ticket through", () => {
    const t = new TicketProvider(Uint8Array.of(1, 2, 3));
    expect(t.inline()).toEqual({ scheme: "ticket", credential: Uint8Array.of(1, 2, 3) });
  });
  it("refuses difficulties above maxBits, 24 by default (admission-pow.md §5)", async () => {
    const p = new PowProvider({ solver: async () => new Uint8Array(8) });
    expect(p.maxBits).toBe(DEFAULT_MAX_BITS);
    expect(DEFAULT_MAX_BITS).toBe(24);
    const ask = (bits: number) => p.inline({ op: "connect", requestProof: proof, offers: [{ scheme: "pow", params: encodePowParams(bits) }] });
    expect((await ask(24))?.scheme).toBe("pow");
    const err = await ask(25).catch((e: unknown) => e);
    expect(err).toBeInstanceOf(PowDifficultyError);
    expect((err as PowDifficultyError).bits).toBe(25);
    await expect(ask(32)).rejects.toBeInstanceOf(PowDifficultyError);
    // Configured difficulties are capped too.
    await expect(new PowProvider({ bits: { connect: 30 } }).inline({ op: "connect", requestProof: proof, offers: undefined })).rejects.toBeInstanceOf(PowDifficultyError);
    // An application may raise or lower the ceiling within 1..32.
    const raised = new PowProvider({ maxBits: 28, solver: async () => new Uint8Array(8) });
    expect((await raised.inline({ op: "connect", requestProof: proof, offers: [{ scheme: "pow", params: encodePowParams(26) }] }))?.scheme).toBe("pow");
    const lowered = new PowProvider({ maxBits: 8 });
    await expect(lowered.inline({ op: "connect", requestProof: proof, offers: [{ scheme: "pow", params: encodePowParams(9) }] })).rejects.toBeInstanceOf(PowDifficultyError);
    expect(() => new PowProvider({ maxBits: 0 })).toThrow(RangeError);
    expect(() => new PowProvider({ maxBits: 33 })).toThrow(RangeError);
  });
});

/** Runs POW_WORKER_SOURCE on this thread behind a fake `Worker`. */
function inThreadWorkers(): { create: (url: string | URL) => WorkerLike; created: string[]; terminated: () => number } {
  const created: string[] = [];
  let terminated = 0;
  const create = (url: string | URL): WorkerLike => {
    created.push(String(url));
    let dead = false;
    const scope: { onmessage: ((ev: { data: unknown }) => void) | null; postMessage: (m: unknown) => void } = {
      onmessage: null,
      postMessage: (m) => {
        if (!dead) setTimeout(() => w.onmessage?.({ data: m }), 0);
      },
    };
    const w: WorkerLike = {
      onmessage: null,
      onerror: null,
      postMessage: (m) => {
        setTimeout(() => {
          if (!dead) scope.onmessage?.({ data: m });
        }, 0);
      },
      terminate: () => {
        dead = true;
        terminated++;
      },
    };
    new Function("self", POW_WORKER_SOURCE)(scope);
    return w;
  };
  return { create, created, terminated: () => terminated };
}

describe("pow in a Web Worker (admission-pow.md §5)", () => {
  it("the worker's SHA-256 finds the same solution as solvePow for every prefix length", async () => {
    const workers = inThreadWorkers();
    const solver = new PowWorkerSolver({ createWorker: workers.create });
    for (let len = 0; len < 140; len += 7) {
      const rp = Uint8Array.from({ length: len }, (_, i) => (i * 31 + len) & 0xff);
      const bits = 4 + (len % 5);
      const got = await solver.solve(rp, bits);
      expect(toHex(got), `length ${len}`).toBe(toHex(solvePow(rp, bits)));
      expect(verifyPow(rp, got, bits)).toBe(true);
    }
    expect(workers.terminated()).toBe(workers.created.length); // one worker per solve, terminated after
  });

  it("solves the grant form and aborts cleanly", async () => {
    const workers = inThreadWorkers();
    const solver = new PowWorkerSolver({ createWorker: workers.create });
    const input: PowGrantInput = { credentialHash: new Uint8Array(32).fill(1), timestamp: 1_700_000_000, requestNonce: new Uint8Array(16).fill(2), scope: 1 };
    const prefix = concatBytes(new TextEncoder().encode("siggy-pow-grant"), input.credentialHash, u64be(input.timestamp), input.requestNonce, Uint8Array.of(1));
    expect(toHex(await solver.solvePrefix(prefix, 6))).toBe(toHex(solvePowGrant(input, 6)));
    const c = new AbortController();
    const pending = solver.solve(proof, 30, c.signal);
    c.abort();
    await expect(pending).rejects.toBeDefined();
    const pre = new AbortController();
    pre.abort();
    await expect(solver.solve(proof, 6, pre.signal)).rejects.toBeDefined();
    await expect(solver.solve(proof, 33)).rejects.toBeInstanceOf(RangeError);
    // A hosted script instead of a blob: URL, for strict Content Security Policies.
    const hosted = new PowWorkerSolver({ workerUrl: "/pow-worker.js", createWorker: workers.create });
    await hosted.solve(proof, 4);
    expect(workers.created.at(-1)).toBe("/pow-worker.js");
  });

  it("reports worker failures", async () => {
    const broken = new PowWorkerSolver({
      createWorker: () => {
        const w: WorkerLike = { onmessage: null, onerror: null, postMessage: () => setTimeout(() => w.onmessage?.({ data: { error: "boom" } }), 0), terminate: () => undefined };
        return w;
      },
    });
    await expect(broken.solve(proof, 4)).rejects.toThrow(/boom/);
    // Without a Worker global and without a factory, the worker mode falls back to the main thread.
    expect(webWorkersAvailable()).toBe(false);
    await expect(new PowWorkerSolver().solve(proof, 4)).rejects.toThrow(/not available/);
    const p = new PowProvider({ mode: "worker" });
    const a = await p.inline({ op: "connect", requestProof: proof, offers: [{ scheme: "pow", params: encodePowParams(6) }] });
    expect(verifyPow(proof, a!.credential, 6)).toBe(true);
  });

  it("the provider's worker mode solves off the main thread", async () => {
    const workers = inThreadWorkers();
    const p = new PowProvider({ mode: "worker", worker: { createWorker: workers.create } });
    const a = await p.inline({ op: "connect", requestProof: proof, offers: [{ scheme: "pow", params: encodePowParams(8) }] });
    expect(verifyPow(proof, a!.credential, 8)).toBe(true);
    expect(workers.created).toHaveLength(1);
  });
});

describe("restarting a stale solve (admission-pow.md §5)", () => {
  const created = createPkRoom({ expiry: 2_000_000_000 });
  const client = Ed25519Client.fromBundle(created.initiator);

  /** A provider that never finishes: it waits for its signal, recording each request proof. */
  function hanging(): { provider: AdmissionProvider; proofs: Uint8Array[] } {
    const proofs: Uint8Array[] = [];
    return {
      proofs,
      provider: {
        scheme: "pow",
        inline: (ctx) =>
          new Promise((_, reject) => {
            proofs.push(ctx.requestProof);
            ctx.signal?.addEventListener("abort", () => reject(new Error("aborted")), { once: true });
          }),
      },
    };
  }

  it("aborts after about W/2 and rebuilds the request with a fresh timestamp and nonce", async () => {
    let t = 1_700_000_000;
    const { provider, proofs } = hanging();
    const err = await buildRequestAuth({ scheme: client, op: "connect", admission: provider, now: () => t++, admissionRestartAfter: 20, admissionRestarts: 2 }).catch((e: unknown) => e);
    expect(err).toBeInstanceOf(AdmissionTimeoutError);
    expect(proofs).toHaveLength(3);
    const decoded = proofs.map((p) => RequestProof.decode(p));
    expect(new Set(decoded.map((d) => d.timestamp)).size).toBe(3);
    expect(new Set(decoded.map((d) => toHex(d.requestNonce))).size).toBe(3);
    expect(ADMISSION_RESTART_AFTER).toBe(15_000);
  });

  it("a solve that finishes after a restart carries its own timestamp", async () => {
    let calls = 0;
    let t = 1_700_000_000;
    const provider: AdmissionProvider = {
      scheme: "pow",
      inline: (ctx) => {
        calls++;
        if (calls === 1) {
          t += 1;
          return new Promise((_, reject) => ctx.signal?.addEventListener("abort", () => reject(new Error("aborted")), { once: true }));
        }
        return { scheme: "pow", credential: ctx.requestProof.subarray(0, 8) };
      },
    };
    const auth = await buildRequestAuth({ scheme: client, op: "connect", admission: provider, now: () => t, admissionRestartAfter: 20 });
    expect(calls).toBe(2);
    expect(auth.timestamp).toBe(1_700_000_001);
  });

  it("a solve that cannot be aborted but outlived the budget restarts too", async () => {
    let t = 1_700_000_000;
    let calls = 0;
    const provider: AdmissionProvider = {
      scheme: "pow",
      inline: () => {
        calls++;
        if (calls === 1) t += 16; // a synchronous solve in a throttled tab
        return { scheme: "pow", credential: new Uint8Array(8) };
      },
    };
    const auth = await buildRequestAuth({ scheme: client, op: "connect", admission: provider, now: () => t });
    expect(calls).toBe(2);
    expect(auth.timestamp).toBe(1_700_000_016);
  });

  it("the caller's abort is not a restart", async () => {
    const { provider, proofs } = hanging();
    const c = new AbortController();
    const pending = buildRequestAuth({ scheme: client, op: "connect", admission: provider, signal: c.signal, admissionRestartAfter: 10_000 });
    setTimeout(() => c.abort(), 5);
    await expect(pending).rejects.toThrow("aborted");
    expect(proofs).toHaveLength(1);
  });
});

const auth: RequestAuth = { credential: new Uint8Array(40).fill(1), timestamp: 1_700_000_000, requestNonce: new Uint8Array(16).fill(2), proof: new Uint8Array(64).fill(3) };

describe("wspost binding (binding-https-ws.md)", () => {
  it("carries RequestAuth as base64url in a header or subprotocol", () => {
    const v = wspost.encodeAuth(auth);
    expect(v).toBe(Buffer.from(RequestAuth.encode(auth)).toString("base64url"));
    expect(wspost.decodeAuth(v)).toEqual(auth);
    expect(wspost.authSubprotocol(auth)).toBe("siggy.auth." + v);
    expect(wspost.connectSubprotocols(auth)).toEqual(["siggy.v1", "siggy.auth." + v]);
    expect(wspost.parseSubprotocols(`siggy.v1, siggy.auth.${v}`)).toEqual(auth);
    expect(wspost.parseSubprotocols("siggy.v1")).toBeUndefined();
    expect(() => wspost.parseSubprotocols(`siggy.auth.${v}`)).toThrow(BindingError);
    expect(() => wspost.parseSubprotocols(`siggy.v1, siggy.auth.${v}, siggy.auth.${v}`)).toThrow(BindingError);
    expect(() => wspost.decodeAuth(v + "=")).toThrow(BindingError);
    expect(() => wspost.decodeAuth("AAAA")).toThrow(BindingError);
    expect(() => wspost.decodeAuth("A".repeat(wspost.MAX_AUTH_HEADER + 4))).toThrow(BindingError);
    // Every character is a valid protocol token character.
    expect(wspost.authSubprotocol(auth)).toMatch(/^[A-Za-z0-9._-]+$/);
  });

  it("control frames", () => {
    expect(wspost.ControlFrame.toJson({ type: "subscribed", expiresAt: 1700000060 })).toBe('{"type":"subscribed","expires_at":1700000060}');
    expect(wspost.ControlFrame.toJson({ type: "ping" })).toBe('{"type":"ping"}');
    expect(wspost.ControlFrame.fromJson('{"type":"subscribed","expires_at":5}')).toEqual({ type: "subscribed", expiresAt: 5 });
    expect(wspost.ControlFrame.fromJson(' {"expires_at":5, "type":"subscribed"} ')).toEqual({ type: "subscribed", expiresAt: 5 });
    expect(wspost.ControlFrame.fromJson('{"type":"ping"}')).toEqual({ type: "ping" });
    for (const bad of ["", "[]", "null", '{"type":"subscribed"}', '{"type":"subscribed","expires_at":-1}', '{"type":"subscribed","expires_at":1.5}', '{"type":"x"}']) {
      expect(() => wspost.ControlFrame.fromJson(bad)).toThrow(BindingError);
    }
  });

  it("paths, statuses and URLs", () => {
    expect(wspost.parsePath("/v1/info")).toEqual({ kind: "info" });
    expect(wspost.parsePath("/v1/r/pk/connect")).toEqual({ kind: "op", op: "connect", scheme: "pk" });
    expect(wspost.parsePath("/v1/r/pk/connect?room=x")).toBeUndefined();
    expect(wspost.parsePath("/v1/r/pk/connect/")).toBeUndefined();
    expect(wspost.parsePath("/v1/r/PK/send")).toBeUndefined();
    expect(wspost.parsePath("/v1/r/pk/other")).toBeUndefined();
    expect(wspost.status("admission_rejected")).toBe(402);
    expect(wspost.status("session_expired")).toBe(400);
    expect(wspost.webSocketBase("https://relay.example")).toBe("wss://relay.example");
    expect(wspost.webSocketBase("http://localhost:8080/")).toBe("ws://localhost:8080");
    expect(wspost.webSocketBase("https://x.example/base")).toBe("wss://x.example/base");
  });
});

describe("wt binding (binding-webtransport.md)", () => {
  it("QUIC varints (RFC 9000 §16)", () => {
    const cases: [number | bigint, string][] = [
      [0, "00"],
      [37, "25"],
      [63, "3f"],
      [64, "4040"],
      [15293, "7bbd"],
      [16383, "7fff"],
      [16384, "80004000"],
      [494878333, "9d7f3e7d"],
      [1073741823, "bfffffff"],
      [1073741824, "c000000040000000"],
      [151288809941952652n, "c2197c5eff14e88c"],
      [(1n << 62n) - 1n, "ffffffffffffffff"],
    ];
    for (const [v, hex] of cases) {
      expect(toHex(wt.encodeVarint(v))).toBe(hex);
      const r = wt.readVarint(Uint8Array.from(Buffer.from(hex, "hex")));
      expect(r?.[1]).toBe(hex.length / 2);
      expect(BigInt(r![0])).toBe(BigInt(v));
    }
    // Non-minimal encodings decode (QUIC permits them).
    expect(wt.readVarint(Uint8Array.of(0x40, 0x25))).toEqual([37, 2]);
    expect(wt.readVarint(Uint8Array.of(0x80, 0, 0))).toBeUndefined();
    expect(wt.readVarint(new Uint8Array())).toBeUndefined();
    expect(() => wt.encodeVarint(1n << 62n)).toThrow(RangeError);
    expect(() => wt.encodeVarint(-1)).toThrow(RangeError);
  });

  it("frames, split arbitrarily across chunks", () => {
    const sub = wt.encodeFrame(wt.FRAME_SUBSCRIBED, wt.encodeSubscribed(1700000060));
    const env = new Uint8Array(300).map((_, i) => i & 0xff);
    const del = wt.encodeFrame(wt.FRAME_DELIVER, env);
    const unknown = wt.encodeFrame(0x3f, Uint8Array.of(1, 2));
    const stream = concatBytes(sub, unknown, del);
    for (const step of [1, 2, 7, 64, stream.length]) {
      const r = new wt.FrameReader();
      const frames: wt.Frame[] = [];
      for (let i = 0; i < stream.length; i += step) {
        r.push(stream.subarray(i, i + step));
        for (let f = r.next(); f !== undefined; f = r.next()) frames.push(f);
      }
      expect(frames.map((f) => f.type)).toEqual([0, 0x3f, 1]);
      expect(wt.decodeSubscribed(frames[0]!.value)).toBe(1700000060);
      expect(frames[2]!.value).toEqual(env);
      expect(r.buffered).toBe(0);
    }
    const tiny = new wt.FrameReader(10);
    tiny.push(wt.encodeFrame(1, new Uint8Array(11)));
    expect(() => tiny.next()).toThrow(BindingError);
    expect(toHex(wt.encodeFrame(0x10, Uint8Array.of(0xaa)))).toBe("1001aa");
  });

  it("ConnectReply, SendRequest, SendResponse and Subscribed", () => {
    expect(wt.ConnectReply.decode(wt.ConnectReply.encode({ code: 0 }))).toEqual({ code: 0 });
    expect(toHex(wt.ConnectReply.encode({ code: 4401 }))).toBe("81191131");
    const req: wt.SendRequest = { timestamp: 1_700_000_000, requestNonce: new Uint8Array(16), proof: new Uint8Array(64), envelope: Uint8Array.of(1, 2) };
    expect(wt.SendRequest.decode(wt.SendRequest.encode(req))).toEqual(req);
    const withAdm = { ...req, admission: { scheme: "pow", credential: new Uint8Array(8) } };
    expect(wt.SendRequest.decode(wt.SendRequest.encode(withAdm))).toEqual(withAdm);
    expect(wt.SendResponse.decode(wt.SendResponse.encode({ code: 0, messageId: "abc" }))).toEqual({ code: 0, messageId: "abc" });
    expect(wt.SendResponse.decode(wt.SendResponse.encode({ code: 4422 }))).toEqual({ code: 4422 });
    expect(() => wt.SendResponse.decode(cborEncode([0, 5]))).toThrow(BindingError);
    expect(() => wt.ConnectReply.decode(cborEncode([0, 0]))).toThrow(BindingError);
    expect(() => wt.decodeSubscribed(cborEncode("x"))).toThrow(BindingError);
    expect(() => wt.SendRequest.decode(cborEncode([1, new Uint8Array(15), new Uint8Array(), null, new Uint8Array()]))).toThrow(BindingError);
  });
});

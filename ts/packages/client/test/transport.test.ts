import { afterAll, beforeAll, describe, expect, it } from "vitest";

import { PowProvider } from "../src/admission/pow.js";
import * as wtc from "../src/binding/wt.js";
import { SignalingCrypto } from "../src/e2e/crypto.js";
import { AdmissionChallenge } from "../src/proto/admission.js";
import { HandshakeError, SiggyError } from "../src/proto/errors.js";
import { Info } from "../src/proto/info.js";
import { RequestAuth } from "../src/proto/request.js";
import { createPkRoom } from "../src/room/pk.js";
import { Ed25519Client } from "../src/room/session-key.js";
import { buildRequestAuth } from "../src/session/request.js";
import { InsecureTransportError, assertSecureContext, checkRelayUrl, isLoopbackHost } from "../src/transport/security.js";
import { sameDeployment, selectRelays } from "../src/transport/select.js";
import { RelayDoorbell } from "../src/transport/relay-doorbell.js";
import type { DoorbellEvent } from "../src/transport/seam.js";
import type { RelayEvent } from "../src/transport/transport.js";
import { WebSocketTransport, errorFromResponse } from "../src/transport/websocket.js";
import { WebTransportTransport, type WebTransportBidiLike, type WebTransportLike } from "../src/transport/webtransport.js";
import { concatBytes } from "../src/util/bytes.js";
import { MiniRelay } from "./helpers/mini-relay.js";

const expiry = Math.floor(Date.now() / 1000) + 3600;

function room() {
  const created = createPkRoom({ expiry });
  return {
    a: Ed25519Client.fromBundle(created.initiator),
    b: Ed25519Client.fromBundle(created.responder),
    secret: created.initiator.signalingSecret,
    room: created.room,
  };
}

async function next(events: AsyncIterator<RelayEvent>): Promise<RelayEvent> {
  const r = await events.next();
  if (r.done === true) throw new Error("events ended");
  return r.value;
}

describe("WebSocket transport against an in-process relay", () => {
  const relay = new MiniRelay();
  beforeAll(() => relay.listen());
  afterAll(() => relay.close());

  it("reads Info", async () => {
    const t = new WebSocketTransport(relay.url, { allowPlain: true });
    const info = await t.info();
    expect(info?.roomSchemes).toEqual(["pk"]);
  });

  it("connects with the siggy.v1 + siggy.auth subprotocols, sends and delivers", async () => {
    const r = room();
    const t = new WebSocketTransport(relay.url, { pingInterval: 0, allowPlain: true });
    const seen: RelayEvent[] = [];
    const ca = await t.connect("pk", await buildRequestAuth({ scheme: r.a, op: "connect" }), { onEvent: (e) => seen.push(e) });
    const cb = await t.connect("pk", await buildRequestAuth({ scheme: r.b, op: "connect" }));
    const ea = ca.events[Symbol.asyncIterator]();
    const eb = cb.events[Symbol.asyncIterator]();
    const subA = await next(ea);
    expect(subA.type).toBe("subscribed");
    if (subA.type === "subscribed") expect(subA.expiresAt).toBeGreaterThan(Date.now() / 1000);
    expect((await next(eb)).type).toBe("subscribed");

    const sealer = new SignalingCrypto(r.room, r.secret, 1);
    const env = sealer.sealHello(Math.floor(Date.now() / 1000));
    const id = await cb.send(await buildRequestAuth({ scheme: r.b, op: "send", body: env }), env);
    expect(id).toHaveLength(22);
    const d = await next(ea);
    expect(d.type).toBe("deliver");
    if (d.type === "deliver") {
      expect(d.envelope).toEqual(env);
      expect(new SignalingCrypto(r.room, r.secret, 0).open(d.envelope, Math.floor(Date.now() / 1000))?.message.type).toBe("hello");
    }
    ca.close();
    const closed = await ca.closed;
    expect(closed.local).toBe(true);
    expect((await next(ea)).type).toBe("closed");
    expect((await ea.next()).done).toBe(true);
    expect(seen.map((e) => e.type)).toEqual(["subscribed", "deliver", "closed"]);
    cb.close();
    await cb.closed;
  });

  it("maps send errors: bad proofs, wrong role and plaintext", async () => {
    const r = room();
    const t = new WebSocketTransport(relay.url, { pingInterval: 0, allowPlain: true });
    const env = new SignalingCrypto(r.room, r.secret, 0).sealHello(Math.floor(Date.now() / 1000));
    // Proof over other bytes.
    const auth = await buildRequestAuth({ scheme: r.a, op: "send", body: Uint8Array.of(1) });
    await expect(t.send("pk", auth, env)).rejects.toMatchObject({ code: "unauthorized" });
    // Envelope claiming the other role.
    const wrong = new SignalingCrypto(r.room, r.secret, 1).sealHello(Math.floor(Date.now() / 1000));
    await expect(t.send("pk", await buildRequestAuth({ scheme: r.a, op: "send", body: wrong }), wrong)).rejects.toMatchObject({ code: "forbidden" });
    // Clock skew.
    const skewed = await buildRequestAuth({ scheme: r.a, op: "send", body: env, now: () => Math.floor(Date.now() / 1000) - 600 });
    await expect(t.send("pk", skewed, env)).rejects.toMatchObject({ code: "clock_skew" });
    // An unknown path.
    await expect(t.send("zz", await buildRequestAuth({ scheme: r.a, op: "send", body: env }), env)).rejects.toMatchObject({ code: "not_found" });
  });

  it("a refused handshake rejects connect", async () => {
    const r = room();
    const t = new WebSocketTransport(relay.url, { pingInterval: 0, allowPlain: true });
    const bad: RequestAuth = { ...(await buildRequestAuth({ scheme: r.a, op: "connect" })), proof: new Uint8Array(64) };
    // The platform hides the status: a handshake error without a code.
    await expect(t.connect("pk", bad)).rejects.toBeInstanceOf(HandshakeError);
    // GET /v1/info tells a refusal from an unreachable relay (binding-https-ws.md §5).
    const probe = await t.probe();
    expect(probe.reachable).toBe(true);
    expect(probe.status).toBe(200);
    expect(Math.abs((probe.date ?? 0) - Date.now())).toBeLessThan(5000);
    const unreachable = new WebSocketTransport("http://127.0.0.1:1", { allowPlain: true });
    await expect(unreachable.connect("pk", bad)).rejects.toBeInstanceOf(HandshakeError);
    expect(await unreachable.probe()).toEqual({ reachable: false });
  });

  it("refuses a bearer credential in the subprotocol before sending (binding-https-ws.md §2)", async () => {
    const r = room();
    const opened: string[][] = [];
    const t = new WebSocketTransport(relay.url, {
      pingInterval: 0,
      allowPlain: true,
      webSocket: (url, protocols) => {
        opened.push(protocols);
        return new WebSocket(url, protocols);
      },
    });
    const auth: RequestAuth = {
      ...(await buildRequestAuth({ scheme: r.a, op: "connect" })),
      admission: { scheme: "bearer", credential: new TextEncoder().encode("static-api-key") },
    };
    const refused = await t.connect("pk", auth).then(
      () => undefined,
      (e: unknown) => e,
    );
    expect(refused).toBeInstanceOf(SiggyError);
    expect((refused as SiggyError).code).toBe("bad_request");
    expect((refused as SiggyError).message).toMatch(/bearer.*siggy\.auth\./);
    expect((refused as SiggyError).message).not.toContain("static-api-key");
    expect(opened).toEqual([]); // nothing was sent
    // Another scheme's credential rides in the subprotocol as usual.
    const pow: RequestAuth = { ...auth, admission: { scheme: "pow", credential: new Uint8Array(8) } };
    const c = await t.connect("pk", pow);
    expect(opened).toHaveLength(1);
    c.close();
    await c.closed;
  });

  it("probes read the Date of any answer, even 404", async () => {
    const date = "Sun, 06 Nov 1994 08:49:37 GMT";
    const t = new WebSocketTransport("https://relay.example", { fetch: async () => new Response("not_found", { status: 404, headers: { date } }) });
    expect(await t.probe()).toEqual({ reachable: true, status: 404, date: Date.parse(date) });
    const down = new WebSocketTransport("https://relay.example", {
      fetch: async () => {
        throw new TypeError("network error");
      },
    });
    expect(await down.probe()).toEqual({ reachable: false });
  });

  it("delivers the relay's close code", async () => {
    const r = room();
    const t = new WebSocketTransport(relay.url, { pingInterval: 0, allowPlain: true });
    const c = await t.connect("pk", await buildRequestAuth({ scheme: r.a, op: "connect" }));
    const e = c.events[Symbol.asyncIterator]();
    await next(e);
    relay.closeAll(4001);
    const close = await c.closed;
    expect(close.code).toBe(4001);
    expect(close.error).toBe("session_expired");
    expect(close.local).toBe(false);
  });
});

describe("WebSocket transport with pow admission", () => {
  const relay = new MiniRelay({ connectPowBits: 8 });
  beforeAll(() => relay.listen());
  afterAll(() => relay.close());

  it("solves the offered difficulty from Info", async () => {
    const r = room();
    const t = new WebSocketTransport(relay.url, { pingInterval: 0, allowPlain: true });
    const info = await t.info();
    const auth = await buildRequestAuth({ scheme: r.a, op: "connect", admission: new PowProvider(), offers: info?.admission.connect });
    expect(auth.admission?.scheme).toBe("pow");
    const c = await t.connect("pk", auth);
    expect((await next(c.events[Symbol.asyncIterator]())).type).toBe("subscribed");
    c.close();
    await expect(t.connect("pk", await buildRequestAuth({ scheme: r.a, op: "connect" }))).rejects.toBeInstanceOf(SiggyError);
  });
});

describe("HTTP error mapping (binding-https-ws.md §7)", () => {
  it("reads CBOR challenges and text codes", async () => {
    const ch = AdmissionChallenge.encode({ code: 4412, offers: [{ scheme: "pow", params: Uint8Array.of(0x81, 0x12) }] });
    const e1 = await errorFromResponse(new Response(new Uint8Array(ch), { status: 402, headers: { "content-type": "application/cbor" } }));
    expect(e1.code).toBe("admission_rejected");
    expect(e1.challenge?.offers[0]?.scheme).toBe("pow");
    const e2 = await errorFromResponse(new Response("clock_skew", { status: 401, headers: { "content-type": "text/plain" } }));
    expect(e2.code).toBe("clock_skew");
    const e3 = await errorFromResponse(new Response("", { status: 429 }));
    expect(e3.code).toBe("rate_limited");
    const e4 = await errorFromResponse(new Response("", { status: 418 }));
    expect(e4.code).toBe("internal");
  });

  it("Info 404 means the relay does not offer it", async () => {
    const t = new WebSocketTransport("https://relay.example/", { fetch: async () => new Response("not_found", { status: 404 }) });
    expect(t.baseUrl).toBe("https://relay.example");
    expect(await t.info()).toBeUndefined();
    const t2 = new WebSocketTransport("https://relay.example", { fetch: async () => new Response("", { status: 202 }) });
    const r = room();
    await expect(t2.send("pk", await buildRequestAuth({ scheme: r.a, op: "send" }), new Uint8Array())).rejects.toMatchObject({ code: "internal" });
  });
});

// ---------------------------------------------------------------------------
// WebTransport, with an in-memory session (browsers only in production).

class MockWebTransport implements WebTransportLike {
  readonly ready: Promise<unknown>;
  readonly closed: Promise<{ closeCode?: number; reason?: string }>;
  readonly incomingUnidirectionalStreams: ReadableStream;
  #resolveClosed!: (i: { closeCode?: number; reason?: string }) => void;
  #uni!: ReadableStreamDefaultController;
  delivery: ReadableStreamDefaultController<Uint8Array> | undefined;
  requests: Uint8Array[] = [];
  closedWith: number | undefined;

  constructor(
    readonly url: string,
    readonly handler: (m: MockWebTransport, request: Uint8Array, index: number) => Uint8Array,
  ) {
    this.ready = Promise.resolve();
    this.closed = new Promise((resolve) => {
      this.#resolveClosed = resolve;
    });
    this.incomingUnidirectionalStreams = new ReadableStream({
      start: (c) => {
        this.#uni = c;
      },
    });
  }

  openDelivery(): void {
    const s = new ReadableStream<Uint8Array>({
      start: (c) => {
        this.delivery = c;
      },
    });
    this.#uni.enqueue(s);
  }

  async createBidirectionalStream(): Promise<WebTransportBidiLike> {
    const parts: Uint8Array[] = [];
    let reply!: ReadableStreamDefaultController<Uint8Array>;
    const readable = new ReadableStream<Uint8Array>({
      start: (c) => {
        reply = c;
      },
    });
    const index = this.requests.length;
    const writable = new WritableStream<Uint8Array>({
      write: (chunk) => void parts.push(chunk),
      close: () => {
        const req = concatBytes(...parts);
        this.requests.push(req);
        const res = this.handler(this, req, index);
        // Split the reply to exercise reassembly.
        reply.enqueue(res.subarray(0, 1));
        reply.enqueue(res.subarray(1));
        reply.close();
      },
    });
    return { readable, writable };
  }

  close(info?: { closeCode?: number; reason?: string }): void {
    this.closedWith = info?.closeCode ?? 0;
    this.#resolveClosed({ closeCode: info?.closeCode ?? 0, reason: info?.reason ?? "" });
  }
}

describe("WebTransport transport (binding-webtransport.md)", () => {
  it("authenticates on the auth stream, reads delivery frames and sends on bidi streams", async () => {
    const r = room();
    let mock!: MockWebTransport;
    const env = new SignalingCrypto(r.room, r.secret, 0).sealHello(Math.floor(Date.now() / 1000));
    const t = new WebTransportTransport("https://relay.example:4433/", {
      serverCertificateHashes: [{ algorithm: "sha-256", value: new Uint8Array(32) }],
      webTransport: (url, init) => {
        expect(init.serverCertificateHashes).toHaveLength(1);
        mock = new MockWebTransport(url, (m, req, i) => {
          if (i === 0) {
            const auth = RequestAuth.decode(req);
            expect(auth.credential).toEqual(r.a.credential);
            m.openDelivery();
            setTimeout(() => {
              const sub = wtc.encodeFrame(wtc.FRAME_SUBSCRIBED, wtc.encodeSubscribed(1_900_000_000));
              const unknown = wtc.encodeFrame(0x21, Uint8Array.of(7));
              const del = wtc.encodeFrame(wtc.FRAME_DELIVER, env);
              const all = concatBytes(sub, unknown, del);
              m.delivery?.enqueue(all.subarray(0, 5));
              m.delivery?.enqueue(all.subarray(5));
            }, 0);
            return wtc.ConnectReply.encode({ code: 0 });
          }
          const sr = wtc.SendRequest.decode(req);
          expect(sr.envelope).toEqual(env);
          return i === 1 ? wtc.SendResponse.encode({ code: 0, messageId: "id-1" }) : wtc.SendResponse.encode({ code: 4422 });
        });
        return mock;
      },
    });
    const conn = await t.connect("pk", await buildRequestAuth({ scheme: r.a, op: "connect" }));
    expect(mock.url).toBe("https://relay.example:4433/v1/r/pk/connect");
    const events = conn.events[Symbol.asyncIterator]();
    expect(await next(events)).toEqual({ type: "subscribed", expiresAt: 1_900_000_000 });
    expect(await next(events)).toEqual({ type: "deliver", envelope: env });
    const auth = await buildRequestAuth({ scheme: r.a, op: "send", body: env });
    expect(await conn.send(auth, env)).toBe("id-1");
    await expect(conn.send(auth, env)).rejects.toMatchObject({ code: "plaintext_suspected" });
    await expect(conn.send({ ...auth, credential: Uint8Array.of(1) }, env)).rejects.toMatchObject({ code: "bad_request" });
    conn.close();
    const closed = await conn.closed;
    expect(closed).toMatchObject({ code: 0, local: true });
    expect((await next(events)).type).toBe("closed");
  });

  it("takes the close code from the Closing frame, even when the session reports 0", async () => {
    const r = room();
    let mock!: MockWebTransport;
    const t = new WebTransportTransport("https://relay.example", {
      webTransport: (url) => {
        mock = new MockWebTransport(url, (m) => {
          m.openDelivery();
          setTimeout(() => {
            m.delivery?.enqueue(wtc.encodeFrame(wtc.FRAME_SUBSCRIBED, wtc.encodeSubscribed(1_900_000_000)));
            m.delivery?.enqueue(wtc.encodeFrame(wtc.FRAME_CLOSING, wtc.encodeClosing(4001)));
            m.delivery?.close();
            // Browsers may not expose the session's close code.
            m.close({ closeCode: 0 });
          }, 0);
          return wtc.ConnectReply.encode({ code: 0 });
        });
        return mock;
      },
    });
    const conn = await t.connect("pk", await buildRequestAuth({ scheme: r.a, op: "connect" }));
    const close = await conn.closed;
    expect(close).toMatchObject({ code: 4001, error: "session_expired", local: false });
    const events: string[] = [];
    for await (const e of conn.events) events.push(e.type);
    expect(events).toEqual(["subscribed", "closed"]);
  });

  it("falls back to the session close code without a Closing frame, and limits RequestAuth to 9216 bytes", async () => {
    const r = room();
    const t = new WebTransportTransport("https://relay.example", {
      webTransport: (url) =>
        new MockWebTransport(url, (m) => {
          setTimeout(() => m.close({ closeCode: 4503, reason: "shutdown" }), 0);
          return wtc.ConnectReply.encode({ code: 0 });
        }),
    });
    const conn = await t.connect("pk", await buildRequestAuth({ scheme: r.a, op: "connect" }));
    expect(await conn.closed).toMatchObject({ code: 4503, error: "unavailable" });
    const big = { ...(await buildRequestAuth({ scheme: r.a, op: "connect" })), credential: new Uint8Array(9300) };
    await expect(t.connect("pk", big)).rejects.toMatchObject({ code: "too_large" });
    expect(wtc.decodeClosing(wtc.encodeClosing(4412))).toBe(4412);
  });

  it("rejects when the ConnectReply carries an error code", async () => {
    const r = room();
    const t = new WebTransportTransport("https://relay.example", {
      webTransport: (url) => new MockWebTransport(url, () => wtc.ConnectReply.encode({ code: 4402 })),
    });
    await expect(t.connect("pk", await buildRequestAuth({ scheme: r.a, op: "connect" }))).rejects.toMatchObject({ code: "admission_required" });
  });

  it("reads Info from an Info session, or undefined on not_found", async () => {
    const info: Info = { roomSchemes: ["pk"], maxCiphertext: 49152, maxConnectionAge: 60, admission: { connect: [], send: [], admit: [], grants: [], ticketTtl: 0 } };
    const t = new WebTransportTransport("https://relay.example", {
      webTransport: (url) => {
        const m = new MockWebTransport(url, () => new Uint8Array());
        m.openDelivery();
        m.delivery?.enqueue(wtc.encodeFrame(wtc.FRAME_INFO, Info.encode(info)));
        m.delivery?.close();
        return m;
      },
    });
    expect(await t.info()).toEqual(info);
    const none = new WebTransportTransport("https://relay.example", {
      webTransport: (url) => {
        const m = new MockWebTransport(url, () => new Uint8Array());
        m.close({ closeCode: 4404 });
        return m;
      },
    });
    expect(await none.info()).toBeUndefined();
  });

  it("reports a missing WebTransport global", async () => {
    const r = room();
    const t = new WebTransportTransport("https://relay.example");
    await expect(t.connect("pk", await buildRequestAuth({ scheme: r.a, op: "connect" }))).rejects.toMatchObject({ code: "unavailable" });
  });
});

describe("transport safety (spec §4.1, §19.5; binding-https-ws.md §1)", () => {
  const reason = (f: () => unknown): string => {
    try {
      f();
    } catch (e) {
      if (e instanceof InsecureTransportError) return e.reason;
      throw e;
    }
    return "ok";
  };

  it("accepts https: base URLs, with an optional port and prefix", () => {
    for (const u of ["https://relay.example", "https://relay.example/", "https://relay.example:8443/siggy", "https://[2001:db8::1]:443"]) {
      expect(reason(() => checkRelayUrl(u)), u).toBe("ok");
    }
  });

  it("refuses plain http: except for loopback with allowPlain, whatever the source", () => {
    for (const u of ["http://relay.example", "http://192.168.1.10:4443", "http://10.0.0.1", "http://128.0.0.1", "http://localhost.example", "http://127.0.0.1.nip.io", "http://[::2]"]) {
      expect(reason(() => checkRelayUrl(u, { allowPlain: true })), u).toBe("plain-url");
    }
    for (const u of ["http://localhost:4443", "http://127.0.0.1:4443", "http://127.9.8.7", "http://[::1]:8080", "http://LOCALHOST"]) {
      expect(reason(() => checkRelayUrl(u)), u).toBe("plain-url");
      expect(reason(() => checkRelayUrl(u, { allowPlain: true })), u).toBe("ok");
      // WebTransport has no plaintext form.
      expect(reason(() => checkRelayUrl(u, { allowPlain: true, plainPossible: false })), u).toBe("plain-url");
    }
    expect(isLoopbackHost("127.0.0.1")).toBe(true);
    expect(isLoopbackHost("[::1]")).toBe(true);
    expect(isLoopbackHost("127.256.0.1")).toBe(false);
  });

  it("refuses other schemes, credentials, queries and fragments", () => {
    for (const u of ["ws://127.0.0.1", "wss://relay.example", "ftp://relay.example", "relay.example", "", "https://user:pw@relay.example", "https://relay.example/?x=1", "https://relay.example/?", "https://relay.example/#f"]) {
      expect(reason(() => checkRelayUrl(u, { allowPlain: true })), u).toBe("invalid-url");
    }
  });

  it("transports refuse plain URLs, so a crafted bundle cannot downgrade them", () => {
    expect(reason(() => new WebSocketTransport("http://relay.example"))).toBe("plain-url");
    expect(reason(() => new WebSocketTransport("http://relay.example", { allowPlain: true }))).toBe("plain-url");
    expect(reason(() => new WebSocketTransport("http://127.0.0.1:4443"))).toBe("plain-url");
    expect(reason(() => new WebSocketTransport("http://127.0.0.1:4443", { allowPlain: true }))).toBe("ok");
    expect(reason(() => new WebTransportTransport("http://127.0.0.1:4433"))).toBe("plain-url");
    expect(new WebSocketTransport("http://127.0.0.1:4443/", { allowPlain: true }).baseUrl).toBe("http://127.0.0.1:4443");
  });

  it("relay selection skips refused hints and keeps to one deployment", () => {
    const refused: string[] = [];
    const hints = [
      { binding: 0, baseUrl: "http://relay.example" },
      { binding: 1, baseUrl: "https://relay.example" },
      { binding: 0, baseUrl: "https://relay.example/" },
      { binding: 0, baseUrl: "https://other.example" },
    ];
    const picked = selectRelays(hints, { bindings: [0, 1], onRefused: (h) => refused.push(h.baseUrl) });
    expect(refused).toEqual(["http://relay.example"]);
    expect(picked.map((p) => [p.hint.binding, p.hint.baseUrl])).toEqual([
      [1, "https://relay.example"],
      [0, "https://relay.example/"],
    ]);
    expect(selectRelays([{ binding: 0, baseUrl: "http://relay.example" }], { bindings: [0] })).toEqual([]);
    expect(sameDeployment("https://a.example/", "https://a.example")).toBe(true);
    expect(sameDeployment("https://a.example:4433", "https://a.example")).toBe(false);
    expect(sameDeployment("https://a.example//", "https://a.example")).toBe(false); // only one trailing slash is ignored
  });

  it("refuses to run in a non-secure context", () => {
    const g = globalThis as { isSecureContext?: boolean };
    const before = g.isSecureContext;
    g.isSecureContext = false;
    try {
      expect(reason(() => assertSecureContext())).toBe("insecure-context");
      expect(reason(() => new WebSocketTransport("https://relay.example"))).toBe("insecure-context");
      expect(reason(() => new WebTransportTransport("https://relay.example"))).toBe("insecure-context");
      expect(reason(() => selectRelays([{ binding: 0, baseUrl: "https://relay.example" }], { bindings: [0] }))).toBe("insecure-context");
      g.isSecureContext = true;
      expect(reason(() => assertSecureContext())).toBe("ok");
    } finally {
      if (before === undefined) delete g.isSecureContext;
      else g.isSecureContext = before;
    }
  });
});

describe("unknown relay text frames (binding-https-ws.md §5, doorbell-relay.md §7.2)", () => {
  /** A WebSocket the test drives: it opens at once and delivers what the test sends it. */
  class FakeSocket {
    binaryType = "blob";
    readyState = 0;
    onopen: (() => void) | null = null;
    onmessage: ((ev: { data: unknown }) => void) | null = null;
    onclose: ((ev: { code: number; reason: string }) => void) | null = null;
    onerror: (() => void) | null = null;
    closedWith: number | undefined;
    constructor() {
      queueMicrotask(() => {
        this.readyState = 1;
        this.onopen?.();
      });
    }
    send(): void {}
    close(code = 1000): void {
      if (this.closedWith !== undefined) return;
      this.closedWith = code;
      this.readyState = 3;
      queueMicrotask(() => this.onclose?.({ code, reason: "" }));
    }
    deliver(text: string): void {
      this.onmessage?.({ data: text });
    }
  }
  const tick = () => new Promise((r) => setTimeout(r, 5));

  it("a Connect ignores an unknown type and ends on a malformed known one", async () => {
    const r = room();
    let socket: FakeSocket | undefined;
    const t = new WebSocketTransport("https://relay.example", {
      pingInterval: 0,
      webSocket: () => {
        socket = new FakeSocket();
        return socket as unknown as WebSocket;
      },
    });
    const seen: RelayEvent[] = [];
    await t.connect("pk", await buildRequestAuth({ scheme: r.a, op: "connect" }), { onEvent: (e) => seen.push(e) });
    socket!.deliver('{"type":"news","at":1}');
    socket!.deliver('{"type":"subscribed","expires_at":5}');
    await tick();
    expect(seen.map((e) => e.type)).toEqual(["subscribed"]);
    socket!.deliver('{"type":"subscribed"}');
    await tick();
    const closed = seen.at(-1);
    expect(closed?.type).toBe("closed");
    if (closed?.type === "closed") expect(closed.close.error).toBe("bad_request");
  });

  it("a Listen ignores an unknown type and ends on anything else", async () => {
    const r = room();
    const sockets: FakeSocket[] = [];
    const bell = new RelayDoorbell("https://relay.example", {
      client: r.a,
      webSocket: () => {
        const s = new FakeSocket();
        sockets.push(s);
        return s as unknown as WebSocket;
      },
    });
    const events: DoorbellEvent[] = [];
    bell.listen((e) => events.push(e));
    await tick();
    const s = sockets[0]!;
    s.deliver('{"type":"subscribed","expires_at":5}');
    s.deliver('{"type":"other"}');
    s.deliver('{"type":"pong"}');
    await tick();
    expect(events.map((e) => e.type)).toEqual(["subscribed", "keepaliveAnswered"]);
    s.deliver('{"type":5}');
    await tick();
    expect(events.at(-1)?.type).toBe("closed");
  });
});

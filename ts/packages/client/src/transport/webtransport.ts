/**
 * WebTransport transport (specs/binding-webtransport.md), for browsers with
 * the `WebTransport` global.
 *
 * - Connect: a session on `/v1/r/{scheme}/connect`; the auth stream carries
 *   `RequestAuth` and returns `ConnectReply`; the relay's unidirectional
 *   delivery stream carries Subscribed, Deliver and Closing frames. The close
 *   code comes from the Closing frame, because browsers may not expose the
 *   session's close code; `WebTransportCloseInfo` is the fallback.
 * - Send: one bidirectional stream per message on the Connect session.
 * - Info: a short-lived session on `/v1/info`.
 *
 * @module
 */

import {
  BINDING_ID,
  ConnectReply,
  FRAME_CLOSING,
  FRAME_DELIVER,
  FRAME_INFO,
  FRAME_SUBSCRIBED,
  FrameReader,
  MAX_CONNECT_AUTH,
  SendRequest,
  SendResponse,
  decodeClosing,
  decodeSubscribed,
} from "../binding/wt.js";
import { ErrorCode, HandshakeError, SiggyError } from "../proto/errors.js";
import { Info } from "../proto/info.js";
import { Op, RequestAuth } from "../proto/request.js";
import { bytesEqual, concatBytes } from "../util/bytes.js";
import { AsyncQueue } from "../util/queue.js";
import { assertSecureContext, checkRelayUrl, type InsecureTransportError } from "./security.js";
import type { ConnectOptions, RelayClose, RelayConnection, RelayEvent, RelayProbe, RelayTransport } from "./transport.js";

/** Close information of a WebTransport session. */
export interface WebTransportCloseInfoLike {
  closeCode?: number;
  reason?: string;
}

/** A bidirectional stream. */
export interface WebTransportBidiLike {
  readonly readable: ReadableStream;
  readonly writable: WritableStream;
}

/** The subset of the `WebTransport` interface this transport uses. */
export interface WebTransportLike {
  readonly ready: Promise<unknown>;
  readonly closed: Promise<WebTransportCloseInfoLike>;
  readonly incomingUnidirectionalStreams: ReadableStream;
  createBidirectionalStream(): Promise<WebTransportBidiLike>;
  close(info?: WebTransportCloseInfoLike): void;
}

/** A certificate hash for self-signed development relays (`serverCertificateHashes`). */
export interface CertificateHash {
  readonly algorithm: "sha-256";
  readonly value: Uint8Array<ArrayBuffer>;
}

/** Options passed to the WebTransport constructor. */
export interface WebTransportInit {
  serverCertificateHashes?: { algorithm: string; value: Uint8Array<ArrayBuffer> }[];
}

/** Options for a {@link WebTransportTransport}. */
export interface WebTransportTransportOptions {
  /** Pins the relay's certificate by hash, for self-signed development certificates. */
  readonly serverCertificateHashes?: readonly CertificateHash[] | undefined;
  /** WebTransport constructor; defaults to `new WebTransport(url, init)`. */
  readonly webTransport?: ((url: string, init: WebTransportInit) => WebTransportLike) | undefined;
}

function toBytes(chunk: unknown): Uint8Array {
  if (chunk instanceof Uint8Array) return chunk;
  if (chunk instanceof ArrayBuffer) return new Uint8Array(chunk);
  if (ArrayBuffer.isView(chunk)) return new Uint8Array(chunk.buffer, chunk.byteOffset, chunk.byteLength);
  throw new TypeError("unexpected stream chunk");
}

/** Reads a stream to its end (FIN), refusing more than `limit` bytes. */
async function readAll(readable: ReadableStream, limit: number): Promise<Uint8Array> {
  const reader = readable.getReader();
  const parts: Uint8Array[] = [];
  let total = 0;
  for (;;) {
    const { value, done } = (await reader.read()) as ReadableStreamReadResult<unknown>;
    if (done) break;
    const b = toBytes(value);
    total += b.length;
    if (total > limit) {
      await reader.cancel().catch(() => undefined);
      throw new SiggyError("too_large", "stream exceeds its size limit");
    }
    parts.push(b);
  }
  return concatBytes(...parts);
}

/** Writes one message and finishes the stream (binding-webtransport.md §1). */
async function writeAndFinish(writable: WritableStream, bytes: Uint8Array): Promise<void> {
  const writer = writable.getWriter();
  await writer.write(bytes);
  await writer.close();
}

function closeFromInfo(info: WebTransportCloseInfoLike, local: boolean): RelayClose {
  const code = info.closeCode ?? 0;
  return { code, error: ErrorCode.fromCloseCode(code), local, reason: info.reason ?? "" };
}

/** A relay reached over WebTransport (binding id 1). */
export class WebTransportTransport implements RelayTransport {
  readonly binding = BINDING_ID;
  readonly baseUrl: string;
  readonly #factory: (url: string, init: WebTransportInit) => WebTransportLike;
  readonly #init: WebTransportInit;

  /**
   * Throws {@link InsecureTransportError} for a base URL that is not `https:`
   * and in a non-secure browser context (spec §4.1, §19.5).
   */
  constructor(baseUrl: string, options: WebTransportTransportOptions = {}) {
    assertSecureContext();
    checkRelayUrl(baseUrl, { plainPossible: false });
    this.baseUrl = baseUrl.replace(/\/+$/, "");
    this.#factory =
      options.webTransport ??
      ((url, init) => {
        const Ctor = (globalThis as { WebTransport?: new (url: string, init: WebTransportInit) => WebTransportLike }).WebTransport;
        if (Ctor === undefined) throw new SiggyError("unavailable", "WebTransport is not available on this platform");
        return new Ctor(url, init);
      });
    this.#init =
      options.serverCertificateHashes === undefined
        ? {}
        : { serverCertificateHashes: options.serverCertificateHashes.map((h) => ({ algorithm: h.algorithm, value: h.value })) };
  }

  /** Info session (binding-webtransport.md §3). `undefined` when the relay closes with `not_found`. */
  async info(): Promise<Info | undefined> {
    const wt = this.#factory(this.baseUrl + "/v1/info", this.#init);
    try {
      await wt.ready;
      const streams = wt.incomingUnidirectionalStreams.getReader();
      const next = streams.read() as Promise<ReadableStreamReadResult<unknown>>;
      const outcome = await Promise.race([next.then((r) => ({ kind: "stream" as const, r })), wt.closed.then((c) => ({ kind: "closed" as const, c }))]);
      if (outcome.kind === "closed") {
        if (outcome.c.closeCode === ErrorCode.closeCode("not_found")) return undefined;
        throw new SiggyError(ErrorCode.fromCloseCode(outcome.c.closeCode ?? 0) ?? "unavailable", "Info session closed without a frame");
      }
      if (outcome.r.done) throw new SiggyError("bad_request", "Info session has no stream");
      const reader = new FrameReader();
      reader.push(await readAll(outcome.r.value as ReadableStream, 64 * 1024));
      for (let f = reader.next(); f !== undefined; f = reader.next()) {
        if (f.type === FRAME_INFO) return Info.decode(f.value);
      }
      throw new SiggyError("bad_request", "Info frame missing");
    } finally {
      try {
        wt.close({ closeCode: 0, reason: "" });
      } catch {
        // Already closed.
      }
    }
  }

  /**
   * Opens and closes an Info session as a reachability check: a session that
   * never becomes ready (for example with UDP blocked) is unreachable
   * (spec §13). WebTransport carries no `Date`.
   */
  async probe(): Promise<RelayProbe> {
    let wt: WebTransportLike;
    try {
      wt = this.#factory(this.baseUrl + "/v1/info", this.#init);
      await wt.ready;
    } catch {
      return { reachable: false };
    }
    try {
      wt.close({ closeCode: 0, reason: "" });
    } catch {
      // Already closed.
    }
    return { reachable: true };
  }

  /**
   * Connect session (binding-webtransport.md §5). Resolves after a successful
   * `ConnectReply`; a session that never becomes ready rejects with a
   * {@link HandshakeError}.
   */
  async connect(scheme: string, auth: RequestAuth, options: ConnectOptions = {}): Promise<RelayConnection> {
    const wt = this.#factory(this.baseUrl + Op.canonicalPath("connect", scheme), this.#init);
    const conn = new WtConnection(wt, auth, options);
    await conn.start();
    return conn;
  }
}

class WtConnection implements RelayConnection {
  readonly events = new AsyncQueue<RelayEvent>();
  readonly closed: Promise<RelayClose>;
  #resolveClosed!: (c: RelayClose) => void;
  #closedLocally = false;
  #done = false;
  #deliveryDone: Promise<void> = Promise.resolve();

  constructor(
    private readonly wt: WebTransportLike,
    private readonly auth: RequestAuth,
    private readonly options: ConnectOptions,
  ) {
    this.closed = new Promise((resolve) => {
      this.#resolveClosed = resolve;
    });
    options.signal?.addEventListener("abort", () => this.close(), { once: true });
  }

  async start(): Promise<void> {
    try {
      await this.wt.ready;
    } catch (e) {
      throw new HandshakeError(`WebTransport session failed: ${e instanceof Error ? e.message : String(e)}`);
    }
    // Prefer the Closing frame's code: let the delivery stream drain briefly
    // before falling back to the session's close information.
    const drained = (): Promise<void> => Promise.race([this.#deliveryDone, new Promise<void>((r) => setTimeout(r, 250))]);
    this.wt.closed.then(
      async (info) => {
        await drained();
        this.#finish(closeFromInfo(info, this.#closedLocally));
      },
      async (err: unknown) => {
        await drained();
        this.#finish({ code: 0, error: "unavailable", local: this.#closedLocally, reason: err instanceof Error ? err.message : "session error" });
      },
    );
    const authBytes = RequestAuth.encode(this.auth);
    if (authBytes.length > MAX_CONNECT_AUTH) {
      this.close();
      throw new SiggyError("too_large", "RequestAuth exceeds 9216 bytes");
    }
    const stream = await this.wt.createBidirectionalStream();
    await writeAndFinish(stream.writable, authBytes);
    const reply = ConnectReply.decode(await readAll(stream.readable, 64));
    if (reply.code !== 0) {
      const error = ErrorCode.fromCloseCode(reply.code) ?? "internal";
      this.#finish({ code: reply.code, error, local: false, reason: "connect refused" });
      throw new SiggyError(error, `relay refused the connection (${reply.code})`);
    }
    this.#deliveryDone = this.#readDelivery();
  }

  async #readDelivery(): Promise<void> {
    try {
      const streams = this.wt.incomingUnidirectionalStreams.getReader();
      const first = (await streams.read()) as ReadableStreamReadResult<unknown>;
      streams.releaseLock();
      if (first.done) return;
      const reader = (first.value as ReadableStream).getReader();
      const frames = new FrameReader();
      for (;;) {
        const { value, done } = (await reader.read()) as ReadableStreamReadResult<unknown>;
        if (done) break;
        frames.push(toBytes(value));
        for (let f = frames.next(); f !== undefined; f = frames.next()) {
          if (f.type === FRAME_SUBSCRIBED) this.#emit({ type: "subscribed", expiresAt: decodeSubscribed(f.value) });
          else if (f.type === FRAME_DELIVER) this.#emit({ type: "deliver", envelope: f.value });
          else if (f.type === FRAME_CLOSING) {
            // The relay is about to close the session with this code (binding-webtransport.md §5).
            const code = decodeClosing(f.value);
            this.#finish({ code, error: ErrorCode.fromCloseCode(code), local: false, reason: "closing" });
          }
          // Unknown frame types are ignored (binding-webtransport.md §1).
        }
      }
    } catch {
      // A broken delivery stream ends the connection.
      this.close();
    }
  }

  #emit(event: RelayEvent): void {
    if (this.#done) return;
    this.options.onEvent?.(event);
    this.events.push(event);
  }

  #finish(close: RelayClose): void {
    if (this.#done) return;
    this.#emit({ type: "closed", close });
    this.#done = true;
    this.events.end();
    this.#resolveClosed(close);
  }

  /** Send on its own bidirectional stream (binding-webtransport.md §6). */
  async send(auth: RequestAuth, envelope: Uint8Array): Promise<string> {
    if (!bytesEqual(auth.credential, this.auth.credential)) {
      throw new SiggyError("bad_request", "a WebTransport send inherits the session's credential");
    }
    const stream = await this.wt.createBidirectionalStream();
    const req: SendRequest = {
      timestamp: auth.timestamp,
      requestNonce: auth.requestNonce,
      proof: auth.proof,
      admission: auth.admission,
      envelope,
    };
    await writeAndFinish(stream.writable, SendRequest.encode(req));
    const res = SendResponse.decode(await readAll(stream.readable, 1024));
    if (res.code !== 0) {
      throw new SiggyError(ErrorCode.fromCloseCode(res.code) ?? "internal", `relay rejected the send (${res.code})`);
    }
    if (res.messageId === undefined) throw new SiggyError("internal", "relay accepted the send without a message id");
    return res.messageId;
  }

  close(): void {
    if (this.#done || this.#closedLocally) return;
    this.#closedLocally = true;
    try {
      this.wt.close({ closeCode: 0, reason: "" });
    } catch {
      // Already closed.
    }
  }
}

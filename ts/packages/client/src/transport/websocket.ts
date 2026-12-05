/**
 * HTTPS + WebSocket transport (specs/binding-https-ws.md), for browsers and
 * any runtime with the WHATWG `WebSocket` and `fetch` globals (Node.js ≥ 22,
 * Deno, Bun).
 *
 * Connect is a WebSocket offering `siggy.v1` and `siggy.auth.<RequestAuth>`
 * (browsers cannot set headers on a WebSocket); Send is a `fetch` POST with a
 * `Siggy-Auth` header; Info is `GET /v1/info`.
 *
 * @module
 */

import {
  AUTH_HEADER,
  BINDING_ID,
  ControlFrame,
  INFO_PATH,
  MESSAGE_ID_HEADER,
  MIN_PING_INTERVAL,
  connectSubprotocols,
  encodeAuth,
  isUnknownFrameType,
  webSocketBase,
} from "../binding/wspost.js";
import { AdmissionChallenge } from "../proto/admission.js";
import { ErrorCode, HandshakeError, SiggyError, WS_NORMAL_CLOSE } from "../proto/errors.js";
import { Info } from "../proto/info.js";
import { Op, type RequestAuth } from "../proto/request.js";
import { AsyncQueue } from "../util/queue.js";
import { assertSecureContext, checkRelayUrl, type InsecureTransportError } from "./security.js";
import type { ConnectOptions, RelayClose, RelayConnection, RelayEvent, RelayProbe, RelayTransport } from "./transport.js";

/** Options for a {@link WebSocketTransport}. See also {@link InsecureTransportError}. */
export interface WebSocketTransportOptions {
  /** `fetch` implementation; defaults to the global. */
  readonly fetch?: typeof fetch | undefined;
  /** WebSocket constructor; defaults to `new WebSocket(url, protocols)`. */
  readonly webSocket?: ((url: string, protocols: string[]) => WebSocket) | undefined;
  /**
   * Interval between `{"type":"ping"}` frames in milliseconds; 0 disables.
   * Clamped to at least 15 s (binding-https-ws.md §5). Default 20 s.
   */
  readonly pingInterval?: number | undefined;
  /**
   * Accept an `http:` base URL (and `ws:` for Connect) for a loopback relay:
   * `localhost`, `127.0.0.0/8` or `[::1]`, for development and tests
   * (binding-https-ws.md §1). Default false. Plain HTTP to any other host is
   * always refused.
   */
  readonly allowPlain?: boolean | undefined;
}

/** The `bearer` admission scheme (admission-bearer.md), whose static tokens never ride in the subprotocol (binding-https-ws.md §2). */
const BEARER_SCHEME = "bearer";

function trimBase(baseUrl: string): string {
  return baseUrl.replace(/\/+$/, "");
}

/** Maps an HTTP error response to a {@link SiggyError} (binding-https-ws.md §7). */
export async function errorFromResponse(res: Response): Promise<SiggyError> {
  const type = res.headers.get("content-type") ?? "";
  let code: ErrorCode | undefined;
  let challenge: AdmissionChallenge | undefined;
  try {
    if (type.startsWith("application/cbor")) {
      challenge = AdmissionChallenge.decode(new Uint8Array(await res.arrayBuffer()));
      code = ErrorCode.fromCloseCode(challenge.code);
    } else {
      code = ErrorCode.fromName((await res.text()).trim());
    }
  } catch {
    // Fall back to the status below.
  }
  code ??= ErrorCode.fromHttpStatus(res.status) ?? "internal";
  return new SiggyError(code, `relay answered ${res.status} ${code}`, challenge);
}

/** A relay reached over HTTPS + WebSocket (binding id 0). */
export class WebSocketTransport implements RelayTransport {
  readonly binding = BINDING_ID;
  readonly baseUrl: string;
  readonly #fetch: typeof fetch;
  readonly #webSocket: (url: string, protocols: string[]) => WebSocket;
  readonly #pingInterval: number;

  /**
   * Throws {@link InsecureTransportError} for a base URL that is not `https:`
   * (loopback `http:` needs `allowPlain`), and in a non-secure browser context
   * (spec §4.1, §19.5).
   */
  constructor(baseUrl: string, options: WebSocketTransportOptions = {}) {
    assertSecureContext();
    checkRelayUrl(baseUrl, { allowPlain: options.allowPlain });
    this.baseUrl = trimBase(baseUrl);
    this.#fetch = options.fetch ?? ((input, init) => globalThis.fetch(input, init));
    this.#webSocket = options.webSocket ?? ((url, protocols) => new WebSocket(url, protocols));
    const ping = options.pingInterval ?? 20_000;
    this.#pingInterval = ping <= 0 ? 0 : Math.max(ping, MIN_PING_INTERVAL * 1000);
  }

  /** `GET /v1/info` (binding-https-ws.md §3). `undefined` on 404. */
  async info(): Promise<Info | undefined> {
    const res = await this.#fetch(this.baseUrl + INFO_PATH, { method: "GET", cache: "no-store", credentials: "omit" });
    if (res.status === 404) return undefined;
    if (res.status !== 200) throw await errorFromResponse(res);
    return Info.decode(new Uint8Array(await res.arrayBuffer()));
  }

  /**
   * `GET /v1/info` as a reachability check (binding-https-ws.md §5): a
   * network error means the relay is unreachable; any HTTP answer, even
   * 404, means it is up. Reads the exposed `Date` header (§8).
   */
  async probe(): Promise<RelayProbe> {
    let res: Response;
    try {
      res = await this.#fetch(this.baseUrl + INFO_PATH, { method: "GET", cache: "no-store", credentials: "omit" });
    } catch {
      return { reachable: false };
    }
    const header = res.headers.get("date");
    const date = header === null ? Number.NaN : Date.parse(header);
    try {
      await res.body?.cancel();
    } catch {
      // Nothing to release.
    }
    return Number.isFinite(date) ? { reachable: true, status: res.status, date } : { reachable: true, status: res.status };
  }

  /** `POST /v1/r/{scheme}/send` (binding-https-ws.md §6). */
  async send(scheme: string, auth: RequestAuth, envelope: Uint8Array): Promise<string> {
    const body = new Uint8Array(envelope);
    const res = await this.#fetch(this.baseUrl + Op.canonicalPath("send", scheme), {
      method: "POST",
      headers: { "content-type": "application/octet-stream", [AUTH_HEADER]: encodeAuth(auth) },
      body,
      credentials: "omit",
    });
    if (res.status !== 202 && res.status !== 200) throw await errorFromResponse(res);
    const id = res.headers.get(MESSAGE_ID_HEADER);
    if (id === null) throw new SiggyError("internal", "relay accepted the send without a message id");
    return id;
  }

  /**
   * `GET /v1/r/{scheme}/connect`, upgraded to WebSocket (binding-https-ws.md §5).
   * Resolves when the socket opens. A failed handshake rejects with a
   * {@link HandshakeError}: browsers hide the HTTP status, so a refusal and
   * an unreachable relay look alike (see {@link probe}).
   *
   * `RequestAuth` travels in the `siggy.auth.` subprotocol, which must never
   * carry a static `bearer` token (binding-https-ws.md §2): such a Connect
   * rejects with a `bad_request` {@link SiggyError} before anything is sent.
   * Present a ticket instead (spec §7.5).
   */
  connect(scheme: string, auth: RequestAuth, options: ConnectOptions = {}): Promise<RelayConnection> {
    if (auth.admission?.scheme === BEARER_SCHEME) {
      return Promise.reject(
        new SiggyError("bad_request", "a bearer admission credential must not be sent in the siggy.auth. WebSocket subprotocol (binding-https-ws.md §2); present a ticket instead"),
      );
    }
    const url = webSocketBase(this.baseUrl) + Op.canonicalPath("connect", scheme);
    const ws = this.#webSocket(url, connectSubprotocols(auth));
    ws.binaryType = "arraybuffer";
    const conn = new WsConnection(ws, scheme, this, this.#pingInterval, options);
    return conn.opened;
  }
}

class WsConnection implements RelayConnection {
  readonly events: AsyncQueue<RelayEvent>;
  readonly closed: Promise<RelayClose>;
  readonly opened: Promise<RelayConnection>;
  #resolveClosed!: (c: RelayClose) => void;
  #closedLocally = false;
  #done = false;
  #ping: ReturnType<typeof setInterval> | undefined;

  constructor(
    private readonly ws: WebSocket,
    private readonly scheme: string,
    private readonly transport: WebSocketTransport,
    pingInterval: number,
    private readonly options: ConnectOptions,
  ) {
    this.events = new AsyncQueue<RelayEvent>();
    this.closed = new Promise((resolve) => {
      this.#resolveClosed = resolve;
    });
    this.opened = new Promise((resolve, reject) => {
      let open = false;
      ws.onopen = () => {
        open = true;
        if (pingInterval > 0) {
          this.#ping = setInterval(() => {
            if (ws.readyState === 1) ws.send(ControlFrame.toJson({ type: "ping" }));
          }, pingInterval);
        }
        resolve(this);
      };
      ws.onmessage = (ev: MessageEvent) => {
        const data: unknown = ev.data;
        if (typeof data === "string") {
          let frame: ControlFrame;
          try {
            frame = ControlFrame.fromJson(data);
          } catch {
            // A type the binding does not define is ignored; a known type with
            // invalid fields, or no type, ends the connection (binding-https-ws.md §5).
            if (isUnknownFrameType(data)) return;
            this.#malformed();
            return;
          }
          if (frame.type === "subscribed") this.#emit({ type: "subscribed", expiresAt: frame.expiresAt });
        } else if (data instanceof ArrayBuffer) {
          this.#emit({ type: "deliver", envelope: new Uint8Array(data) });
        } else if (ArrayBuffer.isView(data)) {
          this.#emit({ type: "deliver", envelope: new Uint8Array(data.buffer.slice(data.byteOffset, data.byteOffset + data.byteLength)) });
        }
      };
      ws.onclose = (ev: CloseEvent) => {
        const error = ErrorCode.fromCloseCode(ev.code);
        const close: RelayClose = { code: ev.code, error, local: this.#closedLocally, reason: ev.reason };
        if (!open) {
          reject(error === undefined ? new HandshakeError(`WebSocket closed before opening (${ev.code})`, ev.code) : new SiggyError(error, `WebSocket closed before opening (${ev.code})`));
        }
        this.#finish(close);
      };
      ws.onerror = () => {
        // A close event always follows.
      };
      options.signal?.addEventListener("abort", () => this.close(), { once: true });
    });
    // Avoid unhandled rejections when the caller only awaits `closed`.
    this.opened.catch(() => undefined);
  }

  /** A malformed relay frame: the connection ends as `bad_request`. */
  #malformed(): void {
    this.#finish({ code: ErrorCode.closeCode("bad_request"), error: "bad_request", local: false, reason: "malformed control frame" });
    try {
      this.ws.close(WS_NORMAL_CLOSE);
    } catch {
      // Already closing.
    }
  }

  #emit(event: RelayEvent): void {
    if (this.#done) return;
    this.options.onEvent?.(event);
    this.events.push(event);
  }

  #finish(close: RelayClose): void {
    if (this.#done) return;
    if (this.#ping !== undefined) clearInterval(this.#ping);
    this.#emit({ type: "closed", close });
    this.#done = true;
    this.events.end();
    this.#resolveClosed(close);
  }

  send(auth: RequestAuth, envelope: Uint8Array): Promise<string> {
    return this.transport.send(this.scheme, auth, envelope);
  }

  close(): void {
    if (this.#done || this.#closedLocally) return;
    this.#closedLocally = true;
    try {
      this.ws.close(WS_NORMAL_CLOSE);
    } catch {
      // Already closing.
    }
  }
}

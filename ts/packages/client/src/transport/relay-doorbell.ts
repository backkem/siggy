/**
 * The relay's doorbell over HTTPS + WebSocket (specs/doorbell-relay.md §7), as
 * a {@link DoorbellTransport} for browsers and any runtime with the WHATWG
 * `WebSocket` and `fetch` globals.
 *
 * Listen is a WebSocket to `/v1/r/{scheme}/listen` offering `siggy.v1` and the
 * `siggy.auth.` subprotocol; its keepalive is the text frame
 * `{"type":"ping"}`, answered by `{"type":"pong"}` (§7.3: a browser cannot
 * send ping frames). Ring is a POST of the canonical ring. Each request is
 * signed with the room's credential and carries admission like any other
 * (spec §6, §7.3).
 *
 * @module
 */

import type { AdmissionProvider } from "../admission/provider.js";
import {
  AUTH_HEADER,
  CONTENT_TYPE_CBOR,
  DOORBELL_INFO_PATH,
  ListenFrame,
  MIN_PING_INTERVAL,
  PING_FRAME,
  connectSubprotocols,
  encodeAuth,
  isUnknownFrameType,
  webSocketBase,
} from "../binding/wspost.js";
import type { Offer } from "../proto/admission.js";
import { DoorbellInfo, type DoorbellPolicy } from "../proto/doorbell.js";
import { ErrorCode, SiggyError, WS_NORMAL_CLOSE } from "../proto/errors.js";
import { Op } from "../proto/request.js";
import { MAX_RING_BODY, Ring } from "../proto/ring.js";
import type { ClientRoomScheme } from "../room/scheme.js";
import { buildRequestAuth } from "../session/request.js";
import { assertSecureContext, checkRelayUrl, type InsecureTransportError } from "./security.js";
import type { Capabilities, DoorbellEvent, DoorbellSubscription, DoorbellTransport } from "./seam.js";
import type { RelayClose } from "./transport.js";
import { errorFromResponse } from "./websocket.js";

/** Options for a {@link RelayDoorbell}. */
export interface RelayDoorbellOptions {
  /** Signs Listen and Ring for the room. */
  readonly client: ClientRoomScheme;
  readonly admission?: AdmissionProvider | undefined;
  /** Milliseconds since the epoch. Default `Date.now`. */
  readonly clock?: (() => number) | undefined;
  /** `fetch` implementation; defaults to the global. */
  readonly fetch?: typeof fetch | undefined;
  /** WebSocket constructor; defaults to `new WebSocket(url, protocols)`. */
  readonly webSocket?: ((url: string, protocols: string[]) => WebSocket) | undefined;
  /** Accept `http:` to a loopback host, for development only, as the signaller's WebSocket transport does. Default false. */
  readonly allowPlain?: boolean | undefined;
}

/** The `bearer` admission scheme (admission-bearer.md), whose static tokens never ride in the subprotocol (binding-https-ws.md §2). */
const BEARER_SCHEME = "bearer";

/** What the relay's doorbell declares to a browser (specs/transports.md §5). */
export const RELAY_DOORBELL_CAPABILITIES: Capabilities = Object.freeze({
  protocols: { signaller: false, doorbell: true },
  hold: { kind: "granted", min: 300 },
  confirmsSubscription: true,
  publishNeedsSubscription: false,
  maxPayload: MAX_RING_BODY,
  keepalive: { kind: "answeredMessage", minInterval: MIN_PING_INTERVAL },
  waitCost: { perSubscription: true, perHourHeld: false, perKeepalive: false },
}) as Capabilities;

function closeOf(code: number, local: boolean, reason = ""): RelayClose {
  return { code, error: ErrorCode.fromCloseCode(code), local, reason };
}

/** The doorbell of the relay at `baseUrl` (binding id 0), for the peer holding `client`. */
export class RelayDoorbell implements DoorbellTransport {
  readonly capabilities = RELAY_DOORBELL_CAPABILITIES;
  readonly baseUrl: string;
  readonly #o: RelayDoorbellOptions;
  readonly #fetch: typeof fetch;
  readonly #webSocket: (url: string, protocols: string[]) => WebSocket;

  /**
   * Throws {@link InsecureTransportError} for a base URL that is not `https:`
   * (loopback `http:` needs `allowPlain`), and in a non-secure browser
   * context, as the signaller's transport does (spec §4.1, §19.5).
   */
  constructor(baseUrl: string, options: RelayDoorbellOptions) {
    assertSecureContext();
    checkRelayUrl(baseUrl, { allowPlain: options.allowPlain });
    this.baseUrl = baseUrl.replace(/\/+$/, "");
    this.#o = options;
    this.#fetch = options.fetch ?? ((input, init) => globalThis.fetch(input, init));
    this.#webSocket = options.webSocket ?? ((url, protocols) => new WebSocket(url, protocols));
  }

  #now(): number {
    return Math.floor((this.#o.clock ?? Date.now)() / 1000);
  }

  /**
   * `GET /v1/doorbell` (§7.4): what the deployment serves; `undefined` when it
   * answers 404 (no doorbell). Rejects when the relay cannot be reached or
   * answers anything else, `unavailable` included (§4.5).
   */
  async info(): Promise<DoorbellInfo | undefined> {
    const res = await this.#fetch(this.baseUrl + DOORBELL_INFO_PATH, { method: "GET", cache: "no-store", credentials: "omit" });
    if (res.status === 404) return undefined;
    if (res.status !== 200) throw await errorFromResponse(res);
    return DoorbellInfo.decode(new Uint8Array(await res.arrayBuffer()));
  }

  /** Listen (§7.2): a WebSocket whose Listen age the relay grants (§5.2). */
  listen(onEvent: (event: DoorbellEvent) => void): DoorbellSubscription {
    return new Listen(() => this.#openListen(), onEvent);
  }

  /**
   * The doorbell policy's offers for one operation, from a fresh
   * `DoorbellInfo` when there is an admission provider (§5.1, §6), as a
   * Connect's come from `Info` (spec §7.2); `undefined` without one, or when
   * the read fails.
   */
  async #offers(pick: (p: DoorbellPolicy) => readonly Offer[]): Promise<readonly Offer[] | undefined> {
    if (this.#o.admission === undefined) return undefined;
    try {
      const info = await this.info();
      return info === undefined ? undefined : pick(info.policy);
    } catch {
      return undefined;
    }
  }

  /** Signs a Listen, with the policy's offers, and opens its WebSocket. */
  async #openListen(): Promise<WebSocket> {
    const offers = await this.#offers((p) => p.listen);
    const auth = await buildRequestAuth({ scheme: this.#o.client, op: Op.Listen, admission: this.#o.admission, offers, now: () => this.#now() });
    if (auth.admission?.scheme === BEARER_SCHEME) {
      throw new SiggyError(
        "bad_request",
        "a bearer admission credential must not be sent in the siggy.auth. WebSocket subprotocol (binding-https-ws.md §2); present a ticket instead",
      );
    }
    const ws = this.#webSocket(webSocketBase(this.baseUrl) + Op.canonicalPath(Op.Listen, this.#o.client.id), connectSubprotocols(auth));
    ws.binaryType = "arraybuffer";
    return ws;
  }

  /**
   * `POST /v1/r/{scheme}/ring` (§7.4). The request's timestamp is the ring's
   * `created_at`, as the relay requires (§4.3, step 5).
   */
  async ring(ring: Uint8Array): Promise<void> {
    const decoded = Ring.decode(ring);
    const body = new Uint8Array(ring);
    const offers = await this.#offers((p) => p.ring);
    const auth = await buildRequestAuth({ scheme: this.#o.client, op: Op.Ring, body, admission: this.#o.admission, offers, now: () => decoded.createdAt });
    const res = await this.#fetch(this.baseUrl + Op.canonicalPath(Op.Ring, this.#o.client.id), {
      method: "POST",
      headers: { "content-type": CONTENT_TYPE_CBOR, [AUTH_HEADER]: encodeAuth(auth) },
      body,
      credentials: "omit",
    });
    if (res.status !== 202 && res.status !== 200) throw await errorFromResponse(res);
  }
}

class Listen implements DoorbellSubscription {
  #ws: WebSocket | undefined;
  #done = false;
  #closedLocally = false;

  constructor(
    open: () => Promise<WebSocket>,
    private readonly onEvent: (event: DoorbellEvent) => void,
  ) {
    open().then(
      (ws) => this.#attach(ws),
      (e: unknown) => this.#finish(closeOf(e instanceof SiggyError ? ErrorCode.closeCode(e.code) : 1006, false, e instanceof Error ? e.message : "")),
    );
  }

  #emit(e: DoorbellEvent): void {
    if (this.#done) return;
    try {
      this.onEvent(e);
    } catch {
      // A listener's error never breaks the subscription.
    }
  }

  #finish(close: RelayClose): void {
    if (this.#done) return;
    if (!this.#closedLocally) this.#emit({ type: "closed", close });
    this.#done = true;
  }

  #attach(ws: WebSocket): void {
    this.#ws = ws;
    if (this.#closedLocally) {
      this.#closeSocket();
      return;
    }
    ws.onmessage = (ev: MessageEvent) => {
      const data: unknown = ev.data;
      if (typeof data === "string") {
        let frame: ListenFrame;
        try {
          frame = ListenFrame.fromJson(data);
        } catch {
          // A type the binding does not define is ignored; anything else on a
          // Listen ends it (specs/doorbell-relay.md §7.2).
          if (isUnknownFrameType(data)) return;
          this.#closeSocket();
          this.#finish(closeOf(ErrorCode.closeCode("bad_request"), false, "unexpected text frame"));
          return;
        }
        this.#emit(frame.type === "pong" ? { type: "keepaliveAnswered" } : { type: "subscribed", expiresAt: frame.expiresAt });
      } else if (data instanceof ArrayBuffer) {
        this.#emit({ type: "delivered", bytes: new Uint8Array(data) });
      } else if (ArrayBuffer.isView(data)) {
        this.#emit({ type: "delivered", bytes: new Uint8Array(data.buffer.slice(data.byteOffset, data.byteOffset + data.byteLength)) });
      }
    };
    ws.onclose = (ev: CloseEvent) => this.#finish(closeOf(ev.code, this.#closedLocally, ev.reason));
    ws.onerror = () => {
      // A close event always follows.
    };
  }

  #closeSocket(): void {
    try {
      this.#ws?.close(WS_NORMAL_CLOSE);
    } catch {
      // Already closing.
    }
  }

  keepalive(): void {
    const ws = this.#ws;
    if (ws === undefined || ws.readyState !== 1) return;
    try {
      ws.send(PING_FRAME);
    } catch {
      // A dead socket shows as a missing answer.
    }
  }

  close(): void {
    if (this.#closedLocally) return;
    this.#closedLocally = true;
    this.#closeSocket();
    this.#done = true;
  }
}

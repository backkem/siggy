/**
 * Wire codecs for the HTTPS + WebSocket binding, id 0 (specs/binding-https-ws.md).
 *
 * @module
 */

import { decode as b64decode, encode as b64encode } from "../proto/b64url.js";
import { ErrorCode } from "../proto/errors.js";
import { Op, RequestAuth } from "../proto/request.js";
import { isValidSchemeId, type UnixTime } from "../proto/types.js";
import { BindingError } from "./errors.js";

/** Binding id (binding-https-ws.md). */
export const BINDING_ID = 0;
/** Request header carrying `base64url(canonical(RequestAuth))` (binding-https-ws.md §2). */
export const AUTH_HEADER = "siggy-auth";
/** Response header carrying the message id of an accepted Send (binding-https-ws.md §6). */
export const MESSAGE_ID_HEADER = "siggy-message-id";
/** The WebSocket subprotocol every Connect offers and the relay answers (binding-https-ws.md §2). */
export const SUBPROTOCOL = "siggy.v1";
/** Prefix of the subprotocol that carries `RequestAuth` from browsers (binding-https-ws.md §2). */
export const AUTH_SUBPROTOCOL_PREFIX = "siggy.auth.";
/** Largest `Siggy-Auth` value or `siggy.auth.` token (binding-https-ws.md §9). */
export const MAX_AUTH_HEADER = 12 * 1024;
/** Largest Admit body (binding-https-ws.md §9). */
export const MAX_ADMIT_BODY = 16 * 1024;
/** Clients send `{"type":"ping"}` at most this often, in seconds (binding-https-ws.md §5). */
export const MIN_PING_INTERVAL = 15;
/** Path of Info (binding-https-ws.md §1). */
export const INFO_PATH = "/v1/info";

/** A parsed relay path (binding-https-ws.md §1). */
export type Route = { readonly kind: "info" } | { readonly kind: "op"; readonly op: Op; readonly scheme: string };

/** Parses a request path. Query strings on `/v1/r/…` are rejected (core §3.2). */
export function parsePath(path: string): Route | undefined {
  if (path === INFO_PATH) return { kind: "info" };
  const m = /^\/v1\/r\/([^/?#]+)\/([a-z]+)$/.exec(path);
  if (m === null) return undefined;
  const scheme = m[1] as string;
  const op = Op.fromSegment(m[2] as string);
  if (op === undefined || !isValidSchemeId(scheme)) return undefined;
  return { kind: "op", op, scheme };
}

/** `base64url(canonical(RequestAuth))`: the `Siggy-Auth` value (binding-https-ws.md §2). */
export function encodeAuth(auth: RequestAuth): string {
  return b64encode(RequestAuth.encode(auth));
}

/** Decodes a `Siggy-Auth` value strictly. Throws {@link BindingError}. */
export function decodeAuth(value: string): RequestAuth {
  if (value.length > MAX_AUTH_HEADER) throw new BindingError("Siggy-Auth too large");
  const bytes = b64decode(value);
  if (bytes === undefined) throw new BindingError("Siggy-Auth is not strict base64url");
  try {
    return RequestAuth.decode(bytes);
  } catch (e) {
    throw new BindingError(`Siggy-Auth: ${e instanceof Error ? e.message : "undecodable"}`);
  }
}

/** The `siggy.auth.<base64url(RequestAuth)>` subprotocol token (binding-https-ws.md §2). */
export function authSubprotocol(auth: RequestAuth): string {
  return AUTH_SUBPROTOCOL_PREFIX + encodeAuth(auth);
}

/** The subprotocol list a browser offers for Connect: `["siggy.v1", "siggy.auth.…"]`. */
export function connectSubprotocols(auth: RequestAuth): [string, string] {
  return [SUBPROTOCOL, authSubprotocol(auth)];
}

/**
 * Parses a `Sec-WebSocket-Protocol` header. Requires `siggy.v1`; returns the
 * auth if one `siggy.auth.` token is offered (binding-https-ws.md §2).
 */
export function parseSubprotocols(header: string): RequestAuth | undefined {
  const tokens = header
    .split(",")
    .map((t) => t.trim())
    .filter((t) => t.length > 0);
  if (!tokens.includes(SUBPROTOCOL)) throw new BindingError("siggy.v1 not offered");
  const auths = tokens.filter((t) => t.startsWith(AUTH_SUBPROTOCOL_PREFIX));
  if (auths.length > 1) throw new BindingError("more than one siggy.auth. token");
  const auth = auths[0];
  return auth === undefined ? undefined : decodeAuth(auth.slice(AUTH_SUBPROTOCOL_PREFIX.length));
}

/** Relay control frames on the WebSocket, as JSON text (binding-https-ws.md §5). */
export type ControlFrame = { readonly type: "subscribed"; readonly expiresAt: UnixTime } | { readonly type: "ping" };

/** `ControlFrame` JSON codec. */
export const ControlFrame = {
  /** `{"type":"subscribed","expires_at":…}` or `{"type":"ping"}`. */
  toJson(f: ControlFrame): string {
    return f.type === "subscribed" ? `{"type":"subscribed","expires_at":${f.expiresAt}}` : `{"type":"ping"}`;
  },
  /** Parses a control frame. Throws {@link BindingError} for anything else. */
  fromJson(s: string): ControlFrame {
    let v: unknown;
    try {
      v = JSON.parse(s);
    } catch {
      throw new BindingError("control frame is not JSON");
    }
    if (typeof v !== "object" || v === null || Array.isArray(v)) throw new BindingError("control frame is not an object");
    const o = v as Record<string, unknown>;
    if (o["type"] === "ping") return { type: "ping" };
    if (o["type"] === "subscribed") {
      const e = o["expires_at"];
      if (typeof e !== "number" || !Number.isSafeInteger(e) || e < 0) throw new BindingError("subscribed.expires_at");
      return { type: "subscribed", expiresAt: e };
    }
    throw new BindingError("unknown control frame");
  },
} as const;

/**
 * Whether `s` is a text frame of a type this binding does not define: a JSON
 * object whose `type` is a string other than `subscribed`, `ping` and `pong`.
 * Clients ignore such frames, so that a relay can add frame types later
 * (binding-https-ws.md §5, specs/doorbell-relay.md §7.2). A known type with
 * invalid fields, or a frame without a string `type`, is not unknown: it is
 * an error.
 */
export function isUnknownFrameType(s: string): boolean {
  let v: unknown;
  try {
    v = JSON.parse(s);
  } catch {
    return false;
  }
  if (typeof v !== "object" || v === null || Array.isArray(v)) return false;
  const t = (v as Record<string, unknown>)["type"];
  return typeof t === "string" && t !== "subscribed" && t !== "ping" && t !== "pong";
}

/**
 * The HTTP status of an error code, for pre-upgrade and HTTP errors
 * (core §12.2). Connection-only codes (`session_expired`, `slow_consumer`)
 * map to 400, as in `siggy-binding`.
 */
export function status(code: ErrorCode): number {
  return ErrorCode.httpStatus(code) ?? 400;
}

/** Converts a relay base URL (`https://…`) to its WebSocket form (`wss://…`), without a trailing slash. */
export function webSocketBase(baseUrl: string): string {
  const u = new URL(baseUrl);
  if (u.protocol === "https:") u.protocol = "wss:";
  else if (u.protocol === "http:") u.protocol = "ws:";
  return u.toString().replace(/\/+$/, "");
}

/** Path of `DoorbellInfo` (specs/doorbell-relay.md §7.1). */
export const DOORBELL_INFO_PATH = "/v1/doorbell";
/** `Content-Type` of a Ring body and of `DoorbellInfo` (specs/doorbell-relay.md §7.4). */
export const CONTENT_TYPE_CBOR = "application/cbor";
/** The exact text of a browser's keepalive on a Listen (specs/doorbell-relay.md §7.2). */
export const PING_FRAME = '{"type":"ping"}';
/** The exact text of the relay's answer to it. */
export const PONG_FRAME = '{"type":"pong"}';

/** Relay text frames on a Listen (specs/doorbell-relay.md §7.2). */
export type ListenFrame = { readonly type: "subscribed"; readonly expiresAt: UnixTime } | { readonly type: "pong" };

/** `ListenFrame` JSON codec. */
export const ListenFrame = {
  /** The exact JSON text, with no whitespace. */
  toJson(f: ListenFrame): string {
    return f.type === "pong" ? PONG_FRAME : ControlFrame.toJson(f);
  },
  /**
   * Parses a relay text frame on a Listen: any JSON spelling of `subscribed`
   * or `{"type":"pong"}`, nothing else. Throws {@link BindingError}.
   */
  fromJson(s: string): ListenFrame {
    let v: unknown;
    try {
      v = JSON.parse(s);
    } catch {
      throw new BindingError("listen frame is not JSON");
    }
    if (typeof v === "object" && v !== null && !Array.isArray(v)) {
      const o = v as Record<string, unknown>;
      if (Object.keys(o).length === 1 && o["type"] === "pong") return { type: "pong" };
    }
    const f = ControlFrame.fromJson(s);
    if (f.type === "ping") throw new BindingError("a relay never pings on a Listen");
    return f;
  },
} as const;

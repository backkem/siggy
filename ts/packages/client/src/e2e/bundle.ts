/**
 * Credential bundles (spec §4.1).
 *
 * @module
 */

import { decode as b64decode, encode as b64encode } from "../proto/b64url.js";
import { DecodeError, Fields, asBigUint, asBytes, asText, decode as cborDecode, encode as cborEncode, type Value } from "../proto/cbor.js";
import { RoomRef } from "../proto/room.js";
import { VERSION } from "../proto/types.js";
import { SignalingSecret } from "./keys.js";

/** Binding ids (spec §2.1). */
export const Binding = {
  /** HTTPS + WebSocket (specs/binding-https-ws.md). */
  HttpsWs: 0,
  /** WebTransport (specs/binding-webtransport.md). */
  WebTransport: 1,
} as const;

/** `RelayHint = [binding, base_url, ticket]` (spec §4.1). */
export interface RelayHint {
  /** Binding id: 0 HTTPS + WebSocket, 1 WebTransport. */
  readonly binding: number;
  /** For example `"https://relay.example"`. */
  readonly baseUrl: string;
  /** A pre-obtained admission ticket for this relay (canonical `SignedTicket`), opaque to clients (spec §7.5). */
  readonly ticket?: Uint8Array | undefined;
}

/**
 * Checks `SignedTicket = [body: bstr .cbor TicketBody, mac: bstr .size 32]`
 * structurally (spec §7.5). Tickets stay opaque: nothing is interpreted.
 */
function checkSignedTicket(bytes: Uint8Array): void {
  const f = Fields.of(cborDecode(bytes), 2, "SignedTicket");
  const body = f.bytes("SignedTicket.body");
  f.bytesN(32, "SignedTicket.mac");
  const b = Fields.versioned(cborDecode(body), 10, "siggy-ticket", "TicketBody");
  asBigUint(b.next(), "TicketBody.key_id");
  RoomRef.fromValue(b.next());
  b.optional((v) => asBytes(v, "TicketBody.peer_id"));
  if (asBigUint(b.next(), "TicketBody.ops") > 3n) throw DecodeError.shape("TicketBody.ops");
  asBigUint(b.next(), "TicketBody.expires_at");
  b.optional((v) => asBigUint(v, "TicketBody.max_connection_age"));
  b.text("TicketBody.grant");
  b.optional((v) => asText(v, "TicketBody.subject"));
}

/** `RelayHint` codec. A ticket must be a structurally valid `SignedTicket`. */
export const RelayHint = {
  toValue(h: RelayHint): Value {
    return [h.binding, h.baseUrl, h.ticket ?? null];
  },
  fromValue(v: Value): RelayHint {
    const f = Fields.of(v, 3, "RelayHint");
    const binding = f.uint("RelayHint.binding");
    const baseUrl = f.text("RelayHint.base_url");
    const ticket = f.optional((x) => asBytes(x, "RelayHint.ticket"));
    if (ticket !== undefined) checkSignedTicket(ticket);
    return ticket === undefined ? { binding, baseUrl } : { binding, baseUrl, ticket };
  },
} as const;

/**
 * `CredentialBundle` (spec §4.1): everything one peer needs for a room.
 * Secret: never log it, and never put it in a URL path or query.
 */
export interface CredentialBundle {
  /** Room security scheme identifier, for example `"pk"`. */
  readonly roomScheme: string;
  /** Scheme-defined client credential (`pk`: canonical `PkClientCredential`). */
  readonly clientCredential: Uint8Array;
  readonly signalingSecret: SignalingSecret;
  /** Relay hints in preference order (spec §13). */
  readonly relays: readonly RelayHint[];
}

/** `CredentialBundle` codec, including the textual form `base64url(canonical(CredentialBundle))`. */
export const CredentialBundle = {
  encode(b: CredentialBundle): Uint8Array {
    return cborEncode([
      "siggy-bundle",
      VERSION,
      b.roomScheme,
      b.clientCredential,
      b.signalingSecret.bytes(),
      b.relays.map((h) => RelayHint.toValue(h)),
    ]);
  },
  /** Strictly decodes a bundle. Validating the client credential is the scheme's job. */
  decode(bytes: Uint8Array): CredentialBundle {
    const f = Fields.versioned(cborDecode(bytes), 6, "siggy-bundle", "CredentialBundle");
    return {
      roomScheme: f.text("CredentialBundle.room_scheme"),
      clientCredential: f.bytes("CredentialBundle.client_credential"),
      signalingSecret: SignalingSecret.fromBytes(f.bytesN(32, "CredentialBundle.signaling_secret")),
      relays: f.array("CredentialBundle.relays").map((h) => RelayHint.fromValue(h)),
    };
  },
  /** `base64url(canonical(CredentialBundle))`, for example for an invitation URL fragment. */
  toText(b: CredentialBundle): string {
    return b64encode(CredentialBundle.encode(b));
  },
  /** Parses the textual form. A leading `#` (from `location.hash`) is accepted. */
  fromText(s: string): CredentialBundle {
    const bytes = b64decode(s.startsWith("#") ? s.slice(1) : s);
    if (bytes === undefined) throw DecodeError.shape("CredentialBundle: invalid base64url");
    return CredentialBundle.decode(bytes);
  },
} as const;

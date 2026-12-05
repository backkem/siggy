/**
 * Re-keying after the first handover (spec §4.1 MAY): the host sends the
 * guest a bundle for a fresh room, both keep that room for later sessions,
 * and the invitation's room is discarded. Nobody waits in the invitation's
 * room any more, so the link is effectively single use.
 *
 * The two messages are this app's own, sent with `driver.sendApplication`
 * after handover: siggy `application` messages on the `siggy-signaling`
 * data channel, sealed under the session keys like all signaling there
 * (spec §11.3, §14). Both are UTF-8 JSON:
 *
 * ```text
 * {"type":"siggy-example-rekey","v":1,"bundle":"<credential bundle, textual form>"}  ; host → guest: the guest's credentials for the fresh room
 * {"type":"siggy-example-rekeyed","v":1,"room":"<scheme>:<hex room_id>"}             ; guest → host: the room the guest stored
 * ```
 *
 * The host switches to the fresh room only on a matching `rekeyed`, so a
 * connection lost in between leaves the host in the invitation's room. The
 * guest accepts a bundle only for the same room scheme, as the responder,
 * unexpired, and with exactly the relay hints it already uses, so a re-key
 * can never move it to another relay.
 *
 * @module
 */

import { CredentialBundle, Ed25519Client, Role } from "@siggy/client";

import { roomText } from "./bytes.js";

const REKEY = "siggy-example-rekey";
const REKEYED = "siggy-example-rekeyed";

/** A decoded re-key message. */
export type RekeyMessage = { readonly type: "rekey"; readonly bundle: CredentialBundle } | { readonly type: "rekeyed"; readonly room: string };

/** The room of a bundle, as `rekeyed` confirms it. */
export function roomOfBundle(bundle: CredentialBundle): string {
  return roomText(Ed25519Client.fromBundle(bundle).room);
}

/** `rekey`: the guest's bundle for the fresh room. */
export function encodeRekey(guest: CredentialBundle): Uint8Array {
  return new TextEncoder().encode(JSON.stringify({ type: REKEY, v: 1, bundle: CredentialBundle.toText(guest) }));
}

/** `rekeyed`: the room the guest switched to. */
export function encodeRekeyed(room: string): Uint8Array {
  return new TextEncoder().encode(JSON.stringify({ type: REKEYED, v: 1, room }));
}

/** Decodes an application message; `undefined` for anything else (other apps' messages are ignored). */
export function decodeRekey(data: Uint8Array): RekeyMessage | undefined {
  try {
    const v = JSON.parse(new TextDecoder("utf-8", { fatal: true }).decode(data)) as Record<string, unknown> | null;
    if (typeof v !== "object" || v === null || v["v"] !== 1) return undefined;
    if (v["type"] === REKEY && typeof v["bundle"] === "string") return { type: "rekey", bundle: CredentialBundle.fromText(v["bundle"]) };
    if (v["type"] === REKEYED && typeof v["room"] === "string") return { type: "rekeyed", room: v["room"] };
  } catch {
    // Not a valid re-key message.
  }
  return undefined;
}

/**
 * Checks a fresh room sent by the host against the guest's current bundle.
 * Throws with a reason when it must not be used.
 */
export function checkFreshRoom(fresh: CredentialBundle, current: CredentialBundle, now: number): Ed25519Client {
  if (fresh.roomScheme !== current.roomScheme) throw new Error(`the fresh room uses room scheme "${fresh.roomScheme}"`);
  const client = Ed25519Client.fromBundle(fresh); // validates the client credential (spec §4.1)
  if (client.role !== Role.Responder) throw new Error("the fresh room's credentials are not for the guest's role");
  if (client.expiry <= now) throw new Error("the fresh room has already expired");
  if (roomText(client.room) === roomOfBundle(current)) throw new Error("the fresh room is the current room");
  const sameRelays =
    fresh.relays.length === current.relays.length && fresh.relays.every((h, i) => h.binding === current.relays[i]?.binding && h.baseUrl === current.relays[i]?.baseUrl);
  if (!sameRelays) throw new Error("the fresh room names other relays");
  return client;
}

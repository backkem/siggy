/**
 * Small byte helpers of this app's own: the SDK exports no byte utilities.
 *
 * @module
 */

import type { RoomRef } from "@siggy/client";

/** Lowercase hexadecimal. */
export function toHex(b: Uint8Array): string {
  return Array.from(b, (x) => x.toString(16).padStart(2, "0")).join("");
}

/** Bytes from an even number of hexadecimal digits; throws for anything else. */
export function fromHex(s: string): Uint8Array<ArrayBuffer> {
  if (!/^(?:[0-9a-fA-F]{2})*$/.test(s)) throw new Error("not hexadecimal");
  const out = new Uint8Array(new ArrayBuffer(s.length / 2));
  for (let i = 0; i < out.length; i++) out[i] = Number.parseInt(s.slice(2 * i, 2 * i + 2), 16);
  return out;
}

/** A room's identity as text, `<scheme>:<hex room_id>`: public, the same for both peers. */
export function roomText(room: RoomRef): string {
  return `${room.scheme}:${toHex(room.roomId)}`;
}

/**
 * Room references (spec §3.1).
 *
 * @module
 */

import { Fields, encode as cborEncode, decode as cborDecode, type Value } from "./cbor.js";

/** `RoomRef = [scheme, room_id]`: a room within a room security scheme (spec §3.1). */
export interface RoomRef {
  readonly scheme: string;
  readonly roomId: Uint8Array;
}

/** `RoomRef` codec. */
export const RoomRef = {
  /** Creates a room reference. */
  of(scheme: string, roomId: Uint8Array): RoomRef {
    return { scheme, roomId };
  },
  toValue(r: RoomRef): Value {
    return [r.scheme, r.roomId];
  },
  fromValue(v: Value): RoomRef {
    const f = Fields.of(v, 2, "RoomRef");
    return { scheme: f.text("RoomRef.scheme"), roomId: f.bytes("RoomRef.room_id") };
  },
  /** `canonical(RoomRef)`, as used by channels, message IDs, the key schedule and AAD. */
  encode(r: RoomRef): Uint8Array {
    return cborEncode(RoomRef.toValue(r));
  },
  decode(bytes: Uint8Array): RoomRef {
    return RoomRef.fromValue(cborDecode(bytes));
  },
} as const;

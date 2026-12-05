/**
 * Hashes derived from protocol structures (spec §8, §9).
 *
 * @module
 */

import { sha256 as nobleSha256 } from "@noble/hashes/sha2.js";

import { concatBytes, utf8 } from "../util/bytes.js";
import { encode as b64encode } from "./b64url.js";
import { encode as cborEncode } from "./cbor.js";
import { RoomRef } from "./room.js";
import type { Role } from "./types.js";

/** SHA-256. */
export function sha256(data: Uint8Array): Uint8Array {
  return nobleSha256(data);
}

const MSG_PREFIX = utf8("siggy-msg");
const CHANNEL_PREFIX = utf8("webrtc-signal-v1");

/**
 * `message_id = base64url(SHA-256("siggy-msg" ‖ canonical(RoomRef) ‖ envelope)[0..16])`
 * (spec §9): 22 characters, identical for retransmitted envelopes.
 */
export function messageId(room: RoomRef, envelope: Uint8Array): string {
  const d = sha256(concatBytes(MSG_PREFIX, RoomRef.encode(room), envelope));
  return b64encode(d.subarray(0, 16));
}

/**
 * The HMAC input for channel derivation (spec §8):
 * `"webrtc-signal-v1" ‖ canonical([room, receiver_role])`.
 *
 * Clients never learn channel names; this exists for the test vectors.
 */
export function channelInput(room: RoomRef, receiverRole: Role): Uint8Array {
  return concatBytes(CHANNEL_PREFIX, cborEncode([RoomRef.toValue(room), receiverRole]));
}

const DOORBELL_PREFIX = utf8("siggy-doorbell-v1");

/**
 * The HMAC input for a doorbell channel (specs/doorbell-relay.md §3):
 * `"siggy-doorbell-v1" ‖ canonical([room, receiver_role])`.
 *
 * Clients never learn channel names; this exists for the test vectors.
 */
export function doorbellChannelInput(room: RoomRef, receiverRole: Role): Uint8Array {
  return concatBytes(DOORBELL_PREFIX, cborEncode([RoomRef.toValue(room), receiverRole]));
}

/**
 * The client side of a room security scheme (spec §3; `siggy_room::ClientRoomScheme`).
 *
 * @module
 */

import type { RoomRef } from "../proto/room.js";
import type { Permissions, Role, UnixTime } from "../proto/types.js";

/**
 * Client side of a room security scheme: produces the credential and proof
 * of every request (spec §3.3, §6).
 *
 * Built-in implementation: {@link Ed25519Client} (`pk`).
 */
export interface ClientRoomScheme {
  /** Scheme identifier; also the path segment (spec §3.2). */
  readonly id: string;
  /** The credential carried in `RequestAuth.credential` (spec §6.1). */
  readonly credential: Uint8Array;
  /** The room this client authenticates for (spec §3.1). */
  readonly room: RoomRef;
  /** The client's role in the room. */
  readonly role: Role;
  /**
   * When the authorization ends (Unix seconds; `RoomAuth.expiry`, spec §3.1),
   * if the client knows it. The driver stops with an `expired` event then.
   */
  readonly expiry?: UnixTime | undefined;
  /**
   * The proof over canonical `RequestProof` bytes (spec §6.2). May be
   * asynchronous, for example for a non-extractable platform key.
   */
  prove(requestProof: Uint8Array): Uint8Array | Promise<Uint8Array>;
}

/** A client credential that failed validation (spec §4.1). */
export class CredentialError extends Error {
  constructor(message: string) {
    super(`credential: ${message}`);
    this.name = "CredentialError";
  }
}

/** Failure classes of room verification, as named by `siggy_room::RoomError`. */
export type RoomErrorKind = "malformed" | "weak_key" | "bad_signature" | "binding";

/**
 * A credential or proof rejected by relay-side verification (spec §6.3):
 * `step` is `claim` (cheap parsing) or `verify` (cryptography).
 */
export class RoomVerifyError extends CredentialError {
  readonly step: "claim" | "verify";
  readonly kind: RoomErrorKind;
  constructor(step: "claim" | "verify", kind: RoomErrorKind, message: string) {
    super(`${step}: ${kind}: ${message}`);
    this.name = "RoomVerifyError";
    this.step = step;
    this.kind = kind;
  }
}

/** The room authorization a credential claims (spec §3.1 `RoomAuth`). */
export interface RoomAuthClaim {
  readonly roomId: Uint8Array;
  readonly peerId: Uint8Array;
  readonly role: Role;
  readonly permissions: Permissions;
  readonly expiry: UnixTime;
}

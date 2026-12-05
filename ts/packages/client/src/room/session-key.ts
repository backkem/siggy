/**
 * Ed25519 request signing for `pk` (room-pk.md §6): the built-in
 * {@link ClientRoomScheme}.
 *
 * @module
 */

import type { CredentialBundle } from "../e2e/bundle.js";
import { RoomRef } from "../proto/room.js";
import type { Permissions, Role, UnixTime } from "../proto/types.js";
import type { SessionKey } from "./ed25519.js";
import { CredentialError, PK_SCHEME, PkClientCredential } from "./pk.js";
import type { ClientRoomScheme } from "./scheme.js";

/** What a validated client credential authorizes (spec §3.1 `RoomAuth`, client view). */
export interface ClientAuthorization {
  readonly room: RoomRef;
  readonly peerId: Uint8Array;
  readonly role: Role;
  readonly permissions: Permissions;
  readonly expiry: UnixTime;
}

/**
 * A peer's request signer: the credential (`SignedCapability`) and an
 * Ed25519 key whose signature over `canonical(RequestProof)` is the proof
 * (room-pk.md §6).
 */
export class Ed25519Client implements ClientRoomScheme {
  readonly id: string;
  readonly credential: Uint8Array;
  readonly room: RoomRef;
  readonly role: Role;
  /** Permissions granted by the capability. */
  readonly permissions: Permissions;
  /** Capability expiry (Unix seconds); requests fail with `unauthorized` from then on. */
  readonly expiry: UnixTime;
  readonly #key: SessionKey;

  constructor(id: string, credential: Uint8Array, auth: ClientAuthorization, key: SessionKey) {
    this.id = id;
    this.credential = credential;
    this.room = auth.room;
    this.role = auth.role;
    this.permissions = auth.permissions;
    this.expiry = auth.expiry;
    this.#key = key;
  }

  /** From a `pk` client credential, after validating it (room-pk.md §5). */
  static fromPk(credential: PkClientCredential): Ed25519Client {
    const cap = PkClientCredential.validate(credential);
    return new Ed25519Client(
      PK_SCHEME,
      credential.capability,
      { room: RoomRef.of(PK_SCHEME, cap.roomPk), peerId: cap.peerPk, role: cap.role, permissions: cap.permissions, expiry: cap.expiry },
      credential.peerSk,
    );
  }

  /**
   * From a credential bundle, dispatching on `room_scheme` and validating the
   * client credential (spec §4.1). Throws {@link CredentialError} for unknown
   * schemes and invalid credentials.
   */
  static fromBundle(bundle: CredentialBundle): Ed25519Client {
    try {
      switch (bundle.roomScheme) {
        case PK_SCHEME:
          return Ed25519Client.fromPk(PkClientCredential.decode(bundle.clientCredential));
        default:
          throw new CredentialError(`unsupported room security scheme "${bundle.roomScheme}"`);
      }
    } catch (e) {
      if (e instanceof CredentialError) throw e;
      throw new CredentialError(e instanceof Error ? e.message : "invalid client credential");
    }
  }

  /** The Ed25519 public key that signs requests (the peer id). */
  get peerPk(): Uint8Array {
    return this.#key.publicKey;
  }

  /** `Ed25519.sign(peer_sk, canonical(RequestProof))`. */
  prove(requestProof: Uint8Array): Uint8Array {
    return this.#key.sign(requestProof);
  }

  toString(): string {
    return `Ed25519Client(${this.id}, ${this.role === 0 ? "initiator" : "responder"})`;
  }
}

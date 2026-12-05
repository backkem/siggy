/**
 * The `pk` room security scheme, client side (specs/room-pk.md).
 *
 * @module
 */

import { CredentialBundle, type RelayHint } from "../e2e/bundle.js";
import { SignalingSecret } from "../e2e/keys.js";
import { DecodeError, Fields, decode as cborDecode, encode as cborEncode } from "../proto/cbor.js";
import { RoomRef } from "../proto/room.js";
import { Permissions, Role, VERSION, type UnixTime } from "../proto/types.js";
import { bytesEqual } from "../util/bytes.js";
import { randomBytes } from "../util/random.js";
import { SessionKey, isStrictPublicKey, verifyStrict } from "./ed25519.js";
import { CredentialError, RoomVerifyError, type RoomAuthClaim } from "./scheme.js";

export { CredentialError } from "./scheme.js";

/** Scheme identifier and path segment (room-pk.md). */
export const PK_SCHEME = "pk";

/** `RoomCapability` (room-pk.md §3). */
export interface RoomCapability {
  readonly roomPk: Uint8Array;
  readonly peerPk: Uint8Array;
  readonly role: Role;
  readonly permissions: Permissions;
  /** Valid while `now < expiry`. */
  readonly expiry: UnixTime;
  /** 16 random bytes. */
  readonly capabilityNonce: Uint8Array;
}

/** `RoomCapability` codec. */
export const RoomCapability = {
  /** Canonical encoding: the bytes `cap_signature` signs. */
  encode(c: RoomCapability): Uint8Array {
    if (c.roomPk.length !== 32 || c.peerPk.length !== 32 || c.capabilityNonce.length !== 16) {
      throw new RangeError("RoomCapability: bad field length");
    }
    return cborEncode(["siggy-cap", VERSION, c.roomPk, c.peerPk, c.role, c.permissions, c.expiry, c.capabilityNonce]);
  },
  decode(bytes: Uint8Array): RoomCapability {
    const f = Fields.versioned(cborDecode(bytes), 8, "siggy-cap", "RoomCapability");
    return {
      roomPk: f.bytesN(32, "RoomCapability.room_pk"),
      peerPk: f.bytesN(32, "RoomCapability.peer_pk"),
      role: Role.fromValue(f.next()),
      permissions: Permissions.fromValue(f.next()),
      expiry: f.uint("RoomCapability.expiry"),
      capabilityNonce: f.bytesN(16, "RoomCapability.capability_nonce"),
    };
  },
} as const;

/** `SignedCapability = [capability bytes, cap_signature]` (room-pk.md §3). */
export interface SignedCapability {
  /** Canonical `RoomCapability` bytes, exactly as signed. */
  readonly capability: Uint8Array;
  /** 64-byte Ed25519 signature by `room_sk`. */
  readonly signature: Uint8Array;
}

/** `SignedCapability` codec. */
export const SignedCapability = {
  encode(s: SignedCapability): Uint8Array {
    if (s.signature.length !== 64) throw new RangeError("SignedCapability.signature must be 64 bytes");
    return cborEncode([s.capability, s.signature]);
  },
  decode(bytes: Uint8Array): SignedCapability {
    const f = Fields.of(cborDecode(bytes), 2, "SignedCapability");
    return {
      capability: f.bytes("SignedCapability.capability"),
      signature: f.bytesN(64, "SignedCapability.signature"),
    };
  },
  /**
   * Checks a credential as the relay would, minus the request proof
   * (room-pk.md §7): strict decoding, canonical non-small-order keys, and the
   * capability signature under the capability's own `room_pk`.
   */
  verify(bytes: Uint8Array): RoomCapability {
    const signed = SignedCapability.decode(bytes);
    const cap = RoomCapability.decode(signed.capability);
    if (!isStrictPublicKey(cap.roomPk) || !isStrictPublicKey(cap.peerPk)) throw new CredentialError("weak or non-canonical key");
    if (!verifyStrict(cap.roomPk, signed.capability, signed.signature)) throw new CredentialError("bad capability signature");
    return cap;
  },
} as const;

/** Options for {@link RoomAuthority.issue}. */
export interface IssueOptions {
  /** Defaults to both connect and send. */
  readonly permissions?: Permissions | undefined;
  /** 16 bytes; random by default. */
  readonly capabilityNonce?: Uint8Array | undefined;
}

/**
 * A `pk` room: an Ed25519 keypair whose public key is the room's identity
 * (room-pk.md §1, §2). `room_sk` never leaves the creator.
 */
export class RoomAuthority {
  readonly #key: SessionKey;

  private constructor(key: SessionKey) {
    this.#key = key;
  }

  /** A fresh room. */
  static generate(): RoomAuthority {
    return new RoomAuthority(SessionKey.generate());
  }

  /** A room from its 32-byte seed, for example derived by an application backend (room-pk.md §2). */
  static fromSeed(seed: Uint8Array): RoomAuthority {
    return new RoomAuthority(SessionKey.fromSeed(seed));
  }

  /** A copy of `room_sk` (seed). Treat it as secret. */
  seed(): Uint8Array {
    return this.#key.seed();
  }

  /** `room_pk`: the room identity. */
  get roomPk(): Uint8Array {
    return this.#key.publicKey;
  }

  /** `["pk", room_pk]`. */
  get roomRef(): RoomRef {
    return RoomRef.of(PK_SCHEME, this.#key.publicKey);
  }

  /** Signs a capability for `peerPk` (room-pk.md §3). Returns canonical `SignedCapability` bytes. */
  issue(peerPk: Uint8Array, role: Role, expiry: UnixTime, options: IssueOptions = {}): Uint8Array {
    const capability = RoomCapability.encode({
      roomPk: this.#key.publicKey,
      peerPk,
      role,
      permissions: options.permissions ?? Permissions.ALL,
      expiry,
      capabilityNonce: options.capabilityNonce ?? randomBytes(16),
    });
    return SignedCapability.encode({ capability, signature: this.#key.sign(capability) });
  }

  /** Overwrites `room_sk` (room-pk.md §3: the creator MAY delete it after issuing). */
  destroy(): void {
    this.#key.destroy();
  }

  toString(): string {
    return "RoomAuthority(<redacted>)";
  }

  toJSON(): string {
    return "RoomAuthority(<redacted>)";
  }
}

/** `PkClientCredential = [peer_sk, capability]` (room-pk.md §5). */
export interface PkClientCredential {
  readonly peerSk: SessionKey;
  /** Canonical `SignedCapability`. */
  readonly capability: Uint8Array;
}

/** `PkClientCredential` codec and validation. */
export const PkClientCredential = {
  encode(c: PkClientCredential): Uint8Array {
    return cborEncode([c.peerSk.seed(), c.capability]);
  },
  decode(bytes: Uint8Array): PkClientCredential {
    const f = Fields.of(cborDecode(bytes), 2, "PkClientCredential");
    const peerSk = SessionKey.fromSeed(f.bytesN(32, "PkClientCredential.peer_sk"));
    return { peerSk, capability: f.bytes("PkClientCredential.capability") };
  },
  /**
   * Validates a credential before use (room-pk.md §5): strict decoding,
   * canonical keys, and `peer_sk` matching the capability's `peer_pk`.
   * With `verifySignature`, also checks the capability signature.
   */
  validate(c: PkClientCredential, options: { readonly verifySignature?: boolean } = {}): RoomCapability {
    let cap: RoomCapability;
    try {
      cap = options.verifySignature === true ? SignedCapability.verify(c.capability) : RoomCapability.decode(SignedCapability.decode(c.capability).capability);
    } catch (e) {
      if (e instanceof DecodeError) throw new CredentialError(`malformed capability: ${e.message}`);
      throw e;
    }
    if (!isStrictPublicKey(cap.roomPk) || !isStrictPublicKey(cap.peerPk)) throw new CredentialError("weak or non-canonical key");
    if (!bytesEqual(c.peerSk.publicKey, cap.peerPk)) throw new CredentialError("peer_sk does not match the capability's peer_pk");
    return cap;
  },
} as const;

/** Options for {@link createPkRoom}. */
export interface CreateRoomOptions {
  /** Capability expiry, Unix seconds (room-pk.md §9: as long as the invitation should stay usable). */
  readonly expiry: UnixTime;
  /** Relay hints for both bundles, in preference order (spec §13). */
  readonly relays?: readonly RelayHint[] | undefined;
  /** Permissions for both peers; default both connect and send. */
  readonly permissions?: Permissions | undefined;
}

/** Both peers' bundles of a new `pk` room. */
export interface CreatedRoom {
  readonly room: RoomRef;
  readonly initiator: CredentialBundle;
  readonly responder: CredentialBundle;
}

/**
 * Creates a `pk` room entirely offline (room-pk.md §4): a room key, two peer
 * keys, a signaling secret and both capabilities. The room key is destroyed
 * afterwards.
 */
export function createPkRoom(options: CreateRoomOptions): CreatedRoom {
  const authority = RoomAuthority.generate();
  const secret = SignalingSecret.generate();
  const relays = options.relays ?? [];
  const bundle = (role: Role): CredentialBundle => {
    const peerSk = SessionKey.generate();
    const capability = authority.issue(peerSk.publicKey, role, options.expiry, { permissions: options.permissions });
    return {
      roomScheme: PK_SCHEME,
      clientCredential: PkClientCredential.encode({ peerSk, capability }),
      signalingSecret: SignalingSecret.fromBytes(secret.bytes()),
      relays,
    };
  };
  const created = { room: authority.roomRef, initiator: bundle(Role.Initiator), responder: bundle(Role.Responder) };
  authority.destroy();
  secret.destroy();
  return created;
}

function parsePk(credential: Uint8Array, step: "claim" | "verify"): { signed: SignedCapability; cap: RoomCapability } {
  let signed: SignedCapability;
  try {
    signed = SignedCapability.decode(credential);
  } catch {
    throw new RoomVerifyError(step, "malformed", "SignedCapability");
  }
  try {
    return { signed, cap: RoomCapability.decode(signed.capability) };
  } catch {
    throw new RoomVerifyError(step, "malformed", "RoomCapability");
  }
}

/**
 * The `pk` claim step (room-pk.md §7): strict decoding and canonical,
 * non-small-order keys; no signature checks. Throws {@link RoomVerifyError}.
 */
export function claimPk(credential: Uint8Array): RoomAuthClaim {
  const { cap } = parsePk(credential, "claim");
  if (!isStrictPublicKey(cap.roomPk) || !isStrictPublicKey(cap.peerPk)) throw new RoomVerifyError("claim", "weak_key", "weak or non-canonical key");
  return { roomId: cap.roomPk, peerId: cap.peerPk, role: cap.role, permissions: cap.permissions, expiry: cap.expiry };
}

/**
 * Relay-side `pk` verification (room-pk.md §7, §8): the claim, then the
 * capability signature under its own `room_pk` and the request proof under
 * `peer_pk`, both strict. Clients use it to check their own requests.
 * Throws {@link RoomVerifyError}.
 */
export function verifyPkRequest(credential: Uint8Array, requestProof: Uint8Array, proof: Uint8Array): RoomAuthClaim {
  const claim = claimPk(credential);
  const { signed, cap } = parsePk(credential, "verify");
  if (!verifyStrict(cap.roomPk, signed.capability, signed.signature)) throw new RoomVerifyError("verify", "bad_signature", "capability signature");
  if (proof.length !== 64) throw new RoomVerifyError("verify", "malformed", "signature length");
  if (!verifyStrict(cap.peerPk, requestProof, proof)) throw new RoomVerifyError("verify", "bad_signature", "request proof");
  return claim;
}

/** Alias of {@link createPkRoom}, mirroring `siggy_room_client::pk::create_room`. */
export const createRoom = createPkRoom;

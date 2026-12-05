/**
 * Keys from a passkey (specs/passkey-keys.md): every `pk` room, peer key and
 * signaling secret a user needs, derived from the 32-byte root that a
 * passkey's PRF extension gives; and, in the browser, the WebAuthn ceremony
 * that gives the root.
 *
 * The derivation mirrors the Rust crate `siggy-passkey`, and both are
 * checked against `vectors/v1/passkey-keys.json`.
 *
 * @module
 */

import { expand, extract } from "@noble/hashes/hkdf.js";
import { sha256 } from "@noble/hashes/sha2.js";

import type { CredentialBundle, RelayHint } from "../e2e/bundle.js";
import { SignalingSecret } from "../e2e/keys.js";
import { encode as cborEncode } from "../proto/cbor.js";
import type { RoomRef } from "../proto/room.js";
import { Permissions, Role, type UnixTime } from "../proto/types.js";
import { toHex, utf8, wipe } from "../util/bytes.js";
import { randomBytes } from "../util/random.js";
import { SessionKey } from "./ed25519.js";
import { PK_SCHEME, PkClientCredential, RoomAuthority } from "./pk.js";

/** The PRF input a client evaluates the passkey with (passkey-keys.md §1). */
export const PRF_INPUT = "siggy/v1/root";
/** The longest label, in UTF-8 bytes (passkey-keys.md §2). */
export const MAX_LABEL = 256;
/** The largest generation: 2⁵³ − 1 (passkey-keys.md §2). */
export const MAX_GENERATION = Number.MAX_SAFE_INTEGER;

const PRK_SALT = utf8("siggy-passkey-v1");
const PURPOSES = ["room", "initiator", "responder", "signaling"] as const;
type Purpose = (typeof PURPOSES)[number];

/** Why a label, a name or a generation derives nothing (passkey-keys.md §2, §4). */
export type PasskeyLabelErrorKind = "empty" | "too_long" | "slash" | "same_device" | "generation";

/** A label, an application identifier, a device name or a generation that derives nothing. */
export class PasskeyLabelError extends Error {
  readonly kind: PasskeyLabelErrorKind;
  constructor(kind: PasskeyLabelErrorKind) {
    super(`passkey label: ${kind.replace("_", " ")}`);
    this.name = "PasskeyLabelError";
    this.kind = kind;
  }
}

function checkLabel(label: string): void {
  const n = utf8(label).length;
  if (n === 0) throw new PasskeyLabelError("empty");
  if (n > MAX_LABEL) throw new PasskeyLabelError("too_long");
}

function checkGeneration(generation: number): void {
  if (!Number.isSafeInteger(generation) || generation < 0) throw new PasskeyLabelError("generation");
}

/** An application identifier or a device name: at least one byte, no `/` (§4). */
function checkName(name: string): void {
  if (name.length === 0) throw new PasskeyLabelError("empty");
  if (name.includes("/")) throw new PasskeyLabelError("slash");
}

/** `canonical(PasskeyInfo)` (§2), for a checked label and generation. */
function info(purpose: Purpose, label: string, generation: number): Uint8Array {
  return cborEncode(["siggy-passkey", 1, purpose, label, generation]);
}

/**
 * The four `PasskeyInfo` encodings of a room, in the order room, initiator,
 * responder, signaling; for test vectors.
 */
export function passkeyInfoEncodings(label: string, generation: number): readonly (readonly [Purpose, Uint8Array])[] {
  checkLabel(label);
  checkGeneration(generation);
  return PURPOSES.map((p) => [p, info(p, label, generation)] as const);
}

/**
 * The passkey's root secret: `prf.results.first` of a ceremony with the
 * input {@link PRF_INPUT} and user verification (passkey-keys.md §1).
 * Never printed; {@link destroy} overwrites it (best effort in JavaScript).
 */
export class PasskeyRoot {
  readonly #root: Uint8Array;

  private constructor(root: Uint8Array) {
    this.#root = root;
  }

  /** The root from the 32 bytes a PRF evaluation returned (copied). */
  static fromBytes(bytes: Uint8Array): PasskeyRoot {
    if (bytes.length !== 32) throw new RangeError("a passkey root is 32 bytes");
    return new PasskeyRoot(bytes.slice());
  }

  /** `PRK = HKDF-Extract(salt = "siggy-passkey-v1", IKM = root)`; for test vectors. Treat as secret. */
  prk(): Uint8Array {
    return extract(sha256, this.#root, PRK_SALT);
  }

  /**
   * The keys of the room labelled `label` at `generation` (§2). Any label of
   * 1 to 256 UTF-8 bytes derives a room; {@link pairRoom} and
   * {@link homeLabel} build the labels the convention recommends (§4).
   * Throws {@link PasskeyLabelError}.
   */
  room(label: string, generation = 0): PasskeyRoom {
    checkLabel(label);
    checkGeneration(generation);
    const prk = this.prk();
    const derive = (p: Purpose): Uint8Array => expand(sha256, prk, info(p, label, generation), 32);
    const room = derive("room");
    const initiator = derive("initiator");
    const responder = derive("responder");
    const secret = derive("signaling");
    wipe(prk);
    const keys = new PasskeyRoom(RoomAuthority.fromSeed(room), initiator, responder, SignalingSecret.fromBytes(secret));
    wipe(room);
    wipe(secret);
    return keys;
  }

  /**
   * The fingerprint users compare to check that two devices derived the same
   * root for `app` (§6): `SHA-256(room_pk)[0..8]` of the label
   * `app "/fingerprint"` at generation 0.
   */
  fingerprint(app: string): PasskeyFingerprint {
    checkName(app);
    const room = this.room(`${app}/fingerprint`, 0);
    const bytes = sha256(room.roomPk).slice(0, 8);
    room.destroy();
    return { bytes, text: fingerprintText(bytes) };
  }

  /** Overwrites the root. */
  destroy(): void {
    wipe(this.#root);
  }

  toString(): string {
    return "PasskeyRoot(<redacted>)";
  }

  toJSON(): string {
    return "PasskeyRoot(<redacted>)";
  }
}

/** A root's fingerprint for one application (§6). */
export interface PasskeyFingerprint {
  /** 8 bytes. */
  readonly bytes: Uint8Array;
  /** 16 lowercase hexadecimal digits in four groups of four, for example `3f2a 9c01 77de 0b45`. */
  readonly text: string;
}

function fingerprintText(bytes: Uint8Array): string {
  return (toHex(bytes).match(/.{4}/g) ?? []).join(" ");
}

/** Options for {@link PasskeyRoom.credential} and {@link PasskeyRoom.bundle}. */
export interface PasskeyMintOptions {
  /** 16 bytes; random by default (passkey-keys.md §3). */
  readonly capabilityNonce?: Uint8Array | undefined;
}

/**
 * A room's keys, derived from a {@link PasskeyRoot} (§2). A holder derives
 * both roles' keys and the room key, so it mints a capability for itself
 * whenever it needs one (§3).
 */
export class PasskeyRoom {
  readonly #authority: RoomAuthority;
  readonly #initiator: Uint8Array;
  readonly #responder: Uint8Array;
  readonly #secret: SignalingSecret;

  /** @internal */
  constructor(authority: RoomAuthority, initiator: Uint8Array, responder: Uint8Array, secret: SignalingSecret) {
    this.#authority = authority;
    this.#initiator = initiator;
    this.#responder = responder;
    this.#secret = secret;
  }

  /** `room_pk`, the room's identity (room-pk.md §1). */
  get roomPk(): Uint8Array {
    return this.#authority.roomPk;
  }

  /** `["pk", room_pk]`. */
  get roomRef(): RoomRef {
    return this.#authority.roomRef;
  }

  /** A copy of the room key's seed (`room_sk`); for test vectors. Treat as secret. */
  roomSeed(): Uint8Array {
    return this.#authority.seed();
  }

  /** The peer key (`peer_sk`) of `role`, as a new key the caller owns. */
  peerKey(role: Role): SessionKey {
    return SessionKey.fromSeed(role === Role.Initiator ? this.#initiator : this.#responder);
  }

  /** The public key (`peer_pk`) of `role`'s peer key. */
  peerPk(role: Role): Uint8Array {
    const k = this.peerKey(role);
    const pk = k.publicKey;
    k.destroy();
    return pk;
  }

  /** A copy of the room's `signaling_secret` (spec §4). */
  signalingSecret(): SignalingSecret {
    return SignalingSecret.fromBytes(this.#secret.bytes());
  }

  /**
   * A client credential for `role`: its peer key, and a capability for it
   * with both permissions, valid while `now < expiry` (§3). The expiry SHOULD
   * be short, for example an hour or a day from now.
   */
  credential(role: Role, expiry: UnixTime, options: PasskeyMintOptions = {}): PkClientCredential {
    const peerSk = this.peerKey(role);
    const capability = this.#authority.issue(peerSk.publicKey, role, expiry, {
      permissions: Permissions.ALL,
      capabilityNonce: options.capabilityNonce,
    });
    return { peerSk, capability };
  }

  /**
   * The credential bundle for `role` (spec §4.1), built locally from
   * {@link credential}: `room_scheme` `"pk"`, this room's
   * `signaling_secret`, and `relays`.
   */
  bundle(role: Role, expiry: UnixTime, options: PasskeyMintOptions & { readonly relays?: readonly RelayHint[] | undefined } = {}): CredentialBundle {
    return {
      roomScheme: PK_SCHEME,
      clientCredential: PkClientCredential.encode(this.credential(role, expiry, options)),
      signalingSecret: this.signalingSecret(),
      relays: options.relays ?? [],
    };
  }

  /** Overwrites the room's secrets. */
  destroy(): void {
    this.#authority.destroy();
    wipe(this.#initiator);
    wipe(this.#responder);
    this.#secret.destroy();
  }

  toString(): string {
    return "PasskeyRoom(<redacted>)";
  }

  toJSON(): string {
    return "PasskeyRoom(<redacted>)";
  }
}

/** A pair room as one device sees it: the label and that device's role (§4). */
export interface PairRoom {
  /** `app "/pair/" a "/" b`. */
  readonly label: string;
  /** Initiator if this device's name sorts first, bytewise; responder otherwise. */
  readonly role: Role;
}

/** Bytewise comparison of the UTF-8 encodings of two strings. */
function compareBytes(a: string, b: string): number {
  const x = utf8(a);
  const y = utf8(b);
  for (let i = 0; i < Math.min(x.length, y.length); i++) {
    if (x[i] !== y[i]) return (x[i] as number) - (y[i] as number);
  }
  return x.length - y.length;
}

/**
 * The pair room of the device named `own` with the device named `other`, for
 * the application `app` (§4): the label `app "/pair/" a "/" b` with `a` and
 * `b` the two names in bytewise order of their UTF-8 encodings, and `own`'s
 * role. The other device gets the same label and the other role. Throws
 * {@link PasskeyLabelError}.
 */
export function pairRoom(app: string, own: string, other: string): PairRoom {
  checkName(app);
  checkName(own);
  checkName(other);
  const order = compareBytes(own, other);
  if (order === 0) throw new PasskeyLabelError("same_device");
  const [a, b, role] = order < 0 ? [own, other, Role.Initiator] : [other, own, Role.Responder];
  const label = `${app}/pair/${a}/${b}`;
  checkLabel(label);
  return { label, role };
}

/**
 * The label of `device`'s home room for the application `app` (§4):
 * `app "/home/" device`. The device listens as the responder; any other
 * device calls in as the initiator. Throws {@link PasskeyLabelError}.
 */
export function homeLabel(app: string, device: string): string {
  checkName(app);
  checkName(device);
  const label = `${app}/home/${device}`;
  checkLabel(label);
  return label;
}

// ---------------------------------------------------------------------------
// The browser ceremony (§1).

/** Why a passkey ceremony gave no root. */
export type PasskeyErrorReason =
  /** The credential or the authenticator does not support the PRF extension. */
  | "prf_unsupported"
  /** The ceremony returned no PRF result, or one that is not 32 bytes. */
  | "no_result"
  /** The authenticator did not verify the user (UV flag unset). */
  | "user_not_verified"
  /** The browser returned no credential. */
  | "no_credential"
  /** WebAuthn is not available in this context. */
  | "unavailable";

/** A passkey ceremony that gave no usable root. WebAuthn's own errors (`DOMException`) pass through. */
export class PasskeyError extends Error {
  readonly reason: PasskeyErrorReason;
  constructor(reason: PasskeyErrorReason, message: string) {
    super(`passkey: ${message}`);
    this.name = "PasskeyError";
    this.reason = reason;
  }
}

/** The part of `navigator.credentials` the ceremony uses; injectable for tests. */
export interface PasskeyCredentials {
  create(options: CredentialCreationOptions): Promise<Credential | null>;
  get(options: CredentialRequestOptions): Promise<Credential | null>;
}

/** Options shared by both ceremonies. */
export interface PasskeyCeremonyOptions {
  /** The RP ID; by default the page's host. An RP ID equal to the app's exact host is RECOMMENDED (§1). */
  readonly rpId?: string | undefined;
  /** Milliseconds. */
  readonly timeout?: number | undefined;
  readonly signal?: AbortSignal | undefined;
  /** Defaults to `navigator.credentials`. */
  readonly credentials?: PasskeyCredentials | undefined;
}

/** Options for {@link registerPasskey}. */
export interface RegisterPasskeyOptions extends PasskeyCeremonyOptions {
  /** The application's name, shown by the browser. */
  readonly rpName: string;
  /** The account name shown by the browser and the passkey manager, for example "siggy devices". */
  readonly userName: string;
  readonly userDisplayName?: string | undefined;
}

/** A passkey just registered. */
export interface RegisteredPasskey {
  /** The credential ID. Not needed later: the credential is discoverable (§1). */
  readonly credentialId: Uint8Array;
}

function credentialsOf(options: PasskeyCeremonyOptions): PasskeyCredentials {
  if (options.credentials !== undefined) return options.credentials;
  const c = (globalThis as { navigator?: { credentials?: PasskeyCredentials } }).navigator?.credentials;
  if (c === undefined) throw new PasskeyError("unavailable", "WebAuthn is not available here (it needs a secure context)");
  return c;
}

/** The fields of a `PublicKeyCredential` the ceremony reads. */
interface PublicKeyCredentialLike {
  readonly rawId: ArrayBuffer;
  readonly response: { readonly authenticatorData?: ArrayBuffer };
  getClientExtensionResults(): { prf?: { enabled?: boolean; results?: { first?: ArrayBuffer | ArrayBufferView } } };
}

function asPublicKeyCredential(c: Credential | null): PublicKeyCredentialLike {
  if (c === null || typeof (c as Partial<PublicKeyCredentialLike>).getClientExtensionResults !== "function") {
    throw new PasskeyError("no_credential", "the browser returned no passkey");
  }
  return c as unknown as PublicKeyCredentialLike;
}

function bytesOf(b: ArrayBuffer | ArrayBufferView): Uint8Array {
  return b instanceof ArrayBuffer ? new Uint8Array(b.slice(0)) : new Uint8Array(b.buffer.slice(b.byteOffset, b.byteOffset + b.byteLength));
}

/**
 * Registers a discoverable passkey with the PRF extension and user
 * verification required (§1), and checks that the credential supports PRF.
 * Throws {@link PasskeyError}, or WebAuthn's `DOMException`.
 */
export async function registerPasskey(options: RegisterPasskeyOptions): Promise<RegisteredPasskey> {
  const credentials = credentialsOf(options);
  const rp: { name: string; id?: string } = { name: options.rpName };
  if (options.rpId !== undefined) rp.id = options.rpId;
  const publicKey = {
    rp,
    user: { id: randomBytes(16), name: options.userName, displayName: options.userDisplayName ?? options.userName },
    challenge: randomBytes(32),
    pubKeyCredParams: [
      { type: "public-key", alg: -8 },
      { type: "public-key", alg: -7 },
      { type: "public-key", alg: -257 },
    ],
    authenticatorSelection: { residentKey: "required", requireResidentKey: true, userVerification: "required" },
    extensions: { prf: {} },
    timeout: options.timeout,
  };
  const credential = asPublicKeyCredential(await credentials.create({ publicKey, signal: options.signal } as unknown as CredentialCreationOptions));
  if (credential.getClientExtensionResults().prf?.enabled !== true) {
    throw new PasskeyError("prf_unsupported", "this passkey does not support the PRF extension, so it cannot derive keys");
  }
  return { credentialId: new Uint8Array(credential.rawId.slice(0)) };
}

/**
 * Evaluates a discoverable passkey with the PRF input {@link PRF_INPUT} and
 * user verification required (§1), and returns the root. Refuses an
 * assertion without the UV flag and a result that is missing or not 32
 * bytes. Throws {@link PasskeyError}, or WebAuthn's `DOMException` (for
 * example `NotAllowedError` when the user cancels or holds no passkey).
 */
export async function passkeyRoot(options: PasskeyCeremonyOptions = {}): Promise<PasskeyRoot> {
  const credentials = credentialsOf(options);
  const publicKey: Record<string, unknown> = {
    challenge: randomBytes(32),
    allowCredentials: [],
    userVerification: "required",
    extensions: { prf: { eval: { first: utf8(PRF_INPUT) } } },
    timeout: options.timeout,
  };
  if (options.rpId !== undefined) publicKey["rpId"] = options.rpId;
  const credential = asPublicKeyCredential(await credentials.get({ publicKey, signal: options.signal } as unknown as CredentialRequestOptions));
  const ad = credential.response.authenticatorData;
  const flags = ad === undefined || ad.byteLength < 33 ? undefined : new Uint8Array(ad)[32];
  if (flags === undefined || (flags & 0x04) === 0) {
    throw new PasskeyError("user_not_verified", "the authenticator did not verify the user, so its PRF output would name other rooms");
  }
  const first = credential.getClientExtensionResults().prf?.results?.first;
  if (first === undefined) throw new PasskeyError("no_result", "the passkey returned no PRF result: its authenticator may not support PRF");
  const bytes = bytesOf(first);
  if (bytes.length !== 32) {
    wipe(bytes);
    throw new PasskeyError("no_result", "the PRF result is not 32 bytes");
  }
  const root = PasskeyRoot.fromBytes(bytes);
  wipe(bytes);
  return root;
}

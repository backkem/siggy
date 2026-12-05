/**
 * Envelopes (spec §11.1) and their structural checks (spec §11.6).
 *
 * @module
 */

import { DecodeError, Fields, asBigUint, asBytesN, decode as cborDecode, encode as cborEncode } from "./cbor.js";
import { Role, VERSION } from "./types.js";

/** Smallest valid ciphertext: 128-byte padded plaintext plus the 16-byte tag (spec §11.4). */
export const MIN_CIPHERTEXT = 144;
/** Largest ciphertext (spec §11.5). */
export const MAX_CIPHERTEXT = 49_152;
/**
 * Largest envelope encoding at the default ciphertext limit (spec §11.1):
 * 49 235 bytes, with both key fields and a 9-byte sequence number.
 */
export const MAX_ENVELOPE = MAX_CIPHERTEXT + 83;
/** Length of an X25519 public key in the envelope header (spec §10.1). */
export const EPHEMERAL_LENGTH = 32;

/**
 * `Envelope = [1, sender_role, sender_ephemeral, receiver_ephemeral, sequence, ciphertext]`
 * (spec §11.1).
 */
export interface Envelope {
  readonly senderRole: Role;
  /** The sender's X25519 public key for this session, 32 bytes (spec §10.1). */
  readonly senderEphemeral: Uint8Array;
  /** The receiver's key the envelope is sealed to; `null` only for `hello` (spec §10.5). */
  readonly receiverEphemeral: Uint8Array | null;
  readonly sequence: number;
  readonly ciphertext: Uint8Array;
}

/** Why an envelope failed the structural checks (spec §11.6). */
export type EnvelopeErrorKind = "Decode" | "Version" | "CiphertextTooShort" | "CiphertextTooLong";

/** A structural envelope failure. */
export class EnvelopeError extends Error {
  readonly kind: EnvelopeErrorKind;
  /** The underlying CBOR failure, for `Decode`. */
  readonly decodeError: DecodeError | undefined;

  constructor(kind: EnvelopeErrorKind, decodeError?: DecodeError) {
    super(decodeError === undefined ? `envelope: ${kind}` : `envelope: ${decodeError.message}`);
    this.name = "EnvelopeError";
    this.kind = kind;
    this.decodeError = decodeError;
  }
}

/** `Envelope` codec. */
export const Envelope = {
  encode(e: Envelope): Uint8Array {
    if (e.senderEphemeral.length !== EPHEMERAL_LENGTH) throw new RangeError("Envelope.sender_ephemeral must be 32 bytes");
    if (e.receiverEphemeral !== null && e.receiverEphemeral.length !== EPHEMERAL_LENGTH) {
      throw new RangeError("Envelope.receiver_ephemeral must be 32 bytes or null");
    }
    return cborEncode([VERSION, e.senderRole, e.senderEphemeral, e.receiverEphemeral, e.sequence, e.ciphertext]);
  },
  /**
   * Strictly decodes an envelope, enforcing ciphertext bounds
   * `[MIN_CIPHERTEXT, maxCiphertext]` (spec §11.6). Throws {@link EnvelopeError}.
   */
  decode(bytes: Uint8Array, maxCiphertext: number = MAX_CIPHERTEXT): Envelope {
    try {
      const f = Fields.of(cborDecode(bytes), 6, "Envelope");
      if (asBigUint(f.next(), "Envelope.version") !== BigInt(VERSION)) throw new EnvelopeError("Version");
      const senderRole = Role.fromValue(f.next());
      const senderEphemeral = f.bytesN(EPHEMERAL_LENGTH, "Envelope.sender_ephemeral");
      const receiverEphemeral = f.optional((v) => asBytesN(v, EPHEMERAL_LENGTH, "Envelope.receiver_ephemeral")) ?? null;
      const sequence = f.uint("Envelope.sequence");
      const ciphertext = f.bytes("Envelope.ciphertext");
      if (ciphertext.length < MIN_CIPHERTEXT) throw new EnvelopeError("CiphertextTooShort");
      if (ciphertext.length > maxCiphertext) throw new EnvelopeError("CiphertextTooLong");
      return { senderRole, senderEphemeral, receiverEphemeral, sequence, ciphertext };
    } catch (e) {
      if (e instanceof DecodeError) throw new EnvelopeError("Decode", e);
      throw e;
    }
  },
} as const;

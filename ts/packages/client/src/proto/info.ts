/**
 * `Info` (spec §12.3).
 *
 * @module
 */

import { AdmissionPolicy } from "./admission.js";
import { DecodeError, Fields, asText, decode as cborDecode, encode as cborEncode } from "./cbor.js";
import { MAX_CIPHERTEXT } from "./envelope.js";
import { VERSION, isValidSchemeId } from "./types.js";

/** `Info` (spec §12.3): what a relay offers. Unsigned; never cache it. */
export interface Info {
  /** Room security schemes offered; always includes `"pk"`. */
  readonly roomSchemes: readonly string[];
  /** At most 49 152. */
  readonly maxCiphertext: number;
  /** Seconds; the default connection age (spec §15). */
  readonly maxConnectionAge: number;
  readonly admission: AdmissionPolicy;
}

/** `Info` codec. */
export const Info = {
  encode(i: Info): Uint8Array {
    return cborEncode([
      "siggy-info",
      VERSION,
      [...i.roomSchemes],
      i.maxCiphertext,
      i.maxConnectionAge,
      AdmissionPolicy.toValue(i.admission),
    ]);
  },
  decode(bytes: Uint8Array): Info {
    const f = Fields.versioned(cborDecode(bytes), 6, "siggy-info", "Info");
    // What spec §12.3 calls invalid: a scheme outside `[a-z0-9-]{1,16}`, one
    // listed twice, no `"pk"`, a `max_ciphertext` above 49 152.
    const roomSchemes = f.array("Info.room_schemes").map((v) => asText(v, "Info.room_schemes"));
    if (!roomSchemes.every(isValidSchemeId) || new Set(roomSchemes).size !== roomSchemes.length || !roomSchemes.includes("pk")) {
      throw DecodeError.shape("Info.room_schemes");
    }
    const maxCiphertext = f.uint("Info.max_ciphertext");
    if (maxCiphertext > MAX_CIPHERTEXT) throw DecodeError.shape("Info.max_ciphertext");
    return {
      roomSchemes,
      maxCiphertext,
      maxConnectionAge: f.uint("Info.max_connection_age"),
      admission: AdmissionPolicy.fromValue(f.next()),
    };
  },
} as const;

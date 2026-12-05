/**
 * The relay's doorbell: its admission policy and `DoorbellInfo`
 * (specs/doorbell-relay.md §5.1, §6).
 *
 * @module
 */

import { Offer } from "./admission.js";
import { DecodeError, Fields, asText, decode as cborDecode, encode as cborEncode, type Value } from "./cbor.js";
import { VERSION } from "./types.js";

/** `DoorbellPolicy = [listen, ring]` (specs/doorbell-relay.md §5.1). */
export interface DoorbellPolicy {
  /** Inline alternatives for Listen; an offer's `maxConnectionAge` is the Listen age. */
  readonly listen: readonly Offer[];
  /** Inline alternatives for Ring. */
  readonly ring: readonly Offer[];
}

/** `DoorbellPolicy` codec. */
export const DoorbellPolicy = {
  toValue(p: DoorbellPolicy): Value {
    return [Offer.listToValue(p.listen), Offer.listToValue(p.ring)];
  },
  fromValue(v: Value): DoorbellPolicy {
    const f = Fields.of(v, 2, "DoorbellPolicy");
    return { listen: Offer.listFromValue(f.next()), ring: Offer.agelessListFromValue(f.next(), "DoorbellPolicy.ring") };
  },
} as const;

/** The protocol names `DoorbellInfo.protocols` uses (specs/doorbell-relay.md §6). */
export const PROTOCOL_SIGNALLER = "signaller";
/** See {@link PROTOCOL_SIGNALLER}. */
export const PROTOCOL_DOORBELL = "doorbell";

/** `DoorbellInfo` (specs/doorbell-relay.md §6). Unsigned; never cache it. */
export interface DoorbellInfo {
  /** What the deployment serves: `"signaller"` and/or `"doorbell"`; unknown names are kept and ignored. */
  readonly protocols: readonly string[];
  /** The default Listen age, seconds (at least 300). */
  readonly maxListenAge: number;
  /** Rings per minute per room and sender role; 0 = not enforced. */
  readonly ringRate: number;
  readonly policy: DoorbellPolicy;
}

/** `DoorbellInfo` codec. */
export const DoorbellInfo = {
  encode(i: DoorbellInfo): Uint8Array {
    return cborEncode(["siggy-doorbell-info", VERSION, [...i.protocols], i.maxListenAge, i.ringRate, DoorbellPolicy.toValue(i.policy)]);
  },
  decode(bytes: Uint8Array): DoorbellInfo {
    const f = Fields.versioned(cborDecode(bytes), 6, "siggy-doorbell-info", "DoorbellInfo");
    const protocols = f.array("DoorbellInfo.protocols").map((v) => asText(v, "DoorbellInfo.protocols"));
    if (protocols.length === 0) throw DecodeError.shape("DoorbellInfo.protocols");
    return {
      protocols,
      maxListenAge: f.uint("DoorbellInfo.max_listen_age"),
      ringRate: f.uint("DoorbellInfo.ring_rate"),
      policy: DoorbellPolicy.fromValue(f.next()),
    };
  },
} as const;

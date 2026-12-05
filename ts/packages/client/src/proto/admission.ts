/**
 * Admission wire types (spec §7).
 *
 * @module
 */

import {
  DecodeError,
  Fields,
  asArray,
  asUint,
  decode as cborDecode,
  encode as cborEncode,
  orNull,
  type Value,
} from "./cbor.js";
import { isValidSchemeId } from "./types.js";

/** Maximum encoded size of an inline `Admission` (spec §7.3). */
export const MAX_ADMISSION = 8192;

/** `Admission = [scheme, credential]`: an inline admission credential (spec §7.3). */
export interface Admission {
  readonly scheme: string;
  readonly credential: Uint8Array;
}

/** `Admission` codec. */
export const Admission = {
  toValue(a: Admission): Value {
    return [a.scheme, a.credential];
  },
  fromValue(v: Value): Admission {
    const f = Fields.of(v, 2, "Admission");
    return { scheme: f.text("Admission.scheme"), credential: f.bytes("Admission.credential") };
  },
  encode(a: Admission): Uint8Array {
    return cborEncode(Admission.toValue(a));
  },
  decode(bytes: Uint8Array): Admission {
    return Admission.fromValue(cborDecode(bytes));
  },
} as const;

/** `Offer = [scheme, params, max_connection_age]` (spec §7.2). */
export interface Offer {
  readonly scheme: string;
  /** Scheme-specific parameters (for `pow`: `canonical([bits])`). */
  readonly params: Uint8Array;
  /** Seconds; `undefined` encodes `null` (use the default age). */
  readonly maxConnectionAge?: number | undefined;
}

/** `Offer` codec. */
export const Offer = {
  toValue(o: Offer): Value {
    return [o.scheme, o.params, orNull(o.maxConnectionAge, (n) => n)];
  },
  fromValue(v: Value): Offer {
    const f = Fields.of(v, 3, "Offer");
    const scheme = f.text("Offer.scheme");
    // A scheme identifier is `[a-z0-9-]{1,16}` (spec §3.1, §7.2).
    if (!isValidSchemeId(scheme)) throw DecodeError.shape("Offer.scheme");
    const params = f.bytes("Offer.params");
    const maxConnectionAge = f.optional((x) => asUint(x, "Offer.max_connection_age"));
    return maxConnectionAge === undefined ? { scheme, params } : { scheme, params, maxConnectionAge };
  },
  /** Encodes a list of offers. */
  listToValue(offers: readonly Offer[]): Value {
    return offers.map((o) => Offer.toValue(o));
  },
  /** Decodes a list of offers: each scheme at most once (spec §7.2). */
  listFromValue(v: Value): Offer[] {
    const offers = asArray(v, "offers").map((o) => Offer.fromValue(o));
    if (new Set(offers.map((o) => o.scheme)).size !== offers.length) throw DecodeError.shape("offers: a scheme twice");
    return offers;
  },
  /**
   * Decodes a list of offers whose `max_connection_age` must be null: `send`
   * and `admit` (spec §7.2), the doorbell's `ring` (doorbell-relay.md §5.1).
   */
  agelessListFromValue(v: Value, what: string): Offer[] {
    const offers = Offer.listFromValue(v);
    if (offers.some((o) => o.maxConnectionAge !== undefined)) throw DecodeError.shape(what);
    return offers;
  },
} as const;

/** `AdmissionPolicy` (spec §7.2): the relay's published offers per operation. */
export interface AdmissionPolicy {
  readonly connect: readonly Offer[];
  readonly send: readonly Offer[];
  readonly admit: readonly Offer[];
  readonly grants: readonly Offer[];
  /** Seconds; the maximum lifetime of a granted ticket. */
  readonly ticketTtl: number;
}

/** `AdmissionPolicy` codec. */
export const AdmissionPolicy = {
  /** A policy that requires nothing and grants nothing. */
  empty(): AdmissionPolicy {
    return { connect: [], send: [], admit: [], grants: [], ticketTtl: 0 };
  },
  toValue(p: AdmissionPolicy): Value {
    return [
      Offer.listToValue(p.connect),
      Offer.listToValue(p.send),
      Offer.listToValue(p.admit),
      Offer.listToValue(p.grants),
      p.ticketTtl,
    ];
  },
  fromValue(v: Value): AdmissionPolicy {
    const f = Fields.of(v, 5, "AdmissionPolicy");
    return {
      connect: Offer.listFromValue(f.next()),
      send: Offer.agelessListFromValue(f.next(), "AdmissionPolicy.send"),
      admit: Offer.agelessListFromValue(f.next(), "AdmissionPolicy.admit"),
      grants: Offer.listFromValue(f.next()),
      ticketTtl: f.uint("AdmissionPolicy.ticket_ttl"),
    };
  },
  encode(p: AdmissionPolicy): Uint8Array {
    return cborEncode(AdmissionPolicy.toValue(p));
  },
  decode(bytes: Uint8Array): AdmissionPolicy {
    return AdmissionPolicy.fromValue(cborDecode(bytes));
  },
} as const;

/** `AdmissionChallenge = [code, offers]` (spec §12.2): the body of a 402 response. */
export interface AdmissionChallenge {
  /** Close code: 4402 (`admission_required`) or 4412 (`admission_rejected`). */
  readonly code: number;
  readonly offers: readonly Offer[];
}

/** `AdmissionChallenge` codec. */
export const AdmissionChallenge = {
  encode(c: AdmissionChallenge): Uint8Array {
    return cborEncode([c.code, Offer.listToValue(c.offers)]);
  },
  decode(bytes: Uint8Array): AdmissionChallenge {
    const f = Fields.of(cborDecode(bytes), 2, "AdmissionChallenge");
    return { code: f.uint("AdmissionChallenge.code"), offers: Offer.listFromValue(f.next()) };
  },
} as const;

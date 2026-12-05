/**
 * Client admission (spec §7; plan §4 `AdmissionProvider`).
 *
 * The application configures one admission strategy. The session asks it for
 * an inline credential for each request and never negotiates schemes.
 *
 * @module
 */

import type { Admission, Offer } from "../proto/admission.js";
import { Fields, asBigUint, decode as cborDecode } from "../proto/cbor.js";
import type { Op } from "../proto/request.js";
import type { UnixTime } from "../proto/types.js";

/** Context for one inline admission decision (spec §7.3). */
export interface InlineContext {
  /** The operation being authenticated. */
  readonly op: Op;
  /** Canonical `RequestProof` bytes of the request (spec §6.2); `pow` solves over these. */
  readonly requestProof: Uint8Array;
  /**
   * The relay's offers for this operation, when known: from `Info` (spec §12.3)
   * or from an `AdmissionChallenge` (spec §12.2). `undefined` when unknown.
   */
  readonly offers: readonly Offer[] | undefined;
  /** Aborts long-running work such as a PoW search. */
  readonly signal?: AbortSignal | undefined;
}

/**
 * Supplies inline admission credentials (spec §7.3). Implementations: a `pow`
 * solver ({@link PowProvider}), a ticket passthrough ({@link TicketProvider}),
 * or an application-supplied API-key or payment provider.
 */
export interface AdmissionProvider {
  /** The admission scheme this provider speaks, for example `"pow"`. */
  readonly scheme: string;
  /**
   * When the credentials this provider can give stop working (Unix seconds),
   * if that is known, as for a ticket (spec §7.5). The driver stops with an
   * `expired` event then (presence-schedule.md §3).
   */
  readonly expiresAt?: UnixTime | undefined;
  /**
   * The inline credential for a request, or `undefined` to send none. Called
   * after the request proof is fixed, since some schemes bind to it.
   */
  inline(ctx: InlineContext): Admission | undefined | Promise<Admission | undefined>;
}

/** The core `ticket` scheme (spec §7.5): passes a relay-issued ticket through, opaque. */
export class TicketProvider implements AdmissionProvider {
  readonly scheme = "ticket";
  /** The ticket's `expires_at` (spec §7.5), when it decodes; the ticket is otherwise opaque. */
  readonly expiresAt: UnixTime | undefined;
  readonly #ticket: Uint8Array;

  /** @param ticket - canonical `SignedTicket`, for example from `RelayHint.ticket`. */
  constructor(ticket: Uint8Array) {
    this.#ticket = ticket.slice();
    this.expiresAt = ticketExpiry(ticket);
  }

  inline(): Admission {
    return { scheme: "ticket", credential: this.#ticket.slice() };
  }
}

/**
 * `TicketBody.expires_at` of a `SignedTicket` (spec §7.5), or `undefined`
 * when it does not decode. Clients read nothing else from a ticket.
 */
export function ticketExpiry(ticket: Uint8Array): UnixTime | undefined {
  try {
    const signed = Fields.of(cborDecode(ticket), 2, "SignedTicket");
    const body = Fields.versioned(cborDecode(signed.bytes("SignedTicket.body")), 10, "siggy-ticket", "TicketBody");
    for (let i = 0; i < 4; i++) body.next(); // key_id, room, peer_id, ops
    const expires = asBigUint(body.next(), "TicketBody.expires_at");
    return expires > BigInt(Number.MAX_SAFE_INTEGER) ? Number.MAX_SAFE_INTEGER : Number(expires);
  } catch {
    return undefined;
  }
}

/** Finds `scheme` in an offer list. */
export function findOffer(offers: readonly Offer[] | undefined, scheme: string): Offer | undefined {
  return offers?.find((o) => o.scheme === scheme);
}

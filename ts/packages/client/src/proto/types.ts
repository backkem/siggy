/**
 * Small shared types (spec Conventions, §3.1).
 *
 * @module
 */

import { DecodeError, asUint, type Value } from "./cbor.js";

/** Protocol version carried in every versioned structure (spec §5). */
export const VERSION = 1;

/** Seconds since the Unix epoch (spec Conventions). */
export type UnixTime = number;

/** A peer's role in a room: `initiator` = 0, `responder` = 1 (spec Conventions). */
export type Role = 0 | 1;

/** Role constants and helpers. */
export const Role = {
  /** The peer that sends the offer (spec §13.2). */
  Initiator: 0 as Role,
  /** The peer that answers (spec §13.2). */
  Responder: 1 as Role,
  /** `peer(role)`: the other role (spec Conventions). */
  peer(role: Role): Role {
    return role === 0 ? 1 : 0;
  },
  /** Human-readable name. */
  name(role: Role): "initiator" | "responder" {
    return role === 0 ? "initiator" : "responder";
  },
  /** Parses a role from a number; `undefined` for anything else. */
  fromNumber(n: number): Role | undefined {
    return n === 0 || n === 1 ? n : undefined;
  },
  /** CBOR codec. */
  toValue(role: Role): Value {
    return role;
  },
  fromValue(v: Value): Role {
    const r = Role.fromNumber(asUint(v, "role"));
    if (r === undefined) throw DecodeError.shape("role");
    return r;
  },
} as const;

/** Permission bits: bit 0 connect, bit 1 send; other bits are invalid (spec §3.1). */
export type Permissions = 0 | 1 | 2 | 3;

/** Permission constants and helpers. */
export const Permissions = {
  NONE: 0 as Permissions,
  CONNECT: 1 as Permissions,
  SEND: 2 as Permissions,
  ALL: 3 as Permissions,
  /** Parses permission bits; `undefined` if any bit above bit 1 is set. */
  fromBits(bits: number): Permissions | undefined {
    return Number.isInteger(bits) && bits >= 0 && bits <= 3 ? (bits as Permissions) : undefined;
  },
  /** True when every bit of `other` is in `p`. */
  contains(p: Permissions, other: Permissions): boolean {
    return (p & other) === other;
  },
  /** CBOR codec. */
  toValue(p: Permissions): Value {
    return p;
  },
  fromValue(v: Value): Permissions {
    const p = Permissions.fromBits(asUint(v, "permissions"));
    if (p === undefined) throw DecodeError.shape("permissions");
    return p;
  },
} as const;

/** Validates a scheme identifier: `[a-z0-9-]{1,16}` (spec §3.1, §7.1). */
export function isValidSchemeId(s: string): boolean {
  return /^[a-z0-9-]{1,16}$/.test(s);
}

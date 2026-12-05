/**
 * The deployment profile interface shared by the example's profiles, and
 * helpers they have in common.
 *
 * A profile decides how a room is created and secured, and when each peer
 * is connected to the relay. Both peers end up with the same thing: a
 * {@link PeerPlan} that `peer.ts` runs.
 *
 * What this browser keeps (#21, W3C-F5):
 *
 * - its own room credentials, host or guest, encrypted in IndexedDB
 *   (`vault.ts`), so that it can wait in or rejoin a room later;
 * - never an invitation: not the guest's link, not the guest's bundle. The
 *   host sees the link only while the page that created it is open. The
 *   guest holds an invitation in memory until it joins, and keeps only the
 *   fresh room the host sends after the first handover (`rekey.ts`).
 *
 * @module
 */

import { CredentialBundle, Ed25519Client, Role, type PresenceMode, type RoomRef, type SelectRelayOptions } from "@siggy/client";

import { toHex } from "../bytes.js";
import type { BindingChoice, RelayConfig } from "../relay.js";
import * as vault from "../vault.js";

/** Profile identifiers. */
export type ProfileId = "keypair-schedule" | "passkey-pair";

/** Which side of a room this browser is. */
export type Side = "host" | "guest";

/** What a profile needs from the app. */
export interface ProfileContext {
  readonly relay: RelayConfig;
  readonly binding: BindingChoice;
  /** The app URL invitations point at (no query, no fragment). */
  readonly appUrl: string;
}

/** Options the host may set when creating an invitation; none so far. */
export type InviteOptions = Record<string, never>;

/** A non-secret fact about a peer's room, shown in the UI. */
export interface Fact {
  readonly name: string;
  readonly value: string;
}

/** Everything the app needs to run one peer. */
export interface PeerPlan {
  readonly profile: ProfileId;
  readonly side: Side;
  /** This peer's credentials. Secret: never log or display it. */
  readonly bundle: CredentialBundle;
  /** Validated request signer for the bundle. */
  readonly client: Ed25519Client;
  /** When this peer keeps a relay connection open. */
  readonly presence: PresenceMode;
  /**
   * Runs the doorbell beside the session (specs/doorbell.md): listens while
   * waiting and rings on arrival. With it the host waits on the doorbell
   * alone (presence `onDemand`) and the guest rings.
   */
  readonly doorbell?: boolean | undefined;
  /** Which of the bundle's relay hints this browser uses. */
  readonly relaySelection: SelectRelayOptions;
  /** Non-secret facts for the UI. */
  readonly facts: readonly Fact[];
}

/** One of this browser's own rooms, as stored (encrypted) in the vault. */
export interface StoredRoom {
  /** This peer's own bundle, textual form. Secret. */
  readonly bundle: string;
  /** True while this is still the invitation's room: the host re-keys after the first handover. */
  readonly invitation: boolean;
}

/** A room this browser can use: the stored record, decoded and validated. */
export interface Room {
  readonly stored: StoredRoom;
  readonly bundle: CredentialBundle;
  readonly client: Ed25519Client;
}

/** A host's new invitation. */
export interface Invite {
  /**
   * `appUrl#<guest bundle>`: the guest's credential bundle travels only in
   * the fragment, which browsers never send to any server (spec §4.1).
   * Secret: kept in memory only, shown masked, never logged or stored.
   */
  readonly url: string;
  /** Capability expiry, Unix seconds. */
  readonly expiresAt: number;
  /** The host's own room. */
  readonly room: Room;
}

/** An invitation about to be created. */
export interface InviteDraft {
  create(): Promise<Invite>;
}

/** A fresh room for the re-key: both peers' bundles. */
export interface FreshRoom {
  readonly host: CredentialBundle;
  readonly guest: CredentialBundle;
}

/** A deployment profile. */
export interface Profile {
  readonly id: ProfileId;
  readonly name: string;
  /** One paragraph for the landing page. */
  readonly description: string;
  /** The `room_scheme` of the bundles this profile creates and joins. */
  readonly roomScheme: string;
  /** Host: prepares a room and an invitation for the guest. */
  draftInvite(ctx: ProfileContext, options: InviteOptions): Promise<InviteDraft>;
  /** The plan that runs a peer of this profile. */
  plan(bundle: CredentialBundle, client: Ed25519Client, side: Side, ctx: ProfileContext): PeerPlan;
  /** Host: the fresh room sent to the guest after the first handover; `undefined` when none can be made. */
  freshRoom(room: Room): FreshRoom | undefined;
}

// ---------------------------------------------------------------------------
// Shared helpers.

/** Current Unix time in seconds. */
export const nowSeconds = (): number => Math.floor(Date.now() / 1000);

/** How long an invitation stays usable: 24 hours (spec §4.1). */
export const INVITE_LIFETIME = 24 * 3600;
/** How long the fresh room from the re-key stays usable. */
export const ROOM_LIFETIME = 7 * 24 * 3600;

/** A short fingerprint of the room, identical for both peers: the first 8 bytes of its id, which is public (a `pk` room's `room_pk`). */
export function roomFingerprint(room: RoomRef): string {
  const hex = toHex(room.roomId.subarray(0, 8));
  return hex.match(/.{4}/g)?.join(" ") ?? hex;
}

/** Builds the invitation URL for a guest bundle. */
export function inviteUrl(appUrl: string, guest: CredentialBundle): string {
  return `${appUrl}#${CredentialBundle.toText(guest)}`;
}

/** Thrown for an invitation whose capability has expired. */
export class ExpiredInvitation extends Error {
  readonly expiry: number;
  constructor(expiry: number) {
    super("this invitation has expired");
    this.expiry = expiry;
  }
}

/** Decodes and validates an invitation fragment's bundle. Local only: nothing touches a network. */
export function decodeInvite(inviteFragment: string): { bundle: CredentialBundle; client: Ed25519Client } {
  let bundle: CredentialBundle;
  try {
    bundle = CredentialBundle.fromText(inviteFragment);
  } catch {
    throw new Error("this link does not contain a valid invitation");
  }
  const client = Ed25519Client.fromBundle(bundle); // validates client_credential (spec §4.1)
  if (client.role !== Role.Responder) throw new Error("this invitation is not for a guest");
  if (client.expiry <= nowSeconds()) throw new ExpiredInvitation(client.expiry);
  return { bundle, client };
}

/** The facts every plan shows. */
export function baseFacts(client: Ed25519Client): Fact[] {
  return [
    { name: "Room scheme", value: client.id },
    { name: "Role", value: Role.name(client.role) },
    { name: "Room fingerprint", value: roomFingerprint(client.room) },
    { name: "Capability expires", value: new Date(client.expiry * 1000).toLocaleString() },
  ];
}

const slot = (side: Side, id: ProfileId): string => `room:${side}:${id}`;

/** Stores one of this browser's own rooms, encrypted. Returns false when storage is unavailable. */
export async function saveRoom(side: Side, id: ProfileId, room: StoredRoom): Promise<boolean> {
  try {
    await vault.put(slot(side, id), room);
    return true;
  } catch {
    return false; // Without storage this browser simply cannot come back to the room.
  }
}

/** Loads a stored, unexpired room; a corrupt or expired one is deleted. */
export async function loadRoom(side: Side, id: ProfileId): Promise<Room | undefined> {
  let raw: unknown;
  try {
    raw = await vault.get(slot(side, id));
  } catch {
    return undefined;
  }
  if (raw === undefined) return undefined;
  try {
    const s = raw as Partial<StoredRoom>;
    if (typeof s.bundle !== "string" || typeof s.invitation !== "boolean") throw new Error("bad entry");
    const bundle = CredentialBundle.fromText(s.bundle);
    const client = Ed25519Client.fromBundle(bundle);
    if (client.expiry <= nowSeconds()) throw new Error("expired");
    return { stored: { bundle: s.bundle, invitation: s.invitation }, bundle, client };
  } catch {
    await forgetRoom(side, id);
    return undefined;
  }
}

/** Deletes a stored room. The room's credentials stay valid until they expire. */
export async function forgetRoom(side: Side, id: ProfileId): Promise<void> {
  try {
    await vault.remove(slot(side, id));
  } catch {
    // Nothing stored.
  }
}

/** A room made from a bundle this browser just created or received. */
export function roomOf(bundle: CredentialBundle, invitation: boolean): Room {
  const stored: StoredRoom = { bundle: CredentialBundle.toText(bundle), invitation };
  return { stored, bundle, client: Ed25519Client.fromBundle(bundle) };
}

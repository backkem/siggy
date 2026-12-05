/**
 * Profile "key pair drives timing": a `pk` room created entirely offline
 * (specs/room-pk.md §4), with both peers following the presence schedule
 * (specs/presence-schedule.md).
 *
 * - The host calls `createPkRoom`: a fresh Ed25519 room key signs one
 *   capability per role, valid for 24 hours (spec §4.1), and is destroyed;
 *   a random `signaling_secret` is shared by both bundles.
 * - The host keeps the initiator bundle, encrypted; the responder bundle
 *   goes into the invitation URL fragment.
 * - After the first handover the host creates another room the same way,
 *   valid for 7 days, and sends the guest its bundle (`rekey.ts`).
 * - Timing comes from the key material: `phase = KeySchedule.presencePhase()`
 *   places every room on its own slot lattice. A waiting peer is connected
 *   from 5 s before to 25 s after each slot of its level, moving up a level
 *   every two slots, up to level 5 (every 16 minutes). The host can
 *   therefore close the tab, come back later, and the two still meet at the
 *   next common slot without agreeing on a time.
 *
 * @module
 */

import { DEFAULT_MAX_LEVEL, PK_SCHEME, createPkRoom, presencePhase, type PresenceMode } from "@siggy/client";

import { relayHints, relaySelection } from "../relay.js";
import { INVITE_LIFETIME, ROOM_LIFETIME, baseFacts, inviteUrl, nowSeconds, roomOf, type Invite, type Profile } from "./profile.js";

/** The presence strategy both peers use. */
export const SCHEDULE: PresenceMode = { mode: "schedule", maxLevel: DEFAULT_MAX_LEVEL };

export const keypairSchedule: Profile = {
  id: "keypair-schedule",
  name: "Key pair drives timing",
  description:
    "A pk room created offline: an Ed25519 room key signs both capabilities and is thrown away. " +
    "Both peers follow the presence schedule derived from the room's key material, so the host may close " +
    "the tab and come back later; the peers meet at the next common slot.",
  roomScheme: PK_SCHEME,

  draftInvite(ctx) {
    return Promise.resolve({
      create: () => {
        const expiresAt = nowSeconds() + INVITE_LIFETIME;
        const room = createPkRoom({ expiry: expiresAt, relays: relayHints(ctx.relay) });
        const invite: Invite = { url: inviteUrl(ctx.appUrl, room.responder), expiresAt, room: roomOf(room.initiator, true) };
        return Promise.resolve(invite);
      },
    });
  },

  plan(bundle, client, side, ctx) {
    const phase = presencePhase(client.room, bundle.signalingSecret);
    return {
      profile: "keypair-schedule",
      side,
      bundle,
      client,
      presence: SCHEDULE,
      relaySelection: relaySelection(ctx.relay, ctx.binding),
      facts: [
        ...baseFacts(client),
        { name: "Presence", value: `schedule, phase ${phase} s, max level ${DEFAULT_MAX_LEVEL} (every ${(30 * 2 ** DEFAULT_MAX_LEVEL) / 60} min)` },
      ],
    };
  },

  freshRoom(current) {
    // Offline, like the invitation's room; the same relays, so the guest accepts it (rekey.ts).
    const room = createPkRoom({ expiry: nowSeconds() + ROOM_LIFETIME, relays: current.bundle.relays });
    return { host: room.initiator, guest: room.responder };
  },
};

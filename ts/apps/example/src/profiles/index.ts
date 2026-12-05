/**
 * The registry of the profiles that make invitations. The passkey pair
 * (`passkey-pair.ts`) makes none: both browsers derive their room from the
 * passkey, so it has a card of its own on the landing page.
 *
 * @module
 */

import { keypairSchedule } from "./keypair-schedule.js";
import type { Profile } from "./profile.js";

/** The invitation profiles, in landing page order. */
export const PROFILES: readonly Profile[] = [keypairSchedule];

/**
 * The profile that runs an invitation's bundle, chosen by its
 * `room_scheme`. An invitation's fragment is the bundle itself (spec §4.1:
 * `https://app.example/join#<credential-bundle>`), so no profile name
 * travels in the link.
 */
export function profileForScheme(roomScheme: string): Profile {
  const profile = PROFILES.find((p) => p.roomScheme === roomScheme);
  if (profile === undefined) throw new Error(`no profile of this app handles room scheme "${roomScheme}"`);
  return profile;
}

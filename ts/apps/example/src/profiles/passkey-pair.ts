/**
 * Profile "passkey pair": two browsers that hold one synced passkey reach
 * each other with nothing paired (specs/passkey-keys.md).
 *
 * - Each browser knows its own name and its partner's: app data, not
 *   secret, kept in `localStorage`.
 * - A passkey ceremony with the PRF extension gives the root; registering a
 *   passkey first if this browser has none. The root, the room's keys and
 *   the bundle live in memory only, and are gone when the page closes.
 * - The pair room's label is `siggy.example/pair/<a>/<b>` with the two names
 *   in bytewise order; the first name is the initiator. Both browsers derive
 *   the same `pk` room, and each mints its own capability, valid for an
 *   hour, and mints a fresh one before it ends.
 * - Both follow the presence schedule, as the key-pair profile does; with
 *   the doorbell on, the initiator waits on the doorbell alone and the
 *   responder rings.
 * - The page shows the passkey's fingerprint for this app: two browsers that
 *   show the same one derived the same root.
 *
 * Nothing is sent to anyone: no invitation, no link, no re-key.
 *
 * @module
 */

import {
  DEFAULT_MAX_LEVEL,
  PK_SCHEME,
  PasskeyRoot,
  Role,
  pairRoom,
  passkeyRoot,
  presencePhase,
  registerPasskey,
  type PairRoom,
  type PasskeyRoom,
  type PresenceMode,
} from "@siggy/client";

import { relayHints, relaySelection } from "../relay.js";
import { baseFacts, nowSeconds, roomOf, type Profile, type ProfileContext, type Room, type Side } from "./profile.js";

/** The application identifier at the start of every label (passkey-keys.md §4). */
export const APP_ID = "siggy.example";
/** How long each minted capability lasts: an hour (passkey-keys.md §3). */
export const CAPABILITY_LIFETIME = 3600;
/** The passkey's account name: what passkey managers list. */
export const PASSKEY_NAME = "siggy devices";
const NAMES_KEY = "siggy.example.passkey-pair.names";
const REGISTERED_KEY = "siggy.example.passkey-pair.registered";
const CEREMONY_TIMEOUT = 120_000;

/** The presence strategy both peers use. */
const SCHEDULE: PresenceMode = { mode: "schedule", maxLevel: DEFAULT_MAX_LEVEL };

/** This browser's name and its partner's. Not secret. */
export interface PairNames {
  readonly own: string;
  readonly partner: string;
}

/** The names this browser remembers, if any. */
export function storedNames(): PairNames | undefined {
  try {
    const v = JSON.parse(localStorage.getItem(NAMES_KEY) ?? "null") as Partial<PairNames> | null;
    return typeof v?.own === "string" && typeof v.partner === "string" ? { own: v.own, partner: v.partner } : undefined;
  } catch {
    return undefined;
  }
}

/** Remembers the names. */
export function storeNames(names: PairNames): void {
  try {
    localStorage.setItem(NAMES_KEY, JSON.stringify(names));
  } catch {
    // Without storage the names are asked again next time.
  }
}

/** Whether this browser registered a passkey for this app before: only a hint for which button to offer first. */
export function registeredHere(): boolean {
  try {
    return localStorage.getItem(REGISTERED_KEY) !== null;
  } catch {
    return false;
  }
}

/** True when this page can use passkeys at all. */
export function passkeysAvailable(): boolean {
  return window.isSecureContext && typeof navigator.credentials?.get === "function" && typeof PublicKeyCredential !== "undefined";
}

/**
 * Test builds only (`__SIGGY_TEST_HOOKS__`, from `VITE_SIGGY_TEST_HOOKS=on` at build time): the root in
 * `?passkeyRoot=<64 hex digits>`, standing in for a passkey that two browser
 * profiles share, which a virtual authenticator cannot (its PRF secret is
 * made at registration and never leaves it). Every other build drops this
 * code: the condition is a build-time constant.
 */
function testRoot(): PasskeyRoot | undefined {
  if (!__SIGGY_TEST_HOOKS__) return undefined;
  const hex = new URLSearchParams(location.search).get("passkeyRoot");
  if (hex === null || !/^[0-9a-f]{64}$/.test(hex)) return undefined;
  const bytes = new Uint8Array(32);
  for (let i = 0; i < 32; i++) bytes[i] = Number.parseInt(hex.slice(2 * i, 2 * i + 2), 16);
  return PasskeyRoot.fromBytes(bytes);
}

/** Whether this build takes the root from the query (tests only). */
export function rootFromQuery(): boolean {
  return __SIGGY_TEST_HOOKS__ && new URLSearchParams(location.search).has("passkeyRoot");
}

/**
 * The passkey's root: a ceremony with user verification (passkey-keys.md
 * §1), after registering a passkey when `register` is set.
 */
export async function obtainRoot(register: boolean): Promise<PasskeyRoot> {
  const injected = testRoot();
  if (injected !== undefined) return injected;
  if (register) {
    await registerPasskey({ rpName: "siggy example", userName: PASSKEY_NAME, timeout: CEREMONY_TIMEOUT });
    try {
      localStorage.setItem(REGISTERED_KEY, String(nowSeconds()));
    } catch {
      // Only a hint.
    }
  }
  return passkeyRoot({ timeout: CEREMONY_TIMEOUT });
}

/** A pair room, derived and ready to mint capabilities. Secret: memory only. */
export interface PasskeyPair {
  readonly names: PairNames;
  readonly pair: PairRoom;
  readonly keys: PasskeyRoom;
  /** The passkey's fingerprint for this app (passkey-keys.md §6). */
  readonly fingerprint: string;
}

/** Derives the pair room of `names` from `root`, which it destroys afterwards. Throws for names the convention refuses. */
export function derivePair(root: PasskeyRoot, names: PairNames): PasskeyPair {
  try {
    const pair = pairRoom(APP_ID, names.own, names.partner);
    return { names, pair, keys: root.room(pair.label), fingerprint: root.fingerprint(APP_ID).text };
  } finally {
    root.destroy();
  }
}

/** This browser's side of the pair: the initiator plays the host, the responder the guest. */
export function sideOf(p: PasskeyPair): Side {
  return p.pair.role === Role.Initiator ? "host" : "guest";
}

/** A capability minted now, valid for {@link CAPABILITY_LIFETIME}, in this browser's bundle. Memory only. */
export function mint(p: PasskeyPair, ctx: ProfileContext): Room {
  return roomOf(p.keys.bundle(p.pair.role, nowSeconds() + CAPABILITY_LIFETIME, { relays: relayHints(ctx.relay) }), false);
}

/** The facts a passkey pair shows besides the usual ones. */
export function pairFacts(p: PasskeyPair): { name: string; value: string }[] {
  return [
    { name: "Passkey fingerprint", value: p.fingerprint },
    { name: "This browser", value: p.names.own },
    { name: "Partner", value: p.names.partner },
    { name: "Pair room", value: p.pair.label },
  ];
}

export const passkeyPair: Profile = {
  id: "passkey-pair",
  name: "Passkey pair",
  description:
    "Two browsers that hold one synced passkey derive the same pk room from its PRF output and meet with nothing paired: " +
    "name this browser and its partner, and use the passkey on both. No invitation, no link, nothing stored but the names.",
  roomScheme: PK_SCHEME,

  draftInvite() {
    return Promise.reject(new Error("a passkey pair needs no invitation"));
  },

  plan(bundle, client, side, ctx) {
    const phase = presencePhase(client.room, bundle.signalingSecret);
    return {
      profile: "passkey-pair",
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

  freshRoom() {
    return undefined;
  },
};

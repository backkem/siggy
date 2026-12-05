/**
 * Routing and the session controller.
 *
 * - No fragment: the landing page, with this browser's own rooms and a new
 *   invitation per profile.
 * - `#<credential bundle>`: an invitation. The fragment is read once and
 *   removed from the address bar (`history.replaceState`); it is never
 *   stored. The page then asks before joining: nothing connects until the
 *   guest clicks Join (spec §4.1), so link previews and prefetchers neither
 *   use up the invitation nor reveal anything.
 * - After the first handover the host sends the guest a fresh room
 *   (`rekey.ts`), and both drop the invitation's room.
 * - The passkey pair: no invitation. Each browser evaluates the passkey,
 *   derives the pair room of its own name and its partner's, and mints its
 *   capability (`profiles/passkey-pair.ts`); nothing of it is stored.
 * - A page restored from the back-forward cache starts a fresh session,
 *   with new ephemeral keys (W3C-F21).
 *
 * @module
 */

import "./style.css";

import { PasskeyError, PasskeyLabelError, type CredentialBundle } from "@siggy/client";

import { runPeer, type PeerHandle, type PeerHooks } from "./peer.js";
import { CAPABILITY_LIFETIME, derivePair, mint, obtainRoot, pairFacts, passkeyPair, passkeysAvailable, registeredHere, rootFromQuery, sideOf, storeNames, storedNames, type PairNames } from "./profiles/passkey-pair.js";
import { PROFILES, profileForScheme } from "./profiles/index.js";
import {
  ExpiredInvitation,
  decodeInvite,
  forgetRoom,
  loadRoom,
  nowSeconds,
  roomFingerprint,
  roomOf,
  saveRoom,
  type FreshRoom,
  type InviteDraft,
  type Fact,
  type PeerPlan,
  type Profile,
  type ProfileContext,
  type Room,
  type Side,
} from "./profiles/profile.js";
import { checkFreshRoom, decodeRekey, encodeRekey, encodeRekeyed, roomOfBundle } from "./rekey.js";
import { bindingChoice, chosenRelay, doorbellChoice, relayConfig, storeBindingChoice, storeDoorbellChoice, type RelayChoice } from "./relay.js";
import { SessionView, renderJoin, renderLanding, renderMessage, type ProfileCardState, type RoomCard } from "./ui.js";

const root = document.getElementById("app") as HTMLElement;

/** The running session, and how to start its side again (reconnect, back-forward cache). */
let running: { readonly peer: PeerHandle; readonly again: () => SessionView | undefined } | undefined;
/** Set on `pagehide` into the back-forward cache: the session to start afresh on `pageshow`. */
let restore: (() => SessionView | undefined) | undefined;
/** Bumped on every page change, so a slow async render never replaces a newer page. */
let screen = 0;
/** The passkey pair's next capability: minted a minute before the current one expires. */
let remintTimer: ReturnType<typeof setTimeout> | undefined;

function context(): ProfileContext {
  return { relay: relayConfig(), binding: bindingChoice(), appUrl: location.origin + location.pathname };
}

/**
 * The plan with the doorbell, when chosen (specs/doorbell.md): the host waits
 * on the doorbell alone, holding nothing on the signaller (§8); the guest
 * keeps its profile's presence and rings on arrival.
 */
function withDoorbell(plan: PeerPlan, side: Side): PeerPlan {
  if (doorbellChoice() !== "on") return plan;
  const how = side === "host" ? "waits on the doorbell alone" : "rings on arrival, and listens while waiting";
  return {
    ...plan,
    doorbell: true,
    presence: side === "host" ? { mode: "onDemand" } : plan.presence,
    facts: [...plan.facts, { name: "Doorbell", value: `the relay's doorbell: this peer ${how}` }],
  };
}

function errorText(e: unknown): string {
  if (e instanceof DOMException && e.name === "NotAllowedError") return "the passkey ceremony was cancelled or timed out, or this device holds no passkey for this site";
  if (e instanceof DOMException && e.name === "InvalidStateError") return "this authenticator already holds a passkey for this site: use it instead";
  if (e instanceof PasskeyError || e instanceof PasskeyLabelError) return e.message;
  return e instanceof Error ? e.message : String(e);
}

function stopSession(): void {
  if (remintTimer !== undefined) clearTimeout(remintTimer);
  remintTimer = undefined;
  running?.peer.close();
  running = undefined;
}

function fail(title: string, e: unknown): void {
  screen++;
  renderMessage(root, title, errorText(e), "error");
}

// ---------------------------------------------------------------------------
// Sessions.

interface Start {
  readonly profile: Profile;
  readonly side: Side;
  /** This peer's room. A guest's invitation room lives in memory only. */
  readonly room: Room;
  /** Host, fresh invitation: the link, in memory only. */
  readonly invite?: { readonly url: string; readonly expiresAt: number } | undefined;
  /** The passkey pair: mints this browser's next capability (memory only). */
  readonly remint?: (() => Room) | undefined;
  /** Facts beside the plan's. */
  readonly facts?: readonly Fact[] | undefined;
  /** What the room is, when not an invitation's. */
  readonly note?: string | undefined;
}

/** Runs one side of a room, with the re-key after the first handover. Every call is a new session. */
function startSession(start: Start): SessionView | undefined {
  stopSession();
  screen++;
  const { profile, side } = start;
  const ctx = context();
  let room = start.room;
  let invite = start.invite;
  const base = withDoorbell(profile.plan(room.bundle, room.client, side, ctx), side);
  const plan = { ...base, facts: [...base.facts, ...(start.facts ?? [])] };
  const again = (): SessionView | undefined => startSession({ ...start, room: start.remint?.() ?? room, invite });
  if (start.remint !== undefined) {
    // A fresh capability a minute before this one expires, and a new session with it (passkey-keys.md §3).
    const ms = Math.max(0, (room.client.expiry - 60 - nowSeconds()) * 1000);
    remintTimer = setTimeout(() => {
      remintTimer = undefined;
      again()?.log("info", "minted a fresh capability from the passkey: a new session");
    }, ms);
  }

  let peer: PeerHandle | undefined;
  const view = new SessionView(root, {
    profile,
    side,
    facts: plan.facts,
    invitation: room.stored.invitation,
    invite,
    inviteExpiry: room.client.expiry,
    relay: chosenRelay(plan.bundle.relays, plan.relaySelection, ctx.relay),
    showSchedule: plan.presence.mode === "schedule",
    roomNote: start.note,
    onSend: (text) => {
      if (peer?.sendChat(text) !== true) view.log("error", "chat channel is not open");
    },
    onLeave: () => {
      stopSession();
      void showLanding();
    },
    onReconnect: () => void again(),
  });

  // --- Re-key (rekey.ts) -----------------------------------------------------

  let connected = false;
  let pending: (FreshRoom & { readonly room: string }) | undefined;

  /** Host: after the first handover in the invitation's room, send the guest a fresh room. */
  const offerFreshRoom = (): void => {
    if (side !== "host" || !room.stored.invitation || pending !== undefined) return;
    const fresh = profile.freshRoom(room);
    if (fresh === undefined) {
      view.rekey({ state: "failed", reason: "no fresh room is available" });
      return;
    }
    pending = { ...fresh, room: roomOfBundle(fresh.guest) };
    peer?.sendApplication(encodeRekey(fresh.guest));
    view.log("signal", "fresh room sent to the guest (application message on the data channel)");
    view.rekey({ state: "sent" });
  };

  /** Host: the guest stored the fresh room, so it replaces the invitation's. */
  const switchHost = async (confirmed: string): Promise<void> => {
    if (pending === undefined || confirmed !== pending.room) return;
    const next = roomOf(pending.host, false);
    pending = undefined;
    room = next;
    invite = undefined;
    if (!(await saveRoom("host", profile.id, next.stored))) view.log("error", "could not store the fresh room: only this tab has it");
    view.log("signal", "the guest confirmed the fresh room: the invitation's room is discarded");
    view.rekey({ state: "done", fingerprint: roomFingerprint(next.client.room) });
  };

  /** Guest: store the host's fresh room, then confirm it. */
  const switchGuest = async (fresh: CredentialBundle): Promise<void> => {
    try {
      checkFreshRoom(fresh, room.bundle, nowSeconds());
    } catch (e) {
      view.rekey({ state: "failed", reason: errorText(e) });
      return;
    }
    const next = roomOf(fresh, false);
    if (!(await saveRoom("guest", profile.id, next.stored))) {
      view.rekey({ state: "failed", reason: "this browser cannot store it" });
      return;
    }
    peer?.sendApplication(encodeRekeyed(roomOfBundle(fresh)));
    room = next;
    view.log("signal", "stored the fresh room and confirmed it to the host");
    view.rekey({ state: "done", fingerprint: roomFingerprint(next.client.room) });
  };

  const hooks: PeerHooks = {
    onConnected: () => {
      connected = true;
      offerFreshRoom();
    },
    onApplication: (data) => {
      const m = decodeRekey(data);
      if (m === undefined || !connected) return; // only on the data channel, after handover
      if (side === "host" && m.type === "rekeyed") void switchHost(m.room);
      else if (side === "guest" && m.type === "rekey") void switchGuest(m.bundle);
    },
  };

  try {
    peer = runPeer(plan, view, hooks);
  } catch (e) {
    view.log("error", errorText(e));
    return view;
  }
  running = { peer, again };
  return view;
}

// ---------------------------------------------------------------------------
// Host: new invitations.

async function createAndHost(profile: Profile, draft: InviteDraft): Promise<void> {
  try {
    const invite = await draft.create();
    const stored = await saveRoom("host", profile.id, invite.room.stored);
    const view = startSession({ profile, side: "host", room: invite.room, invite: { url: invite.url, expiresAt: invite.expiresAt } });
    if (!stored) view?.log("error", "this browser cannot store the room: you cannot wait in it again after closing this page");
  } catch (e) {
    fail("Could not create the invitation", e);
  }
}

async function onCreate(profile: Profile): Promise<void> {
  const mine = ++screen;
  try {
    const draft = await profile.draftInvite(context(), {});
    if (mine !== screen) return;
    await createAndHost(profile, draft);
  } catch (e) {
    fail("Could not create the invitation", e);
  }
}

// ---------------------------------------------------------------------------
// Landing page.

async function showLanding(): Promise<void> {
  const mine = ++screen;
  const ctx = context();
  const rooms: RoomCard[] = [];
  for (const profile of PROFILES) {
    for (const side of ["host", "guest"] as const) {
      const r = await loadRoom(side, profile.id);
      if (r !== undefined) rooms.push({ profile, side, fingerprint: roomFingerprint(r.client.room), expiry: r.client.expiry, invitation: r.stored.invitation });
    }
  }
  if (mine !== screen) return;
  const cards: ProfileCardState[] = PROFILES.map((profile) => ({ profile }));
  const passkey = {
    profile: passkeyPair,
    names: storedNames(),
    unavailable: passkeysAvailable() || rootFromQuery() ? undefined : "Passkeys are not available on this page (it needs https, or http://localhost).",
    registered: registeredHere(),
  };
  renderLanding(root, ctx.relay, ctx.binding, doorbellChoice(), rooms, cards, passkey, {
    onBinding: (choice) => storeBindingChoice(choice),
    onDoorbell: (choice) => storeDoorbellChoice(choice),
    onCreate: (profile) => void onCreate(profile),
    onResume: (profile, side) => {
      void loadRoom(side, profile.id).then((room) => {
        if (room === undefined) void showLanding();
        else startSession({ profile, side, room });
      });
    },
    onForget: (profile, side) => void forgetRoom(side, profile.id).then(showLanding),
    onPasskey: (names, register) => void connectPasskey(names, register),
  });
}

// ---------------------------------------------------------------------------
// The passkey pair: no invitation, the room derived from the passkey.

/** Evaluates the passkey (registering one first, with `register`), derives the pair room and meets the partner. */
async function connectPasskey(names: PairNames, register: boolean): Promise<void> {
  const mine = ++screen;
  storeNames(names);
  let pair: ReturnType<typeof derivePair>;
  try {
    pair = derivePair(await obtainRoot(register), names);
  } catch (e) {
    if (mine === screen) fail("Could not use the passkey", e);
    return;
  }
  if (mine !== screen) {
    pair.keys.destroy();
    return;
  }
  startSession({
    profile: passkeyPair,
    side: sideOf(pair),
    room: mint(pair, context()),
    remint: () => mint(pair, context()),
    facts: pairFacts(pair),
    note: `This room is derived from your passkey: your partner derives the same one. Each capability lasts ${CAPABILITY_LIFETIME / 60} minutes, and a fresh one is minted before it ends. Nothing of it is stored.`,
  });
}

// ---------------------------------------------------------------------------
// Guest: invitations.

/** Shows what an invitation is and asks before joining. Nothing connects before the click. */
function showInvitation(fragment: string): void {
  screen++;
  let decoded: ReturnType<typeof decodeInvite>;
  let profile: Profile;
  try {
    decoded = decodeInvite(fragment);
    profile = profileForScheme(decoded.bundle.roomScheme);
  } catch (e) {
    if (e instanceof ExpiredInvitation) {
      renderMessage(root, "Invitation expired", `This invitation expired on ${new Date(e.expiry * 1000).toLocaleString()}. Ask for a new one.`, "expired");
    } else {
      renderMessage(root, "Invalid invitation", errorText(e), "error");
    }
    return;
  }
  const { bundle, client } = decoded;
  const ctx = context();
  let relay: RelayChoice | undefined;
  try {
    relay = chosenRelay(bundle.relays, profile.plan(bundle, client, "guest", ctx).relaySelection, ctx.relay);
  } catch (e) {
    renderMessage(root, "Cannot join here", errorText(e), "error"); // for example, a page served over plain http
    return;
  }
  const blocked =
    relay === undefined
      ? "No relay of this invitation can be used from this browser."
      : !relay.configured && import.meta.env.PROD
        ? "This app's Content Security Policy lets it connect to its own relays only, so it cannot use this invitation."
        : undefined;
  renderJoin(
    root,
    {
      profile,
      relay,
      expiry: client.expiry,
      fingerprint: roomFingerprint(client.room),
      blocked,
    },
    {
      onJoin: () => void startSession({ profile, side: "guest", room: roomOf(bundle, true) }),
      onCancel: () => void showLanding(),
    },
  );
}

function route(): void {
  const fragment = location.hash.slice(1);
  if (fragment === "") {
    void showLanding();
    return;
  }
  // Read the secret once, then drop it from the address bar and this session-history entry.
  history.replaceState(null, "", location.pathname + location.search);
  showInvitation(fragment);
}

window.addEventListener("hashchange", () => {
  if (location.hash.length <= 1) return;
  stopSession();
  route();
});

// Before handover, leave without telling the peer (it keeps waiting); after, say goodbye.
window.addEventListener("pagehide", (e: PageTransitionEvent) => {
  restore = e.persisted ? running?.again : undefined;
  stopSession();
});

// Restored from the back-forward cache: the old session is gone, so start afresh with new keys (W3C-F21).
window.addEventListener("pageshow", (e: PageTransitionEvent) => {
  if (!e.persisted) return;
  const again = restore;
  restore = undefined;
  again?.()?.log("info", "restored from the back-forward cache: a new session with new keys");
});

route();

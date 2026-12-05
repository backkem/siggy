/**
 * DOM rendering: the landing page, the join confirmation, the session page (host or guest) and message pages.
 * Plain DOM, no framework, no `innerHTML`: text is always set as text, so
 * the page runs under `require-trusted-types-for 'script'`. Elements tests
 * rely on carry `data-testid`.
 *
 * @module
 */

import type { ExpiryReason, SasFailure } from "@siggy/client";

import type { LogKind, PeerUi, ScheduleStatus } from "./peer.js";
import type { PairNames } from "./profiles/passkey-pair.js";
import type { Fact, InviteOptions, Profile, ProfileId, Side } from "./profiles/profile.js";
import type { BindingChoice, DoorbellChoice, RelayChoice, RelayConfig } from "./relay.js";

type Child = Node | string | null | undefined | false;
type Attrs = Record<string, string | boolean | undefined>;

/** Creates an element. Boolean attributes are set when `true`; text children are escaped by the DOM. */
function h<K extends keyof HTMLElementTagNameMap>(tag: K, attrs: Attrs = {}, ...children: Child[]): HTMLElementTagNameMap[K] {
  const el = document.createElement(tag);
  for (const [name, value] of Object.entries(attrs)) {
    if (value === undefined || value === false) continue;
    if (name === "class") el.className = value === true ? "" : value;
    else el.setAttribute(name, value === true ? "" : value);
  }
  for (const c of children) if (c !== null && c !== undefined && c !== false) el.append(c);
  return el;
}

function mount(root: HTMLElement, ...children: Node[]): void {
  root.replaceChildren(...children);
}

function header(subtitle: string): HTMLElement {
  return h(
    "header",
    { class: "top" },
    h("a", { href: location.pathname, class: "brand" }, "siggy"),
    h("span", { class: "subtitle" }, subtitle),
  );
}

function factsList(facts: readonly Fact[], testid = "facts"): HTMLElement {
  return h("dl", { class: "facts", "data-testid": testid }, ...facts.flatMap((f) => [h("dt", {}, f.name), h("dd", {}, f.value)]));
}

function button(label: string, testid: string, cls?: string): HTMLButtonElement {
  return h("button", { type: "button", class: cls, "data-testid": testid }, label);
}

function date(unix: number): string {
  return new Date(unix * 1000).toLocaleString();
}

function time(unix: number): string {
  return new Date(unix * 1000).toLocaleTimeString();
}

/** "in 23 hours", "in 6 days", "in 12 minutes". */
function fromNow(unix: number): string {
  const s = unix - Date.now() / 1000;
  if (s <= 0) return "already";
  const [n, unit] = s >= 2 * 86400 ? [s / 86400, "days"] : s >= 2 * 3600 ? [s / 3600, "hours"] : [s / 60, "minutes"];
  return `in ${Math.round(n)} ${unit}`;
}

function alert(kind: "warn" | "bad", testid: string, ...children: Child[]): HTMLElement {
  return h("div", { class: `alert ${kind}`, role: "alert", "data-testid": testid }, ...children);
}

// ---------------------------------------------------------------------------
// Landing page.

/** An invitation profile's card on the landing page. */
export interface ProfileCardState {
  readonly profile: Profile;
}

/** The passkey pair's card on the landing page (`profiles/passkey-pair.ts`). */
export interface PasskeyCardState {
  readonly profile: Profile;
  /** The names this browser remembers. */
  readonly names: PairNames | undefined;
  /** Why passkeys cannot be used on this page, if they cannot. */
  readonly unavailable: string | undefined;
  /** This browser registered a passkey here before: offer to use it first. */
  readonly registered: boolean;
}

/** One of this browser's own rooms, as the landing page lists it. */
export interface RoomCard {
  readonly profile: Profile;
  readonly side: Side;
  readonly fingerprint: string;
  readonly expiry: number;
  /** Still the invitation's room. */
  readonly invitation: boolean;
}

/** Landing page callbacks. */
export interface LandingHandlers {
  onBinding(choice: BindingChoice): void;
  onDoorbell(choice: DoorbellChoice): void;
  onCreate(profile: Profile, options: InviteOptions): void;
  onResume(profile: Profile, side: Side): void;
  onForget(profile: Profile, side: Side): void;
  /** Use the passkey (after registering one, with `register`) to meet the partner. */
  onPasskey(names: PairNames, register: boolean): void;
}

/** The passkey pair's card: two names, and the passkey. Nothing connects before a click. */
function passkeyCard(s: PasskeyCardState, handlers: LandingHandlers): HTMLElement {
  const field = (testid: string, label: string, value: string | undefined): [HTMLElement, HTMLInputElement] => {
    const input = h("input", { type: "text", value: value ?? "", "data-testid": testid, "aria-label": label, spellcheck: "false", autocomplete: "off" });
    return [h("label", { class: "field" }, h("span", {}, label), input), input];
  };
  const [ownField, own] = field("pair-own", "This browser's name", s.names?.own);
  const [partnerField, partner] = field("pair-partner", "Partner's name", s.names?.partner);
  const use = button("Use my passkey", "pair-connect", s.registered ? "primary" : undefined);
  const create = button("Create a passkey", "pair-register", s.registered ? "quiet" : "primary");
  const status = h("p", { class: "muted", "data-testid": "pair-status" });
  const go = (register: boolean): void => {
    const names = { own: own.value.trim(), partner: partner.value.trim() };
    if (names.own === "" || names.partner === "") {
      status.textContent = "Name this browser and its partner first.";
      return;
    }
    use.disabled = true;
    create.disabled = true;
    status.textContent = register ? "Creating a passkey, then using it…" : "Waiting for your passkey…";
    handlers.onPasskey(names, register);
  };
  use.addEventListener("click", () => go(false));
  create.addEventListener("click", () => go(true));
  if (s.unavailable !== undefined) {
    use.disabled = true;
    create.disabled = true;
    status.textContent = s.unavailable;
  }
  return h(
    "section",
    { class: "panel profile", "data-profile": s.profile.id },
    h("h2", {}, s.profile.name),
    h("p", {}, s.profile.description),
    ownField,
    partnerField,
    h(
      "p",
      { class: "muted" },
      "Give each browser its own name, and the other's as its partner, the same way round on both. The names are kept in this browser; the passkey's output, and every key derived from it, only while this page is open.",
    ),
    h("div", { class: "actions" }, use, create),
    status,
  );
}

/** Renders the landing page: this browser's rooms, and a new invitation per profile. */
export function renderLanding(
  root: HTMLElement,
  relay: RelayConfig,
  binding: BindingChoice,
  doorbell: DoorbellChoice,
  rooms: readonly RoomCard[],
  cards: readonly ProfileCardState[],
  passkey: PasskeyCardState,
  handlers: LandingHandlers,
): void {
  const bell = h(
    "select",
    { "data-testid": "doorbell" },
    h("option", { value: "off", selected: doorbell === "off" }, "off"),
    h("option", { value: "on", selected: doorbell === "on" }, "on: the host waits on the doorbell alone, the guest rings"),
  );
  bell.addEventListener("change", () => handlers.onDoorbell(bell.value === "on" ? "on" : "off"));
  const select = h(
    "select",
    { "data-testid": "binding", "aria-label": "Relay binding" },
    ...(["auto", "ws", "wt"] as const).map((b) =>
      h("option", { value: b, selected: b === binding }, b === "auto" ? "auto (first supported hint)" : b === "ws" ? "HTTPS + WebSocket" : "WebTransport"),
    ),
  );
  select.addEventListener("change", () => handlers.onBinding(select.value as BindingChoice));

  const pinned = relay.certHash === undefined ? "" : ` (pinned dev certificate ${Array.from(relay.certHash.subarray(0, 8), (b) => b.toString(16).padStart(2, "0")).join("")}…)`;
  const relayPanel = h(
    "section",
    { class: "panel relay" },
    h("h2", {}, "Relay"),
    h("p", { class: "muted" }, "Everyone you connect with meets you through this relay. Its operator learns your IP address and when you connect, never what you say."),
    h(
      "dl",
      { class: "facts", "data-testid": "relay-config" },
      h("dt", {}, "WebSocket"),
      h("dd", {}, relay.wsUrl),
      h("dt", {}, "WebTransport"),
      h("dd", {}, relay.wtUrl === undefined ? "not configured (set VITE_SIGGY_CERT_HASH or VITE_SIGGY_WT_URL)" : relay.wtUrl + pinned),
      h("dt", {}, "Binding"),
      h("dd", {}, select),
      h("dt", {}, "Doorbell"),
      h("dd", {}, bell),
    ),
  );

  const roomsPanel =
    rooms.length === 0
      ? undefined
      : h(
          "section",
          { class: "panel rooms", "data-testid": "rooms" },
          h("h2", {}, "Your rooms"),
          h(
            "ul",
            { class: "room-list" },
            ...rooms.map((r) => {
              const id: ProfileId = r.profile.id;
              const resume = button(r.side === "host" ? "Wait in my room again" : "Rejoin", `resume-${r.side}-${id}`, "primary");
              resume.addEventListener("click", () => handlers.onResume(r.profile, r.side));
              const forget = button("Forget", `forget-${r.side}-${id}`, "quiet");
              forget.addEventListener("click", () => handlers.onForget(r.profile, r.side));
              return h(
                "li",
                { "data-testid": `room-${r.side}-${id}` },
                h(
                  "span",
                  {},
                  h("strong", {}, r.profile.name),
                  ` · ${r.side === "host" ? "you host" : "you are the guest"} · room ${r.fingerprint} · until ${date(r.expiry)}`,
                  r.invitation ? " · still the invitation's room" : "",
                ),
                h("span", { class: "actions" }, resume, forget),
              );
            }),
          ),
          h("p", { class: "muted" }, "Forget deletes this browser's copy only. The room's credentials stay valid until they expire, so an invitation link that is still out there keeps working until then."),
        );

  const cardEls = cards.map((c) => {
    const id: ProfileId = c.profile.id;
    const create = button("Create invitation", `create-${id}`, "primary");
    create.addEventListener("click", () => {
      create.disabled = true;
      handlers.onCreate(c.profile, {});
    });
    return h(
      "section",
      { class: "panel profile", "data-profile": id },
      h("h2", {}, c.profile.name),
      h("p", {}, c.profile.description),
      h("div", { class: "actions" }, create),
    );
  });

  mount(
    root,
    header("end-to-end encrypted WebRTC signaling"),
    h(
      "main",
      {},
      h(
        "p",
        { class: "intro" },
        "Two browsers, one relay that only ever sees ciphertext. Host a room, send the link to a guest, " +
          "and chat over a WebRTC data channel once the peers have handed signaling over to it.",
      ),
      roomsPanel ?? "",
      relayPanel,
      h("div", { class: "profiles" }, ...cardEls, passkeyCard(passkey, handlers)),
    ),
  );
}

// ---------------------------------------------------------------------------
// Join confirmation (spec §4.1: join only after a user action).

/** What the join page shows about an invitation. Nothing here is secret. */
export interface JoinInfo {
  readonly profile: Profile;
  /** The relay this browser would use, if any hint fits. */
  readonly relay: RelayChoice | undefined;
  readonly expiry: number;
  readonly fingerprint: string;
  /** Why joining is impossible here, if it is. */
  readonly blocked?: string | undefined;
}

/**
 * The invitation's confirmation page. Nothing has connected when it shows:
 * link previews and prefetchers that load the page neither use up the
 * invitation nor reveal anything to the relay.
 */
export function renderJoin(root: HTMLElement, info: JoinInfo, handlers: { onJoin(): void; onCancel(): void }): void {
  const join = button("Join", "join", "primary");
  join.disabled = info.blocked !== undefined;
  join.addEventListener("click", () => {
    join.disabled = true;
    handlers.onJoin();
  });
  const cancel = button("Not now", "join-cancel", "quiet");
  cancel.addEventListener("click", () => handlers.onCancel());
  const relay = info.relay;
  mount(
    root,
    header("invitation"),
    h(
      "main",
      {},
      h(
        "section",
        { class: "panel join", "data-testid": "join-confirm" },
        h("h2", {}, "You have been invited to a chat"),
        h(
          "p",
          {},
          `This link is an invitation to a “${info.profile.name}” room: an end-to-end encrypted chat over a direct WebRTC connection with whoever sent it. `,
          "Nothing has connected yet.",
        ),
        h("p", { class: "relay-host", "data-testid": "join-relay" }, "Relay: ", h("strong", {}, relay?.host ?? "none usable in this browser"), relay === undefined ? "" : ` (${relay.binding})`),
        relay !== undefined && !relay.configured
          ? alert(
              "warn",
              "foreign-relay",
              `This invitation uses a relay this app is not configured for: ${relay.host}. Whoever made the link chose it, and its operator will learn your IP address.`,
            )
          : undefined,
        factsList(
          [
            { name: "Expires", value: `${date(info.expiry)} (${fromNow(info.expiry)})` },
            { name: "Room fingerprint", value: info.fingerprint },
          ],
          "join-facts",
        ),
        h(
          "p",
          { class: "muted" },
          "When you join, your browser connects to the relay, which learns your IP address, and then directly to the person who invited you, who learns your IP addresses too. ",
          `Anyone with this link can join until ${date(info.expiry)}. After you first connect, you both move to a fresh room and the link stops working.`,
        ),
        h("p", { class: "muted" }, "This page removed the link from the address bar and does not store it. Your browser's history may still list the visit."),
        info.blocked === undefined ? undefined : alert("bad", "join-blocked", info.blocked),
        h("div", { class: "actions" }, join, cancel),
      ),
    ),
  );
}


// ---------------------------------------------------------------------------
// Session page.

/** Session page options. */
export interface SessionOptions {
  readonly profile: Profile;
  readonly side: Side;
  readonly facts: readonly Fact[];
  /** This room is still the invitation's (re-keyed after the first handover). */
  readonly invitation: boolean;
  /** Host, fresh invitation: the link (secret: masked until revealed, never logged). */
  readonly invite?: { readonly url: string; readonly expiresAt: number } | undefined;
  /** Host resuming the invitation's room: when the (unstored) link expires. */
  readonly inviteExpiry?: number | undefined;
  readonly relay: RelayChoice | undefined;
  readonly showSchedule: boolean;
  /** What the room is, when not an invitation's or one made from it (the passkey pair). */
  readonly roomNote?: string | undefined;
  onSend(text: string): void;
  onLeave(): void;
  onReconnect(): void;
}

function formatDuration(seconds: number): string {
  const s = Math.max(0, Math.ceil(seconds));
  const m = Math.floor(s / 60);
  return `${m}:${String(s % 60).padStart(2, "0")}`;
}

const SAS_FAILURES: Record<SasFailure, string> = {
  out_of_order: "a step arrived out of order",
  wrong_role: "a step came from the wrong side",
  conflict: "a step was repeated with a different value",
  commitment_mismatch: "the other side's value did not match its commitment",
  timeout: "the exchange did not finish in time",
  not_started: "the other side never started the comparison",
  no_keys: "the session keys were gone",
};

/** Where the re-key stands (`rekey.ts`). */
export type RekeyState = { readonly state: "sent" } | { readonly state: "done"; readonly fingerprint: string } | { readonly state: "failed"; readonly reason: string };

/** The session page, driven through {@link PeerUi}. */
export class SessionView implements PeerUi {
  readonly #o: SessionOptions;
  readonly #log: HTMLOListElement;
  readonly #relay: HTMLElement;
  readonly #pc: HTMLElement;
  readonly #dc: HTMLElement;
  readonly #phase: HTMLElement;
  readonly #bell: HTMLElement;
  readonly #chatLog: HTMLOListElement;
  readonly #input: HTMLInputElement;
  readonly #send: HTMLButtonElement;
  readonly #countdown: HTMLElement | undefined;
  readonly #alerts: HTMLElement;
  readonly #sas: HTMLElement;
  readonly #roomState: HTMLElement;
  readonly #invite: HTMLElement | undefined;
  readonly #started = performance.now();
  #sasShown = false;
  #expired = false;

  constructor(root: HTMLElement, o: SessionOptions) {
    this.#o = o;
    const pill = (testid: string, name: string): HTMLElement => {
      const value = h("span", { class: "value", "data-testid": testid }, "–");
      return h("span", { class: "pill" }, h("span", { class: "name" }, name), value);
    };
    const relayPill = pill("relay-state", "relay");
    const pcPill = pill("pc-state", "peer connection");
    const dcPill = pill("dc-state", "data channel");
    const phasePill = pill("phase", "session");
    const bellPill = pill("doorbell-state", "doorbell");
    this.#relay = relayPill.querySelector(".value") as HTMLElement;
    this.#pc = pcPill.querySelector(".value") as HTMLElement;
    this.#dc = dcPill.querySelector(".value") as HTMLElement;
    this.#phase = phasePill.querySelector(".value") as HTMLElement;
    this.#bell = bellPill.querySelector(".value") as HTMLElement;

    this.#invite = this.#invitePanel();
    this.#alerts = h("div", { class: "alerts", "data-testid": "alerts", "aria-live": "polite" });
    this.#sas = h("section", { class: "panel sas", "data-testid": "sas", "data-state": "waiting", hidden: true });
    this.#roomState = h(
      "p",
      { class: "muted", "data-testid": "room-state", "data-state": o.invitation ? "invitation" : "own" },
      o.roomNote ??
        (o.invitation
          ? "This is the invitation's room. After the first handover, you both move to a fresh room and the link stops working."
          : "This room is your own: the invitation's room was discarded after the first handover."),
    );

    this.#countdown = o.showSchedule ? h("p", { class: "countdown", "data-testid": "countdown" }, "…") : undefined;
    const schedulePanel =
      this.#countdown === undefined
        ? undefined
        : h(
            "section",
            { class: "panel schedule" },
            h("h2", {}, "Presence schedule"),
            this.#countdown,
            h(
              "p",
              { class: "muted" },
              o.side === "host"
                ? "You may close this tab: come back to the start page and choose “Wait in my room again”. The guest meets you at the next common slot."
                : "Keep this tab open; the host joins at the next common slot.",
            ),
          );

    this.#log = h("ol", { class: "log", "data-testid": "log" });
    this.#chatLog = h("ol", { class: "chat-log", "data-testid": "chat-log" });
    this.#input = h("input", { type: "text", placeholder: "Message", disabled: true, "data-testid": "chat-input", "aria-label": "Message", autocomplete: "off" });
    this.#send = h("button", { type: "submit", class: "primary", disabled: true, "data-testid": "chat-send" }, "Send");
    const form = h("form", { class: "row" }, this.#input, this.#send);
    form.addEventListener("submit", (ev) => {
      ev.preventDefault();
      const text = this.#input.value.trim();
      if (text === "") return;
      o.onSend(text);
      this.#input.value = "";
    });

    const leave = button("Leave", "leave", "quiet");
    leave.addEventListener("click", () => o.onLeave());

    const relayFact: Fact[] = o.relay === undefined ? [] : [{ name: "Relay", value: `${o.relay.host} (${o.relay.binding})${o.relay.configured ? "" : ", not this app's relay"}` }];
    mount(
      root,
      header(`${o.profile.name} · ${o.side}`),
      h(
        "main",
        {},
        this.#alerts,
        this.#sas,
        this.#invite ?? "",
        h("section", { class: "panel status" }, h("div", { class: "pills" }, relayPill, bellPill, pcPill, dcPill, phasePill), factsList([...relayFact, ...o.facts]), this.#roomState),
        schedulePanel ?? "",
        h("div", { class: "columns" }, h("section", { class: "panel" }, h("h2", {}, "Protocol log"), this.#log), h("section", { class: "panel chat" }, h("h2", {}, "Chat"), this.#chatLog, form)),
        h("div", { class: "actions" }, leave),
      ),
    );
  }

  /** The host's invitation panel: the link masked until revealed (W3C-F10), or a note when it is not available. */
  #invitePanel(): HTMLElement | undefined {
    const o = this.#o;
    if (o.side !== "host" || !o.invitation) return undefined;
    const panel = h("section", { class: "panel invite", "data-testid": "invite" }, h("h2", {}, "Invitation"));
    const invite = o.invite;
    if (invite === undefined) {
      panel.append(
        h(
          "p",
          { "data-testid": "invite-not-stored" },
          "This browser does not store invitation links, so it cannot show this one again. If you have not sent it yet, forget this room and create a new invitation. ",
          o.inviteExpiry === undefined ? "" : `Anyone who has the link can join until ${date(o.inviteExpiry)}.`,
        ),
      );
      return panel;
    }
    let url: string | undefined = invite.url;
    const masked = `${invite.url.slice(0, invite.url.indexOf("#") + 1)}${"•".repeat(24)}`;
    const link = h("input", { type: "text", readonly: true, value: masked, "data-testid": "invite-link", "aria-label": "Invitation link", spellcheck: "false", class: "masked" });
    const reveal = button("Reveal", "reveal-invite");
    reveal.addEventListener("click", () => {
      const hide = link.classList.toggle("masked");
      link.value = hide || url === undefined ? masked : url;
      reveal.textContent = hide ? "Reveal" : "Hide";
    });
    const copy = button("Copy link", "copy-invite", "primary");
    copy.addEventListener("click", () => {
      if (url === undefined) return;
      void navigator.clipboard.writeText(url).then(
        () => {
          copy.textContent = "Copied";
          setTimeout(() => (copy.textContent = "Copy link"), 1500);
        },
        () => {
          link.classList.remove("masked");
          link.value = url ?? masked;
          link.focus();
          link.select();
          copy.textContent = "Press Ctrl+C";
        },
      );
    });
    panel.append(
      h("p", { "data-testid": "invite-warning" }, h("strong", {}, `Anyone with this link can join as your guest until ${date(invite.expiresAt)}.`), " Send it privately, to one person."),
      h("div", { class: "row" }, link, reveal, copy),
      h(
        "p",
        { class: "muted" },
        "This browser does not keep the link: copy it before you close this page. The part after # never reaches a server, but it stays in the chat or mail you send it with, and in clipboard history.",
      ),
    );
    // Once the guest has joined and the room was re-keyed, the link is dropped.
    this.#dropInvite = () => {
      url = undefined;
      panel.replaceChildren(h("h2", {}, "Invitation"), h("p", { "data-testid": "invite-used" }, "Your guest joined, and you both moved to a fresh room: this invitation link no longer reaches you."));
    };
    return panel;
  }

  #dropInvite: () => void = () => undefined;

  log(kind: LogKind, text: string): void {
    const t = ((performance.now() - this.#started) / 1000).toFixed(1).padStart(6, " ");
    this.#log.append(h("li", { class: `log-${kind}` }, h("span", { class: "t" }, `${t}s`), h("span", { class: "k" }, kind), h("span", { class: "m" }, text)));
    this.#log.scrollTop = this.#log.scrollHeight;
  }

  relayState(state: "idle" | "connecting" | "subscribed" | "closed", detail?: string): void {
    this.#set(this.#relay, detail === undefined || detail === "" ? state : `${state} (${detail})`, state);
  }

  peerConnectionState(state: RTCPeerConnectionState | "none"): void {
    this.#set(this.#pc, state, state);
  }

  dataChannelState(state: RTCDataChannelState | "none"): void {
    this.#set(this.#dc, state, state);
    // Milliseconds from this page's navigation to the channel opening, for measuring.
    if (state === "open" && this.#dc.dataset["atMs"] === undefined) this.#dc.dataset["atMs"] = String(Math.round(performance.now()));
  }

  doorbellState(state: "off" | "connecting" | "listening" | "closed", detail?: string): void {
    this.#set(this.#bell, detail === undefined || detail === "" ? state : `${state} (${detail})`, state);
  }

  phase(phase: string): void {
    this.#set(this.#phase, phase, phase);
  }

  chatReady(ready: boolean): void {
    this.#input.disabled = !ready;
    this.#send.disabled = !ready;
    if (ready) this.#input.focus();
  }

  chatMessage(from: "me" | "peer", text: string): void {
    this.#chatLog.append(h("li", { class: `from-${from}` }, h("span", { class: "who" }, from === "me" ? "you" : "peer"), h("span", { class: "text" }, text)));
    this.#chatLog.scrollTop = this.#chatLog.scrollHeight;
  }

  schedule(status: ScheduleStatus | undefined): void {
    if (this.#countdown === undefined) return;
    if (status === undefined) {
      this.#countdown.textContent = "Not needed now: the peers have met, or the session is over.";
      return;
    }
    const w = status.window;
    const period = 30 * 2 ** w.level;
    const where = `level ${w.level} (every ${period < 60 ? `${period} s` : `${period / 60} min`}), phase ${status.phase} s`;
    this.#countdown.textContent = status.inWindow
      ? `In a presence window now: connected until ${time(w.end)} (${formatDuration(w.end - status.now)} left) · slot ${time(w.slot)} · ${where}`
      : `Next window in ${formatDuration(w.start - status.now)} (slot ${time(w.slot)}, from ${time(w.start)} to ${time(w.end)}) · ${where}`;
  }

  sas(code: string): void {
    if (this.#sas.dataset["state"] === "failed") return;
    this.#sasShown = true;
    this.#sas.dataset["state"] = "shown";
    this.#sas.hidden = false;
    this.#sas.replaceChildren(
      h("h2", {}, "Security code"),
      h("p", { class: "sas-code", "data-testid": "sas-code" }, code),
      h(
        "p",
        {},
        "Compare this code with your contact, over a call or in person. The same code on both sides means you reached each other. ",
        "A different code, or none, means someone else joined with your credentials: leave, and make a new invitation.",
      ),
      h("p", { class: "muted" }, "Every new connection shows a new code: compare again after a reconnect."),
    );
  }

  sasFailed(reason: SasFailure): void {
    const why = SAS_FAILURES[reason];
    this.#sas.dataset["state"] = "failed";
    this.#sas.hidden = false;
    this.#sas.replaceChildren(
      h("h2", {}, "Security code"),
      alert(
        "bad",
        "sas-failed",
        this.#sasShown
          ? `Verification failed after the code appeared: ${why}. Disregard the code shown before, and do not trust this connection.`
          : `Verification failed: ${why}. There is no security code for this connection, so do not trust it.`,
        " Leave, and make a new invitation.",
      ),
    );
  }

  roleContention(until: number): void {
    const what = this.#o.invitation ? "invitation" : "room";
    this.#alert(
      "warn",
      "alert-role-contention",
      `This ${what} is in use elsewhere: someone else holds the same credentials, or they are open in another tab. Trying again at ${new Date(until).toLocaleTimeString()}.`,
    );
  }

  clockSkew(offset: number | undefined): void {
    this.#alert(
      "bad",
      "alert-clock-skew",
      offset === undefined
        ? "Your clock seems to be off, and the relay refuses requests from it."
        : `Your clock is about ${Math.abs(offset)} s off (${offset > 0 ? "ahead" : "behind"}), and the relay refuses requests from it.`,
      " Set your device's time automatically, then try again.",
    );
  }

  expired(reason: ExpiryReason): void {
    this.#expired = true;
    this.#alerts.querySelector("[data-testid=alert-ended]")?.remove();
    const text =
      reason === "ticket"
        ? "The relay's admission ticket expired."
        : this.#o.invitation
          ? this.#o.side === "host"
            ? "Invitation expired: create a new one."
            : "Invitation expired: ask for a new one."
          : "This room expired: create a new invitation.";
    this.#alert("bad", "alert-expired", text);
  }

  ended(reason: string): void {
    this.chatReady(false);
    if (this.#expired) return;
    const again = button(this.#o.side === "host" ? "Wait again" : "Rejoin", "reconnect", "primary");
    again.addEventListener("click", () => this.#o.onReconnect());
    this.#alert("warn", "alert-ended", `${reason[0]?.toUpperCase() ?? ""}${reason.slice(1)}. `, again);
  }

  /** Where the re-key stands. */
  rekey(r: RekeyState): void {
    this.#roomState.dataset["state"] = r.state;
    switch (r.state) {
      case "sent":
        this.#roomState.textContent = "Moving to a fresh room…";
        return;
      case "done":
        this.#roomState.textContent = `Moved: your next sessions use a fresh room (${r.fingerprint}), and the invitation link no longer reaches ${this.#o.side === "host" ? "you" : "the host"}.`;
        this.#dropInvite();
        return;
      case "failed":
        this.#roomState.textContent = `Could not move to a fresh room (${r.reason}); this room stays the invitation's.`;
        return;
    }
  }

  #alert(kind: "warn" | "bad", testid: string, ...children: Child[]): void {
    this.#alerts.querySelector(`[data-testid=${testid}]`)?.remove();
    this.#alerts.append(alert(kind, testid, ...children));
  }

  #set(el: HTMLElement, text: string, state: string): void {
    el.textContent = text;
    el.dataset["state"] = state;
  }
}

// ---------------------------------------------------------------------------
// Messages.

/** Renders a short message page with a way back. */
export function renderMessage(root: HTMLElement, title: string, message: string, testid = "message"): void {
  mount(
    root,
    header(title),
    h("main", {}, h("section", { class: "panel" }, h("h2", {}, title), h("p", { "data-testid": testid }, message), h("a", { href: location.pathname }, "Back to the start page"))),
  );
}

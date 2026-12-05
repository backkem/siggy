/**
 * End-to-end: two browser contexts (host and guest) meet through a real
 * `siggy-relay`, open a WebRTC data channel, hand signaling over to it,
 * close their relay connections, compare the short authentication string,
 * re-key into a fresh room and chat. The app is a production build behind
 * `vite preview`, with its Content Security Policy. Its timers run in a Web
 * Worker; a second relay requires proof of work, which the app solves in one.
 *
 * Run with `pnpm --filter example test:e2e`; with `SIGGY_E2E_RELAY=cloudflare`
 * against the Workers host under its local runtime, or with
 * `SIGGY_E2E_RELAY=https://…` against a relay already deployed (WebSocket
 * only in both: the WebTransport flows are skipped, and so are those of the
 * second, standalone relay that requires proof of work; a deployment that
 * asks for `pow` gets it solved in every flow). Needs cargo and Chromium at
 * /usr/bin/chromium (or CHROMIUM_PATH).
 *
 * A deployment is someone's service: one pass makes about 130 requests
 * (126 Worker requests under the local Workers runtime).
 */

import assert from "node:assert/strict";
import { randomBytes } from "node:crypto";
import { after, before, describe, test } from "node:test";

import { CredentialBundle } from "@siggy/client";
// Codecs and relay-side helpers are not part of the SDK's public surface: the test takes them from its build.
import { decodePowParams, verifyPow } from "../../../packages/client/dist/admission/pow.js";
import { Info } from "../../../packages/client/dist/proto/info.js";
import type { Browser, BrowserContext, Page } from "playwright-core";

import { RELAY_HOST, launchBrowser, startAnyRelay, startApp, startRelay, startRustWaiter, type App, type Relay, type RustWaiter } from "./harness.ts";

const toHex = (b: Uint8Array): string => Buffer.from(b).toString("hex");
const base64url = (b: Uint8Array): string => Buffer.from(b).toString("base64url");

const STEP_TIMEOUT = 60_000;
/** How long two peers may take to meet: usually well under a second. */
const CONNECT_TIMEOUT = STEP_TIMEOUT;
/** Crockford base32, two groups of four (spec §10.6). */
const SAS_FORMAT = /^[0-9A-HJKMNP-TV-Z]{4} [0-9A-HJKMNP-TV-Z]{4}$/;

let relay: Relay;
let app: App;
/** A relay that requires `pow` on Connect and Send, and the app built for it. */
let powRelay: Relay;
let powApp: App;
/** The app built with its test hooks (`VITE_SIGGY_TEST_HOOKS=on`): the passkey's root from the address. */
let hookApp: App;
let browser: Browser;

/** Proof-of-work difficulties of the second relay: low, so the test stays fast. */
const POW_BITS = 8;
const SEND_POW_BITS = 4;

before(
  async () => {
    relay = await startAnyRelay();
    app = await startApp(relay);
    hookApp = await startApp(relay, { testHooks: true });
    if (RELAY_HOST === "standalone") {
      powRelay = await startRelay(["--pow-bits", String(POW_BITS), "--send-pow-bits", String(SEND_POW_BITS)]);
      powApp = await startApp(powRelay);
    }
    browser = await launchBrowser();
  },
  { timeout: 600_000 },
);

after(async () => {
  await browser?.close();
  await app?.stop();
  await hookApp?.stop();
  await relay?.stop();
  await powApp?.stop();
  await powRelay?.stop();
});

/** A build of the app and the relay it is configured for. */
interface Target {
  readonly app: App;
  readonly relay: Relay;
}

const main = (): Target => ({ app, relay });
const withPow = (): Target => ({ app: powApp, relay: powRelay });

type Binding = "ws" | "wt";

/** A new page that reports console output, page errors, CSP violations and the workers it starts to `sink`. */
async function newPage(context: BrowserContext, sink: string[]): Promise<Page> {
  const page = await context.newPage();
  await page.addInitScript(() => {
    document.addEventListener("securitypolicyviolation", (e) => console.error(`csp-violation ${e.effectiveDirective} ${e.blockedURI}`));
  });
  page.on("console", (msg) => sink.push(msg.text()));
  page.on("pageerror", (err) => sink.push(`pageerror: ${err.message}`));
  page.on("worker", (w) => sink.push(`worker ${new URL(w.url()).pathname}`));
  return page;
}

/** The SDK's worker scripts, as the app serves them from its own origin. */
const TIMER_WORKER = "worker /siggy-timer-worker.js";
const POW_WORKER = "worker /siggy-pow-worker.js";

/**
 * Picks the binding on the start page, which remembers it. Production builds
 * ignore `?binding=` (W3C-F11), so the tests use the UI like a user would.
 */
async function chooseBinding(page: Page, binding: Binding, target: Target = main()): Promise<void> {
  await page.goto(target.app.url);
  await page.locator("[data-testid=binding]").selectOption(binding);
}

/** Turns the doorbell on, on the start page of the page's current app; the choice is remembered (specs/doorbell.md). */
async function chooseDoorbell(page: Page): Promise<void> {
  await page.locator("[data-testid=doorbell]").selectOption("on");
}

/**
 * A virtual authenticator for the page's tab, with the PRF extension
 * (Chrome DevTools Protocol, WebAuthn domain: `hasPrf`). Its PRF secret is made
 * when a credential is registered and never leaves it: neither
 * `WebAuthn.getCredentials` nor `addCredential` carries it, so two tabs or
 * two browser contexts cannot hold the same passkey.
 */
async function addVirtualAuthenticator(context: BrowserContext, page: Page): Promise<void> {
  const cdp = await context.newCDPSession(page);
  await cdp.send("WebAuthn.enable", { enableUI: false });
  await cdp.send("WebAuthn.addVirtualAuthenticator", {
    options: {
      protocol: "ctap2",
      ctap2Version: "ctap2_1",
      transport: "internal",
      hasResidentKey: true,
      hasUserVerification: true,
      isUserVerified: true,
      hasPrf: true,
      automaticPresenceSimulation: true,
    },
  });
}

async function logText(page: Page): Promise<string> {
  return (await page.locator("[data-testid=log]").textContent()) ?? "";
}

async function waitConnected(page: Page, who: string): Promise<void> {
  try {
    await page.locator("[data-testid=dc-state]", { hasText: /^open$/ }).waitFor({ timeout: CONNECT_TIMEOUT });
    await page.locator("[data-testid=relay-state]", { hasText: "closed (after handover)" }).waitFor({ timeout: STEP_TIMEOUT });
    await page.locator("[data-testid=chat-input]:enabled").waitFor({ timeout: STEP_TIMEOUT });
  } catch (e) {
    throw new Error(`${who} did not connect: ${e instanceof Error ? e.message : String(e)}\n--- ${who} log ---\n${await logText(page)}`);
  }
}

async function chat(from: Page, to: Page, text: string): Promise<void> {
  await from.locator("[data-testid=chat-input]").fill(text);
  await from.locator("[data-testid=chat-send]").click();
  await to.locator("[data-testid=chat-log] li.from-peer", { hasText: text }).waitFor({ timeout: 10_000 });
}

/** The security code both sides show; asserts they match. */
async function sameSas(host: Page, guest: Page): Promise<string> {
  const read = async (p: Page): Promise<string> => (await p.locator("[data-testid=sas-code]").textContent({ timeout: STEP_TIMEOUT }))?.trim() ?? "";
  const [a, b] = await Promise.all([read(host), read(guest)]);
  assert.match(a, SAS_FORMAT, "the code is 8 Crockford base32 characters in two groups");
  assert.equal(a, b, "both sides show the same short authentication string");
  return a;
}

/** Waits until both sides have moved to the fresh room. */
async function waitRekeyed(host: Page, guest: Page): Promise<void> {
  for (const p of [host, guest]) await p.locator("[data-testid=room-state][data-state=done]").waitFor({ timeout: STEP_TIMEOUT });
  await host.locator("[data-testid=invite-used]").waitFor({ timeout: 1000 });
}

async function fingerprint(page: Page): Promise<string> {
  const facts = (await page.locator("[data-testid=facts]").innerText()).split("\n");
  const i = facts.findIndex((l) => l.trim() === "Room fingerprint");
  return facts[i + 1]?.trim() ?? "";
}

/** Host: creates an invitation and reads the masked link. */
async function createInvite(host: Page, profile: "keypair-schedule"): Promise<URL> {
  await host.locator(`[data-testid=create-${profile}]`).click();
  const link = host.locator("[data-testid=invite-link]");
  await link.waitFor({ timeout: STEP_TIMEOUT }).catch(async (e: unknown) => {
    const msg = await host.locator("[data-testid=error]").textContent({ timeout: 1000 }).catch(() => null);
    throw new Error(`no invitation: ${msg ?? String(e)}`);
  });
  const masked = await link.inputValue();
  assert.ok(!masked.includes("#") || masked.split("#")[1]?.startsWith("•"), "the link is masked until revealed");
  assert.match(await host.locator("[data-testid=invite-warning]").innerText(), /Anyone with this link can join as your guest until/);
  await host.locator("[data-testid=reveal-invite]").click();
  const url = new URL(await link.inputValue());
  assert.equal(url.search, "", "the invitation carries nothing in its query");
  assert.equal(url.pathname, "/", "the invitation carries nothing in its path");
  assert.ok(url.hash.length > 100, "the guest's bundle is in the fragment");
  return url;
}

/**
 * Guest: opens the invitation and checks that nothing reaches the relay
 * before the click (spec §4.1, TM-F-07). Returns the relay requests seen, which
 * keep growing after the click.
 */
async function openInvite(guest: Page, invite: URL, target: Target = main()): Promise<string[]> {
  const toRelay: string[] = [];
  // The Workers host has no WebTransport URL: an empty prefix would match every request.
  const relayUrls = [target.relay.wsUrl, target.relay.wsUrl.replace(/^http/, "ws"), target.relay.wtUrl].filter((u) => u !== "");
  const watch = (url: string): void => {
    if (relayUrls.some((r) => url.startsWith(r))) toRelay.push(url);
  };
  guest.on("request", (r) => watch(r.url()));
  guest.on("websocket", (ws) => watch(ws.url()));
  await guest.goto("about:blank");
  await guest.goto(invite.toString());
  await guest.locator("[data-testid=join-confirm]").waitFor();
  assert.equal(await guest.evaluate(() => location.hash), "", "the fragment is removed from the address bar");
  const relayLine = await guest.locator("[data-testid=join-relay]").innerText();
  // The host of the binding the page chose: the WebSocket URL's or the WebTransport URL's.
  const shown = /\(WebTransport\)/.test(relayLine) ? target.relay.wtUrl : target.relay.wsUrl;
  assert.ok(shown !== "" && relayLine.includes(new URL(shown).host), `the relay host is shown before joining: ${relayLine}`);
  assert.equal(await guest.locator("[data-testid=foreign-relay]").count(), 0, "the configured relay is not flagged");
  assert.match(await guest.locator("[data-testid=join-facts]").innerText(), /Expires/);
  // The old app connected as soon as the page ran; any connection would start within this time.
  await guest.waitForTimeout(750);
  assert.deepEqual(toRelay, [], "opening an invitation makes no relay connection before Join");
  await guest.locator("[data-testid=join]").click();
  return toRelay;
}

/** Everything in localStorage, sessionStorage and IndexedDB, as text (bytes as hex and latin1), plus the stored CryptoKeys. */
async function storageDump(page: Page): Promise<{ text: string; keys: { extractable: boolean; algorithm: string }[]; records: number }> {
  return page.evaluate(async () => {
    const parts: string[] = [];
    const keys: { extractable: boolean; algorithm: string }[] = [];
    let records = 0;
    const show = (v: unknown): void => {
      if (v instanceof CryptoKey) {
        keys.push({ extractable: v.extractable, algorithm: v.algorithm.name });
      } else if (v instanceof ArrayBuffer || ArrayBuffer.isView(v)) {
        const b = v instanceof ArrayBuffer ? new Uint8Array(v) : new Uint8Array(v.buffer, v.byteOffset, v.byteLength);
        parts.push(Array.from(b, (x) => x.toString(16).padStart(2, "0")).join(""), Array.from(b, (x) => String.fromCharCode(x)).join(""));
      } else if (Array.isArray(v)) {
        v.forEach(show);
      } else if (typeof v === "object" && v !== null) {
        for (const [k, x] of Object.entries(v)) {
          parts.push(k);
          show(x);
        }
      } else {
        parts.push(String(v));
      }
    };
    for (const s of [localStorage, sessionStorage]) {
      for (let i = 0; i < s.length; i++) {
        const k = s.key(i) ?? "";
        parts.push(k, s.getItem(k) ?? "");
      }
    }
    const done = <T>(r: IDBRequest<T>): Promise<T> =>
      new Promise((ok, fail) => {
        r.onsuccess = () => ok(r.result);
        r.onerror = () => fail(r.error);
      });
    for (const info of await indexedDB.databases()) {
      if (info.name === undefined) continue;
      const db = await done(indexedDB.open(info.name));
      for (const name of Array.from(db.objectStoreNames)) {
        const store = db.transaction(name).objectStore(name);
        const [ks, vs] = await Promise.all([done(store.getAllKeys()), done(store.getAll())]);
        if (name === "records") records += vs.length;
        ks.forEach(show);
        vs.forEach(show);
      }
      db.close();
    }
    return { text: parts.join("\n"), keys, records };
  });
}

/** No invitation secret, and no bundle at all, sits in storage in readable form (#21, W3C-F5). */
async function assertNoReadableSecrets(page: Page, who: string, fragment: string, expectRecords: boolean): Promise<void> {
  const dump = await storageDump(page);
  const secret = CredentialBundle.fromText(fragment).signalingSecret.bytes();
  const forbidden = [
    ["the invitation fragment", fragment],
    ["a bundle's CBOR", "siggy-bundle"],
    ["a bundle's text form", "hmxzaWdneS1idW5k"],
    ["the signaling secret (hex)", toHex(secret)],
    ["the signaling secret (base64url)", base64url(secret)],
    ["the signaling secret (bytes)", String.fromCharCode(...secret)],
  ] as const;
  for (const [what, needle] of forbidden) assert.ok(!dump.text.includes(needle), `${who}: ${what} is not in storage`);
  if (expectRecords) assert.ok(dump.records > 0, `${who} keeps its own room, encrypted`);
  for (const k of dump.keys) {
    assert.equal(k.extractable, false, `${who}: the vault key is not extractable`);
    assert.equal(k.algorithm, "AES-GCM");
  }
  if (dump.records > 0) assert.ok(dump.keys.length > 0, `${who}: records are encrypted under a stored CryptoKey`);
}

function assertCleanConsole(lines: readonly string[], fragment: string): void {
  assert.ok(!lines.some((l) => l.includes(fragment)), "no secret reaches the console");
  assert.ok(!lines.some((l) => l.startsWith("pageerror")), `no page errors:\n${lines.join("\n")}`);
  assert.ok(!lines.some((l) => l.startsWith("csp-violation")), `no Content Security Policy violations:\n${lines.join("\n")}`);
}

interface Flow {
  readonly profile: "keypair-schedule";
  readonly binding: Binding;
  /** The app and relay; the main ones, whose relay requires no admission, by default. */
  readonly target?: Target | undefined;
  /** Workers the pages must start, besides the timer worker. */
  readonly workers?: readonly string[] | undefined;
}

async function runFlow({ profile, binding, target = main(), workers = [] }: Flow): Promise<void> {
  const { relay } = target;
  const hostContext = await browser.newContext();
  const guestContext = await browser.newContext();
  const consoleLines: string[] = [];
  try {
    const host = await newPage(hostContext, consoleLines);
    await chooseBinding(host, binding, target);
    const invite = await createInvite(host, profile);
    const fragment = invite.hash.slice(1);

    const guest = await newPage(guestContext, consoleLines);
    await chooseBinding(guest, binding, target);
    const toRelay = await openInvite(guest, invite, target);
    const joinedAt = await guest.evaluate(() => performance.now());

    await Promise.all([waitConnected(host, "host"), waitConnected(guest, "guest")]);
    if (binding === "ws") assert.ok(toRelay.length > 0, "Join connects to the relay (the listener sees it)");
    const openedAt = Number(await guest.locator("[data-testid=dc-state]").getAttribute("data-at-ms"));
    console.log(`${profile} over ${binding} (${RELAY_HOST} relay): the guest's data channel opened ${Math.round(openedAt - joinedAt)} ms after its Join`);

    const expectedBinding = binding === "wt" ? `using WebTransport ${relay.wtUrl}` : `using HTTPS + WebSocket ${relay.wsUrl}`;
    for (const [who, page] of [
      ["host", host],
      ["guest", guest],
    ] as const) {
      const log = await logText(page);
      assert.ok(log.includes(expectedBinding), `${who} used the expected binding:\n${log}`);
      assert.ok(log.includes("subscribed"), `${who} subscribed`);
      assert.ok(log.includes("handover complete"), `${who} completed handover`);
      assert.ok(log.includes("hello sent (encrypted) via relay"), `${who} greeted`);
      assert.ok(log.includes("handover sent on the data channel") && log.includes("handover received on the data channel"), `${who} exchanged handover`);
      assert.ok(log.includes("relay connection closed after handover"), `${who} closed the relay after handover`);
      assert.ok(log.includes("timers and proof of work run in Web Workers"), `${who} runs its timers in a worker:\n${log}`);
      assert.ok(!log.includes(fragment), `${who} never logs the bundle`);
    }
    // The SDK's timer worker, from the app's origin, under its Content Security Policy.
    for (const w of [TIMER_WORKER, ...workers]) assert.ok(consoleLines.includes(w), `${w} started:\n${consoleLines.join("\n")}`);
    assert.ok((await logText(host)).includes("offer sent (encrypted) via relay"), "the host (initiator) offered");
    assert.ok((await logText(guest)).includes("answer sent (encrypted) via relay"), "the guest (responder) answered");

    // The short authentication string, then the re-key into a fresh room.
    await sameSas(host, guest);
    await waitRekeyed(host, guest);

    // Chat over the data channel, with the relay closed.
    await chat(host, guest, `hello from the host over ${binding}`);
    await chat(guest, host, "hello back from the guest");

    await assertNoReadableSecrets(host, "host", fragment, true);
    await assertNoReadableSecrets(guest, "guest", fragment, true);

    if (process.env["SIGGY_E2E_VERBOSE"] !== undefined) {
      console.log(`--- host log (${profile}, ${binding}) ---\n${await host.locator("[data-testid=log]").innerText()}`);
      console.log(`--- guest log (${profile}, ${binding}) ---\n${await guest.locator("[data-testid=log]").innerText()}`);
      if (process.env["SIGGY_E2E_SCREENSHOTS"] !== undefined) {
        await host.screenshot({ path: `${process.env["SIGGY_E2E_SCREENSHOTS"]}/${profile}-${binding}-host.png`, fullPage: true });
        await guest.screenshot({ path: `${process.env["SIGGY_E2E_SCREENSHOTS"]}/${profile}-${binding}-guest.png`, fullPage: true });
      }
    }
    assertCleanConsole(consoleLines, fragment);
  } finally {
    await hostContext.close();
    await guestContext.close();
  }
}

/** A fact of the session page by its name. */
async function fact(page: Page, name: string): Promise<string> {
  const facts = (await page.locator("[data-testid=facts]").innerText()).split("\n");
  const i = facts.findIndex((l) => l.trim() === name);
  return facts[i + 1]?.trim() ?? "";
}

/** Names this browser and its partner on the passkey card, and uses (or first creates) the passkey. */
async function usePasskey(page: Page, own: string, partner: string, register: boolean): Promise<void> {
  await page.locator("[data-testid=pair-own]").fill(own);
  await page.locator("[data-testid=pair-partner]").fill(partner);
  await page.locator(`[data-testid=${register ? "pair-register" : "pair-connect"}]`).click();
  await page
    .locator("[data-testid=facts]")
    .waitFor({ timeout: STEP_TIMEOUT })
    .catch(async (e: unknown) => {
      const msg = await page.locator("[data-testid=error]").textContent({ timeout: 1000 }).catch(() => null);
      throw new Error(`the passkey did not give a room: ${msg ?? String(e)}`);
    });
}

const FINGERPRINT = /^[0-9a-f]{4} [0-9a-f]{4} [0-9a-f]{4} [0-9a-f]{4}$/;

/**
 * The passkey ceremony itself, in one tab, through Chromium's virtual
 * authenticator with the PRF extension (specs/passkey-keys.md §1): a passkey
 * is registered and evaluated, the page derives a room and shows the
 * passkey's fingerprint; after a reload the same passkey gives the same
 * fingerprint and the same room. Nothing of it is stored.
 */
async function runPasskeyCeremonyFlow(): Promise<void> {
  const context = await browser.newContext();
  const consoleLines: string[] = [];
  try {
    const page = await newPage(context, consoleLines);
    await addVirtualAuthenticator(context, page);
    await page.goto(app.url);
    await usePasskey(page, "laptop", "phone", true);
    const fp = await fact(page, "Passkey fingerprint");
    const room = await fact(page, "Room fingerprint");
    assert.match(fp, FINGERPRINT, `the fingerprint is shown: ${fp}`);
    assert.equal(await fact(page, "Role"), "initiator", "laptop sorts before phone");
    assert.equal(await fact(page, "Pair room"), "siggy.example/pair/laptop/phone");
    await page.locator("[data-testid=relay-state]", { hasText: "subscribed" }).waitFor({ timeout: STEP_TIMEOUT });

    await page.reload();
    await usePasskey(page, "laptop", "phone", false);
    assert.equal(await fact(page, "Passkey fingerprint"), fp, "the same passkey gives the same root");
    assert.equal(await fact(page, "Room fingerprint"), room, "and the same room");
    const dump = await storageDump(page);
    assert.ok(dump.text.includes("laptop") && dump.text.includes("phone"), "the names are kept");
    assert.equal(dump.records, 0, "no room is stored");
    assert.ok(!dump.text.includes("siggy-bundle") && !dump.text.includes("hmxzaWdneS1idW5k"), "no bundle is stored");
    console.log(`passkey ceremony (${await browser.version()}): fingerprint ${fp}, the same after a reload`);
    assertCleanConsole(consoleLines, "siggy-bundle");
  } finally {
    await context.close();
  }
}

/**
 * Two browser profiles that hold one passkey reach each other with nothing
 * paired (specs/passkey-keys.md): each names itself and the other, derives the
 * pair room from the passkey's root and mints its own capability. A virtual
 * authenticator cannot share a passkey between two profiles (see
 * {@link addVirtualAuthenticator}), so this build takes the root from the
 * address instead of a ceremony (`VITE_SIGGY_TEST_HOOKS`, never in a
 * production build): the derivation and the rendezvous are real, the
 * ceremony is the other flow's.
 */
async function runPasskeyPairFlow(): Promise<void> {
  const root = toHex(randomBytes(32));
  const contexts = [await browser.newContext(), await browser.newContext()];
  const consoleLines: string[] = [];
  try {
    const [laptop, phone] = await Promise.all(contexts.map((c) => newPage(c, consoleLines)));
    await laptop!.goto(`${hookApp.url}/?passkeyRoot=${root}`);
    await phone!.goto(`${hookApp.url}/?passkeyRoot=${root}`);
    await usePasskey(laptop!, "laptop", "phone", false);
    await usePasskey(phone!, "phone", "laptop", false);
    await Promise.all([waitConnected(laptop!, "laptop"), waitConnected(phone!, "phone")]);
    for (const name of ["Passkey fingerprint", "Room fingerprint", "Pair room"]) {
      assert.equal(await fact(laptop!, name), await fact(phone!, name), `both derived the same ${name.toLowerCase()}`);
    }
    assert.deepEqual([await fact(laptop!, "Role"), await fact(phone!, "Role")], ["initiator", "responder"]);
    await sameSas(laptop!, phone!);
    await chat(laptop!, phone!, "hello from the laptop");
    await chat(phone!, laptop!, "hello from the phone, nothing paired");
    for (const page of [laptop!, phone!]) {
      const dump = await storageDump(page);
      assert.ok(!dump.text.includes(root), "the root is not stored");
      assert.equal(dump.records, 0, "no room is stored");
      assert.ok(!(await logText(page)).includes(root), "the root is not logged");
    }
    assertCleanConsole(consoleLines, root);
  } finally {
    for (const c of contexts) await c.close();
  }
}

/** The host closes its tab before the guest arrives, then comes back and waits again. */
async function runResumeFlow(): Promise<void> {
  const hostContext = await browser.newContext();
  const guestContext = await browser.newContext();
  const consoleLines: string[] = [];
  try {
    const first = await newPage(hostContext, consoleLines);
    await chooseBinding(first, "ws");
    const invite = await createInvite(first, "keypair-schedule");
    await first.locator("[data-testid=countdown]").filter({ hasText: /presence window|Next window/ }).waitFor({ timeout: 5000 });
    await first.close();

    // The guest arrives while the host is away and waits on the schedule.
    const guest = await newPage(guestContext, consoleLines);
    await chooseBinding(guest, "ws");
    await openInvite(guest, invite);
    await guest.locator("[data-testid=relay-state]", { hasText: "subscribed" }).waitFor({ timeout: STEP_TIMEOUT });
    await guest.locator("[data-testid=countdown]").filter({ hasText: /presence window|Next window/ }).waitFor({ timeout: 5000 });

    // The host comes back to the start page and resumes its stored room. The link itself was never stored.
    const host = await newPage(hostContext, consoleLines);
    await host.goto(app.url);
    await host.locator("[data-testid=resume-host-keypair-schedule]").click();
    await host.locator("[data-testid=invite-not-stored]").waitFor({ timeout: 5000 });
    assert.equal(await host.locator("[data-testid=invite-link]").count(), 0, "the invitation link is not shown again");
    await Promise.all([waitConnected(host, "host"), waitConnected(guest, "guest")]);
    await sameSas(host, guest);
    await chat(host, guest, "back again");
    assertCleanConsole(consoleLines, invite.hash.slice(1));
  } finally {
    await hostContext.close();
    await guestContext.close();
  }
}

/**
 * The doorbell (specs/doorbell.md): the host waits on the doorbell alone,
 * past its own first attempt, holding nothing on the signaller; the guest
 * chooses the doorbell too, opens the invitation, joins and rings; both reach
 * handover. Measures the time from the guest's Join to its data channel
 * opening.
 */
async function runDoorbellFlow(target: Target = main()): Promise<void> {
  const hostContext = await browser.newContext();
  const guestContext = await browser.newContext();
  const consoleLines: string[] = [];
  try {
    const host = await newPage(hostContext, consoleLines);
    await chooseBinding(host, "ws", target);
    await chooseDoorbell(host);
    const invite = await createInvite(host, "keypair-schedule");
    const fragment = invite.hash.slice(1);

    // The host listens, and its own first attempt (30 s, specs/doorbell.md §6.3) ends:
    // from then on it holds the doorbell alone.
    await host.locator("[data-testid=doorbell-state]", { hasText: /^listening$/ }).waitFor({ timeout: STEP_TIMEOUT });
    await host.locator("[data-testid=relay-state]", { hasText: "closed (closed by us)" }).waitFor({ timeout: STEP_TIMEOUT });
    assert.match(await logText(host), /waiting on the doorbell alone/);

    const guest = await newPage(guestContext, consoleLines);
    await chooseBinding(guest, "ws", target);
    await chooseDoorbell(guest);
    const started = Date.now();
    await openInvite(guest, invite, target);
    const joinedAt = await guest.evaluate(() => performance.now());
    await guest.locator("[data-testid=dc-state]", { hasText: /^open$/ }).waitFor({ timeout: STEP_TIMEOUT });
    const wall = Date.now() - started;
    await Promise.all([waitConnected(host, "host"), waitConnected(guest, "guest")]);
    const openedAt = Number(await guest.locator("[data-testid=dc-state]").getAttribute("data-at-ms"));
    const fromJoin = Math.round(openedAt - joinedAt);
    console.log(`doorbell (${RELAY_HOST} relay): the guest's data channel opened ${fromJoin} ms after its Join (${wall} ms by the test's clock, from opening the invitation)`);
    assert.ok(Number.isFinite(openedAt) && openedAt > 0, "the guest recorded when its data channel opened");
    assert.ok(fromJoin < 2000, `the guest reached the waiting host in under two seconds from its Join: ${fromJoin} ms`);

    const hostLog = await logText(host);
    const guestLog = await logText(guest);
    assert.match(hostLog, /the peer rang: attempting on the relay now/, `the host heard the ring:\n${hostLog}`);
    assert.match(guestLog, /rang the peer/, `the guest rang:\n${guestLog}`);
    for (const log of [hostLog, guestLog]) assert.ok(!log.includes(fragment), "no log carries the bundle");
    await sameSas(host, guest);
    await chat(host, guest, "rung and answered");
    await chat(guest, host, "hello from the doorbell");
    assertCleanConsole(consoleLines, fragment);
  } finally {
    await hostContext.close();
    await guestContext.close();
  }
}

/**
 * Interoperability: the Rust SDK waits on the doorbell alone, as an
 * always-on machine would, holding the guest's bundle of a room this page
 * made; the page, the host, comes back and rings it. The Rust machine checks
 * the page's ring, attempts, and opens the page's greeting and offer. The
 * Rust SDK has no WebRTC of its own, so the check ends at the offer
 * (dev/integration, `a_rust_waiter_is_rung_by_a_typescript_page`).
 */
async function runInteropFlow(): Promise<void> {
  const context = await browser.newContext();
  const consoleLines: string[] = [];
  let waiter: RustWaiter | undefined;
  try {
    const first = await newPage(context, consoleLines);
    await chooseBinding(first, "ws");
    await chooseDoorbell(first);
    const invite = await createInvite(first, "keypair-schedule");
    await first.close();

    // The guest's bundle goes to the Rust waiter, which waits past its own first attempt.
    waiter = startRustWaiter(relay.wsUrl, invite.hash.slice(1));
    await waiter.waiting;

    // The host comes back and resumes its room: it wants, so it rings (specs/doorbell.md §6.3).
    const page = await newPage(context, consoleLines);
    await page.goto(app.url);
    const started = Date.now();
    await page.locator("[data-testid=resume-host-keypair-schedule]").click();
    const line = await waiter.offer;
    const took = Date.now() - started;
    console.log(`interop (${RELAY_HOST} relay): the Rust waiter had the page's offer ${took} ms after the page resumed (${line})`);
    assert.equal(await waiter.exited, 0, "the Rust test passed");
    const log = await logText(page);
    assert.match(log, /rang the peer/, `the page rang:\n${log}`);
    assert.match(log, /offer sent \(encrypted\) via relay/, `the page offered:\n${log}`);
    assert.ok(took < 2000, `the page reached the Rust waiter in under two seconds from its resume: ${took} ms`);
    assertCleanConsole(consoleLines, invite.hash.slice(1));
  } finally {
    waiter?.stop();
    await context.close();
  }
}

/**
 * After the re-key the invitation no longer reaches the host, and a
 * reconnect in the fresh room shows a new code (spec §4.1, §10.6).
 */
async function runRekeyFlow(): Promise<void> {
  const hostContext = await browser.newContext();
  const guestContext = await browser.newContext();
  const intruderContext = await browser.newContext();
  const consoleLines: string[] = [];
  try {
    const host = await newPage(hostContext, consoleLines);
    await chooseBinding(host, "ws");
    const invite = await createInvite(host, "keypair-schedule");
    const guest = await newPage(guestContext, consoleLines);
    await chooseBinding(guest, "ws");
    await openInvite(guest, invite);
    await Promise.all([waitConnected(host, "host"), waitConnected(guest, "guest")]);
    const firstCode = await sameSas(host, guest);
    await waitRekeyed(host, guest);
    const invitationRoom = await fingerprint(host);

    // The guest leaves; the host waits again, now in the fresh room.
    await guest.locator("[data-testid=leave]").click();
    await host.locator("[data-testid=reconnect]").click({ timeout: STEP_TIMEOUT });
    await host.locator("[data-testid=relay-state]", { hasText: "subscribed" }).waitFor({ timeout: STEP_TIMEOUT });
    const freshRoom = await fingerprint(host);
    assert.notEqual(freshRoom, invitationRoom, "the host waits in the fresh room");
    assert.equal(await host.locator("[data-testid=room-state]").getAttribute("data-state"), "own");

    // Someone opens the old invitation: it leads to the discarded room, where nobody waits.
    const intruder = await newPage(intruderContext, consoleLines);
    await chooseBinding(intruder, "ws");
    await openInvite(intruder, invite);
    await intruder.locator("[data-testid=relay-state]", { hasText: "subscribed" }).waitFor({ timeout: STEP_TIMEOUT });
    await intruder.waitForTimeout(6000);
    assert.equal(await fingerprint(intruder), invitationRoom, "the old invitation names the invitation's room");
    assert.ok(!(await logText(host)).includes("received via relay"), `nothing from the old invitation reaches the host:\n${await logText(host)}`);
    assert.ok(!(await logText(intruder)).includes("received via relay"), "the old invitation's holder hears nothing");
    assert.equal(await host.locator("[data-testid=phase]").textContent(), "greeting");

    // The guest comes back from the start page with the fresh room it stored.
    await guest.locator("[data-testid=resume-guest-keypair-schedule]").click({ timeout: STEP_TIMEOUT });
    await Promise.all([waitConnected(host, "host"), waitConnected(guest, "guest")]);
    assert.equal(await fingerprint(guest), freshRoom);
    const secondCode = await sameSas(host, guest);
    assert.notEqual(secondCode, firstCode, "a reconnect shows a new code");
    await chat(guest, host, "hello again, in the fresh room");
    assert.ok(!(await logText(intruder)).includes("received via relay"), "the old invitation's holder still hears nothing");
    await assertNoReadableSecrets(guest, "guest", invite.hash.slice(1), true);
    assertCleanConsole(consoleLines, invite.hash.slice(1));
  } finally {
    await hostContext.close();
    await guestContext.close();
    await intruderContext.close();
  }
}

/** A page restored from the back-forward cache starts a fresh session (W3C-F21). */
async function runBackForwardFlow(): Promise<void> {
  const context = await browser.newContext();
  const consoleLines: string[] = [];
  try {
    const host = await newPage(context, consoleLines);
    await chooseBinding(host, "ws");
    await createInvite(host, "keypair-schedule");
    await host.locator("[data-testid=relay-state]", { hasText: "subscribed" }).waitFor({ timeout: STEP_TIMEOUT });
    // Chromium's cache eligibility varies in headless mode, so the two events are dispatched directly.
    await host.evaluate(() => {
      window.dispatchEvent(new PageTransitionEvent("pagehide", { persisted: true }));
      window.dispatchEvent(new PageTransitionEvent("pageshow", { persisted: true }));
    });
    await host.locator("[data-testid=log]", { hasText: "restored from the back-forward cache" }).waitFor({ timeout: 5000 });
    await host.locator("[data-testid=relay-state]", { hasText: "subscribed" }).waitFor({ timeout: STEP_TIMEOUT });
    await host.locator("[data-testid=invite-link]").waitFor({ timeout: 1000 });
    assert.ok(!consoleLines.some((l) => l.startsWith("pageerror")), consoleLines.join("\n"));
  } finally {
    await context.close();
  }
}

/**
 * A relay that requires `pow` (admission-pow.md): the app reads the offers
 * from Info and solves each Connect and Send in the SDK's worker, which its
 * Content Security Policy and Trusted Types policy allow, and nothing else.
 */
async function runPowFlow(): Promise<void> {
  const res = await fetch(`${powRelay.wsUrl}/v1/info`);
  const info = Info.decode(new Uint8Array(await res.arrayBuffer()));
  const offered = (offers: readonly { scheme: string; params: Uint8Array }[]): number | undefined => {
    const o = offers.find((x) => x.scheme === "pow");
    return o === undefined ? undefined : decodePowParams(o.params);
  };
  assert.equal(offered(info.admission.connect), POW_BITS, "the relay requires pow on Connect");
  assert.equal(offered(info.admission.send), SEND_POW_BITS, "and on Send");
  // Workers need a TrustedScriptURL, and no policy but the app's may exist.
  const context = await browser.newContext();
  try {
    const page = await context.newPage();
    await page.goto(powApp.url);
    const refused = await page.evaluate(() => {
      const attempt = (f: () => unknown): string => {
        try {
          f();
          return "allowed";
        } catch (e) {
          return e instanceof Error ? e.name : String(e);
        }
      };
      const tt = (globalThis as unknown as { trustedTypes: { createPolicy(name: string, rules: object): unknown } }).trustedTypes;
      return {
        worker: attempt(() => new Worker("/siggy-pow-worker.js")),
        policy: attempt(() => tt.createPolicy("another-policy", { createScriptURL: (u: string) => u })),
      };
    });
    assert.deepEqual(refused, { worker: "TypeError", policy: "TypeError" }, "a plain string and another policy are refused");
  } finally {
    await context.close();
  }
  await runFlow({ profile: "keypair-schedule", binding: "ws", target: withPow(), workers: [POW_WORKER] });
}

/**
 * A measure, not a check of the relay: how long this Chromium takes to solve
 * the relay's Connect difficulty (16 bits when it asks none) in the SDK's
 * worker as the app serves it, a fresh worker per solve as the SDK starts
 * them. Twenty solves over random request proofs, each solution verified.
 */
async function measurePowInTheBrowser(): Promise<void> {
  const res = await fetch(`${relay.wsUrl}/v1/info`);
  const offer = Info.decode(new Uint8Array(await res.arrayBuffer())).admission.connect.find((o) => o.scheme === "pow");
  const bits = offer === undefined ? 16 : decodePowParams(offer.params);
  const context = await browser.newContext();
  try {
    const page = await context.newPage();
    // A page of the app's origin without the app's policy, which allows a
    // worker only through its Trusted Types policy; the worker script is the app's.
    await page.route(`${app.url}/measure-pow`, (route) => route.fulfill({ contentType: "text/html", body: "<!doctype html><title>pow</title>" }));
    await page.goto(`${app.url}/measure-pow`);
    const runs = await page.evaluate(
      async ({ bits, n }) => {
        const out: { ms: number; proof: number[]; credential: number[] }[] = [];
        const tag = new TextEncoder().encode("siggy-pow");
        for (let i = 0; i < n; i++) {
          const proof = crypto.getRandomValues(new Uint8Array(160));
          const prefix = new Uint8Array(tag.length + proof.length);
          prefix.set(tag, 0);
          prefix.set(proof, tag.length);
          const started = performance.now();
          const worker = new Worker("/siggy-pow-worker.js");
          const credential = await new Promise<Uint8Array>((ok, fail) => {
            worker.onmessage = (ev: MessageEvent<{ credential?: Uint8Array; error?: string }>) =>
              ev.data.credential === undefined ? fail(new Error(ev.data.error)) : ok(ev.data.credential);
            worker.onerror = (e) => fail(new Error(e.message));
            worker.postMessage({ prefix, bits });
          });
          out.push({ ms: performance.now() - started, proof: Array.from(proof), credential: Array.from(credential) });
          worker.terminate();
        }
        return out;
      },
      { bits, n: 20 },
    );
    let hashes = 0;
    for (const r of runs) {
      assert.ok(verifyPow(new Uint8Array(r.proof), new Uint8Array(r.credential), bits), "the worker's solution verifies");
      hashes += Number(new DataView(new Uint8Array(r.credential).buffer).getBigUint64(0)) + 1;
    }
    const ms = runs.map((r) => r.ms).sort((a, b) => a - b);
    const total = ms.reduce((a, b) => a + b, 0);
    console.log(
      `pow in Chromium, the SDK's worker: ${bits} bits, ${ms.length} solves, median ${Math.round(ms[ms.length >> 1] ?? 0)} ms, ` +
        `${Math.round(ms[0] ?? 0)} to ${Math.round(ms[ms.length - 1] ?? 0)} ms; ${Math.round(hashes / total)} hashes per ms, ` +
        `so ${Math.round(2 ** bits / (hashes / total))} ms for the expected 2^${bits}`,
    );
  } finally {
    await context.close();
  }
}

/** The Workers host serves no WebTransport (host-cloudflare.md §1), nor does a deployment of it. */
const noWt = RELAY_HOST !== "standalone" ? "the relay serves HTTPS + WebSocket only" : false;
/** The relay that requires `pow` is a second standalone relay: run it beside the standalone one only. */
const noPow = RELAY_HOST !== "standalone" ? "the pow relay is a standalone relay" : false;

describe(`siggy example (${RELAY_HOST} relay)`, { timeout: 1_200_000 }, () => {
  test("keypair-schedule over HTTPS + WebSocket", () => runFlow({ profile: "keypair-schedule", binding: "ws" }));
  test("keypair-schedule over HTTPS + WebSocket, through a relay that requires pow", { skip: noPow }, () => runPowFlow());
  test("keypair-schedule over WebTransport", { skip: noWt }, () => runFlow({ profile: "keypair-schedule", binding: "wt" }));
  test("keypair-schedule: the host closes the tab and comes back", () => runResumeFlow());
  test("keypair-schedule: after the re-key the invitation no longer reaches the host, and a reconnect shows a new code", () => runRekeyFlow());
  test("passkey pair: the PRF ceremony through Chromium's virtual authenticator gives the same root twice", () => runPasskeyCeremonyFlow());
  test("passkey pair: two browser profiles holding one passkey reach each other with nothing paired (the root injected)", () => runPasskeyPairFlow());
  test("doorbell: a page waits on the doorbell alone, a second page rings and reaches it", () => runDoorbellFlow());
  test("doorbell: through a relay that requires pow on Listen and Ring, the pages read the doorbell's offers", { skip: noPow }, () => runDoorbellFlow(withPow()));
  test("doorbell: a Rust waiter is rung by a page (interoperability)", () => runInteropFlow());
  test("a page restored from the back-forward cache starts a fresh session", () => runBackForwardFlow());
  test("measure: the SDK's pow worker solves the relay's Connect difficulty", () => measurePowInTheBrowser());

  test("vite preview serves the Content Security Policy", async () => {
    const res = await fetch(`${app.url}/`);
    const csp = res.headers.get("content-security-policy") ?? "";
    const ws = new URL(relay.wsUrl);
    for (const d of [
      "default-src 'self'",
      "script-src 'self'",
      "worker-src 'self'",
      `connect-src 'self' ${ws.origin} ${ws.protocol === "https:" ? "wss:" : "ws:"}//${ws.host}${relay.wtUrl === "" ? "" : ` ${new URL(relay.wtUrl).origin}`}`,
      "object-src 'none'",
      "base-uri 'none'",
      "frame-ancestors 'self'",
      "form-action 'none'",
      "require-trusted-types-for 'script'",
      "trusted-types siggy-workers",
    ]) {
      assert.ok(csp.includes(d), `the header has ${d}: ${csp}`);
    }
    assert.ok(!csp.includes("blob:"), `workers come from the app's origin, not blob: URLs: ${csp}`);
    // The SDK's worker scripts are served from the app's origin, with the policy.
    for (const file of ["siggy-pow-worker.js", "siggy-timer-worker.js"]) {
      const w = await fetch(`${app.url}/${file}`);
      assert.equal(w.status, 200, file);
      assert.match(w.headers.get("content-type") ?? "", /javascript/, file);
      assert.ok((w.headers.get("content-security-policy") ?? "").includes("trusted-types siggy-workers"), file);
    }
    const html = await res.text();
    const meta = /<meta http-equiv="Content-Security-Policy" content="([^"]*)"/.exec(html)?.[1]?.replaceAll("&#39;", "'") ?? "";
    assert.ok(meta.includes("script-src 'self'"), "the page carries the policy in a <meta> too");
    assert.ok(!meta.includes("frame-ancestors"), "the <meta> leaves out frame-ancestors, which only a header can set");
  });

  test("a production build ignores ?certHash, ?binding, ?doorbell and ?passkeyRoot", async () => {
    const context = await browser.newContext();
    try {
      const page = await context.newPage();
      await page.goto(`${app.url}/?certHash=${"ab".repeat(32)}&binding=wt&doorbell=on`);
      const relayText = await page.locator("[data-testid=relay-config]").innerText();
      assert.ok(relayText.includes(relay.certHash.slice(0, 16)), `the build-time certificate hash is pinned:\n${relayText}`);
      assert.ok(!relayText.includes("abababababababab"), "the query's certificate hash is ignored");
      assert.equal(await page.locator("[data-testid=binding]").inputValue(), "auto", "the query's binding is ignored");
      assert.equal(await page.locator("[data-testid=doorbell]").inputValue(), "off", "the query's doorbell is ignored");
      // The passkey root from the address exists only in a build with the test hooks: the production build has no such code.
      const scripts = async (a: App): Promise<string> => {
        const html = await (await fetch(`${a.url}/`)).text();
        const srcs = [...html.matchAll(/<script[^>]*src="([^"]+)"/g)].map((m) => m[1]!);
        return (await Promise.all(srcs.map((s) => fetch(new URL(s, a.url)).then((r) => r.text())))).join("\n");
      };
      assert.ok(!(await scripts(app)).includes("passkeyRoot"), "the production build does not read ?passkeyRoot");
      assert.ok((await scripts(hookApp)).includes("passkeyRoot"), "the test build does");
    } finally {
      await context.close();
    }
  });
});

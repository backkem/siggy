import { describe, expect, it } from "vitest";

import { SignalingCrypto } from "../src/e2e/crypto.js";
import type { SignalMessage } from "../src/e2e/message.js";
import { sasCommitment } from "../src/e2e/sas.js";
import { Envelope } from "../src/proto/envelope.js";
import { Session, type SessionEvent } from "../src/session/session.js";
import { peekOwnEnvelope, sessionCrypto, unsafeFix } from "../src/testing.js";
import { bytesEqual } from "../src/util/bytes.js";
import { randomBytes } from "../src/util/random.js";
import { START, World, type SimPeer } from "./helpers/sim.js";

function expectHandover(w: World): void {
  expect(w.a.session.phase).toBe("connected");
  expect(w.b.session.phase).toBe("connected");
  expect(w.a.closeRelayCount).toBe(1);
  expect(w.b.closeRelayCount).toBe(1);
  // Nothing goes via the relay after a peer's own handover (spec §14).
  for (const role of [0, 1] as const) {
    const handover = w.sent.find((s) => s.from === role && s.type === "handover");
    expect(handover?.path).toBe("data-channel");
    const after = w.sent.filter((s) => s.from === role && s.path === "relay" && s.at > handover!.at);
    expect(after).toEqual([]);
  }
  // Both peers exchanged candidates, and they reached the other peer connection.
  expect(w.a.pc?.candidates.some((c) => c.candidate.includes("B"))).toBe(true);
  expect(w.b.pc?.candidates.some((c) => c.candidate.includes("A"))).toBe(true);
}

const sasCodes = (p: SimPeer): string[] => p.events.flatMap((e) => (e.type === "sas" ? [e.code] : []));
const sasFailures = (p: SimPeer): string[] => p.events.flatMap((e) => (e.type === "sasFailed" ? [e.reason] : []));
const protocol = (p: SimPeer) => p.events.flatMap((e) => (e.type === "protocol" ? [e.event] : []));

describe("session rendezvous (spec §13, §14)", () => {
  it("initiator first: the responder's hello starts negotiation", () => {
    const w = new World();
    w.a.subscribe();
    expect(w.relaySentBy(0, "hello")).toHaveLength(1);
    expect(w.relaySentBy(0, "hello")[0]!.delivered).toBe(false); // nobody listening
    w.advance(500);
    w.b.subscribe();
    w.advance(100);
    expectHandover(w);
    expect(w.relaySentBy(0, "offer")).toHaveLength(1);
    expect(w.relaySentBy(1, "answer")).toHaveLength(1);
    // The offer is sealed to the responder's key, which the initiator pinned from its hello (§10.5).
    const offer = Envelope.decode(w.relaySentBy(0, "offer")[0]!.envelope);
    expect(offer.receiverEphemeral).toEqual(w.b.session.publicKey);
    // Candidates were coalesced into one message per peer.
    expect(w.sent.filter((s) => s.type === "candidates" && s.from === 0)).toHaveLength(1);
  });

  it("responder first: the responder replies to the initiator's hello", () => {
    const w = new World();
    w.b.subscribe();
    w.advance(1500);
    w.a.subscribe();
    w.advance(100);
    expectHandover(w);
    expect(w.relaySentBy(1, "hello").length).toBe(2); // greeting + reply
  });

  it("simultaneous subscription", () => {
    const w = new World();
    w.a.subscribed = true;
    w.b.subscribed = true;
    w.a.session.handleSubscribed();
    w.b.session.handleSubscribed();
    w.advance(3000);
    expectHandover(w);
    expect(w.relaySentBy(0, "offer")).toHaveLength(1);
  });

  it("lost initiator hello: the responder pins the initiator's key from the offer (§13.5)", () => {
    const w = new World({ dropRelay: (s) => s.from === 0 && s.type === "hello" });
    w.a.subscribe();
    w.advance(3000); // A's hellos reach nobody anyway
    w.b.subscribe(); // B's hello starts A's offer
    w.advance(100);
    expectHandover(w);
    expect(w.relaySentBy(0, "hello").every((s) => !s.delivered)).toBe(true);
  });

  it("resends hello once, with identical bytes, 2 s later; the hello carries sent_at", () => {
    const w = new World();
    w.a.subscribe();
    w.advance(10_000);
    const hellos = w.relaySentBy(0, "hello");
    expect(hellos).toHaveLength(2);
    expect(hellos[1]!.at - hellos[0]!.at).toBe(2000);
    expect(bytesEqual(hellos[0]!.envelope, hellos[1]!.envelope)).toBe(true);
    const m = peekOwnEnvelope(sessionCrypto(w.a.session), hellos[0]!.envelope);
    expect(m).toEqual({ type: "hello", sentAt: START / 1000 });
    // A new Subscribed (rollover) greets again with a fresh envelope.
    w.a.subscribe();
    const again = w.relaySentBy(0, "hello");
    expect(again).toHaveLength(3);
    expect(bytesEqual(again[2]!.envelope, hellos[0]!.envelope)).toBe(false);
  });

  it("lost hello: the 2 s resend completes the rendezvous", () => {
    const w = new World({ dropRelay: (s) => s.from === 1 && s.type === "hello" && s.at === START + 3000 });
    w.a.subscribe();
    w.advance(3000); // A's hello and its resend reach nobody
    w.b.subscribe(); // B's first hello is dropped
    w.advance(1900);
    expect(w.a.session.phase).toBe("greeting");
    w.advance(200);
    expectHandover(w);
    expect(w.relaySentBy(0, "offer")[0]!.at).toBe(START + 5000);
  });

  it("lost hello reply: the initiator's 2 s resend triggers a second reply (§13.1)", () => {
    const w = new World({ dropRelay: (s) => s.from === 1 && s.type === "hello" && s.at === START + 3000 });
    w.b.subscribe();
    w.advance(3000); // B's hello and its resend reach nobody
    w.a.subscribe(); // B replies once; the reply is dropped
    w.advance(1900);
    expect(w.a.session.phase).toBe("greeting");
    // A's identical resend is a replay at B, which still replies.
    w.advance(200);
    expectHandover(w);
    const replies = w.relaySentBy(1, "hello").filter((s) => s.at >= START + 3000);
    expect(replies.map((s) => s.at - START)).toEqual([3000, 5000]);
    expect(bytesEqual(replies[0]!.envelope, replies[1]!.envelope)).toBe(false); // a fresh hello each time
    expect(w.relaySentBy(0, "offer")[0]!.at).toBe(START + 5000);
  });

  it("the responder replies to every initiator hello, at most once per second", () => {
    const w = new World({ dataChannels: false, dropRelay: (s) => s.from === 1 });
    w.b.subscribe();
    w.advance(3000);
    w.a.subscribe(); // hello at +3000 → reply
    w.advance(500);
    w.a.subscribe(); // a new hello at +3500 → rate limited
    w.advance(1000);
    w.a.subscribe(); // +4500 → reply
    w.advance(10_000);
    const replies = w.relaySentBy(1, "hello").filter((s) => s.at >= START + 3000).map((s) => s.at - START);
    for (let i = 1; i < replies.length; i++) expect(replies[i]! - replies[i - 1]!).toBeGreaterThanOrEqual(1000);
    expect(replies.slice(0, 2)).toEqual([3000, 4500]);
    expect(w.b.session.phase).toBe("greeting");
  });

  it("lost offer: retransmitted with identical bytes after 1 s", () => {
    let offers = 0;
    const w = new World({ dropRelay: (s) => s.type === "offer" && offers++ === 0 });
    w.a.subscribe();
    w.b.subscribe();
    w.advance(900);
    expect(w.b.session.phase).toBe("greeting");
    w.advance(200);
    expectHandover(w);
    const sent = w.relaySentBy(0, "offer");
    expect(sent).toHaveLength(2);
    expect(sent[1]!.at - sent[0]!.at).toBe(1000);
    expect(bytesEqual(sent[0]!.envelope, sent[1]!.envelope)).toBe(true);
  });

  it("offer retransmission backs off 1, 2, 4, 8, 8 s until answered", () => {
    let offers = 0;
    const w = new World({ dropRelay: (s) => s.type === "offer" && offers++ < 5 });
    w.b.subscribe();
    w.advance(2500); // B's greeting is over: no duplicate hello triggers a responsive resend
    w.a.subscribe();
    w.advance(30_000);
    expectHandover(w);
    const at = w.relaySentBy(0, "offer").map((s) => s.at);
    const gaps = at.slice(1).map((t, i) => t - at[i]!);
    expect(gaps).toEqual([1000, 2000, 4000, 8000, 8000]);
    // Retransmission stopped once the answer arrived.
    w.advance(30_000);
    expect(w.relaySentBy(0, "offer")).toHaveLength(6);
  });

  it("lost answer: the offer retransmission is a duplicate offer and the answer is resent", () => {
    let answers = 0;
    const w = new World({ dropRelay: (s) => s.type === "answer" && answers++ === 0 });
    w.a.subscribe();
    w.b.subscribe();
    w.advance(3000);
    expectHandover(w);
    const sent = w.relaySentBy(1, "answer");
    expect(sent).toHaveLength(2);
    expect(bytesEqual(sent[0]!.envelope, sent[1]!.envelope)).toBe(true);
    expect(sent[1]!.at - sent[0]!.at).toBeGreaterThanOrEqual(1000);
  });

  it("duplicate offers are answered once, and answer resends are rate limited", () => {
    const w = new World({ duplicateRelay: (s) => (s.type === "offer" ? 5 : 1), dataChannels: false });
    w.a.subscribe();
    w.b.subscribe();
    w.advance(100);
    expect(w.b.outputs.filter((o) => o.type === "acceptOffer")).toHaveLength(1);
    expect(w.relaySentBy(1, "answer")).toHaveLength(1); // duplicates within 1 s: no resend
    expect(w.b.events.some((e) => e.type === "discarded")).toBe(false);
  });

  it("rollover duplicates: every envelope delivered twice still reaches handover once (§13.4, §13.5)", () => {
    const w = new World({ duplicateRelay: () => 2 });
    w.a.subscribe();
    w.b.subscribe();
    w.advance(3000);
    expectHandover(w);
    expect(w.a.outputs.filter((o) => o.type === "createOffer")).toHaveLength(1);
    expect(w.b.outputs.filter((o) => o.type === "acceptOffer")).toHaveLength(1);
  });

  it("a later responder hello under the pinned key resends the offer (at most once per second)", () => {
    let offers = 0;
    // Slow timer-driven retransmission, so only the responsive resend can deliver the offer.
    const w = new World({ dropRelay: (s) => s.type === "offer" && offers++ === 0, timing: { offerBackoffInitial: 30_000, offerBackoffMax: 30_000 } });
    w.b.subscribe();
    w.advance(2500);
    w.a.subscribe(); // B replies, A offers, the offer is lost
    w.advance(500);
    w.b.subscribe(); // B rolls over and greets again (same key), but within 1 s of the offer
    w.pump();
    expect(w.relaySentBy(0, "offer")).toHaveLength(1);
    expect(w.b.session.phase).toBe("greeting");
    w.advance(600);
    w.b.subscribe(); // another greeting, now more than 1 s after the offer
    w.advance(100);
    const sent = w.relaySentBy(0, "offer");
    expect(sent).toHaveLength(2);
    expect(bytesEqual(sent[0]!.envelope, sent[1]!.envelope)).toBe(true);
    expectHandover(w);
  });

  it("peer restart abandons the negotiation and restarts it (spec §10.1)", () => {
    const w = new World({ dataChannels: false });
    w.a.subscribe();
    w.b.subscribe();
    w.advance(100);
    expect(w.a.session.phase).toBe("negotiating");
    expect(w.b.session.phase).toBe("negotiating");
    const oldGen = w.a.session.generation;
    // B reloads the page: new session, new key pair, no receiving state.
    w.b.restart();
    w.dataChannels = true;
    w.b.subscribe();
    w.advance(100);
    expect(w.a.events).toContainEqual({ type: "abandoned", reason: "peer-restarted" });
    expect(w.a.outputs).toContainEqual({ type: "closePeerConnection", generation: oldGen });
    expectHandover(w);
    expect(w.a.session.generation).toBeGreaterThan(oldGen);
    // The initiator offered at once, sealed to B's new key.
    const offers = w.relaySentBy(0, "offer");
    expect(Envelope.decode(offers[offers.length - 1]!.envelope).receiverEphemeral).toEqual(w.b.session.publicKey);
  });

  it("a peer that sees the other restart keeps its own key pair (§13.2)", () => {
    const w = new World({ dataChannels: false });
    w.a.subscribe();
    w.b.subscribe();
    w.advance(100);
    const keyA = w.a.session.publicKey;
    w.b.restart();
    w.b.subscribe();
    w.advance(100);
    expect(w.a.events).toContainEqual({ type: "abandoned", reason: "peer-restarted" });
    expect(w.a.session.publicKey).toEqual(keyA);
    // The restarted peer is not restarted in turn: A's key it pinned stays current.
    expect(w.b.events.filter((e) => e.type === "abandoned")).toEqual([]);
    expect(w.a.session.phase).toBe("negotiating");
  });

  it("envelopes still in flight from a restarted peer's old session are rejected (§13.5)", () => {
    const w = new World({ dataChannels: false });
    w.a.subscribe();
    w.b.subscribe();
    w.advance(100);
    // B's old session envelope, sealed to A, arrives after B's new session greeted.
    const oldAnswer = w.relaySentBy(1, "answer")[0]!.envelope;
    w.b.restart();
    w.b.subscribe();
    w.advance(100);
    w.a.session.handleRelayEnvelope(oldAnswer);
    w.pump();
    expect(w.a.events).toContainEqual({ type: "discarded", path: "relay", reason: "RetiredKey" });
  });

  it("rendezvous_timeout runs from first contact, not from the start of negotiation (§13.2)", () => {
    let offers = 0;
    const w = new World({ dataChannels: false, dropRelay: (s) => s.type === "offer" && offers++ < 3 });
    w.b.subscribe();
    w.a.subscribe(); // B's contact: A's hello at START; B replies, A offers
    w.advance(10_000);
    // B only started negotiating when the 4th offer arrived, 7 s later.
    expect(w.b.session.phase).toBe("negotiating");
    w.advance(49_900);
    expect(w.b.events.some((e) => e.type === "abandoned")).toBe(false);
    w.advance(200);
    expect(w.b.events).toContainEqual({ type: "abandoned", reason: "timeout" });
  });

  it("initiator restart: the responder abandons and answers the new offer", () => {
    const w = new World({ dataChannels: false });
    w.a.subscribe();
    w.b.subscribe();
    w.advance(100);
    w.a.restart();
    w.dataChannels = true;
    w.a.subscribe();
    w.advance(100);
    expect(w.b.events).toContainEqual({ type: "abandoned", reason: "peer-restarted" });
    expectHandover(w);
  });

  it("rendezvous timeout: abandons after 60 s under a new key pair and retries", () => {
    const w = new World({ dataChannels: false });
    w.a.subscribe();
    w.b.subscribe();
    w.advance(100);
    const keyA = w.a.session.publicKey;
    w.advance(59_800);
    expect(w.a.session.phase).toBe("negotiating");
    w.dataChannels = true;
    w.advance(200);
    expect(w.a.events).toContainEqual({ type: "abandoned", reason: "timeout" });
    expect(bytesEqual(w.a.session.publicKey, keyA)).toBe(false);
    w.advance(1000);
    expectHandover(w);
  });

  it("a peer that timed out negotiates again with the other's unchanged key (§13.5)", () => {
    // Only the initiator times out: the responder negotiates later, so its own timer runs later.
    let offers = 0;
    const w = new World({ dataChannels: false, dropRelay: (s) => s.type === "offer" && offers++ < 2 });
    w.a.subscribe();
    w.advance(5000);
    w.b.subscribe(); // A's contact at +5 s; its first two offers are lost, so B's contact is at +8 s
    w.advance(5000);
    const keyB = w.b.session.publicKey;
    w.dataChannels = true; // the next attempt can connect
    w.advance(55_100); // A times out at +65 s, before B would
    expect(w.a.events).toContainEqual({ type: "abandoned", reason: "timeout" });
    expect(w.b.events).toContainEqual({ type: "abandoned", reason: "peer-restarted" });
    expect(w.b.events).not.toContainEqual({ type: "abandoned", reason: "timeout" });
    expect(w.b.session.publicKey).toEqual(keyB);
    // B saw A restart, replied with a new hello, and A offered at once to B's unchanged key.
    const offersAfter = w.relaySentBy(0, "offer").filter((s) => s.at >= START + 65_000);
    expect(offersAfter.length).toBeGreaterThan(0);
    expect(Envelope.decode(offersAfter[0]!.envelope).receiverEphemeral).toEqual(keyB);
    w.advance(20_000);
    expectHandover(w);
  });

  it("a replayed hello from an old session cannot displace the live key (§13.5)", () => {
    const w = new World({ dataChannels: false });
    w.a.subscribe();
    w.advance(100);
    const recorded = w.relaySentBy(0, "hello")[0]!.envelope; // A's first session, sent_at = START
    w.a.restart();
    w.advance(10_000);
    w.b.subscribe();
    w.a.subscribe(); // A's new session: B pins it from a hello with sent_at = START + 10 s, its reference time
    w.advance(100);
    expect(w.b.session.phase).toBe("negotiating");
    const pinned = w.b.session.pinnedKey;
    // The relay replays the older recording to B.
    w.b.session.handleRelayEnvelope(recorded);
    w.pump();
    expect(w.b.events).toContainEqual({ type: "discarded", path: "relay", reason: "BeforeReference" });
    expect(w.b.session.pinnedKey).toEqual(pinned);
    expect(w.b.session.phase).toBe("negotiating");
    // Beyond 600 s, even a fresh receiver discards it.
    const fresh = new Session({ room: w.room, role: 1, secret: w.secret, clock: () => START + 601_000 });
    fresh.handleSubscribed();
    fresh.handleRelayEnvelope(recorded);
    expect(fresh.drainOutputs()).toContainEqual({ type: "event", event: { type: "discarded", path: "relay", reason: "Stale" } });
  });

  it("sends application data via the relay before handover and the data channel after", () => {
    const w = new World({ dataChannels: false });
    w.a.subscribe();
    w.b.subscribe();
    w.advance(100);
    w.a.session.sendApplication(Uint8Array.of(1));
    w.pump();
    expect(w.b.application).toEqual([Uint8Array.of(1)]);
    expect(w.sent.find((s) => s.type === "application")?.path).toBe("relay");
    w.dataChannels = true;
    w.advance(61_000);
    expectHandover(w);
    w.b.session.sendApplication(Uint8Array.of(2, 3));
    w.pump();
    expect(w.a.application).toEqual([Uint8Array.of(2, 3)]);
    expect(w.sent.filter((s) => s.type === "application").map((s) => s.path)).toEqual(["relay", "data-channel"]);
  });

  it("queues sends until a peer key is pinned and subscribed; never sends before Subscribed", () => {
    const w = new World();
    w.a.session.sendApplication(Uint8Array.of(9));
    w.pump();
    expect(w.sent).toHaveLength(0);
    w.b.subscribe();
    w.a.subscribe();
    w.pump();
    expect(w.b.application).toEqual([Uint8Array.of(9)]);
    // Nothing but hello left before the pin.
    const first = w.relaySentBy(0)[0]!;
    expect(first.type).toBe("hello");
    expect(() => w.a.session.sendApplication(new Uint8Array(17 * 49_200))).toThrow();
  });

  it("renegotiation after handover uses the data channel", () => {
    const w = new World();
    w.a.subscribe();
    w.b.subscribe();
    w.advance(100);
    expectHandover(w);
    const gen = w.b.session.generation;
    w.b.session.handleLocalOffer(gen, "offer-renegotiate");
    w.pump();
    expect(w.a.outputs).toContainEqual({ type: "acceptOffer", generation: w.a.session.generation, sdp: "offer-renegotiate" });
    const offers = w.sent.filter((s) => s.type === "offer");
    expect(offers[offers.length - 1]!.path).toBe("data-channel");
    expect(offers[offers.length - 1]!.from).toBe(1);
    const answers = w.sent.filter((s) => s.type === "answer");
    expect(answers[answers.length - 1]!.path).toBe("data-channel");
  });

  it("discards messages on the wrong path or from the wrong role", () => {
    const w = new World();
    const fresh = new Session({ room: w.room, role: 0, secret: w.secret, clock: w.clock.now });
    // A responder that learned the fresh session's key.
    const s = new SignalingCrypto(w.room, w.secret, 1);
    unsafeFix(s, { pinned: fresh.publicKey });
    fresh.handleSubscribed();
    const now = Math.floor(w.clock.t / 1000);
    // The initiator never pins a key from a session envelope (spec §10.5); the responder's hello pins it.
    fresh.handleRelayEnvelope(s.seal({ type: "application", data: Uint8Array.of(1) }));
    fresh.handleRelayEnvelope(s.sealHello(now));
    fresh.handleRelayEnvelope(s.seal({ type: "handover" }));
    fresh.handleRelayEnvelope(s.seal({ type: "offer", sdp: "x" }));
    fresh.handleRelayEnvelope(s.seal({ type: "sas", step: 1, value: new Uint8Array(32) }));
    fresh.handleRelayEnvelope(new SignalingCrypto(w.room, w.secret, 0).sealHello(now));
    fresh.handleSignalingMessage(s.sealHello(now));
    // Only the pinned key on the data channel (spec §10.1, §14).
    const other = new SignalingCrypto(w.room, w.secret, 1);
    unsafeFix(other, { pinned: fresh.publicKey });
    fresh.handleSignalingMessage(other.seal({ type: "application", data: Uint8Array.of(1) }));
    const reasons = fresh
      .drainOutputs()
      .flatMap((o) => (o.type === "event" && o.event.type === "discarded" ? [o.event.reason] : []));
    expect(reasons).toEqual(["CannotPin", "handover via relay", "offer from responder", "sas via relay", "WrongRole", "WrongReceiver", "NotPinned"]);
  });

  it("peer close ends the session and erases its keys", () => {
    const w = new World({ dataChannels: false });
    w.a.subscribe();
    w.b.subscribe();
    w.advance(100);
    w.a.session.close(0, "bye");
    w.pump();
    expect(w.a.session.phase).toBe("closed");
    expect(w.b.peerClosed).toEqual([{ code: 0, reason: "bye" }]);
    expect(w.b.session.phase).toBe("closed");
    expect(w.b.closeRelayCount).toBe(1);
    expect(w.a.session.pollTimeout()).toBeUndefined();
    for (const p of [w.a, w.b]) {
      const c = sessionCrypto(p.session);
      expect(c.hasEphemeralSecret).toBe(false);
      expect(() => c.sealHello(0)).toThrow();
    }
  });

  it("stays connected from first contact until handover (spec §13.4)", () => {
    const w = new World({ dataChannels: false });
    w.a.subscribe();
    expect(w.a.session.mustStayConnected).toBe(false);
    w.b.subscribe();
    w.advance(100);
    expect(w.a.session.mustStayConnected).toBe(true);
    expect(w.b.session.mustStayConnected).toBe(true);
    w.dataChannels = true;
    w.advance(61_000);
    expectHandover(w);
    expect(w.a.session.mustStayConnected).toBe(false);
  });

  it("erases the ephemeral secret after both handovers, and the session keys when the peer connection ends (spec §10.1)", () => {
    const w = new World();
    w.a.subscribe();
    w.b.subscribe();
    w.advance(100);
    expectHandover(w);
    for (const p of [w.a, w.b]) expect(sessionCrypto(p.session).hasEphemeralSecret).toBe(false);
    // The data channel still works under the session keys.
    w.a.session.sendApplication(Uint8Array.of(5));
    w.pump();
    expect(w.b.application).toEqual([Uint8Array.of(5)]);
    w.a.session.handlePeerConnectionFailed(w.a.session.generation);
    expect(w.a.session.phase).toBe("closed");
    expect(() => sessionCrypto(w.a.session).seal({ type: "application", data: new Uint8Array(1) })).toThrow();
  });

  it("reports protocol events for a protocol log", () => {
    const w = new World();
    w.b.subscribe();
    w.advance(3000);
    w.a.subscribe();
    w.advance(100);
    expectHandover(w);
    const log = (p: typeof w.a): string[] =>
      p.events.flatMap((e) => {
        if (e.type !== "protocol") return [];
        const ev = e.event;
        switch (ev.kind) {
          case "sent":
          case "received":
            return [`${ev.kind} ${ev.message} ${ev.path}${ev.count === undefined ? "" : ` ×${ev.count}`}${ev.kind === "sent" && ev.retransmission ? " again" : ""}`];
          case "handover":
            return [`handover ${ev.direction}`];
          default:
            return [ev.kind];
        }
      });
    const a = log(w.a);
    expect(a.slice(0, 4)).toEqual(["sent hello relay", "received hello relay", "contact", "sent offer relay"]);
    expect(a).toContain("received answer relay");
    // The fake data channel opens within the 50 ms coalescing window, so candidates go peer to peer.
    expect(a).toContain("sent candidates data-channel ×2");
    expect(a).toContain("received candidates data-channel ×2");
    expect(a).toContain("dataChannelOpen");
    expect(a).toContain("sent handover data-channel");
    expect(a).toContain("handover sent");
    expect(a).toContain("received handover data-channel");
    expect(a).toContain("handover received");
    expect(a).toContain("sent sas data-channel");
    const b = log(w.b);
    expect(b.slice(0, 2)).toEqual(["sent hello relay", "sent hello relay again"]); // greeting + 2 s resend
    expect(b).toContain("sent answer relay");
  });

  it("reports duplicates, peer restarts and abandonment", () => {
    let answers = 0;
    const w = new World({ dropRelay: (s) => s.type === "answer" && answers++ === 0, dataChannels: false });
    w.a.subscribe();
    w.b.subscribe();
    w.advance(1500);
    expect(protocol(w.b)).toContainEqual({ kind: "received", message: "offer", path: "relay", duplicate: true });
    expect(protocol(w.a)).toContainEqual({ kind: "sent", message: "offer", path: "relay", retransmission: true });
    w.b.restart();
    w.b.subscribe();
    w.advance(100);
    expect(protocol(w.a)).toContainEqual({ kind: "peerRestarted" });
    expect(protocol(w.a)).toContainEqual({ kind: "abandoned", reason: "peer-restarted", newSession: false });
  });

  it("randomized loss still reaches handover", () => {
    for (let seed = 1; seed <= 25; seed++) {
      let x = seed * 2654435761;
      const rnd = (): number => {
        x ^= x << 13;
        x ^= x >>> 17;
        x ^= x << 5;
        return (x >>> 0) / 2 ** 32;
      };
      const w = new World({ dropRelay: () => rnd() < 0.3 });
      const firstA = rnd() < 0.5;
      (firstA ? w.a : w.b).subscribe();
      w.advance(Math.floor(rnd() * 5000));
      (firstA ? w.b : w.a).subscribe();
      // Peers roll over every 45 s, as a driver would.
      for (let i = 0; i < 20 && !w.connected(); i++) {
        w.advance(45_000);
        if (!w.connected()) {
          if (w.a.session.phase !== "connected") w.a.subscribe();
          if (w.b.session.phase !== "connected") w.b.subscribe();
        }
      }
      expect(w.connected(), `seed ${seed}`).toBe(true);
    }
  });
});

describe("waiting and new keys (spec §10.5, §13.2)", () => {
  it("a waiting peer starts a new session every 600 s and greets under the new key", () => {
    const w = new World({ dataChannels: false });
    w.b.subscribe();
    const k0 = w.b.session.publicKey;
    w.advance(599_000);
    expect(w.b.session.publicKey).toEqual(k0);
    const hellos = w.relaySentBy(1, "hello").length;
    w.advance(1_000);
    const k1 = w.b.session.publicKey;
    expect(bytesEqual(k1, k0)).toBe(false);
    const hello = w.relaySentBy(1, "hello").at(-1)!;
    expect(w.relaySentBy(1, "hello")).toHaveLength(hellos + 1);
    expect(Envelope.decode(hello.envelope).senderEphemeral).toEqual(k1);
    expect(protocol(w.b)).toContainEqual({ kind: "abandoned", reason: "key-age", newSession: true });
    w.advance(600_000);
    expect(bytesEqual(w.b.session.publicKey, k1)).toBe(false);
    // Contact defers it: the attempt's own timeout gives the next key pair.
    const v = new World({ dataChannels: false });
    v.b.subscribe();
    v.advance(590_000);
    v.a.subscribe();
    v.advance(100);
    const k = v.b.session.publicKey;
    v.advance(20_000);
    expect(v.b.session.publicKey).toEqual(k);
  });

  it("a day-old recording is sealed to an expired key: a recorded close cannot end the session", () => {
    const w = new World({ dataChannels: false });
    w.b.subscribe(); // nobody listens yet
    const bKey = w.b.session.publicKey;
    const bHello = w.relaySentBy(1, "hello")[0]!.envelope;
    // An initiator session that got the responder's hello; the relay dropped and recorded what it sent.
    const old = new SignalingCrypto(w.room, w.secret, 0);
    old.open(bHello, START / 1000);
    const recordedClose = old.seal({ type: "close", code: 0, reason: "bye" });
    const recordedOffer = old.seal({ type: "offer", sdp: "stale" });
    // One day later, the device wakes: the first thing the session does is replace the key pair.
    w.clock.t += 86_400_000;
    w.b.session.handleRelayEnvelope(recordedClose);
    w.pump();
    expect(bytesEqual(w.b.session.publicKey, bKey)).toBe(false);
    expect(w.b.session.phase).toBe("greeting");
    w.b.subscribe();
    w.a.subscribe();
    w.advance(100);
    expect(w.b.session.phase).toBe("negotiating");
    const live = w.b.session.pinnedKey;
    for (const env of [recordedClose, recordedOffer]) w.b.session.handleRelayEnvelope(env);
    w.pump();
    expect(w.b.peerClosed).toEqual([]);
    expect(w.b.session.phase).toBe("negotiating");
    expect(w.b.session.pinnedKey).toEqual(live);
  });

  it("deadlines come before inputs: a suspended responder in contact does not answer a day-old offer (spec §13.2, §18)", () => {
    const w = new World({ dataChannels: false });
    w.b.subscribe();
    const bKey = w.b.session.publicKey;
    const bHello = w.relaySentBy(1, "hello")[0]!.envelope;
    // An initiator greets; the responder pins it and replies, so it is in contact but still greeting.
    const initiator = new SignalingCrypto(w.room, w.secret, 0);
    initiator.open(bHello, START / 1000);
    w.b.session.handleRelayEnvelope(initiator.sealHello(START / 1000));
    w.pump();
    expect(w.b.session.mustStayConnected).toBe(true);
    expect(w.b.session.phase).toBe("greeting");
    // The initiator's offer, sealed to the responder's key, is recorded, not delivered.
    const recorded = initiator.seal({ type: "offer", sdp: "stale" });
    // The device sleeps for a day; on wake the relay delivers the recording first.
    w.clock.t += 86_400_000;
    const before = w.b.outputs.length;
    w.b.session.handleRelayEnvelope(recorded);
    w.pump();
    const after = w.b.outputs.slice(before);
    expect(after.some((o) => o.type === "acceptOffer" || o.type === "createPeerConnection")).toBe(false);
    expect(protocol(w.b)).toContainEqual({ kind: "abandoned", reason: "timeout", newSession: true });
    expect(bytesEqual(w.b.session.publicKey, bKey)).toBe(false);
    expect(w.b.session.phase).toBe("greeting");
    expect(w.b.session.mustStayConnected).toBe(false);
  });

  it("a recorded close from an unseen initiator session is discarded (spec §10.5)", () => {
    const w = new World({ dataChannels: false });
    w.b.subscribe();
    const bHello = w.relaySentBy(1, "hello")[0]!.envelope;
    const old = new SignalingCrypto(w.room, w.secret, 0);
    old.open(bHello, START / 1000);
    const recordedClose = old.seal({ type: "close", code: 0, reason: "bye" });
    w.a.subscribe();
    w.advance(100);
    expect(w.b.session.phase).toBe("negotiating");
    w.b.session.handleRelayEnvelope(recordedClose);
    w.pump();
    expect(w.b.peerClosed).toEqual([]);
    expect(w.b.session.phase).toBe("negotiating");
  });

  it("candidates that overtake the offer under a new key are resent with the offer (spec §13.3)", () => {
    // Initiator first: the responder never sees the initiator's hello, and the first offer is lost.
    const w = new World({ dropRelay: (s) => s.from === 0 && s.type === "offer" && w.relaySentBy(0, "offer").length === 1 });
    w.a.subscribe();
    w.advance(500);
    w.b.subscribe();
    w.advance(100);
    expect(w.b.events).toContainEqual({ type: "discarded", path: "relay", reason: "CannotPin" });
    w.advance(1_500);
    expectHandover(w);
    // The retransmission carried the identical candidate envelopes.
    const cands = w.relaySentBy(0, "candidates");
    expect(cands.length).toBeGreaterThanOrEqual(2);
    expect(cands[1]!.envelope).toEqual(cands[0]!.envelope);
  });
});

describe("role contention (spec §13.2)", () => {
  it("three pin replacements within one rendezvous_timeout: an event of its own, then back-off", () => {
    const w = new World({ dataChannels: false });
    w.a.subscribe();
    w.advance(100);
    // Two parties hold the responder role and keep restarting.
    const impostor = (): void => {
      w.b.restart();
      w.b.subscribe();
      w.advance(5000);
    };
    w.b.subscribe();
    w.advance(5000);
    impostor();
    impostor();
    expect(w.a.events.some((e) => e.type === "roleContention")).toBe(false);
    impostor();
    const contention = w.a.events.find((e): e is Extract<SessionEvent, { type: "roleContention" }> => e.type === "roleContention");
    expect(contention).toBeDefined();
    expect(contention!.backOffUntil).toBeGreaterThan(w.clock.t);
    expect(w.a.outputs).toContainEqual({ type: "pauseRelay", until: contention!.backOffUntil });
    expect(w.a.events).toContainEqual({ type: "abandoned", reason: "role-contention" });
    // It is not a failure: no abandonment by timeout, the session keeps its key pair and greets again later.
    expect(w.a.session.phase).toBe("greeting");
    expect(w.a.session.backOffUntil).toBe(contention!.backOffUntil);
    expect(w.a.session.mustStayConnected).toBe(false);
    // While backing off, Subscribed does not greet, and deliveries only keep the receiving state up to date.
    const hellos = w.relaySentBy(0, "hello").length;
    w.a.subscribe();
    expect(w.relaySentBy(0, "hello")).toHaveLength(hellos);
    const abandoned = w.a.events.filter((e) => e.type === "abandoned").length;
    const late = new SignalingCrypto(w.room, w.secret, 1);
    w.a.session.handleRelayEnvelope(late.sealHello(Math.floor(w.clock.t / 1000)));
    w.pump();
    expect(w.a.session.pinnedKey).toEqual(late.publicKey);
    expect(w.a.events.filter((e) => e.type === "abandoned")).toHaveLength(abandoned);
    expect(w.a.outputs.filter((o) => o.type === "createOffer").length).toBeGreaterThan(0);
    const offers = w.a.outputs.filter((o) => o.type === "createOffer").length;
    w.pump();
    expect(w.a.outputs.filter((o) => o.type === "createOffer")).toHaveLength(offers); // nothing negotiated
    // After one rendezvous_timeout it greets again.
    w.advance(60_000);
    expect(w.a.session.backOffUntil).toBeUndefined();
    w.a.subscribe();
    expect(w.relaySentBy(0, "hello").length).toBeGreaterThan(hellos);
  });

  it("replayed hellos of old sessions do not count: only fresh replacements do (spec §13.2)", () => {
    // A relay recorded hellos of recent initiator sessions while the responder was away, and replays them in order.
    const w = new World({ dataChannels: false });
    const now = Math.floor(w.clock.t / 1000);
    const recorded = [0, 1, 2].map((i) => new SignalingCrypto(w.room, w.secret, 0).sealHello(now - 300 + 60 * i));
    w.b.subscribe();
    const keys: string[] = [];
    for (const env of recorded) {
      w.advance(100);
      w.b.session.handleRelayEnvelope(env);
      w.pump();
      keys.push(String(w.b.session.pinnedKey));
    }
    expect(new Set(keys).size).toBe(3); // each replay is accepted and replaces the pin, as before
    w.a.subscribe();
    w.advance(100);
    expect(w.b.events.some((e) => e.type === "roleContention")).toBe(false);
    expect(w.b.session.backOffUntil).toBeUndefined();
    // Four fresh hellos within the window do count.
    const v = new World({ dataChannels: false });
    v.b.subscribe();
    for (let i = 0; i < 4; i++) {
      v.advance(100);
      v.b.session.handleRelayEnvelope(new SignalingCrypto(v.room, v.secret, 0).sealHello(Math.floor(v.clock.t / 1000) - 50));
      v.pump();
    }
    expect(v.b.events.some((e) => e.type === "roleContention")).toBe(true);
  });

  it("replacements spread over more than one rendezvous_timeout are ordinary restarts", () => {
    const w = new World({ dataChannels: false });
    w.a.subscribe();
    w.b.subscribe();
    w.advance(100);
    for (let i = 0; i < 4; i++) {
      w.advance(31_000);
      w.b.restart();
      w.b.subscribe();
      w.advance(100);
    }
    expect(w.a.events.some((e) => e.type === "roleContention")).toBe(false);
    expect(w.a.events.filter((e) => e.type === "abandoned" && e.reason === "peer-restarted").length).toBe(4);
  });
});

describe("short authentication string (spec §10.6)", () => {
  it("runs by default after handover; both peers show the same code, and S is erased", () => {
    const w = new World();
    w.a.subscribe();
    w.b.subscribe();
    w.advance(100);
    expectHandover(w);
    const [codeA] = sasCodes(w.a);
    expect(codeA).toMatch(/^[0-9A-HJKMNP-TV-Z]{4} [0-9A-HJKMNP-TV-Z]{4}$/);
    expect(sasCodes(w.b)).toEqual([codeA]);
    const steps = w.sent.filter((s) => s.type === "sas");
    expect(steps.map((s) => [s.from, s.path])).toEqual([
      [0, "data-channel"],
      [1, "data-channel"],
      [0, "data-channel"],
    ]);
    for (const p of [w.a, w.b]) expect(sessionCrypto(p.session).hasSessionSecret).toBe(false);
  });

  it("each handover gets its own code", () => {
    const codes = new Set<string>();
    for (let i = 0; i < 3; i++) {
      const w = new World();
      w.a.subscribe();
      w.b.subscribe();
      w.advance(100);
      codes.add(sasCodes(w.a)[0]!);
    }
    expect(codes.size).toBe(3);
  });

  it("an initiator that opts out sends nothing, and the responder shows no code", () => {
    const w = new World({ session: { sas: false } });
    w.a.subscribe();
    w.b.subscribe();
    w.advance(40_000);
    expectHandover(w);
    expect(w.sent.filter((s) => s.type === "sas")).toEqual([]);
    expect(sasCodes(w.a)).toEqual([]);
    expect(sasCodes(w.b)).toEqual([]);
    expect(sasFailures(w.b)).toEqual([]);
    expect(sessionCrypto(w.a.session).hasSessionSecret).toBe(false);
  });

  /** A connected pair whose initiator does not run the SAS, so the test plays the initiator's steps. */
  function manual(): { w: World; send: (m: SignalMessage) => void; responderValue: () => Uint8Array | undefined } {
    const w = new World({ session: { sas: false } });
    w.a.subscribe();
    w.b.subscribe();
    w.advance(100);
    expectHandover(w);
    const a = sessionCrypto(w.a.session);
    const send = (m: SignalMessage): void => {
      w.b.session.handleSignalingMessage(a.seal(m));
      w.pump();
    };
    const responderValue = (): Uint8Array | undefined => {
      const env = w.b.outputs.filter((o) => o.type === "signalingSend").at(-1);
      if (env?.type !== "signalingSend") return undefined;
      const m = peekOwnEnvelope(sessionCrypto(w.b.session), env.envelope);
      return m?.type === "sas" && m.step === 1 ? m.value : undefined;
    };
    return { w, send, responderValue };
  }

  it("the responder answers a valid step 0 and checks the reveal", () => {
    const { w, send, responderValue } = manual();
    const ri = randomBytes(32);
    const th = sessionCrypto(w.a.session).transcriptHash()!;
    send({ type: "sas", step: 0, value: sasCommitment(th, ri) });
    const rr = responderValue();
    expect(rr).toHaveLength(32);
    send({ type: "sas", step: 0, value: sasCommitment(th, ri) }); // a repeat with the same value is ignored
    send({ type: "sas", step: 2, value: ri });
    expect(sasCodes(w.b)).toHaveLength(1);
    expect(sasFailures(w.b)).toEqual([]);
    send({ type: "sas", step: 2, value: ri }); // ignored
    expect(sasFailures(w.b)).toEqual([]);
  });

  it("fails on a reveal that does not match the commitment", () => {
    const { w, send } = manual();
    const th = sessionCrypto(w.a.session).transcriptHash()!;
    send({ type: "sas", step: 0, value: sasCommitment(th, randomBytes(32)) });
    send({ type: "sas", step: 2, value: randomBytes(32) });
    expect(sasFailures(w.b)).toEqual(["commitment_mismatch"]);
    expect(sasCodes(w.b)).toEqual([]);
    expect(sessionCrypto(w.b.session).hasSessionSecret).toBe(false);
    // Later sas messages of the session are ignored.
    send({ type: "sas", step: 0, value: randomBytes(32) });
    expect(sasFailures(w.b)).toEqual(["commitment_mismatch"]);
  });

  it("fails on a commitment bound to another session (th)", () => {
    const { send, w } = manual();
    const ri = randomBytes(32);
    send({ type: "sas", step: 0, value: sasCommitment(randomBytes(32), ri) });
    send({ type: "sas", step: 2, value: ri });
    expect(sasFailures(w.b)).toEqual(["commitment_mismatch"]);
  });

  it("fails on out-of-order steps, the wrong role and conflicting repeats", () => {
    const early = manual();
    early.send({ type: "sas", step: 2, value: randomBytes(32) });
    expect(sasFailures(early.w.b)).toEqual(["out_of_order"]);

    const wrongRole = manual();
    wrongRole.send({ type: "sas", step: 1, value: randomBytes(32) });
    expect(sasFailures(wrongRole.w.b)).toEqual(["wrong_role"]);

    const conflict = manual();
    conflict.send({ type: "sas", step: 0, value: randomBytes(32) });
    conflict.send({ type: "sas", step: 0, value: randomBytes(32) });
    expect(sasFailures(conflict.w.b)).toEqual(["conflict"]);
  });

  it("fails when the other peer's step does not come in time", () => {
    const w = new World({ dropDataChannel: (s) => s.type === "sas" && s.from === 1 });
    w.a.subscribe();
    w.b.subscribe();
    w.advance(100);
    expectHandover(w);
    w.advance(29_000);
    expect(sasFailures(w.a)).toEqual([]);
    w.advance(2000);
    expect(sasFailures(w.a)).toEqual(["timeout"]);
    expect(sasCodes(w.a)).toEqual([]);
    expect(sessionCrypto(w.a.session).hasSessionSecret).toBe(false);
    // The responder answered and waits for the reveal, which never comes after the initiator failed.
    w.advance(30_000);
    expect(sasFailures(w.b)).toEqual(["timeout"]);
  });

  it("a responder never accepts step 0 before both handovers", () => {
    const w = new World({ dataChannels: false });
    w.a.subscribe();
    w.b.subscribe();
    w.advance(100);
    expect(w.b.session.phase).toBe("negotiating");
    const a = sessionCrypto(w.a.session);
    w.b.session.handleSignalingMessage(a.seal({ type: "sas", step: 0, value: randomBytes(32) }));
    w.pump();
    expect(sasFailures(w.b)).toEqual(["out_of_order"]);
  });

  it("an early step's failure is cleared when the attempt is abandoned: the next session gets its code", () => {
    const w = new World({ dataChannels: false });
    w.a.subscribe();
    w.b.subscribe();
    w.advance(100);
    expect(w.b.session.phase).toBe("negotiating");
    // An early sas step from the initiator's session, before any handover.
    w.b.session.handleSignalingMessage(sessionCrypto(w.a.session).seal({ type: "sas", step: 0, value: randomBytes(32) }));
    w.pump();
    expect(sasFailures(w.b)).toEqual(["out_of_order"]);
    // The initiator restarts; the next attempt hands over and both peers show one fresh code.
    w.dataChannels = true;
    w.a.restart();
    w.a.subscribe();
    w.advance(100);
    expect(w.connected()).toBe(true);
    expect(sasCodes(w.b)).toHaveLength(1);
    expect(sasCodes(w.a)).toEqual(sasCodes(w.b));
  });

  it("a responder whose step 0 never comes reports not_started (spec §10.6)", () => {
    // The initiator does not run the exchange; the responder does, as by default.
    const w = new World();
    w.a.session = new Session({ room: w.room, role: 0, secret: w.secret, clock: w.clock.now, sas: false });
    w.a.subscribe();
    w.b.subscribe();
    w.advance(100);
    expectHandover(w);
    w.advance(29_000);
    expect(sasFailures(w.b)).toEqual([]);
    w.advance(1_500);
    expect(sasFailures(w.b)).toEqual(["not_started"]);
    expect(sasCodes(w.b)).toEqual([]);
    expect(sessionCrypto(w.b.session).hasSessionSecret).toBe(false);
    expect(w.b.session.pollTimeout()).toBeUndefined();
  });

  it("a repeated handover after the code appeared changes nothing", () => {
    const w = new World();
    w.a.subscribe();
    w.b.subscribe();
    w.advance(100);
    expect(w.connected()).toBe(true);
    expect(sasCodes(w.a)).toHaveLength(1);
    const closes = w.a.closeRelayCount;
    w.a.session.handleSignalingMessage(sessionCrypto(w.b.session).seal({ type: "handover" }));
    w.pump();
    expect(sasFailures(w.a)).toEqual([]);
    expect(sasCodes(w.a)).toHaveLength(1);
    expect(w.a.closeRelayCount).toBe(closes);
    expect(w.a.events).toContainEqual({ type: "discarded", path: "data-channel", reason: "repeated handover" });
  });

  it("a repeated handover mid-exchange keeps S, and the exchange completes", () => {
    const w = new World({ dropDataChannel: (s) => s.type === "sas" && s.from === 1 });
    w.a.subscribe();
    w.b.subscribe();
    w.advance(100);
    expect(w.connected()).toBe(true);
    const b = sessionCrypto(w.b.session);
    w.a.session.handleSignalingMessage(b.seal({ type: "handover" }));
    w.pump();
    expect(sasFailures(w.a)).toEqual([]);
    expect(sessionCrypto(w.a.session).hasSessionSecret).toBe(true);
    // The responder's step 1 (dropped by the network) arrives after all: no throw, a code.
    const step1 = w.b.outputs.filter((o) => o.type === "signalingSend").at(-1);
    if (step1?.type !== "signalingSend") throw new Error("no step 1");
    expect(() => w.a.session.handleSignalingMessage(step1.envelope)).not.toThrow();
    w.pump();
    expect(sasCodes(w.a)).toHaveLength(1);
  });
});

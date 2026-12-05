/**
 * A deterministic in-memory world for Session tests: a fake clock, a fake
 * relay with drop filters, and fake peer connections whose data channel opens
 * once offer and answer match.
 */

import { SignalingSecret } from "../../src/e2e/keys.js";
import type { Candidate, SignalMessage } from "../../src/e2e/message.js";
import { RoomRef } from "../../src/proto/room.js";
import type { Role } from "../../src/proto/types.js";
import { Session, type SessionConfig, type SessionEvent, type SessionOutput, type SessionTiming } from "../../src/session/session.js";
import { peekOwnEnvelope, sessionCrypto } from "../../src/testing.js";

export const START = 1_700_000_000_000;

export class FakeClock {
  t = START;
  now = (): number => this.t;
}

export interface Sent {
  readonly from: Role;
  readonly at: number;
  readonly envelope: Uint8Array;
  readonly type: SignalMessage["type"] | "unknown";
  readonly path: "relay" | "data-channel";
  delivered: boolean;
}

class FakePc {
  local: string | undefined;
  remote: string | undefined;
  open = false;
  closed = false;
  readonly candidates: Candidate[] = [];
  constructor(readonly gen: number) {}
}

export class SimPeer {
  session: Session;
  subscribed = false;
  pcs = new Map<number, FakePc>();
  events: SessionEvent[] = [];
  outputs: SessionOutput[] = [];
  application: Uint8Array[] = [];
  closeRelayCount = 0;
  peerClosed: { code: number; reason: string }[] = [];
  incarnation = 0;

  constructor(
    readonly world: World,
    readonly role: Role,
  ) {
    this.session = this.newSession();
  }

  newSession(): Session {
    this.incarnation++;
    return new Session({ room: this.world.room, role: this.role, secret: this.world.secret, clock: this.world.clock.now, timing: this.world.timing, ...this.world.sessionOptions });
  }

  /** Simulates a page reload: a fresh session under a new key pair and without receiving state, relay disconnected. */
  restart(): void {
    for (const pc of this.pcs.values()) pc.closed = true;
    this.pcs.clear();
    this.session = this.newSession();
    this.subscribed = false;
  }

  get pc(): FakePc | undefined {
    return this.pcs.get(this.session.generation);
  }

  subscribe(): void {
    this.subscribed = true;
    this.session.handleSubscribed(Math.floor(this.world.clock.t / 1000) + 60);
    this.world.pump();
  }

  unsubscribe(): void {
    this.subscribed = false;
    this.session.handleRelayClosed();
    this.world.pump();
  }

  get other(): SimPeer {
    return this.role === 0 ? this.world.b : this.world.a;
  }

  label(): string {
    return `${this.role === 0 ? "A" : "B"}${this.incarnation}`;
  }

  act(o: SessionOutput): void {
    this.outputs.push(o);
    const w = this.world;
    switch (o.type) {
      case "relaySend":
        w.relay(this, o.envelope);
        return;
      case "signalingSend":
        w.dataChannel(this, o.envelope);
        return;
      case "createPeerConnection":
        this.pcs.set(o.generation, new FakePc(o.generation));
        return;
      case "createOffer": {
        const pc = this.pcs.get(o.generation);
        if (pc === undefined) return;
        w.later(() => {
          pc.local = `offer-${this.label()}-${o.generation}`;
          this.session.handleLocalOffer(o.generation, pc.local);
          this.emitCandidates(pc);
        });
        return;
      }
      case "acceptOffer": {
        const pc = this.pcs.get(o.generation);
        if (pc === undefined) return;
        w.later(() => {
          pc.remote = o.sdp;
          pc.local = `answer-${this.label()}-${o.generation}`;
          this.session.handleLocalAnswer(o.generation, pc.local);
          this.emitCandidates(pc);
          w.checkOpen();
        });
        return;
      }
      case "acceptAnswer": {
        const pc = this.pcs.get(o.generation);
        if (pc === undefined) return;
        w.later(() => {
          pc.remote = o.sdp;
          w.checkOpen();
        });
        return;
      }
      case "addCandidates":
        this.pcs.get(o.generation)?.candidates.push(...o.candidates);
        return;
      case "closePeerConnection": {
        const pc = this.pcs.get(o.generation);
        if (pc !== undefined) pc.closed = true;
        return;
      }
      case "closeRelay":
        this.closeRelayCount++;
        this.subscribed = false;
        return;
      case "application":
        this.application.push(o.data);
        return;
      case "peerClosed":
        this.peerClosed.push({ code: o.code, reason: o.reason });
        return;
      case "event":
        this.events.push(o.event);
        return;
    }
  }

  emitCandidates(pc: FakePc): void {
    this.world.later(() => {
      this.session.handleLocalCandidate(pc.gen, { candidate: `candidate:${this.label()} 1 udp 1 192.0.2.1 5000 typ host`, sdpMid: "0", sdpMLineIndex: 0 });
      this.session.handleLocalCandidate(pc.gen, { candidate: "" });
    });
  }
}

export interface WorldOptions {
  timing?: Partial<SessionTiming>;
  /** Return true to drop a relay envelope. */
  dropRelay?: (s: Sent, index: number) => boolean;
  /** Deliver each relay envelope this many times. */
  duplicateRelay?: (s: Sent) => number;
  /** When false, data channels never open. */
  dataChannels?: boolean;
  /** Return true to drop a data channel envelope. */
  dropDataChannel?: (s: Sent) => boolean;
  /** Extra session configuration for both peers. */
  session?: Partial<SessionConfig>;
}

export class World {
  readonly clock = new FakeClock();
  readonly room = RoomRef.of("pk", new Uint8Array(32).fill(0x42));
  readonly secret = SignalingSecret.fromBytes(new Uint8Array(32).fill(0x24));
  readonly timing: Partial<SessionTiming> | undefined;
  readonly a: SimPeer;
  readonly b: SimPeer;
  readonly sent: Sent[] = [];
  readonly tasks: (() => void)[] = [];
  readonly sessionOptions: Partial<SessionConfig>;
  dropRelay: (s: Sent, index: number) => boolean;
  duplicateRelay: (s: Sent) => number;
  dataChannels: boolean;
  dropDataChannel: (s: Sent) => boolean;
  #relayIndex = 0;
  #pumping = false;

  constructor(options: WorldOptions = {}) {
    this.timing = options.timing;
    this.dropRelay = options.dropRelay ?? (() => false);
    this.duplicateRelay = options.duplicateRelay ?? (() => 1);
    this.dataChannels = options.dataChannels ?? true;
    this.dropDataChannel = options.dropDataChannel ?? (() => false);
    this.sessionOptions = options.session ?? {};
    this.a = new SimPeer(this, 0);
    this.b = new SimPeer(this, 1);
  }

  /** Decrypts an envelope its sender just sealed, for inspection only (test hook). */
  typeOf(from: Role, envelope: Uint8Array): SignalMessage["type"] | "unknown" {
    const peer = from === 0 ? this.a : this.b;
    return peekOwnEnvelope(sessionCrypto(peer.session), envelope)?.type ?? "unknown";
  }

  later(task: () => void): void {
    this.tasks.push(task);
  }

  relay(from: SimPeer, envelope: Uint8Array): void {
    const s: Sent = { from: from.role, at: this.clock.t, envelope, type: this.typeOf(from.role, envelope), path: "relay", delivered: false };
    this.sent.push(s);
    if (!from.subscribed) throw new Error(`${from.label()} sent via the relay while not subscribed`);
    if (this.dropRelay(s, this.#relayIndex++)) return;
    const to = from.other;
    const copies = this.duplicateRelay(s);
    for (let i = 0; i < copies; i++) {
      this.later(() => {
        if (!to.subscribed) return; // the relay buffers nothing
        s.delivered = true;
        to.session.handleRelayEnvelope(envelope);
      });
    }
  }

  dataChannel(from: SimPeer, envelope: Uint8Array): void {
    const s: Sent = { from: from.role, at: this.clock.t, envelope, type: this.typeOf(from.role, envelope), path: "data-channel", delivered: false };
    this.sent.push(s);
    const mine = from.pc;
    const to = from.other;
    const theirs = to.pc;
    if (mine === undefined || !mine.open || theirs === undefined || !theirs.open) return;
    if (this.dropDataChannel(s)) return;
    this.later(() => {
      s.delivered = true;
      to.session.handleSignalingMessage(envelope);
    });
  }

  /** Opens both data channels once the current offer/answer pair matches. */
  checkOpen(): void {
    if (!this.dataChannels) return;
    const a = this.a.pc;
    const b = this.b.pc;
    if (a === undefined || b === undefined || a.closed || b.closed || a.open) return;
    if (a.local !== undefined && a.local === b.remote && b.local !== undefined && b.local === a.remote) {
      a.open = true;
      b.open = true;
      this.later(() => this.a.session.handleSignalingOpen(a.gen));
      this.later(() => this.b.session.handleSignalingOpen(b.gen));
    }
  }

  /** Processes outputs and tasks until nothing is left. */
  pump(): void {
    if (this.#pumping) return;
    this.#pumping = true;
    try {
      for (let guard = 0; guard < 100_000; guard++) {
        let progressed = false;
        for (const p of [this.a, this.b]) {
          for (let o = p.session.pollOutput(); o !== undefined; o = p.session.pollOutput()) {
            p.act(o);
            progressed = true;
          }
        }
        const t = this.tasks.shift();
        if (t !== undefined) {
          t();
          progressed = true;
        }
        if (!progressed) return;
      }
      throw new Error("pump did not settle");
    } finally {
      this.#pumping = false;
    }
  }

  /** Advances time by `ms`, firing session timers in order. */
  advance(ms: number): void {
    const end = this.clock.t + ms;
    this.pump();
    for (;;) {
      const next = [this.a.session.pollTimeout(), this.b.session.pollTimeout()].filter((x): x is number => x !== undefined && x <= end);
      if (next.length === 0) break;
      this.clock.t = Math.max(this.clock.t, Math.min(...next));
      for (const p of [this.a, this.b]) {
        const t = p.session.pollTimeout();
        if (t !== undefined && t <= this.clock.t) p.session.handleTimeout();
      }
      this.pump();
    }
    this.clock.t = end;
    this.pump();
  }

  relaySentBy(role: Role, type?: string): Sent[] {
    return this.sent.filter((s) => s.from === role && s.path === "relay" && (type === undefined || s.type === type));
  }

  connected(): boolean {
    return this.a.session.phase === "connected" && this.b.session.phase === "connected";
  }
}

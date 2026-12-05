/** Fake peer connections that "connect" once offer and answer match, for driver tests. */

import type { Candidate } from "../../src/e2e/message.js";
import type { PeerConnectionFactory, PeerConnectionHandlers, PeerConnectionPort } from "../../src/session/peer.js";

export class FakeNet {
  readonly ports: FakePort[] = [];
  check(): void {
    const live = (role: 0 | 1): FakePort | undefined => [...this.ports].reverse().find((p) => p.role === role && !p.closed);
    const a = live(0);
    const b = live(1);
    if (a === undefined || b === undefined || a.open) return;
    if (a.local !== undefined && a.local === b.remote && b.local !== undefined && b.local === a.remote) {
      a.open = b.open = true;
      a.peer = b;
      b.peer = a;
      setTimeout(() => a.handlers.onSignalingOpen(), 1);
      setTimeout(() => b.handlers.onSignalingOpen(), 1);
    }
  }
  factory(role: 0 | 1): PeerConnectionFactory {
    return (handlers) => {
      const p = new FakePort(this, role, handlers, this.ports.length);
      this.ports.push(p);
      return p;
    };
  }
}

export class FakePort implements PeerConnectionPort {
  local: string | undefined;
  remote: string | undefined;
  open = false;
  closed = false;
  peer: FakePort | undefined;
  readonly candidates: Candidate[] = [];
  readonly received: Uint8Array[] = [];
  constructor(
    readonly net: FakeNet,
    readonly role: 0 | 1,
    readonly handlers: PeerConnectionHandlers,
    readonly id: number,
  ) {}
  async createOffer(): Promise<string> {
    this.local = `offer-${this.id}`;
    setTimeout(() => this.handlers.onLocalCandidate({ candidate: `candidate:${this.id}` }), 2);
    return this.local;
  }
  async createAnswer(): Promise<string> {
    this.local = `answer-${this.id}`;
    setTimeout(() => this.net.check(), 0);
    return this.local;
  }
  async setRemote(d: { type: "offer" | "answer"; sdp: string }): Promise<void> {
    this.remote = d.sdp;
    setTimeout(() => this.net.check(), 0);
  }
  async addCandidates(c: readonly Candidate[]): Promise<void> {
    this.candidates.push(...c);
  }
  sendSignaling(envelope: Uint8Array): void {
    const peer = this.peer;
    if (this.open && peer !== undefined && !peer.closed) setTimeout(() => peer.handlers.onSignalingMessage(envelope), 1);
  }
  close(): void {
    this.closed = true;
  }
}


/** Polls `pred` every 5 ms until it holds, or rejects after `ms`. */
export function waitFor(pred: () => boolean, ms = 10_000): Promise<void> {
  return new Promise((resolve, reject) => {
    const start = Date.now();
    const tick = (): void => {
      if (pred()) resolve();
      else if (Date.now() - start > ms) reject(new Error("timeout"));
      else setTimeout(tick, 5);
    };
    tick();
  });
}


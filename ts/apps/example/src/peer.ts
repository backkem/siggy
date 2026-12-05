/**
 * Runs one peer: the siggy {@link SignalingDriver} for rendezvous and
 * signaling, an `RTCPeerConnection` with a chat data channel, and progress
 * reports for the UI. `pow` admission and the driver's timers run in Web
 * Workers (`workers.ts`).
 *
 * The protocol log comes from the driver's `protocol` events and the
 * countdown from its presence status. Nothing secret is reported: no
 * bundle, key, SDP or candidate address, only protocol steps and states.
 * The short authentication string is not secret (spec §10.6) and goes to
 * the UI, not the log.
 *
 * @module
 */

import {
  PowProvider,
  SignalingDriver,
  rtcPeerConnectionFactory,
  workerTimers,
  type DriverEvent,
  type DriverProtocolEvent,
  type ExpiryReason,
  type PresenceStatus,
  type SasFailure,
} from "@siggy/client";

import type { PeerPlan } from "./profiles/profile.js";
import { describeRelay } from "./relay.js";
import { powWorker, timerWorker } from "./workers.js";

/** Log categories. */
export type LogKind = "relay" | "doorbell" | "signal" | "webrtc" | "chat" | "error" | "info";

/** The presence schedule as the UI shows it. */
export interface ScheduleStatus extends PresenceStatus {
  /** Unix seconds now. */
  readonly now: number;
}

/** What `runPeer` reports to. */
export interface PeerUi {
  log(kind: LogKind, text: string): void;
  relayState(state: "idle" | "connecting" | "subscribed" | "closed", detail?: string): void;
  /** The doorbell's subscription (specs/doorbell.md §6.2). */
  doorbellState(state: "off" | "connecting" | "listening" | "closed", detail?: string): void;
  peerConnectionState(state: RTCPeerConnectionState | "none"): void;
  dataChannelState(state: RTCDataChannelState | "none"): void;
  /** The session phase (spec §13, §14). */
  phase(phase: string): void;
  /** Chat is usable: the chat channel is open and handover is done. */
  chatReady(ready: boolean): void;
  chatMessage(from: "me" | "peer", text: string): void;
  /** The presence schedule, every second while waiting; `undefined` once it no longer matters. */
  schedule(status: ScheduleStatus | undefined): void;
  /** The short authentication string of this connection (spec §10.6). */
  sas(code: string): void;
  /** The short authentication string failed, possibly after it was shown (spec §10.6). */
  sasFailed(reason: SasFailure): void;
  /** Someone else seems to hold the other peer's role (spec §13.2); the driver waits until `until` (ms). */
  roleContention(until: number): void;
  /** The device clock seems off by `offset` seconds, device minus relay (positive: ahead; spec §9), if known. */
  clockSkew(offset: number | undefined): void;
  /** The capability or ticket expired before the peers met; the driver stopped. */
  expired(reason: ExpiryReason): void;
  /** The session is over (the peer left, the connection dropped, or it expired); it can be started again. */
  ended(reason: string): void;
}

/** What the app does with the connection beyond chat. */
export interface PeerHooks {
  /** Both handovers are done: signaling now runs on the data channel (spec §14). */
  onConnected?(): void;
  /** An `application` message from the peer. */
  onApplication?(data: Uint8Array): void;
}

/** A running peer. */
export interface PeerHandle {
  /** Sends a chat message over the data channel. */
  sendChat(text: string): boolean;
  /** Sends an `application` message, sealed under the session keys (spec §11.3). */
  sendApplication(data: Uint8Array): void;
  /** Ends the session: tells the peer when connected, and stops all relay activity. */
  close(): void;
}

/** The application's own data channel, negotiated beside the signaling channel (id 0). */
const CHAT_CHANNEL = { label: "chat", negotiated: true, id: 1, ordered: true } as const;

function errorText(e: unknown): string {
  return e instanceof Error ? e.message : String(e);
}

function clock(unix: number): string {
  return new Date(unix * 1000).toLocaleTimeString();
}

/** One log line per protocol step (driver `protocol` events); `undefined` for steps another event already reports. */
function describeProtocol(e: DriverProtocolEvent): [LogKind, string] | undefined {
  switch (e.kind) {
    case "sent": {
      if (e.message === "handover") return undefined; // reported by the `handover` step
      const what = e.count === undefined ? e.message : `${e.message} (${e.count})`;
      return ["signal", `${what} sent (encrypted) via ${e.path}${e.retransmission ? ", retransmission" : ""}`];
    }
    case "received": {
      if (e.message === "handover") return undefined;
      const what = e.count === undefined ? e.message : `${e.message} (${e.count})`;
      return ["signal", `${what} received via ${e.path}${e.duplicate ? ", duplicate" : ""}`];
    }
    case "contact":
      return ["signal", "first contact with the peer: staying connected until handover"];
    case "dataChannelOpen":
      return ["webrtc", `siggy-signaling data channel open (generation ${e.generation})`];
    case "handover":
      return ["signal", `handover ${e.direction} on the data channel`];
    case "peerRestarted":
      return ["signal", "peer restarted (new session key)"];
    case "abandoned":
      if (e.reason === "key-age") return ["signal", "still waiting: new session key (every 10 minutes without contact)"];
      return ["error", `negotiation abandoned (${e.reason})${e.newSession ? "; starting over with a new session key" : ""}`];
    case "roleContention":
      return ["error", "the peer's role seems to be in use elsewhere; backing off"];
    case "relayConnecting":
      return ["relay", e.rollover ? "rollover: opening a fresh relay connection" : "connecting to the relay (authenticated Connect)"];
    case "relaySubscribed":
      return ["relay", `subscribed until ${clock(e.expiresAt)}`];
    case "relayClosed": {
      const why = e.close.local ? "closed by us" : `closed by the relay (${e.close.error ?? e.close.code})`;
      return ["relay", e.afterHandover ? `relay connection closed after handover (${why}); signaling is now peer-to-peer` : `relay connection ${why}`];
    }
    case "rollover":
      return ["relay", `connection expires at ${clock(e.expiresAt)}: rolling over`];
    case "listenConnecting":
      return ["doorbell", "listening on the relay's doorbell (authenticated Listen)"];
    case "listenSubscribed":
      return ["doorbell", `listening until ${clock(e.expiresAt)}`];
    case "listenClosed":
      return ["doorbell", e.close.local ? "doorbell subscription closed by us" : `doorbell subscription closed by the relay (${e.close.error ?? e.close.code})`];
    case "ringSent":
      return ["doorbell", "rang the peer"];
    case "ringFailed":
      return ["error", `ring not sent: ${errorText(e.error)}`];
    case "attempt":
      return ["doorbell", e.reason === "ring" ? "the peer rang: attempting on the relay now" : "attempting on the relay now, and ringing"];
    case "doorbellInfo":
      return [e.state === "up" ? "doorbell" : "error", e.state === "notOffered" ? "this relay offers no doorbell: given up" : e.state === "up" ? "the relay is up; it refused the Listen" : "the relay is unavailable"];
    case "relayFallback":
      return ["relay", `relay unreachable over that binding: trying binding ${e.binding} of the same relay`];
    case "fallbackSchedule":
      return e.level === undefined
        ? ["doorbell", "the doorbell is healthy again: waiting on it alone"]
        : ["error", `no healthy doorbell for five minutes: waiting on the presence schedule at level ${e.level} until it is back`];
  }
}

/** Starts a peer for a plan. Every call is a new session, with new ephemeral keys (spec §10.1). */
export function runPeer(plan: PeerPlan, ui: PeerUi, hooks: PeerHooks = {}): PeerHandle {
  let chat: RTCDataChannel | undefined;
  let pc: RTCPeerConnection | undefined;
  let handedOver = false;
  let stopped = false;

  const updateChatReady = (): void => ui.chatReady(handedOver && chat?.readyState === "open");

  // --- WebRTC ---------------------------------------------------------------

  const setupPeerConnection = (conn: RTCPeerConnection): void => {
    pc = conn;
    ui.log("webrtc", "RTCPeerConnection created with the siggy-signaling data channel (negotiated, id 0)");
    ui.peerConnectionState(conn.connectionState);
    conn.addEventListener("connectionstatechange", () => {
      if (pc !== conn) return;
      ui.peerConnectionState(conn.connectionState);
      ui.log("webrtc", `peer connection ${conn.connectionState}`);
    });
    const channel = conn.createDataChannel(CHAT_CHANNEL.label, { negotiated: CHAT_CHANNEL.negotiated, id: CHAT_CHANNEL.id, ordered: CHAT_CHANNEL.ordered });
    chat = channel;
    ui.dataChannelState(channel.readyState);
    channel.onopen = () => {
      if (chat !== channel) return;
      ui.dataChannelState("open");
      ui.log("webrtc", "chat data channel open");
      updateChatReady();
    };
    channel.onclose = () => {
      if (chat !== channel) return;
      ui.dataChannelState("closed");
      ui.log("webrtc", "chat data channel closed");
      updateChatReady();
    };
    channel.onmessage = (ev: MessageEvent) => {
      if (typeof ev.data === "string") ui.chatMessage("peer", ev.data);
    };
  };

  const peerConnections = rtcPeerConnectionFactory({
    // siggy provides no STUN/TURN; host candidates suffice on one machine or LAN.
    configuration: { iceServers: [] },
    onCreate: setupPeerConnection,
  });

  // --- Presence schedule countdown ----------------------------------------------

  let scheduleTimer: ReturnType<typeof setInterval> | undefined;
  const stopSchedule = (): void => {
    if (scheduleTimer !== undefined) clearInterval(scheduleTimer);
    scheduleTimer = undefined;
    ui.schedule(undefined);
  };
  const showSchedule = (): void => {
    const status = driver.presence;
    // The schedule only matters while greeting; once negotiating, the driver stays connected.
    if (status === undefined || driver.phase !== "greeting") ui.schedule(undefined);
    else ui.schedule({ ...status, now: Date.now() / 1000 });
  };

  // --- Driver events ------------------------------------------------------------

  const onEvent = (e: DriverEvent): void => {
    switch (e.type) {
      case "protocol": {
        const line = describeProtocol(e.event);
        if (line !== undefined) ui.log(line[0], line[1]);
        const p = e.event;
        if (p.kind === "relayConnecting") ui.relayState("connecting");
        else if (p.kind === "relaySubscribed") ui.relayState("subscribed");
        else if (p.kind === "relayClosed") ui.relayState("closed", p.afterHandover ? "after handover" : p.close.local ? "closed by us" : `${p.close.error ?? p.close.code}`);
        else if (p.kind === "listenConnecting") ui.doorbellState("connecting");
        else if (p.kind === "listenSubscribed") ui.doorbellState("listening");
        else if (p.kind === "listenClosed") ui.doorbellState("closed", p.close.local ? "by us" : `${p.close.error ?? p.close.code}`);
        return;
      }
      case "presence":
        showSchedule();
        return;
      case "session":
        if (e.event.type === "phase") {
          ui.phase(e.event.phase);
          ui.log("signal", `session phase: ${e.event.phase}`);
          showSchedule();
          if (e.event.phase === "closed" && !stopped) {
            stopSchedule();
            pc?.close(); // the session is over; its connection goes too
            ui.peerConnectionState("closed");
            ui.ended(handedOver ? "the connection ended" : "the session ended");
          }
        } else if (e.event.type === "discarded") {
          ui.log("info", `envelope discarded (${e.event.path}: ${e.event.reason})`);
        }
        return;
      case "connected":
        handedOver = true;
        ui.log("signal", "handover complete in both directions → closing the relay connection");
        stopSchedule();
        updateChatReady();
        hooks.onConnected?.();
        return;
      case "sas":
        ui.log("signal", "short authentication string ready: compare it with your contact");
        ui.sas(e.code);
        return;
      case "sasFailed":
        ui.log("error", `short authentication string failed (${e.reason})`);
        ui.sasFailed(e.reason);
        return;
      case "roleContention":
        ui.roleContention(e.backOffUntil);
        return;
      case "clockSkew":
        ui.log("error", e.offset === undefined ? "the device clock seems off" : `the device clock is about ${Math.abs(e.offset)} s off`);
        ui.clockSkew(e.offset);
        return;
      case "expired":
        ui.log("error", `the ${e.reason} expired at ${new Date(e.at * 1000).toLocaleString()}: stopped`);
        stopSchedule();
        ui.expired(e.reason);
        return;
      case "application":
        hooks.onApplication?.(e.data);
        return;
      case "peerClosed":
        ui.log("info", `peer closed the session${e.reason === "" ? "" : `: ${e.reason}`}`);
        return;
      case "error":
        ui.log("error", `${e.context}: ${errorText(e.error)}`);
        return;
      case "relay":
        // Relay steps are logged from `protocol` events.
        return;
    }
  };

  // The driver's timers fire from a worker, unthrottled in a hidden tab
  // (presence-schedule.md §6), and `pow` is solved in one (admission-pow.md
  // §5): whatever the relay's Info offers, and nothing when it offers none.
  const timers = workerTimers(timerWorker());
  let driver: SignalingDriver;
  try {
    driver = SignalingDriver.fromBundle(plan.bundle, {
      peerConnections,
      presence: plan.presence,
      relaySelection: plan.relaySelection,
      admission: new PowProvider({ mode: "worker", worker: powWorker() }),
      timers,
      // Both peers run this app, so each knows the other rings (specs/doorbell.md §8).
      doorbell: plan.doorbell === true ? { config: { peerRings: true } } : undefined,
      onEvent,
    });
  } catch (e) {
    timers.dispose();
    throw e;
  }

  ui.log("info", `using ${describeRelay(plan.bundle.relays, plan.relaySelection)}`);
  ui.log("info", timers.inWorker ? "timers and proof of work run in Web Workers" : "no Web Workers here: timers and proof of work run on the page");
  ui.relayState("idle");
  ui.doorbellState("off");
  ui.peerConnectionState("none");
  ui.dataChannelState("none");
  ui.phase(driver.phase);
  driver.start();
  const presence = driver.presence;
  if (plan.presence.mode === "onDemand") {
    ui.log("info", "waiting on the doorbell alone: on the relay only when the peer rings");
  } else if (presence === undefined) {
    ui.log("info", "waiting continuously");
  } else if (!driver.expired) {
    ui.log("info", `waiting on the presence schedule (phase ${presence.phase} s, max level ${presence.maxLevel})`);
    scheduleTimer = setInterval(showSchedule, 1000);
    showSchedule();
  }

  return {
    sendChat(text: string): boolean {
      if (chat?.readyState !== "open") return false;
      chat.send(text);
      ui.chatMessage("me", text);
      return true;
    },
    sendApplication(data: Uint8Array): void {
      driver.sendApplication(data);
    },
    close(): void {
      if (stopped) return;
      stopped = true;
      if (scheduleTimer !== undefined) clearInterval(scheduleTimer);
      scheduleTimer = undefined;
      // Only a connected peer says goodbye: before handover a `close` via the
      // relay would end the other peer's wait too.
      if (handedOver) driver.close(0, "bye");
      else driver.stop();
      timers.dispose();
      pc?.close();
    },
  };
}

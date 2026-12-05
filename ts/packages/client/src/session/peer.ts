/**
 * The peer connection port (spec §13.2, §14; plan §4 `PeerConnection`).
 *
 * @module
 */

import type { Health } from "../doorbell/machine.js";
import type { Candidate } from "../e2e/message.js";

/** Parameters of the signaling data channel (spec §14). */
export const SIGNALING_CHANNEL = {
  label: "siggy-signaling",
  negotiated: true,
  id: 0,
  ordered: true,
} as const;

/** Events a peer connection reports to the driver. */
export interface PeerConnectionHandlers {
  /** A local ICE candidate; `candidate: ""` marks the end of gathering. */
  onLocalCandidate(candidate: Candidate): void;
  /** The signaling data channel opened. */
  onSignalingOpen(): void;
  /** A binary message on the signaling data channel: one envelope (spec §14). */
  onSignalingMessage(envelope: Uint8Array): void;
  /** The connection failed or closed. */
  onFailed(reason: string): void;
  /**
   * The connection's health changed (specs/doorbell.md §6.7): `unwell` when
   * its carrier says so (WebRTC: ICE `disconnected`), `failed` on ICE
   * `failed` or `closed`, `well` otherwise. The doorbell listens and rings
   * again as soon as a connection looks unwell. Optional for ports that
   * cannot tell.
   */
  onHealth?(health: Health): void;
}

/**
 * One `RTCPeerConnection` with its signaling data channel
 * (`"siggy-signaling"`, negotiated, id 0, ordered; spec §14).
 */
export interface PeerConnectionPort {
  /** `createOffer()` + `setLocalDescription()`; returns the offer SDP. */
  createOffer(): Promise<string>;
  /** `createAnswer()` + `setLocalDescription()`, after the remote offer; returns the answer SDP. */
  createAnswer(): Promise<string>;
  /** `setRemoteDescription()`. Candidates added before this are queued. */
  setRemote(description: { readonly type: "offer" | "answer"; readonly sdp: string }): Promise<void>;
  /** `addIceCandidate()` for each; queued until the remote description is set. */
  addCandidates(candidates: readonly Candidate[]): Promise<void>;
  /** Sends one envelope on the signaling data channel. */
  sendSignaling(envelope: Uint8Array): void;
  /** Closes the connection. */
  close(): void;
}

/** Creates peer connections for the driver. */
export type PeerConnectionFactory = (handlers: PeerConnectionHandlers) => PeerConnectionPort;

/**
 * `@siggy/client`: TypeScript client SDK for siggy, a stateless end-to-end
 * encrypted WebRTC signaling relay (spec.md).
 *
 * What an application uses:
 *
 * - **Rooms**: `pk` rooms created offline ({@link createPkRoom}), or derived
 *   from a passkey ({@link passkeyRoot}, {@link PasskeyRoot},
 *   {@link pairRoom}; specs/passkey-keys.md), and the credential bundle that
 *   carries a peer's credentials ({@link CredentialBundle}).
 * - **The driver** ({@link SignalingDriver}): rendezvous, end-to-end
 *   encrypted signaling, the presence schedule, the doorbell and handover,
 *   for an `RTCPeerConnection`.
 * - **Transports** to a relay over HTTPS + WebSocket or WebTransport, and
 *   the relay's doorbell; relay hint selection.
 * - **Admission**: the `pow` provider, solving on the main thread or in a
 *   Web Worker.
 * - **The sans-IO machines** ({@link Session}, {@link Doorbell}) for an
 *   application that drives them itself.
 *
 * The wire codecs, the key schedule and the relay-side checks are internal;
 * the tests reach them by their module paths.
 *
 * @packageDocumentation
 */

// Wire types and errors an application meets.
export { DecodeError } from "./proto/cbor.js";
export { Role, Permissions, type UnixTime } from "./proto/types.js";
export { RoomRef } from "./proto/room.js";
export type { Info } from "./proto/info.js";
export type { AdmissionPolicy, Offer } from "./proto/admission.js";
export type { DoorbellInfo, DoorbellPolicy } from "./proto/doorbell.js";
export { ErrorCode, SiggyError, HandshakeError } from "./proto/errors.js";
export { BindingError } from "./binding/errors.js";

// Rooms.
export { CredentialError, type ClientRoomScheme } from "./room/scheme.js";
export { SessionKey } from "./room/ed25519.js";
export {
  PK_SCHEME,
  RoomAuthority,
  PkClientCredential,
  createPkRoom,
  type IssueOptions,
  type CreateRoomOptions,
  type CreatedRoom,
} from "./room/pk.js";
export { Ed25519Client, type ClientAuthorization } from "./room/session-key.js";
export {
  PRF_INPUT,
  MAX_LABEL,
  MAX_GENERATION,
  PasskeyRoot,
  PasskeyRoom,
  PasskeyLabelError,
  PasskeyError,
  pairRoom,
  homeLabel,
  registerPasskey,
  passkeyRoot,
  type PairRoom,
  type PasskeyFingerprint,
  type PasskeyMintOptions,
  type PasskeyLabelErrorKind,
  type PasskeyErrorReason,
  type PasskeyCredentials,
  type PasskeyCeremonyOptions,
  type RegisterPasskeyOptions,
  type RegisteredPasskey,
} from "./room/passkey.js";

// Credentials.
export { SignalingSecret } from "./e2e/keys.js";
export { CredentialBundle, RelayHint, Binding } from "./e2e/bundle.js";

// Admission.
export { TicketProvider, type AdmissionProvider, type InlineContext } from "./admission/provider.js";
export { POW_SCHEME, DEFAULT_MAX_BITS, PowDifficultyError, PowProvider, type PowProviderOptions } from "./admission/pow.js";
export { PowWorkerSolver, POW_WORKER_SOURCE, webWorkersAvailable, type PowWorkerSolverOptions, type WorkerLike } from "./admission/pow-worker.js";

// Transports.
export type { RelayTransport, RelayConnection, RelayEvent, RelayClose, RelayEventHandler, RelayProbe, ConnectOptions } from "./transport/transport.js";
export { WebSocketTransport, type WebSocketTransportOptions } from "./transport/websocket.js";
export {
  WebTransportTransport,
  type WebTransportTransportOptions,
  type WebTransportLike,
  type CertificateHash,
} from "./transport/webtransport.js";
export type { Capabilities, Protocols, Hold, Keepalive, WaitCost, DoorbellEvent, DoorbellSubscription, DoorbellTransport } from "./transport/seam.js";
export { RelayDoorbell, type RelayDoorbellOptions } from "./transport/relay-doorbell.js";
export { selectRelay, selectRelays, sameDeployment, supportedBindings, type SelectRelayOptions, type SelectedRelay } from "./transport/select.js";
export { InsecureTransportError, type InsecureTransportReason, type RelayUrlOptions } from "./transport/security.js";

// The doorbell machine.
export {
  Doorbell,
  DEFAULT_DOORBELL_CONFIG,
  type DoorbellConfig,
  type DoorbellConfigError,
  type DoorbellTransportConfig,
  type DoorbellInput,
  type DoorbellCommand,
  type DoorbellTransportEvent,
  type AttemptReason,
  type Health,
} from "./doorbell/machine.js";

// The session machine, the driver and the presence schedule.
export { AdmissionTimeoutError } from "./session/request.js";
export {
  Session,
  DEFAULT_TIMING,
  type SessionConfig,
  type SessionTiming,
  type SessionPhase,
  type SessionEvent,
  type SessionOutput,
  type AbandonReason,
  type SasFailure,
  type ProtocolEvent,
} from "./session/session.js";
export { SIGNALING_CHANNEL, type PeerConnectionPort, type PeerConnectionHandlers, type PeerConnectionFactory } from "./session/peer.js";
export {
  SignalingDriver,
  RtcPeerConnectionPort,
  rtcPeerConnectionFactory,
  type DriverOptions,
  type DriverDoorbellOptions,
  type RelayRoute,
  type ExpiryReason,
  type BundleDriverOptions,
  type DriverEvent,
  type DriverProtocolEvent,
  type PresenceStatus,
  type PresenceMode,
  type TimerPort,
  type RtcAdapterOptions,
} from "./session/driver.js";
export { presencePhase, DEFAULT_MAX_LEVEL, HIGHEST_LEVEL, type PresenceWindow } from "./session/schedule.js";
export { workerTimers, TIMER_WORKER_SOURCE, type WorkerTimerOptions, type WorkerTimerPort } from "./session/worker-timers.js";

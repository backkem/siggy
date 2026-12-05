/**
 * TEST RUNNER ONLY. Hooks that fix an ephemeral key pair, a start sequence, a
 * pinned peer key or a SAS random value, so that test vectors can be
 * reproduced (spec §10.1: "Implementations MUST NOT let applications supply
 * the key pair. Only test builds may fix it, for test vectors.").
 *
 * This module is not part of the package build: `tsconfig.build.json`
 * excludes it, and nothing in `src` imports it. The capabilities it uses are
 * registered only when `src/internal/test-hooks.ts` is replaced by the test
 * runner (the alias in `vitest.config.ts`); in a build that registry is
 * `undefined`, so even the classes' own hook code never runs. Only tests
 * import this module, from `src`.
 *
 * @module
 */

import { SignalingCrypto, type SignalingCryptoOptions } from "./e2e/crypto.js";
import { EphemeralKeyPair } from "./e2e/ephemeral.js";
import type { SignalingSecret } from "./e2e/keys.js";
import type { SignalMessage } from "./e2e/message.js";
import { SasExchange, type SasKeys } from "./e2e/sas.js";
import { TEST_HOOKS, type TestHooks } from "./internal/test-hooks.js";
import type { RoomRef } from "./proto/room.js";
import type { Role } from "./proto/types.js";
import type { Session } from "./session/session.js";

/** The registered hook `name`; throws outside the test runner. */
function hook<K extends keyof TestHooks>(name: K): NonNullable<TestHooks[K]> {
  const h = TEST_HOOKS?.[name];
  if (h === undefined) throw new Error(`test hook ${name} is unavailable: only the test runner registers hooks`);
  return h as NonNullable<TestHooks[K]>;
}

/** What a test may fix. */
export interface FixedState {
  /** The X25519 secret of this peer's session key pair. */
  readonly ephemeralSecret?: Uint8Array | undefined;
  /** The sequence number of the next envelope. */
  readonly sequence?: number | undefined;
  /** A peer key to treat as pinned, as if an envelope under it had been accepted. */
  readonly pinned?: Uint8Array | undefined;
}

/** TEST ONLY: a key pair with a chosen secret. */
export function unsafeEphemeralKeyPair(secret: Uint8Array): EphemeralKeyPair {
  return hook("ephemeral").fromSecret(secret);
}

/** TEST ONLY: fixes parts of an existing {@link SignalingCrypto}. */
export function unsafeFix(crypto: SignalingCrypto, state: FixedState): void {
  hook("crypto").fix(crypto, {
    keyPair: state.ephemeralSecret === undefined ? undefined : unsafeEphemeralKeyPair(state.ephemeralSecret),
    sequence: state.sequence,
    pinned: state.pinned,
  });
}

/** TEST ONLY: a {@link SignalingCrypto} with fixed state. */
export function unsafeSignalingCrypto(
  room: RoomRef,
  secret: SignalingSecret,
  role: Role,
  state: FixedState,
  options: SignalingCryptoOptions = {},
): SignalingCrypto {
  const c = new SignalingCrypto(room, secret, role, options);
  unsafeFix(c, state);
  return c;
}

/** TEST ONLY: decrypts an envelope `crypto` sealed itself, without changing its state. */
export function peekOwnEnvelope(crypto: SignalingCrypto, envelope: Uint8Array): SignalMessage | undefined {
  return hook("crypto").peekOwn(crypto, envelope);
}

/** TEST ONLY: the E2E state inside a {@link Session}. */
export function sessionCrypto(session: Session): SignalingCrypto {
  return hook("session").crypto(session);
}

/** TEST ONLY: a short-authentication-string exchange with a fixed random value (`r_i` or `r_r`). */
export function unsafeSasExchange(role: Role, keys: SasKeys | undefined, random: Uint8Array): SasExchange {
  const s = new SasExchange(role, keys);
  hook("sas").setOwn(s, random);
  return s;
}

export { EphemeralKeyPair };

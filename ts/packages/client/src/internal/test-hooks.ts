/**
 * The registry of test hooks, empty in every build.
 *
 * Test vectors must fix an ephemeral key pair, a start sequence, a pinned key
 * or a SAS random value (spec §10.1: "Only test builds may fix it"). The
 * classes that hold that state register privileged accessors here, but only
 * when `TEST_HOOKS` is defined, and in this module it never is: the package
 * build (`tsconfig.build.json`) ships it as it is, so no test capability
 * exists at run time. Only the test runner replaces this module, through an
 * alias in `vitest.config.ts`, with `test/helpers/test-hooks.ts`, whose
 * registry `src/testing.ts` then reads.
 *
 * @module
 */

import type { EphemeralKeyPair } from "../e2e/ephemeral.js";
import type { SignalingCrypto } from "../e2e/crypto.js";
import type { SignalMessage } from "../e2e/message.js";
import type { SasExchange } from "../e2e/sas.js";
import type { Session } from "../session/session.js";

/** What a test may fix in a {@link SignalingCrypto}. */
export interface CryptoTestState {
  readonly keyPair?: EphemeralKeyPair | undefined;
  readonly sequence?: number | undefined;
  readonly pinned?: Uint8Array | undefined;
}

/** The privileged accessors the classes register under the test runner. */
export interface TestHooks {
  crypto?: {
    fix(c: SignalingCrypto, s: CryptoTestState): void;
    peekOwn(c: SignalingCrypto, envelope: Uint8Array): SignalMessage | undefined;
  };
  ephemeral?: { fromSecret(secret: Uint8Array): EphemeralKeyPair };
  sas?: { setOwn(s: SasExchange, value: Uint8Array): void };
  session?: { crypto(s: Session): SignalingCrypto };
}

/** Always `undefined` here; see the module documentation. */
export const TEST_HOOKS: TestHooks | undefined = undefined;

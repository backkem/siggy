/**
 * The test runner's replacement for `src/internal/test-hooks.ts` (see the
 * alias in `vitest.config.ts`): a defined registry, so that the classes
 * register their test accessors for `src/testing.ts`. Never part of a build.
 */

import type { TestHooks } from "../../src/internal/test-hooks.js";

export type { CryptoTestState, TestHooks } from "../../src/internal/test-hooks.js";

export const TEST_HOOKS: TestHooks | undefined = {};

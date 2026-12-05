import { fileURLToPath } from "node:url";

import { defineConfig } from "vitest/config";

export default defineConfig({
  resolve: {
    alias: [
      // Test hooks exist only under the test runner: every import of
      // src/internal/test-hooks.ts, whose registry is undefined in a build,
      // gets the test registry instead (see src/testing.ts).
      {
        find: /^(?:\.\.?\/)+internal\/test-hooks\.js$/,
        replacement: fileURLToPath(new URL("./test/helpers/test-hooks.ts", import.meta.url)),
      },
    ],
  },
  test: {
    include: ["test/**/*.test.ts"],
    environment: "node",
    testTimeout: 30_000,
  },
});

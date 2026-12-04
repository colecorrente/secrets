import { defineConfig } from "vitest/config"

/** Runs the negative-control fixture specs. Used only by harness-negative.test.ts. */
export default defineConfig({
  test: {
    include: ["test/e2e/fixtures/*.fixture.ts"],
    setupFiles: ["test/support/e2e/setup.ts"],
    testTimeout: 30_000,
    hookTimeout: 30_000,
  },
})

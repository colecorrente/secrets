import { defineConfig } from "vitest/config"

/** Red-team suite for masking, runner, provider and domain. Not part of `bun run test`. */
export default defineConfig({
  test: {
    root: new URL("../../..", import.meta.url).pathname,
    include: ["test/redteam/core/**/*.test.ts", "test/support/leak-scanner.test.ts"],
    testTimeout: 60_000,
    hookTimeout: 60_000,
  },
})

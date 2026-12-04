import { defineConfig } from "vitest/config"

/** Tests for the release tooling (scripts/install.sh). Run: `bun run test:release`. */
export default defineConfig({
  test: {
    root: new URL("../..", import.meta.url).pathname,
    include: ["test/release/**/*.test.ts"],
    testTimeout: 30_000,
  },
})

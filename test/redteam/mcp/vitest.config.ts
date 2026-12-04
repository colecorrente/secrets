import { join } from "node:path"
import { defineConfig } from "vitest/config"

// Adversarial review of src/approval and src/mcp through the real binary
// (the hostile agent's view). Run with:
//   bunx vitest run --config test/redteam/mcp/vitest.config.ts
// and against the compiled binary with SECRETS_BIN=dist/secrets.
export default defineConfig({
  root: join(import.meta.dirname, "..", "..", ".."),
  test: {
    include: ["test/redteam/mcp/**/*.test.ts"],
    setupFiles: ["test/support/e2e/setup.ts"],
    testTimeout: 60_000,
    hookTimeout: 60_000,
  },
})

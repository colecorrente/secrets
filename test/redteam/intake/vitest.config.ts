import { join } from "node:path"
import { defineConfig } from "vitest/config"

// Adversarial review of intake, UI, CLI and build (see the report in the
// review thread). Run with:
//   bunx vitest run --config test/redteam/intake/vitest.config.ts
export default defineConfig({
  root: join(import.meta.dirname, "..", "..", ".."),
  test: {
    include: ["test/redteam/intake/**/*.test.ts"],
    testTimeout: 60_000,
    hookTimeout: 60_000,
  },
})

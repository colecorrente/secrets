import { defineConfig } from "vitest/config"

const common = {
  setupFiles: ["test/support/e2e/setup.ts"],
  testTimeout: 30_000,
  hookTimeout: 30_000,
}

/** Runs the negative-control fixture specs. Used only by harness-negative.test.ts. */
export default defineConfig({
  test: {
    projects: [
      {
        test: {
          name: "fixtures",
          include: ["test/e2e/fixtures/leaky.fixture.ts"],
          provide: { mcpRevision: "2025-11-25" },
          ...common,
        },
      },
      {
        test: {
          name: "fixtures-2026",
          include: ["test/e2e/fixtures/revision.fixture.ts"],
          provide: { mcpRevision: "2026-07-28" },
          ...common,
        },
      },
    ],
  },
})

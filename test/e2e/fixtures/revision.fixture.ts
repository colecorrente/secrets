/**
 * Negative-control specs for a project of MCP 2026-07-28, run only by
 * ../harness-negative.test.ts through ./vitest.fixtures.config.ts. The one
 * whose client opens a session MUST fail through the automatic check.
 */
import { it } from "vitest"
import { startServer } from "../../support/e2e/harness.ts"

it("control: 2026-07-28 in its own project", async () => {
  const server = await startServer({ protocol: "2026-07-28" })
  await server.client.listTools()
})

it("revision: a session in a project of 2026-07-28", async () => {
  const server = await startServer({ protocol: "2025-11-25" })
  await server.client.listTools()
})

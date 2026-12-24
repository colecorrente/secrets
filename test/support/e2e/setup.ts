/**
 * Vitest setup file for every e2e project. After each test, close the servers
 * it started and fail the test if any transcript has a problem (canary leak,
 * non-JSON-RPC stdout, unscripted elicitation...). This runs for every e2e
 * test, including ones that are not "about" secrecy.
 */
import { afterEach, inject } from "vitest"
import type { TestProtocol } from "./client.ts"
import { finishServers } from "./harness.ts"

declare module "vitest" {
  interface ProvidedContext {
    /** The MCP revision the project's client must speak (vitest.config.ts). */
    readonly mcpRevision: TestProtocol
  }
}

afterEach(async () => {
  const problems = await finishServers(inject("mcpRevision"))
  if (problems.length > 0) {
    throw new Error(`e2e transcript check failed:\n  ${problems.join("\n  ")}`)
  }
})

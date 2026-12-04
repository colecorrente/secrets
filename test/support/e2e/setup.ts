/**
 * Vitest setup file for every e2e project. After each test, close the servers
 * it started and fail the test if any transcript has a problem (canary leak,
 * non-JSON-RPC stdout, unscripted elicitation...). This runs for every e2e
 * test, including ones that are not "about" secrecy.
 */
import { afterEach } from "vitest"
import { finishServers } from "./harness.ts"

afterEach(async () => {
  const problems = await finishServers()
  if (problems.length > 0) {
    throw new Error(`e2e transcript check failed:\n  ${problems.join("\n  ")}`)
  }
})

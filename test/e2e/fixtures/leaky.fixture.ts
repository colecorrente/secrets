/**
 * Negative-control specs, run only by ../harness-negative.test.ts through
 * ./vitest.fixtures.config.ts. Every test here except the control MUST fail
 * through the harness's automatic after-each check; none asserts anything
 * itself.
 */
import { join } from "node:path"
import { it } from "vitest"
import { makeCanary, registerCanary } from "../../support/canary.ts"
import { canaryItem, REPO_ROOT, startServer } from "../../support/e2e/harness.ts"

const leaky = (mode: string, value?: string) => async () => {
  const item =
    value === undefined ? canaryItem("LEAKY").item : { title: "LEAKY", fields: { value } }
  const server = await startServer({
    seed: { vaults: { Agents: [item] } },
    command: [
      process.execPath,
      "--no-warnings",
      join(REPO_ROOT, "test/e2e/fixtures/leaky-server.ts"),
    ],
    env: { LEAKY_MODE: mode },
  })
  await server.callTool("secrets_list")
}

it("control: clean", leaky("clean"))
it("leak: raw", leaky("raw"))
it("leak: base64", leaky("base64"))
it("leak: base64-offset", leaky("base64-offset"))
it("leak: hex", leaky("hex"))
it("leak: form", leaky("form", registerCanary('cnry pass "phrase" 0123456789')))
it("leak: stderr", leaky("stderr"))
it("leak: argv", leaky("argv"))
it("invalid: noise", leaky("noise"))

/** A client that sends the form's values in the clear (I12). */
it("leak: plain submit", async () => {
  const server = await startServer()
  await server.callTool("secret_submit", { token: "t", fields: { value: makeCanary() } })
})

/** The same without a canary in it: the server refuses it, so its test proves nothing. */
it("plain: a submit that is not sealed", async () => {
  const server = await startServer()
  await server.callTool("secret_submit", { token: "t", fields: { value: { reference: "r" } } })
})

it("revision: 2026-07-28 in a project of 2025-11-25", async () => {
  const server = await startServer({ protocol: "2026-07-28" })
  await server.client.listTools()
})

it("unexpected: unused elicitation answer", async () => {
  await startServer({
    command: [
      process.execPath,
      "--no-warnings",
      join(REPO_ROOT, "test/e2e/fixtures/leaky-server.ts"),
    ],
    elicitation: { answers: [{ action: "decline" }] },
  })
})

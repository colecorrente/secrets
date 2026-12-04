/**
 * Self-test of the harness's elicitation scripting, against a fixture server
 * that elicits. Approval tests (C1-C5) will rely on this API against the real
 * server; here we check each kind of scripted answer reaches a server intact.
 */
import { join } from "node:path"
import { describe, expect, it } from "vitest"
import { REPO_ROOT, resultText, type StartOptions, startServer } from "../support/e2e/harness.ts"

const elicitServer = (options: Omit<StartOptions, "command"> = {}) =>
  startServer({
    ...options,
    command: [
      process.execPath,
      "--no-warnings",
      join(REPO_ROOT, "test/e2e/fixtures/elicit-server.ts"),
    ],
  })

describe("harness: elicitation scripting", () => {
  it("harness: accept with content reaches the server and the request is recorded", async () => {
    const server = await elicitServer({
      elicitation: { answers: [{ action: "accept", content: { confirm: true } }] },
    })
    const text = resultText(await server.callTool("ask"))
    expect(JSON.parse(text)).toEqual({ action: "accept", content: { confirm: true } })
    expect(server.elicitations).toHaveLength(1)
    expect(server.elicitations[0]?.params.message).toBe("Run `echo hi`?")
  })

  it("harness: decline and cancel are delivered in order", async () => {
    const server = await elicitServer({
      env: { ELICIT_TWICE: "1" },
      elicitation: { answers: [{ action: "decline" }, { action: "cancel" }] },
    })
    const [first, second] = resultText(await server.callTool("ask")).split("\n")
    expect(JSON.parse(first ?? "")).toEqual({ action: "decline" })
    expect(JSON.parse(second ?? "")).toEqual({ action: "cancel" })
  })

  it("harness: an error answer reaches the server as a JSON-RPC error", async () => {
    const server = await elicitServer({
      elicitation: { answers: [{ action: "error", message: "user closed the dialog" }] },
    })
    expect(resultText(await server.callTool("ask"))).toMatch(/^error: .*user closed the dialog/)
  })

  it("harness: a function answer can decide from the request", async () => {
    const server = await elicitServer({
      elicitation: {
        answers: [
          (params) => ({
            action: "accept",
            content: { confirm: params.message.includes("echo") },
          }),
        ],
      },
    })
    expect(JSON.parse(resultText(await server.callTool("ask")))).toEqual({
      action: "accept",
      content: { confirm: true },
    })
  })

  it("harness: a client without elicitation support declares none, so the server cannot ask", async () => {
    const server = await elicitServer({ elicitation: { supported: false } })
    expect(resultText(await server.callTool("ask"))).toMatch(/^error: .*elicitation/i)
    expect(server.elicitations).toEqual([])
  })

  it("harness: url mode can be declared", async () => {
    const server = await elicitServer({
      elicitation: { modes: ["form", "url"], answers: [{ action: "decline" }] },
    })
    await server.callTool("ask")
    expect(server.elicitations).toHaveLength(1)
  })
})

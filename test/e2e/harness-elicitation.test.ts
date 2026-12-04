/**
 * Self-test of the harness's elicitation scripting, against a fixture server
 * that elicits. Approval tests (C1-C5) will rely on this API against the real
 * server; here we check each kind of scripted answer reaches a server intact.
 */
import { join } from "node:path"
import { describe, expect, it } from "vitest"
import {
  isProcessAlive,
  REPO_ROOT,
  resultText,
  type StartOptions,
  startServer,
  waitFor,
} from "../support/e2e/harness.ts"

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

  it("harness: a function answer gets the op log, the server dir and an abort signal", async () => {
    let seen: { log: number; dir: string; aborted: boolean } | undefined
    const server = await elicitServer({
      elicitation: {
        answers: [
          (_params, ctx) => {
            seen = { log: ctx.opLog().length, dir: ctx.dir, aborted: ctx.signal.aborted }
            return { action: "decline" }
          },
        ],
      },
    })
    await server.callTool("ask")
    expect(seen).toEqual({ log: 0, dir: server.dir, aborted: false })
  })

  it("harness: a raw answer reaches the server unvalidated (a broken client)", async () => {
    const server = await elicitServer({
      elicitation: {
        answers: [{ action: "raw", result: { action: "accept", content: { confirm: { x: 1 } } } }],
      },
    })
    const text = resultText(await server.callTool("ask"))
    // The SDK client would have refused to send this; the SDK server rejects it.
    expect(text).toMatch(/^error: /)
    const sent = server.transcript.bytes("stdin").toString("utf8")
    expect(sent).toContain('"content":{"confirm":{"x":1}}')
  })

  it("harness: aborting callTool sends notifications/cancelled for that request", async () => {
    let release: (() => void) | undefined
    const server = await elicitServer({
      elicitation: {
        answers: [
          () =>
            new Promise((resolve) => {
              release = () => resolve({ action: "decline" })
            }),
        ],
      },
    })
    const controller = new AbortController()
    const call = server.callTool("ask", {}, { signal: controller.signal })
    await waitFor(() => server.elicitations.length === 1)
    controller.abort()
    await expect(call).rejects.toThrow()
    release?.()
    const frames = server.transcript
      .bytes("stdin")
      .toString("utf8")
      .split("\n")
      .filter((l) => l !== "")
      .map(
        (l) => JSON.parse(l) as { method?: string; id?: number; params?: { requestId?: number } },
      )
    const callId = frames.find((f) => f.method === "tools/call")?.id
    const cancel = frames.find((f) => f.method === "notifications/cancelled")
    expect(callId).toBeDefined()
    expect(cancel?.params?.requestId).toBe(callId)
  })

  it("harness: applyDefaults is declared in the form capability when asked", async () => {
    const server = await elicitServer({ elicitation: { applyDefaults: true } })
    const init = server.transcript
      .bytes("stdin")
      .toString("utf8")
      .split("\n")
      .find((l) => l.includes('"initialize"'))
    expect(JSON.parse(init ?? "{}").params.capabilities.elicitation).toEqual({
      form: { applyDefaults: true },
    })
  })

  it("harness: isProcessAlive and waitFor see a process exit", async () => {
    const { spawn } = await import("node:child_process")
    const child = spawn(process.execPath, ["-e", "setTimeout(() => {}, 200)"])
    const pid = child.pid as number
    expect(isProcessAlive(pid)).toBe(true)
    expect(await waitFor(() => !isProcessAlive(pid), 5000)).toBe(true)
  })
})

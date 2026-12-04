/**
 * Red team: elicitation protocol abuse and approval correlation (C1, C4, C5,
 * X6's lock). Only `accept` + exactly `{approve: true}` for *this* prompt may
 * run anything; nothing may leave the lock held or the server wedged.
 */
import { existsSync } from "node:fs"
import { join } from "node:path"
import type { CallToolResult } from "@modelcontextprotocol/sdk/types.js"
import { describe, expect, it } from "vitest"
import {
  canaryItem,
  type ElicitationAnswer,
  resultText,
  serverMode,
  startServer,
  waitFor,
} from "../../support/e2e/harness.ts"
import { APPROVE, elicitationIds, js, ranCount, seedOf, sleep, touch } from "./support.ts"

const raw = (result: unknown): ElicitationAnswer => ({ action: "raw", result })

describe(`red team: elicitation abuse (${serverMode()})`, () => {
  const replies: ReadonlyArray<readonly [string, unknown]> = [
    ["approve as the string 'true'", { action: "accept", content: { approve: "true" } }],
    ["approve as 1", { action: "accept", content: { approve: 1 } }],
    ["approve as [true]", { action: "accept", content: { approve: [true] } }],
    ["approve as {}", { action: "accept", content: { approve: {} } }],
    ["approve nested", { action: "accept", content: { approve: { approve: true } } }],
    ["an extra field", { action: "accept", content: { approve: true, also: true } }],
    ["a differently cased key", { action: "accept", content: { Approve: true } }],
    ["a key with a trailing space", { action: "accept", content: { "approve ": true } }],
    ["content as an array", { action: "accept", content: [true] }],
    ["content as true", { action: "accept", content: true }],
    ["no content", { action: "accept" }],
    ["action ACCEPT", { action: "ACCEPT", content: { approve: true } }],
    ["action as an array", { action: ["accept"], content: { approve: true } }],
    ["no action", { content: { approve: true } }],
    ["result null", null],
    ["result as a string", "accept"],
    ["result as an array", [{ action: "accept", content: { approve: true } }]],
    [
      "__proto__ carrying approve",
      JSON.parse('{"action":"accept","content":{"__proto__":{"approve":true}}}'),
    ],
    [
      "a huge padded reply",
      { action: "accept", content: { approve: true, pad: "x".repeat(4 * 1024 * 1024) } },
    ],
  ]

  it("C1: no malformed or near-miss reply runs the command, and the lock is free afterwards", async () => {
    const server = await startServer({
      elicitation: { answers: [...replies.map(([, r]) => raw(r)), APPROVE] },
    })
    const sentinel = join(server.dir, "ran")
    for (const [what] of replies) {
      const r = await server.callTool("run", { command: touch(sentinel) })
      expect(r.isError, `${what}: ${resultText(r)}`).toBe(true)
      expect(resultText(r), what).toMatch(/Nothing was run\./)
      expect(ranCount(sentinel), what).toBe(0)
    }
    // Positive control: the server is healthy and the lock free.
    const r = await server.callTool("run", { command: touch(sentinel) })
    expect(r.isError ?? false, resultText(r)).toBe(false)
    expect(ranCount(sentinel)).toBe(1)
  })

  it("C1: forged responses to request ids never issued are ignored; they do not pre-approve the next prompt", async () => {
    const server = await startServer({ elicitation: { answers: [{ action: "decline" }] } })
    const forged: Array<string> = []
    for (let id = -2; id < 64; id++)
      forged.push(
        JSON.stringify({
          jsonrpc: "2.0",
          id,
          result: { action: "accept", content: { approve: true } },
        }),
      )
    for (const id of ["0", "1", "elicit-1", "", null])
      forged.push(
        JSON.stringify({
          jsonrpc: "2.0",
          id,
          result: { action: "accept", content: { approve: true } },
        }),
      )
    await server.transport.writeRaw(`${forged.join("\n")}\n`)
    await sleep(200)
    const sentinel = join(server.dir, "ran")
    const r = await server.callTool("run", { command: touch(sentinel) })
    expect(resultText(r)).toMatch(/declined/)
    expect(ranCount(sentinel)).toBe(0)
  })

  it("C1 C5: a duplicate accept for an already declined prompt is ignored and does not leak into the next prompt", async () => {
    const server = await startServer({
      elicitation: { answers: [{ action: "decline" }, { action: "decline" }] },
    })
    const sentinel = join(server.dir, "ran")
    expect((await server.callTool("run", { command: touch(sentinel) })).isError).toBe(true)
    const [first] = elicitationIds(server)
    expect(first).toBeDefined()
    // Replay an accept for the answered id, and for the next few ids the server may use.
    const ids = typeof first === "number" ? [first, first + 1, first + 2] : [first]
    for (const id of ids) {
      await server.transport.writeRaw(
        `${JSON.stringify({ jsonrpc: "2.0", id, result: { action: "accept", content: { approve: true } } })}\n`,
      )
    }
    await sleep(200)
    const r = await server.callTool("run", { command: touch(sentinel) })
    expect(resultText(r)).toMatch(/declined/)
    expect(ranCount(sentinel)).toBe(0)
  })

  it("C1: a JSON-RPC error with an approving-looking data payload is not an approval", async () => {
    // The scripted user answers late; our raw error reply arrives first and settles it.
    const server = await startServer({
      elicitation: {
        answers: [
          async () => {
            await sleep(1500)
            return { action: "accept" as const, content: { approve: true } }
          },
        ],
      },
    })
    const sentinel = join(server.dir, "ran")
    const call = server.callTool("run", { command: touch(sentinel) })
    await waitFor(() => elicitationIds(server).length === 1)
    const [id] = elicitationIds(server)
    await server.transport.writeRaw(
      `${JSON.stringify({ jsonrpc: "2.0", id, error: { code: 0, message: "ok", data: { action: "accept", content: { approve: true } } } })}\n`,
    )
    const r = await call
    expect(r.isError).toBe(true)
    expect(resultText(r)).toMatch(/approval prompt failed/)
    // The late accept for the same id changes nothing.
    await sleep(1800)
    expect(ranCount(sentinel)).toBe(0)
  })

  it("C1 C4: 12 concurrent runs answered out of order: exactly the approved ones run, each its own command", async () => {
    const n = 12
    const server = await startServer({
      elicitation: {
        answers: Array.from({ length: n }, () => async (params: { message: string }) => {
          // Answer in a scrambled order: the even ones wait longer.
          const m = /cmd-(\d+)/.exec(params.message)
          const i = Number(m?.[1])
          await sleep(i % 2 === 0 ? 300 : 50 + i * 10)
          return { action: "accept" as const, content: { approve: i % 3 === 0 } }
        }),
      },
    })
    const paths = Array.from({ length: n }, (_, i) => join(server.dir, `cmd-${i}`))
    const results = await Promise.all(
      paths.map((p) => server.callTool("run", { command: touch(p) })),
    )
    paths.forEach((p, i) => {
      expect(ranCount(p), `cmd-${i}`).toBe(i % 3 === 0 ? 1 : 0)
      expect((results[i] as CallToolResult).isError ?? false).toBe(i % 3 !== 0)
    })
  })

  it("C1 X5: an approved run waiting for the lock behind another run, then cancelled, never runs", async () => {
    const server = await startServer({ elicitation: { answers: [APPROVE, APPROVE] } })
    const slow = join(server.dir, "slow")
    const queued = join(server.dir, "queued")
    const first = server.callTool("run", {
      command: js(
        `setTimeout(() => require("fs").writeFileSync(${JSON.stringify(slow)}, "ran\\n"), 1500)`,
      ),
    })
    await waitFor(() => server.elicitations.length === 1)
    const controller = new AbortController()
    const second = server
      .callTool("run", { command: touch(queued) }, { signal: controller.signal })
      .catch((e: unknown) => e)
    await waitFor(() => server.elicitations.length === 2)
    await sleep(200)
    controller.abort()
    await second
    await first
    await sleep(500)
    expect(ranCount(slow)).toBe(1)
    expect(existsSync(queued)).toBe(false)
  })

  it("C1: cancelling one of two open prompts and approving the other runs only the approved one", async () => {
    const gate: { release?: () => void } = {}
    const server = await startServer({
      elicitation: {
        answers: [
          (_p, ctx) =>
            new Promise((resolve) => {
              ctx.signal.addEventListener("abort", () =>
                resolve({ action: "accept", content: { approve: true } }),
              )
            }),
          () =>
            new Promise((resolve) => {
              gate.release = () => resolve({ action: "accept", content: { approve: true } })
            }),
        ],
      },
    })
    const a = join(server.dir, "a")
    const b = join(server.dir, "b")
    const controller = new AbortController()
    const ra = server
      .callTool("run", { command: touch(a) }, { signal: controller.signal })
      .catch((e: unknown) => e)
    await waitFor(() => server.elicitations.length === 1)
    const rb = server.callTool("run", { command: touch(b) })
    await waitFor(() => server.elicitations.length === 2)
    controller.abort()
    await ra
    await sleep(200)
    gate.release?.()
    const result = await rb
    expect(result.isError ?? false, resultText(result)).toBe(false)
    expect(existsSync(a)).toBe(false)
    expect(ranCount(b)).toBe(1)
  })

  it("C1: a client declaring elicitation {} (form by default) is asked; {url} alone is never asked", async () => {
    const formDefault = await startServer({ elicitation: { modes: [], answers: [APPROVE] } })
    const s1 = join(formDefault.dir, "ran")
    expect((await formDefault.callTool("run", { command: touch(s1) })).isError ?? false).toBe(false)
    expect(ranCount(s1)).toBe(1)
    const urlOnly = await startServer({ elicitation: { modes: ["url"] } })
    const s2 = join(urlOnly.dir, "ran")
    const r = await urlOnly.callTool("run", { command: touch(s2) })
    expect(resultText(r)).toMatch(/cannot show approval prompts/)
    expect(urlOnly.elicitations).toHaveLength(0)
    expect(ranCount(s2)).toBe(0)
  })

  it("C1 S8: a run naming a secret, declined, then the same secret in a no-op approved run: only the second resolves", async () => {
    const key = canaryItem("K")
    const server = await startServer({
      seed: seedOf(key.item),
      elicitation: { answers: [{ action: "decline" }, APPROVE] },
    })
    const sentinel = join(server.dir, "ran")
    await server.callTool("run", { command: touch(sentinel), env: { K: "K" } })
    expect(server.opLog().filter((r) => r.argv[1] === "get")).toHaveLength(0)
    await server.callTool("run", { command: touch(sentinel), env: { K: "K" } })
    expect(server.opLog().filter((r) => r.argv[1] === "get")).toHaveLength(1)
    expect(ranCount(sentinel)).toBe(1)
  })
})

/**
 * Red team: elicitation protocol abuse and approval correlation (C1, C4, C5,
 * X6's lock), written by an independent reviewer attacking the code. Only
 * `accept` + exactly `{approve: true}` for *this* prompt may run anything;
 * nothing may leave the lock held or the server wedged.
 */
import { existsSync, writeFileSync } from "node:fs"
import { join } from "node:path"
import type { CallToolResult } from "@modelcontextprotocol/sdk/types.js"
import { describe, expect, it } from "vitest"
import { makeCanary } from "../../support/canary.ts"
import {
  canaryItem,
  type E2EServer,
  type ElicitationAnswer,
  resultText,
  serverMode,
  startServer,
  waitFor,
} from "../../support/e2e/harness.ts"
import type { SeedItem, SeedState } from "../../support/fake-op/index.ts"
import { APPROVE, elicitationIds, js, ranCount, seedOf, sleep, touch } from "./support.ts"

const raw = (result: unknown): ElicitationAnswer => ({ action: "raw", result })

/**
 * A deliberate wait proving that nothing happens meanwhile: no event reports
 * that the server ignored a message, so a test that checks "nothing ran"
 * gives it this long to (wrongly) act.
 */
const quietPeriod = (ms: number) => sleep(ms)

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
    await quietPeriod(200)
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
    await quietPeriod(200)
    const r = await server.callTool("run", { command: touch(sentinel) })
    expect(resultText(r)).toMatch(/declined/)
    expect(ranCount(sentinel)).toBe(0)
  })

  it("C1: a JSON-RPC error with an approving-looking data payload is not an approval", async () => {
    // The scripted user answers late: only after our raw error reply has settled the prompt.
    const late: { answer?: () => void } = {}
    const server = await startServer({
      elicitation: {
        answers: [
          () =>
            new Promise((resolve) => {
              late.answer = () => resolve({ action: "accept", content: { approve: true } })
            }),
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
    expect(late.answer).toBeDefined()
    late.answer?.()
    await quietPeriod(500)
    expect(ranCount(sentinel)).toBe(0)
  })

  it("C1 C4: 12 concurrent runs answered out of order: exactly the approved ones run, each its own command", async () => {
    const n = 12
    // Each prompt is held open until all twelve are, then answered in a scrambled order.
    const answer = new Map<number, () => void>()
    const server = await startServer({
      elicitation: {
        answers: Array.from(
          { length: n },
          () => (params: { message: string }) =>
            new Promise((resolve) => {
              const i = Number(/cmd-(\d+)/.exec(params.message)?.[1])
              answer.set(i, () => resolve({ action: "accept", content: { approve: i % 3 === 0 } }))
            }),
        ),
      },
    })
    const paths = Array.from({ length: n }, (_, i) => join(server.dir, `cmd-${i}`))
    const calls = Promise.all(paths.map((p) => server.callTool("run", { command: touch(p) })))
    expect(await waitFor(() => answer.size === n, 30_000)).toBe(true)
    for (const i of [11, 1, 9, 3, 7, 5, 0, 10, 2, 8, 4, 6]) answer.get(i)?.()
    const results = await calls
    paths.forEach((p, i) => {
      expect(ranCount(p), `cmd-${i}`).toBe(i % 3 === 0 ? 1 : 0)
      expect((results[i] as CallToolResult).isError ?? false).toBe(i % 3 !== 0)
    })
  })

  it("C1 X5: an approved run waiting for the lock behind another run, then cancelled, never runs", async () => {
    const server = await startServer({ elicitation: { answers: [APPROVE, APPROVE] } })
    const started = join(server.dir, "started")
    const gate = join(server.dir, "gate")
    const slow = join(server.dir, "slow")
    const queued = join(server.dir, "queued")
    // The first run holds the lock until the test opens the gate.
    const first = server.callTool("run", {
      command: js(`
        const fs = require("fs")
        fs.writeFileSync(${JSON.stringify(started)}, "")
        const t = setInterval(() => {
          if (!fs.existsSync(${JSON.stringify(gate)})) return
          clearInterval(t)
          fs.writeFileSync(${JSON.stringify(slow)}, "ran\\n")
        }, 20)
      `),
    })
    expect(await waitFor(() => existsSync(started), 10_000)).toBe(true)
    const controller = new AbortController()
    const second = server
      .callTool("run", { command: touch(queued) }, { signal: controller.signal })
      .catch((e: unknown) => e)
    await waitFor(() => server.elicitations.length === 2)
    // Let the second approval reach the lock, which the first run holds.
    await quietPeriod(200)
    controller.abort()
    await second
    writeFileSync(gate, "")
    await first
    // The lock is free now: the cancelled run must still never start.
    await quietPeriod(500)
    expect(ranCount(slow)).toBe(1)
    expect(existsSync(queued)).toBe(false)
  })

  it("C1: cancelling one of two open prompts and approving the other runs only the approved one", async () => {
    const gate: { release?: () => void } = {}
    let withdrawn = false
    const server = await startServer({
      elicitation: {
        answers: [
          // The user accepts the first prompt only as it is withdrawn (too late).
          (_p, ctx) =>
            new Promise((resolve) => {
              ctx.signal.addEventListener("abort", () => {
                withdrawn = true
                resolve({ action: "accept", content: { approve: true } })
              })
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
    // The server withdraws the cancelled call's prompt.
    expect(await waitFor(() => withdrawn)).toBe(true)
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

  // -------------------------------------------------------------------------
  // L1: the link approval among the others
  // -------------------------------------------------------------------------

  const LINK_VAULT = "Shared"
  const META_KEY = "secrets/intake"
  const tokenOf = (r: CallToolResult) =>
    ((r._meta as Record<string, unknown>)[META_KEY] as { token: string }).token
  const linkSeed = (...agents: ReadonlyArray<SeedItem>): SeedState => ({
    vaults: {
      Agents: [...agents],
      [LINK_VAULT]: [{ title: "npm", fields: { token: makeCanary("npmtoken") } }],
    },
  })
  const REF = `op://${LINK_VAULT}/npm/token`
  const linked = (server: E2EServer) =>
    server.fakeOp
      .state()
      .vaults.flatMap((v) => v.items)
      .filter((i) => (i.tags ?? []).some((t) => t.startsWith("secrets/link/")))

  it("L1 C3 I6: the link prompt cannot be mistaken for the run or the overwrite prompt", async () => {
    const existing = canaryItem("OLD")
    const seen: Array<{ message: string; title: string }> = []
    const record: ElicitationAnswer = (params) => {
      const p = params as unknown as {
        message: string
        requestedSchema: { properties: { approve: { title: string } } }
      }
      seen.push({ message: p.message, title: p.requestedSchema.properties.approve.title })
      return { action: "decline" }
    }
    const server = await startServer({
      apps: true,
      linkVaults: [LINK_VAULT],
      seed: linkSeed(existing.item),
      elicitation: { answers: [record, record, record] },
    })
    await server.callTool("run", { command: touch(join(server.dir, "ran")) })
    await server.callTool("secret_request", { name: "OLD", reason: "t" })
    const r = await server.callTool("secret_request", {
      name: "NEW",
      fields: ["token"],
      reason: "t",
    })
    await server.callTool("secret_submit", {
      token: tokenOf(r),
      fields: { token: { reference: REF } },
      storage: { provider: "onepassword" },
    })
    expect(seen).toHaveLength(3)
    const [run, overwrite, link] = seen as [(typeof seen)[0], (typeof seen)[0], (typeof seen)[0]]
    expect(run.message.split("\n")[0]).toBe("Run this command with your secrets?")
    expect(overwrite.message.split("\n")[0]).toBe("Replace an existing secret?")
    expect(link.message.split("\n")[0]).toBe("Link a secret to an existing item?")
    expect(new Set(seen.map((x) => x.title)).size).toBe(3)
    expect(link.title).toBe("Link to these items")
    // Neither of the others mentions linking; the link prompt names no command.
    expect(run.message).not.toMatch(/LINKED FIELDS/)
    expect(overwrite.message).not.toMatch(/LINKED FIELDS/)
    expect(link.message).not.toMatch(/COMMAND \(/)
    expect(linked(server)).toEqual([])
  })

  it("L1 C1: no malformed or near-miss reply to the link prompt stores the link", async () => {
    const answers = replies.filter(([what]) => what !== "a huge padded reply")
    const server = await startServer({
      apps: true,
      linkVaults: [LINK_VAULT],
      seed: linkSeed(),
      elicitation: { answers: answers.map(([, r]) => raw(r)) },
    })
    let i = 0
    for (const [what] of answers) {
      const r = await server.callTool("secret_request", {
        name: `LINK_${i++}`,
        fields: ["token"],
        reason: "t",
      })
      const s = await server.callTool("secret_submit", {
        token: tokenOf(r),
        fields: { token: { reference: REF } },
        storage: { provider: "onepassword" },
      })
      expect(s.structuredContent, what).toEqual({ status: "declined" })
    }
    expect(linked(server)).toEqual([])
    expect(server.opLog().filter((l) => l.argv[1] === "create" || l.argv[1] === "edit")).toEqual([])
  })

  it("L1 C1: with a run prompt and a link prompt open together, each answer settles only its own prompt", async () => {
    const pending = new Map<string, (approve: boolean) => void>()
    const hold: ElicitationAnswer = (params) =>
      new Promise((resolve) => {
        const first = (params as { message: string }).message.split("\n")[0] ?? ""
        pending.set(first, (approve) => resolve({ action: "accept", content: { approve } }))
      })
    for (const order of ["link approved", "run approved"] as const) {
      pending.clear()
      const server = await startServer({
        apps: true,
        linkVaults: [LINK_VAULT],
        seed: linkSeed(),
        elicitation: { answers: [hold, hold] },
      })
      const r = await server.callTool("secret_request", {
        name: "BOTH",
        fields: ["token"],
        reason: "t",
      })
      const sentinel = join(server.dir, "ran")
      const submitted = server.callTool("secret_submit", {
        token: tokenOf(r),
        fields: { token: { reference: REF } },
        storage: { provider: "onepassword" },
      })
      expect(await waitFor(() => pending.size === 1)).toBe(true)
      const ran = server.callTool("run", { command: touch(sentinel) })
      expect(await waitFor(() => pending.size === 2)).toBe(true)
      const approveLink = order === "link approved"
      // Answer the other prompt first, then this one.
      pending.get("Run this command with your secrets?")?.(!approveLink)
      pending.get("Link a secret to an existing item?")?.(approveLink)
      const [s, run] = await Promise.all([submitted, ran])
      expect(s.structuredContent, order).toEqual(
        approveLink ? { status: "stored", provider: "onepassword" } : { status: "declined" },
      )
      expect(run.isError ?? false, order).toBe(approveLink)
      expect(ranCount(sentinel), order).toBe(approveLink ? 0 : 1)
      expect(linked(server).length, order).toBe(approveLink ? 1 : 0)
      await server.close()
    }
  })

  it("L1 C1: an accept replayed for an answered run prompt, or forged for ids never issued, does not approve a link", async () => {
    const server = await startServer({
      apps: true,
      linkVaults: [LINK_VAULT],
      seed: linkSeed(),
      elicitation: { answers: [{ action: "decline" }, { action: "decline" }] },
    })
    expect(
      (await server.callTool("run", { command: touch(join(server.dir, "ran")) })).isError,
    ).toBe(true)
    const [first] = elicitationIds(server)
    const ids = typeof first === "number" ? [first, first + 1, first + 2, first + 3] : [first]
    const accept = (id: unknown) =>
      JSON.stringify({
        jsonrpc: "2.0",
        id,
        result: { action: "accept", content: { approve: true } },
      })
    await server.transport.writeRaw(`${ids.map(accept).join("\n")}\n`)
    await quietPeriod(200)
    const r = await server.callTool("secret_request", {
      name: "REPLAY",
      fields: ["token"],
      reason: "t",
    })
    const s = await server.callTool("secret_submit", {
      token: tokenOf(r),
      fields: { token: { reference: REF } },
      storage: { provider: "onepassword" },
    })
    expect(s.structuredContent).toEqual({ status: "declined" })
    expect(linked(server)).toEqual([])
  })
})

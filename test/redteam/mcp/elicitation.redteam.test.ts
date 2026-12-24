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
import { submitForm } from "../../support/e2e/app-form.ts"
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
import {
  answerTo,
  APPROVE,
  APPROVING,
  elicitationIds,
  isStateless,
  js,
  parsePrompt,
  promptKind,
  QUESTION_CLOSED,
  questionHandles,
  ranCount,
  type ShownPrompt,
  seedOf,
  shownPrompt,
  sleep,
  statelessCall,
  touch,
} from "./support.ts"

const raw = (result: unknown): ElicitationAnswer => ({ action: "raw", result })

/**
 * A deliberate wait proving that nothing happens meanwhile: no event reports
 * that the server ignored a message, so a test that checks "nothing ran"
 * gives it this long to (wrongly) act.
 */
const quietPeriod = (ms: number) => sleep(ms)

/**
 * The tool's result; or `undefined` when MCP 2026-07-28 refused the client's
 * answer before any handler saw it, with fixed text that quotes nothing.
 */
const resultUnlessRefused = async (
  call: Promise<CallToolResult>,
): Promise<CallToolResult | undefined> => {
  if (!isStateless) return call
  try {
    return await call
  } catch (error) {
    expect((error as Error).message).toMatch(/Invalid method parameters$/)
    return undefined
  }
}

/** Accept, as a hostile client may, every prompt settled so far, as that of the run with `args`. */
const replayAccepts = async (server: E2EServer, args: Record<string, unknown>) => {
  const frames = isStateless
    ? questionHandles(server).map((requestState, i) =>
        statelessCall(`replay-${i}`, "run", args, { requestState, inputResponses: APPROVING }),
      )
    : elicitationIds(server)
        // Also the ids a counting server would use next.
        .flatMap((id): ReadonlyArray<string | number> =>
          typeof id === "number" ? [id, id + 1, id + 2, id + 3] : [id],
        )
        .map(
          (id) =>
            `${JSON.stringify({ jsonrpc: "2.0", id, result: { action: "accept", content: { approve: true } } })}\n`,
        )
  expect(frames.length).toBeGreaterThan(0)
  await server.transport.writeRaw(frames.join(""))
  await quietPeriod(200)
  if (isStateless) {
    expect(answerTo(server, "replay-0")).toMatchObject({
      result: { isError: true, content: [{ type: "text", text: QUESTION_CLOSED }] },
    })
  }
}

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
      const r = await resultUnlessRefused(server.callTool("run", { command: touch(sentinel) }))
      if (r !== undefined) {
        expect(r.isError, `${what}: ${resultText(r)}`).toBe(true)
        expect(resultText(r), what).toMatch(/Nothing was run\./)
      }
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
    expect(resultText(r)).toMatch(/^Declined, /)
    expect(ranCount(sentinel)).toBe(0)
  })

  it("C1 C5: a duplicate accept for an already declined prompt is ignored and does not leak into the next prompt", async () => {
    const server = await startServer({
      elicitation: { answers: [{ action: "decline" }, { action: "decline" }] },
    })
    const sentinel = join(server.dir, "ran")
    expect((await server.callTool("run", { command: touch(sentinel) })).isError).toBe(true)
    await replayAccepts(server, { command: touch(sentinel) })
    expect(ranCount(sentinel)).toBe(0)
    const r = await server.callTool("run", { command: touch(sentinel) })
    expect(resultText(r)).toMatch(/^Declined, /)
    expect(ranCount(sentinel)).toBe(0)
  })

  // MCP 2026-07-28 has no requests of the server for a client to answer with an error.
  it.skipIf(isStateless)(
    "C1: a JSON-RPC error with an approving-looking data payload is not an approval",
    async () => {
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
    },
  )

  it("C1 C4 C6: 12 concurrent runs are asked about one at a time, and exactly the approved ones run, each its own command", async () => {
    const n = 12
    let open = 0
    let mostOpen = 0
    const server = await startServer({
      elicitation: {
        answers: Array.from({ length: n }, () => async (params: unknown) => {
          mostOpen = Math.max(mostOpen, ++open)
          const { argv } = parsePrompt(shownPrompt(params))
          const i = Number(/cmd-(\d+)/.exec(argv.join(" "))?.[1])
          // Long enough for another prompt to (wrongly) open.
          await quietPeriod(50)
          open--
          return { action: "accept", content: { approve: i % 3 === 0 } }
        }),
      },
    })
    const paths = Array.from({ length: n }, (_, i) => join(server.dir, `cmd-${i}`))
    const results = await Promise.all(
      paths.map((p) => server.callTool("run", { command: touch(p) })),
    )
    expect(mostOpen).toBe(1)
    paths.forEach((p, i) => {
      expect(ranCount(p), `cmd-${i}`).toBe(i % 3 === 0 ? 1 : 0)
      expect((results[i] as CallToolResult).isError ?? false).toBe(i % 3 !== 0)
    })
  })

  /** A command that says it started and runs until the test opens its gate. */
  const slowCommand = (started: string, gate: string) =>
    js(`
      const fs = require("fs")
      fs.writeFileSync(${JSON.stringify(started)}, "")
      const t = setInterval(() => {
        if (!fs.existsSync(${JSON.stringify(gate)})) return
        clearInterval(t)
        console.log("ran")
      }, 20)
    `)

  it("C1 C6: a run waiting behind a running command, then cancelled, is never asked about and never runs", async () => {
    const server = await startServer({ elicitation: { answers: [APPROVE, APPROVE] } })
    const started = join(server.dir, "started")
    const gate = join(server.dir, "gate")
    const queued = join(server.dir, "queued")
    const after = join(server.dir, "after")
    const first = server.callTool("run", { command: slowCommand(started, gate) })
    expect(await waitFor(() => existsSync(started), 10_000)).toBe(true)
    const controller = new AbortController()
    const second = server
      .callTool("run", { command: touch(queued) }, { signal: controller.signal })
      .catch((e: unknown) => e)
    await quietPeriod(200)
    expect(server.elicitations).toHaveLength(1)
    controller.abort()
    await second
    writeFileSync(gate, "")
    expect((await first).isError ?? false).toBe(false)
    // The gate is free: the next run is asked about, and the cancelled one is not.
    const third = await server.callTool("run", { command: touch(after) })
    expect(third.isError ?? false, resultText(third)).toBe(false)
    expect(server.elicitations).toHaveLength(2)
    expect(ranCount(after)).toBe(1)
    expect(existsSync(queued)).toBe(false)
  })

  it("C1 X5: an approved run waiting for the lock of another server, then cancelled, never runs", async () => {
    // Two servers of one user: the harness gives both the same per-user lock.
    const other = await startServer({ elicitation: { answers: [APPROVE] } })
    const server = await startServer({ elicitation: { answers: [APPROVE] } })
    const started = join(server.dir, "started")
    const gate = join(server.dir, "gate")
    const queued = join(server.dir, "queued")
    const first = other.callTool("run", { command: slowCommand(started, gate) })
    expect(await waitFor(() => existsSync(started), 10_000)).toBe(true)
    const controller = new AbortController()
    const second = server
      .callTool("run", { command: touch(queued) }, { signal: controller.signal })
      .catch((e: unknown) => e)
    expect(await waitFor(() => server.elicitations.length === 1)).toBe(true)
    // Let the approval reach the lock, which the other server holds.
    await quietPeriod(200)
    controller.abort()
    await second
    writeFileSync(gate, "")
    expect((await first).isError ?? false).toBe(false)
    // The lock is free now: the cancelled run must still never start.
    await quietPeriod(500)
    expect(existsSync(queued)).toBe(false)
  })

  // In MCP 2026-07-28 no call is in flight while the prompt is open, so there
  // is none to cancel: the next one takes over (requeststate.redteam.test.ts).
  it.skipIf(isStateless)(
    "C1 C6: cancelling the call whose prompt is open withdraws it and lets the next one ask; only the approved one runs",
    async () => {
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
            APPROVE,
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
      await quietPeriod(200)
      expect(server.elicitations).toHaveLength(1)
      controller.abort()
      await ra
      const result = await rb
      // The server withdrew the cancelled call's prompt.
      expect(await waitFor(() => withdrawn)).toBe(true)
      expect(result.isError ?? false, resultText(result)).toBe(false)
      expect(existsSync(a)).toBe(false)
      expect(ranCount(b)).toBe(1)
    },
  )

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
    const seen: Array<{ prompt: ShownPrompt; title: string }> = []
    const record: ElicitationAnswer = (params) => {
      const p = params as unknown as {
        requestedSchema: { properties: { approve: { title: string } } }
      }
      seen.push({
        prompt: shownPrompt(params),
        title: p.requestedSchema.properties.approve.title,
      })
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
    await submitForm(server, {
      token: tokenOf(r),
      fields: { token: { reference: REF } },
      storage: { provider: "onepassword" },
    })
    expect(seen).toHaveLength(3)
    expect(seen.map((x) => promptKind(x.prompt))).toEqual(["run", "overwrite", "link"])
    expect(seen.map((x) => x.title)).toEqual([
      "Run this command",
      "Replace this secret",
      "Link to these items",
    ])
    const [run, overwrite, link] = seen.map((x) => x.prompt.message + x.prompt.note)
    // Neither of the others mentions linking; the link prompt names no command.
    expect(run).not.toMatch(/\blink/i)
    expect(overwrite).not.toMatch(/\blink/i)
    expect(link).not.toMatch(/\u25A0 RUN|COMMAND \(|Run this command/)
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
      const s = await resultUnlessRefused(
        submitForm(server, {
          token: tokenOf(r),
          fields: { token: { reference: REF } },
          storage: { provider: "onepassword" },
        }),
      )
      if (s !== undefined) expect(s.structuredContent, what).toEqual({ status: "declined" })
    }
    expect(linked(server)).toEqual([])
    expect(server.opLog().filter((l) => l.argv[1] === "create" || l.argv[1] === "edit")).toEqual([])
  })

  it("L1 C1 C6: a link prompt and a run prompt are never open together, and each answer settles only its own", async () => {
    let open = 0
    let mostOpen = 0
    /** Approve a prompt of this kind, refuse any other. */
    const approveOnly =
      (kind: "link" | "run"): ElicitationAnswer =>
      async (params) => {
        mostOpen = Math.max(mostOpen, ++open)
        await quietPeriod(200)
        open--
        const approve = promptKind(shownPrompt(params)) === kind
        return { action: "accept", content: { approve } }
      }
    for (const approveLink of [true, false]) {
      const answer = approveOnly(approveLink ? "link" : "run")
      const server = await startServer({
        apps: true,
        linkVaults: [LINK_VAULT],
        seed: linkSeed(),
        elicitation: { answers: [answer, answer] },
      })
      const r = await server.callTool("secret_request", {
        name: "BOTH",
        fields: ["token"],
        reason: "t",
      })
      const sentinel = join(server.dir, "ran")
      const [s, run] = await Promise.all([
        submitForm(server, {
          token: tokenOf(r),
          fields: { token: { reference: REF } },
          storage: { provider: "onepassword" },
        }),
        server.callTool("run", { command: touch(sentinel) }),
      ])
      expect(s.structuredContent).toEqual(
        approveLink ? { status: "stored", provider: "onepassword" } : { status: "declined" },
      )
      expect(run.isError ?? false).toBe(approveLink)
      expect(ranCount(sentinel)).toBe(approveLink ? 0 : 1)
      expect(linked(server)).toHaveLength(approveLink ? 1 : 0)
      await server.close()
    }
    expect(mostOpen).toBe(1)
  })

  it("L1 C1: an accept replayed for an answered run prompt, or forged for ids never issued, does not approve a link", async () => {
    const server = await startServer({
      apps: true,
      linkVaults: [LINK_VAULT],
      seed: linkSeed(),
      elicitation: { answers: [{ action: "decline" }, { action: "decline" }] },
    })
    const args = { command: touch(join(server.dir, "ran")) }
    expect((await server.callTool("run", args)).isError).toBe(true)
    await replayAccepts(server, args)
    const r = await server.callTool("secret_request", {
      name: "REPLAY",
      fields: ["token"],
      reason: "t",
    })
    const s = await submitForm(server, {
      token: tokenOf(r),
      fields: { token: { reference: REF } },
      storage: { provider: "onepassword" },
    })
    expect(s.structuredContent).toEqual({ status: "declined" })
    expect(linked(server)).toEqual([])
  })
})

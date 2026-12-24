/**
 * Red team: robustness as a security property (S1, C1, X5, X6), written by an
 * independent reviewer attacking the code. Malformed, giant, deep and
 * concurrent input must not crash or wedge the server, put non-JSON-RPC on
 * stdout, keep the lock, or run anything.
 */
import { existsSync } from "node:fs"
import { join } from "node:path"
import { describe, expect, it } from "vitest"
import { makeCanary } from "../../support/canary.ts"
import {
  canaryItem,
  isProcessAlive,
  resultText,
  serverMode,
  startServer,
  waitFor,
} from "../../support/e2e/harness.ts"
import {
  APPROVE,
  frames,
  isStateless,
  ok,
  ranCount,
  rawMeta,
  seedOf,
  sleep,
  touch,
} from "./support.ts"

const line = (o: unknown) => `${JSON.stringify(o)}\n`

/** A deliberate wait for input that gets no reply (notifications, stray responses) to be handled. */
const quietPeriod = (ms: number) => sleep(ms)

describe(`red team: robustness (${serverMode()})`, () => {
  it("S1 I5: malformed tools/call envelopes holding values get generic errors that quote nothing; the server keeps working", async () => {
    const key = canaryItem("K")
    const server = await startServer({
      apps: true,
      plainSubmits: true,
      logLevel: "all",
      seed: seedOf(key.item),
      elicitation: { answers: [APPROVE] },
    })
    const v = () => ({ value: { value: makeCanary("env"), sensitive: true } })
    const bad: ReadonlyArray<unknown> = [
      {
        jsonrpc: "2.0",
        id: "m1",
        method: "tools/call",
        params: { name: "secret_submit", arguments: { token: "x", fields: v() }, _meta: "str" },
      },
      {
        jsonrpc: "2.0",
        id: "m2",
        method: "tools/call",
        params: { ...rawMeta(), name: 123, arguments: { token: "x", fields: v() } },
      },
      {
        jsonrpc: "2.0",
        id: "m3",
        method: "tools/call",
        params: { ...rawMeta(), arguments: { token: "x", fields: v() } },
      },
      {
        jsonrpc: "2.0",
        id: { o: 1 },
        method: "tools/call",
        params: { ...rawMeta(), name: "secret_submit", arguments: { token: "x", fields: v() } },
      },
      { jsonrpc: "2.0", id: "m5", method: "tools/call", params: [v()] },
      {
        jsonrpc: "2.0",
        id: "m6",
        method: "tools/call",
        params: { ...rawMeta(), name: "secret_submitx", arguments: { token: "x", fields: v() } },
      },
      {
        jsonrpc: "2.0",
        id: "m7",
        method: "tools/callx",
        params: { ...rawMeta(), name: "secret_submit", arguments: { token: "x", fields: v() } },
      },
      {
        jsonrpc: "2.0",
        id: "m8",
        method: "tools/call",
        params: {
          name: "secret_submit",
          arguments: { token: "x", fields: v() },
          _meta: { ...rawMeta()._meta, progressToken: { a: makeCanary("pt") } },
        },
      },
      { jsonrpc: "2.0", id: "m9", result: v() },
      { jsonrpc: "2.0", id: "m10", error: { code: 1, message: makeCanary("errmsg"), data: v() } },
      {
        jsonrpc: "2.0",
        method: "notifications/cancelled",
        params: { requestId: "m1", reason: makeCanary("reason") },
      },
      { jsonrpc: "2.0", method: "notifications/whatever", params: v() },
    ]
    const before = server.transcript.stdout().length
    for (const f of bad) await server.transport.writeRaw(line(f))
    await waitFor(() => server.transcript.stdout().slice(before).includes('"m8"'), 8000)
    await quietPeriod(300)
    expect(isProcessAlive(server.transport.pid as number)).toBe(true)
    const r = ok(
      await server.callTool("run", { command: touch(join(server.dir, "ran")), env: { K: "K" } }),
    )
    expect(resultText(r)).not.toMatch(/cnry/)
    expect(server.opLog().filter((l) => l.argv[1] === "create" || l.argv[1] === "edit")).toEqual([])
  })

  it("S1: a 24 MiB frame, a 1e6-deep nesting and a frame with no newline neither crash the server nor emit non-JSON-RPC", async () => {
    const server = await startServer()
    const big = line({
      jsonrpc: "2.0",
      id: "big",
      method: "tools/call",
      params: {
        ...rawMeta(),
        name: "secret_request",
        arguments: { name: "BIG", reason: "x".repeat(24 * 1024 * 1024) },
      },
    })
    await server.transport.writeRaw(big)
    await server.transport.writeRaw(`${"[".repeat(1_000_000)}\n`)
    await server.transport.writeRaw(
      line({
        jsonrpc: "2.0",
        id: "deep",
        method: "tools/call",
        params: {
          ...rawMeta(),
          name: "run",
          arguments: JSON.parse(`${'{"a":'.repeat(2000)}1${"}".repeat(2000)}`),
        },
      }),
    )
    expect(await waitFor(() => frames(server).some((f) => f.id === "deep"), 20_000)).toBe(true)
    const listed = ok(await server.callTool("secrets_list"))
    expect(listed.structuredContent).toEqual({ secrets: [] })
  })

  it(
    "X6: 400 concurrent calls (lists, refused runs, bad submits) all get answers and leave the lock free",
    {
      timeout: 180_000,
    },
    async () => {
      const key = canaryItem("K")
      const server = await startServer({
        apps: true,
        seed: seedOf(key.item),
        elicitation: { answers: [APPROVE] },
      })
      // Half of them queue for the lock. On a slow machine the server refuses, as an
      // answer, those that waited a minute: just when the client gives up by default.
      const call = (name: string, args: Record<string, unknown>) =>
        server.callTool(name, args, { timeout: 150_000 })
      const calls: Array<Promise<unknown>> = []
      for (let i = 0; i < 400; i++) {
        if (i % 4 === 0) calls.push(call("secrets_list", {}))
        else if (i % 4 === 1) calls.push(call("run", { command: [""] }))
        else if (i % 4 === 2) calls.push(call("run", { command: ["x"], env: { K: "MISSING" } }))
        else calls.push(call("secret_submit", { token: `t${i}`, cancel: true }))
      }
      const results = await Promise.allSettled(calls)
      expect(results.filter((r) => r.status === "rejected")).toEqual([])
      const sentinel = join(server.dir, "ran")
      ok(await server.callTool("run", { command: touch(sentinel), env: { K: "K" } }))
      expect(ranCount(sentinel)).toBe(1)
    },
  )

  it("C1 X5: stdin closing while an approval is open runs nothing, resolves nothing and the server exits", async () => {
    const key = canaryItem("K")
    const server = await startServer({
      seed: seedOf(key.item),
      elicitation: { answers: [() => new Promise(() => {})] },
    })
    const sentinel = join(server.dir, "ran")
    const pending = server
      .callTool("run", { command: touch(sentinel), env: { K: "K" } })
      .catch((e: unknown) => e)
    await waitFor(() => server.elicitations.length === 1)
    const pid = server.transport.pid as number
    await server.close()
    // MCP 2026-07-28: no call is in flight, so nothing tells the client's user.
    if (!isStateless) await pending
    expect(await waitFor(() => !isProcessAlive(pid), 10_000)).toBe(true)
    expect(existsSync(sentinel)).toBe(false)
    expect(server.opLog().filter((l) => l.argv[1] === "get")).toEqual([])
  })
})

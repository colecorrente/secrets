/**
 * `run` consent end to end (C1, C2, C5): only an explicit approval runs
 * anything, no value is read before it, and every run asks again. The real
 * `secrets mcp` over stdio, the official SDK client playing the user, the
 * fake `op` as 1Password.
 *
 * Commands are Node one-liners; a "sentinel" file written by the child
 * proves whether it ran. After every test the harness scans every byte the
 * server wrote (and every `op` argv) for every canary in every S2 form.
 */
import { existsSync, readFileSync } from "node:fs"
import { join } from "node:path"
import type { CallToolResult, ElicitResult } from "@modelcontextprotocol/sdk/types.js"
import { describe, expect, it } from "vitest"
import { makeCanary } from "../support/canary.ts"
import { isStateless } from "../support/e2e/client.ts"
import {
  canaryItem,
  type E2EServer,
  type ElicitationAnswer,
  resultText,
  serverMode,
  startServer,
  waitFor,
} from "../support/e2e/harness.ts"
import { parsePrompt, shownPrompt } from "../support/e2e/prompt.ts"
import {
  APPROVE,
  js,
  linkedItem,
  output,
  QUESTION_CLOSED,
  seedOf,
  settle,
  touch,
} from "../support/e2e/run-helpers.ts"
import {
  type FailMode,
  isMetadataOnlyOpCall,
  type SeedItem,
  type SeedState,
  vaultOf,
  writeState,
} from "../support/fake-op/index.ts"
import { assertNoLeaks } from "../support/leak-scanner.ts"

const isError = (r: CallToolResult) => r.isError === true

/** Every op call so far is metadata-only (S8). */
const expectNoValueRead = (server: E2EServer) => {
  for (const rec of server.opLog()) {
    expect(isMetadataOnlyOpCall(rec.argv), rec.argv.join(" ")).toBe(true)
  }
}

/** The item ids `item get` was called for. */
const resolvedItemIds = (server: E2EServer): ReadonlyArray<string> =>
  server
    .opLog()
    .filter((r) => r.argv[0] === "item" && r.argv[1] === "get")
    .map((r) => r.argv[r.argv.length - 1] as string)

const itemId = (server: E2EServer, title: string): string => {
  for (const vault of server.fakeOp.state().vaults) {
    for (const item of vault.items) if (item.title === title) return item.id
  }
  throw new Error(`no item ${title}`)
}

/** Edit `title` as a user of the 1Password app would: the same item, at a new version, as in `next`. */
const editItem = (server: E2EServer, title: string, next: SeedState): void => {
  const id = itemId(server, title)
  const state = server.fakeOp.seed(next)
  writeState(server.fakeOp.statePath, {
    ...state,
    vaults: state.vaults.map((v) => ({
      ...v,
      items: v.items.map((i) => (i.title === title ? { ...i, id, version: i.version + 1 } : i)),
    })),
  })
}

describe(`run approval (${serverMode()})`, () => {
  // -------------------------------------------------------------------------
  // C1: only an explicit approval runs anything
  // -------------------------------------------------------------------------

  it("C1: an accepted approval with approve=true runs the command (positive control)", async () => {
    const key = canaryItem("API_KEY")
    const server = await startServer({
      seed: seedOf(key.item),
      elicitation: { answers: [APPROVE] },
    })
    const sentinel = join(server.dir, "sentinel")
    const out = output(
      await server.callTool("run", { command: touch(sentinel), env: { TOKEN: "API_KEY" } }),
    )
    expect(out.exitCode).toBe(0)
    expect(out.stdout).toBe("ran\n")
    expect(existsSync(sentinel)).toBe(true)
    expect(server.elicitations).toHaveLength(1)
    const params = server.elicitations[0]?.params
    expect(params?.mode ?? "form").toBe("form")
    // The description is the prompt's note (C3), which the parser reads.
    const { note } = shownPrompt(params)
    expect(parsePrompt(shownPrompt(params)).argv).toEqual(touch(sentinel))
    expect(
      params !== undefined && "requestedSchema" in params ? params.requestedSchema : undefined,
    ).toEqual({
      type: "object",
      properties: {
        approve: {
          type: "boolean",
          title: "Run this command",
          description: note,
          default: false,
        },
      },
      required: ["approve"],
    })
  })

  /** Fixed text of the protocol layer: it quotes nothing of what the client sent. */
  const INVALID = /Invalid method parameters$/

  const notApproved: ReadonlyArray<{
    readonly title: string
    readonly answer: ElicitationAnswer
    readonly message: RegExp
    /**
     * In MCP 2026-07-28 the call fails instead of ending with a result: the
     * client cannot say that asking failed and gives the call up, or the
     * protocol layer refuses the answer.
     */
    readonly statelessRejects?: RegExp
  }> = [
    {
      title: "decline",
      answer: { action: "decline" },
      message:
        /^Declined, by the user or by the client without asking them\. Nothing was run\. Tell the user/,
    },
    {
      title: "cancel",
      answer: { action: "cancel" },
      message:
        /^The approval prompt was dismissed, by the user or by the client without asking them\. Nothing was run\. Tell the user/,
    },
    {
      title: "a JSON-RPC error reply",
      answer: { action: "error", message: "client exploded" },
      message: /approval prompt failed/,
      statelessRejects: /client exploded/,
    },
    {
      title: "accept with approve=false (the default left unticked)",
      answer: { action: "accept", content: { approve: false } },
      message: /did not confirm/,
    },
    {
      title: "accept with no content",
      answer: { action: "accept", content: {} },
      message: /not a clear yes/,
    },
    {
      title: 'accept with approve="true" (a string)',
      answer: { action: "accept", content: { approve: "true" } },
      message: /not a clear yes/,
    },
    {
      title: "accept with approve=1",
      answer: { action: "accept", content: { approve: 1 } },
      message: /not a clear yes/,
    },
    {
      title: "accept with an extra field carrying a canary (never logged)",
      answer: { action: "accept", content: { approve: true, note: makeCanary("reply") } },
      message: /not a clear yes/,
    },
    {
      title: "a malformed reply the SDK would refuse to send: nested content with a canary",
      answer: {
        action: "raw",
        result: { action: "accept", content: { approve: { yes: makeCanary("nested") } } },
      },
      message: /approval prompt failed/,
      statelessRejects: INVALID,
    },
    {
      title: "a malformed reply: unknown action",
      answer: { action: "raw", result: { action: "approve", content: { approve: true } } },
      message: /approval prompt failed/,
      statelessRejects: INVALID,
    },
    {
      title: "a malformed reply: not an object",
      answer: { action: "raw", result: "accept" },
      message: /approval prompt failed/,
      statelessRejects: INVALID,
    },
  ]

  for (const { title, answer, message, statelessRejects } of notApproved) {
    it(`C1 C2: ${title} runs nothing and reads no secret`, async () => {
      const key = canaryItem("API_KEY")
      const server = await startServer({
        seed: seedOf(key.item),
        elicitation: { answers: [answer] },
      })
      const sentinel = join(server.dir, "sentinel")
      const call = server.callTool("run", {
        command: touch(sentinel),
        env: { TOKEN: "API_KEY" },
      })
      if (isStateless && statelessRejects !== undefined) {
        await expect(call).rejects.toThrow(statelessRejects)
        await settle()
      } else {
        const result = await call
        expect(isError(result)).toBe(true)
        expect(resultText(result)).toMatch(message)
        expect(resultText(result)).toMatch(
          / Nothing was run\.( Tell the user, and do not try again .*)?$/,
        )
      }
      expect(server.elicitations).toHaveLength(1)
      expect(existsSync(sentinel)).toBe(false)
      expectNoValueRead(server)
      // The server is still healthy afterwards.
      await server.client.ping()
    })
  }

  it("C1: a client that declares no elicitation capability is never asked and nothing runs", async () => {
    const key = canaryItem("API_KEY")
    const server = await startServer({
      seed: seedOf(key.item),
      elicitation: { supported: false },
    })
    const sentinel = join(server.dir, "sentinel")
    const result = await server.callTool("run", {
      command: touch(sentinel),
      env: { TOKEN: "API_KEY" },
    })
    expect(isError(result)).toBe(true)
    expect(resultText(result)).toMatch(/cannot show approval prompts.*Nothing was run/)
    expect(server.elicitations).toEqual([])
    expect(existsSync(sentinel)).toBe(false)
    expectNoValueRead(server)
  })

  it("C1: a client that supports only URL-mode elicitation is never asked and nothing runs", async () => {
    const server = await startServer({ elicitation: { modes: ["url"] } })
    const sentinel = join(server.dir, "sentinel")
    const result = await server.callTool("run", { command: touch(sentinel) })
    expect(resultText(result)).toMatch(/cannot show approval prompts/)
    expect(server.elicitations).toEqual([])
    expect(existsSync(sentinel)).toBe(false)
  })

  it("C1: a client that fills schema defaults on an empty accept gets approve=false: nothing runs", async () => {
    const server = await startServer({
      elicitation: { applyDefaults: true, answers: [{ action: "accept", content: {} }] },
    })
    const sentinel = join(server.dir, "sentinel")
    const result = await server.callTool("run", { command: touch(sentinel) })
    expect(resultText(result)).toMatch(/did not confirm/)
    expect(existsSync(sentinel)).toBe(false)
  })

  it("C1: no answer within the approval timeout runs nothing, even if an accept arrives later", async () => {
    const key = canaryItem("API_KEY")
    /**
     * When the scripted user would answer if the server never withdrew the
     * prompt. In MCP 2026-07-28 it cannot say that it did, so the user answers.
     */
    const USER_ANSWERS_AFTER_MS = isStateless ? 2500 : 10_000
    let cancelledByServer = false
    let late: (() => void) | undefined
    const lateAnswer = new Promise<void>((r) => {
      late = r
    })
    const server = await startServer({
      seed: seedOf(key.item),
      env: { SECRETS_APPROVAL_TIMEOUT_SECONDS: "1" },
      elicitation: {
        answers: [
          async (_params, ctx) => {
            await new Promise<void>((resolve) => {
              ctx.signal.addEventListener("abort", () => {
                cancelledByServer = true
                resolve()
              })
              setTimeout(resolve, USER_ANSWERS_AFTER_MS)
            })
            late?.()
            return { action: "accept", content: { approve: true } } satisfies ElicitResult
          },
        ],
      },
    })
    const sentinel = join(server.dir, "sentinel")
    const started = Date.now()
    const result = await server.callTool("run", {
      command: touch(sentinel),
      env: { TOKEN: "API_KEY" },
    })
    if (isStateless) {
      // The question had gone when the accept came (C7).
      expect(result.isError).toBe(true)
      expect(resultText(result)).toBe(QUESTION_CLOSED)
    } else {
      // The server gave up on its own 1 s timeout, well before the user's answer.
      expect(Date.now() - started).toBeLessThan(USER_ANSWERS_AFTER_MS - 2000)
      expect(resultText(result)).toMatch(
        /did not answer the approval prompt in time.*Nothing was run/,
      )
    }
    await lateAnswer
    // The late accept has been sent: give it the chance to run something.
    await settle()
    expect(existsSync(sentinel)).toBe(false)
    expectNoValueRead(server)
    // The server withdrew the prompt (notifications/cancelled) when it gave up.
    expect(cancelledByServer).toBe(!isStateless)
  })

  it("C1 X5: cancelling the call while the prompt is open runs nothing and withdraws the prompt", async () => {
    const key = canaryItem("API_KEY")
    let promptWithdrawn = false
    let prompted: (() => void) | undefined
    const promptShown = new Promise<void>((r) => {
      prompted = r
    })
    const server = await startServer({
      seed: seedOf(key.item),
      elicitation: {
        answers: [
          async (_params, ctx) => {
            prompted?.()
            await new Promise<void>((resolve) => {
              ctx.signal.addEventListener("abort", () => {
                promptWithdrawn = true
                resolve()
              })
              setTimeout(resolve, 3000)
            })
            return { action: "accept", content: { approve: true } }
          },
        ],
      },
    })
    const sentinel = join(server.dir, "sentinel")
    const controller = new AbortController()
    const call = server.callTool(
      "run",
      { command: touch(sentinel), env: { TOKEN: "API_KEY" } },
      { signal: controller.signal },
    )
    await promptShown
    controller.abort()
    await expect(call).rejects.toThrow()
    expect(await waitFor(() => promptWithdrawn, 3000)).toBe(true)
    // The scripted user's accept follows the withdrawal: give it the chance to run something.
    await settle()
    expect(existsSync(sentinel)).toBe(false)
    expectNoValueRead(server)
    await server.client.ping()
  })

  // -------------------------------------------------------------------------
  // C2: no value is read before approval; after it, only what was named
  // -------------------------------------------------------------------------

  it("C2 S8: when the prompt arrives no value has been read; after approval only the named secrets are", async () => {
    const a = canaryItem("ALPHA")
    const b = canaryItem("BRAVO", ["username", "password"])
    const c = canaryItem("CHARLIE")
    let snapshot: ReadonlyArray<ReadonlyArray<string>> | undefined
    const server = await startServer({
      seed: seedOf(a.item, b.item, c.item),
      elicitation: {
        answers: [
          (_params, ctx) => {
            snapshot = ctx.opLog().map((r) => r.argv)
            return { action: "accept", content: { approve: true } }
          },
        ],
      },
    })
    const out = output(
      await server.callTool("run", {
        command: js("process.stdout.write('ok')"),
        env: { A: "ALPHA", B: "BRAVO.password", A2: "ALPHA.value", U: "BRAVO.username" },
      }),
    )
    expect(out.stdout).toBe("ok")
    expect(snapshot).toBeDefined()
    const itemCalls = (argvs: ReadonlyArray<ReadonlyArray<string>>) =>
      argvs.filter((argv) => argv[0] === "item")
    expect(itemCalls(snapshot ?? []).map((argv) => argv[1])).toEqual(["list"])
    for (const argv of snapshot ?? []) expect(isMetadataOnlyOpCall(argv), argv.join(" ")).toBe(true)
    // ALPHA once (bound twice), BRAVO once (two of its fields), CHARLIE never,
    // and nothing else was asked.
    expect(itemCalls(server.opLog().map((r) => r.argv)).map((argv) => argv[1])).toEqual([
      "list",
      "get",
      "get",
    ])
    expect(resolvedItemIds(server)).toEqual([itemId(server, "ALPHA"), itemId(server, "BRAVO")])
    expect(out.secrets).toEqual([
      { env: "A", secret: "ALPHA", masked: true },
      { env: "B", secret: "BRAVO.password", masked: true },
      { env: "A2", secret: "ALPHA", masked: true },
      { env: "U", secret: "BRAVO.username", masked: true },
    ])
  })

  it("C2: a secret deleted between the existence check and approval fails safely after approval", async () => {
    const a = canaryItem("ALPHA")
    let server: E2EServer | undefined
    server = await startServer({
      seed: seedOf(a.item),
      elicitation: {
        answers: [
          () => {
            server?.fakeOp.seed({ vaults: { Agents: [] } })
            return { action: "accept", content: { approve: true } }
          },
        ],
      },
    })
    const sentinel = join(server.dir, "sentinel")
    const result = await server.callTool("run", { command: touch(sentinel), env: { A: "ALPHA" } })
    expect(resultText(result)).toBe("Secret ALPHA was not found. Nothing was run.")
    expect(existsSync(sentinel)).toBe(false)
  })

  it("C2: a reference to a missing field passes the existence check, then fails safely after approval", async () => {
    const a = canaryItem("ALPHA")
    const server = await startServer({ seed: seedOf(a.item), elicitation: { answers: [APPROVE] } })
    const sentinel = join(server.dir, "sentinel")
    const result = await server.callTool("run", {
      command: touch(sentinel),
      env: { A: "ALPHA.missing" },
    })
    expect(resultText(result)).toBe("Secret ALPHA has no field missing. Nothing was run.")
    expect(existsSync(sentinel)).toBe(false)
  })

  const failModes: ReadonlyArray<FailMode> = [
    "not-signed-in",
    "stderr-leak",
    "malformed-json",
    "wrong-shape",
    "crash",
  ]
  for (const mode of failModes) {
    it(`C2 S6: the provider failing (${mode}) while resolving after approval runs nothing and leaks nothing`, async () => {
      const a = canaryItem("ALPHA")
      const server = await startServer({
        seed: seedOf(a.item),
        elicitation: { answers: [APPROVE] },
      })
      server.fakeOp.setFailMode(mode, "item get")
      const sentinel = join(server.dir, "sentinel")
      const result = await server.callTool("run", { command: touch(sentinel), env: { A: "ALPHA" } })
      expect(isError(result)).toBe(true)
      expect(resultText(result)).toMatch(
        /^1Password unavailable \([a-z-]+\): the 1Password CLI \(op\) .*Nothing was run\.$/,
      )
      expect(existsSync(sentinel)).toBe(false)
      assertNoLeaks("result", JSON.stringify(result))
    })
  }

  // -------------------------------------------------------------------------
  // C5: no caching; C4: each request is its own
  // -------------------------------------------------------------------------

  it("C5: every run prompts, even an identical one right after an approval", async () => {
    const key = canaryItem("API_KEY")
    const server = await startServer({
      seed: seedOf(key.item),
      elicitation: { answers: [APPROVE, { action: "decline" }, APPROVE] },
    })
    const sentinel = join(server.dir, "sentinel")
    const args = { command: touch(sentinel), env: { TOKEN: "API_KEY" } }
    expect(isError(await server.callTool("run", args))).toBe(false)
    expect(isError(await server.callTool("run", args))).toBe(true)
    expect(isError(await server.callTool("run", args))).toBe(false)
    expect(server.elicitations).toHaveLength(3)
    const prompts = new Set(server.elicitations.map((e) => JSON.stringify(shownPrompt(e))))
    expect(prompts.size).toBe(1)
    expect(readFileSync(sentinel, "utf8")).toBe("ran\nran\n")
  })

  it("C1 C4: concurrent runs each get their own prompt and only the approved one runs", async () => {
    const key = canaryItem("API_KEY")
    /** Whether the prompt shows exactly this command. */
    const asksFor = (params: unknown, command: ReadonlyArray<string>) =>
      JSON.stringify(parsePrompt(shownPrompt(params)).argv) === JSON.stringify(command)
    const server = await startServer({
      seed: seedOf(key.item),
      elicitation: {
        answers: [
          (params) => ({
            action: "accept",
            content: { approve: asksFor(params, touch(first)) },
          }),
          (params) => ({
            action: "accept",
            content: { approve: asksFor(params, touch(first)) },
          }),
        ],
      },
    })
    const first = join(server.dir, "first")
    const second = join(server.dir, "second")
    const [r1, r2] = await Promise.all([
      server.callTool("run", { command: touch(first), env: { TOKEN: "API_KEY" } }),
      server.callTool("run", { command: touch(second), env: { TOKEN: "API_KEY" } }),
    ])
    expect(isError(r1 as CallToolResult)).toBe(false)
    expect(resultText(r2 as CallToolResult)).toMatch(/did not confirm/)
    expect(existsSync(first)).toBe(true)
    expect(existsSync(second)).toBe(false)
  })

  // -------------------------------------------------------------------------
  // Links (C2, C4, P1)
  // -------------------------------------------------------------------------

  /** Agents holds NPM (as `npm`), Personal holds the link targets. */
  const linkState = (npm: SeedItem, targets: ReadonlyArray<SeedItem>): SeedState => ({
    vaults: { Agents: [npm], Personal: targets, Private: [canaryItem("bank", ["password"]).item] },
  })

  it("C2 P1 S8: at the prompt no link vault was touched; after approval only the configured vault and the link's vault are, and one item is read", async () => {
    const target = makeCanary("npm")
    let atPrompt: ReadonlyArray<ReadonlyArray<string>> | undefined
    const server = await startServer({
      linkVaults: ["Personal", "Work"],
      seed: linkState(linkedItem("NPM", { value: "op://Personal/npm/token" }), [
        { title: "npm", fields: { token: target, other: makeCanary("other") } },
      ]),
      elicitation: {
        answers: [
          (_params, ctx) => {
            atPrompt = ctx.opLog().map((r) => r.argv)
            return { action: "accept", content: { approve: true } }
          },
        ],
      },
    })
    const out = output(
      await server.callTool("run", {
        command: js("process.stdout.write(process.env.T ?? '')"),
        env: { T: "NPM" },
      }),
    )
    expect(out.stdout).toBe("[secret:NPM]")
    expect((atPrompt ?? []).length).toBeGreaterThan(0)
    for (const argv of atPrompt ?? []) {
      expect(isMetadataOnlyOpCall(argv), argv.join(" ")).toBe(true)
      if (argv[0] === "item") expect(vaultOf(argv), argv.join(" ")).toBe("Agents")
    }
    const itemCalls = server.opLog().filter((r) => r.argv[0] === "item")
    for (const rec of itemCalls) {
      expect(["Agents", "Personal"], rec.argv.join(" ")).toContain(vaultOf(rec.argv))
    }
    const gets = itemCalls.filter((r) => r.argv[1] === "get")
    expect(gets).toHaveLength(1)
    expect(vaultOf(gets[0]?.argv ?? [])).toBe("Personal")
    expect(itemCalls.some((r) => vaultOf(r.argv) === "Personal" && r.argv[1] === "list")).toBe(true)
  })

  const changes: ReadonlyArray<{
    readonly title: string
    readonly before: SeedItem
    readonly after: SeedItem
  }> = [
    {
      title: "a value replaced",
      before: { title: "NPM", fields: { value: makeCanary("plain") } },
      after: { title: "NPM", fields: { value: makeCanary("replacement") } },
    },
    {
      title: "a link added",
      before: { title: "NPM", fields: { value: makeCanary("plain") } },
      after: linkedItem("NPM", { value: "op://Personal/npm/token" }),
    },
    {
      title: "a link removed",
      before: linkedItem("NPM", { value: "op://Personal/npm/token" }),
      after: { title: "NPM", fields: { value: makeCanary("plain") } },
    },
    {
      title: "a link retargeted",
      before: linkedItem("NPM", { value: "op://Personal/npm/token" }),
      after: linkedItem("NPM", { value: "op://Personal/npm2/token" }),
    },
  ]

  for (const { title, before, after } of changes) {
    it(`C4: ${title} while the prompt is open runs nothing`, async () => {
      const targets: ReadonlyArray<SeedItem> = [
        { title: "npm", fields: { token: makeCanary("t1") } },
        { title: "npm2", fields: { token: makeCanary("t2") } },
      ]
      let server: E2EServer | undefined
      server = await startServer({
        linkVaults: ["Personal"],
        seed: linkState(before, targets),
        elicitation: {
          answers: [
            () => {
              if (server !== undefined) editItem(server, "NPM", linkState(after, targets))
              return { action: "accept", content: { approve: true } }
            },
          ],
        },
      })
      const sentinel = join(server.dir, "sentinel")
      const result = await server.callTool("run", { command: touch(sentinel), env: { T: "NPM" } })
      expect(resultText(result)).toBe("Secret NPM changed after you approved. Nothing was run.")
      expect(existsSync(sentinel)).toBe(false)
      // A plain field's item says itself that it changed; a link is checked
      // before anything is read.
      if (before.tags === undefined) expect(resolvedItemIds(server)).toHaveLength(1)
      else expectNoValueRead(server)
      expect(server.transcript.stderr()).not.toContain("op://")
    })
  }

  it("L4 C2: a link whose target item is gone fails after approval with fixed text; nothing runs", async () => {
    const server = await startServer({
      linkVaults: ["Personal"],
      seed: linkState(linkedItem("NPM", { value: "op://Personal/gone/token" }), []),
      elicitation: { answers: [APPROVE] },
    })
    const sentinel = join(server.dir, "sentinel")
    const result = await server.callTool("run", { command: touch(sentinel), env: { T: "NPM" } })
    expect(resultText(result)).toBe(
      "Secret NPM field value is a link to an item that was not found. Nothing was run.",
    )
    expect(existsSync(sentinel)).toBe(false)
    expectNoValueRead(server)
  })
})

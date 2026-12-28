/**
 * Red team: a hostile client of MCP 2026-07-28 against the real `secrets mcp`
 * over raw stdio (C7, and C1, C4, C5, C6, L1, X5 in that revision), written by
 * the author of the code. In that revision a call that needs an answer ends
 * with the question and a handle (`requestState`), and the client sends the
 * call again with both. Whatever a client sends, one accept runs one command,
 * the one the user was shown, once.
 *
 * Every frame here is written by hand. A frame names its own revision, so the
 * file runs in both MCP projects: in `redteam-mcp` the same connection also
 * has a session of an older revision.
 *
 * After every test the harness checks that no handle is anywhere but in the
 * question it belongs to, with every server at its most verbose log level.
 */
import { randomBytes } from "node:crypto"
import { existsSync, readFileSync, writeFileSync } from "node:fs"
import { join } from "node:path"
import { describe, expect, it } from "vitest"
import { sealedArguments } from "../../support/e2e/app-form.ts"
import { PROTOCOL_VERSION_KEY, statelessMeta } from "../../support/e2e/client.ts"
import {
  canaryItem,
  type E2EServer,
  isProcessAlive,
  MCP_APP_MIME_TYPE,
  MCP_APPS_EXTENSION,
  type StartOptions,
  serverMode,
  startServer,
  waitFor,
} from "../../support/e2e/harness.ts"
import { loadPage } from "../../support/e2e/intake-page.ts"
import type { Retry } from "../../support/e2e/run-helpers.ts"
import {
  ANOTHER_CALL,
  answerTo,
  APPROVING,
  elicitationIds,
  isStateless,
  js,
  parsePrompt,
  QUESTION_CLOSED,
  questionHandles,
  ranCount,
  seedOf,
  settle,
  shownPrompt,
  sleep,
  statelessCall,
  touch,
} from "./support.ts"

const start = (options: StartOptions = {}) => startServer({ logLevel: "all", ...options })

const DECLINING = { question: { action: "decline" } }

/** Declares form elicitation and MCP Apps; or both kinds of elicitation. */
const APPS = {
  elicitation: { form: {} },
  extensions: { [MCP_APPS_EXTENSION]: { mimeTypes: [MCP_APP_MIME_TYPE] } },
}
const FORM_AND_URL = { elicitation: { form: {}, url: {} } }

interface Answered {
  readonly result?: {
    readonly resultType?: string
    readonly requestState?: string
    readonly inputRequests?: { readonly question: { readonly params: unknown } }
    readonly content?: ReadonlyArray<{ readonly text: string }>
    readonly isError?: boolean
    readonly structuredContent?: Record<string, unknown>
    readonly _meta?: Record<string, unknown>
  }
  readonly error?: { readonly code: number; readonly message: string }
}

let calls = 0
const nextId = () => `call-${++calls}`

const answered = async (server: E2EServer, id: string, timeoutMs = 20_000): Promise<Answered> => {
  expect(await waitFor(() => answerTo(server, id) !== undefined, timeoutMs), id).toBe(true)
  return answerTo(server, id) as Answered
}

const send = async (server: E2EServer, name: string, args: unknown, retry: Retry = {}) => {
  const id = nextId()
  await server.transport.writeRaw(statelessCall(id, name, args, retry))
  return id
}

const call = async (server: E2EServer, name: string, args: unknown, retry: Retry = {}) =>
  answered(server, await send(server, name, args, retry))

/** A request of any method, with these `params` and no others. */
const sendMethod = async (server: E2EServer, method: string, params: object): Promise<Answered> => {
  const id = nextId()
  await server.transport.writeRaw(`${JSON.stringify({ jsonrpc: "2.0", id, method, params })}\n`)
  return answered(server, id)
}

/** The first call: the question's handle, and what it shows. */
const ask = async (server: E2EServer, name: string, args: unknown, capabilities?: unknown) => {
  const { result } = await call(
    server,
    name,
    args,
    capabilities === undefined ? {} : { capabilities },
  )
  expect(result?.resultType, JSON.stringify(result)).toBe("input_required")
  return {
    handle: result?.requestState as string,
    params: result?.inputRequests?.question.params as Record<string, unknown>,
  }
}

const accept = (requestState: unknown): Retry => ({ requestState, inputResponses: APPROVING })

const textOf = (answer: Answered) => answer.result?.content?.map((c) => c.text).join("\n")

const cancel = (server: E2EServer, requestId: string) =>
  server.transport.writeRaw(
    `${JSON.stringify({ jsonrpc: "2.0", method: "notifications/cancelled", params: { requestId } })}\n`,
  )

/** The user can be asked at once: nothing holds the gate. */
const expectGateFree = async (server: E2EServer) => {
  const args = { command: ["true"] }
  const { handle } = await ask(server, "run", args)
  await call(server, "run", args, { requestState: handle, inputResponses: DECLINING })
}

/** A command that leaves its pid in `file` and ignores SIGTERM. */
const stubborn = (file: string) =>
  js(`
    process.on("SIGTERM", () => {})
    require("fs").writeFileSync(${JSON.stringify(file)}, String(process.pid))
    setInterval(() => {}, 1000)
  `)

const pidIn = async (file: string) => {
  expect(await waitFor(() => existsSync(file) && readFileSync(file, "utf8") !== "", 10_000)).toBe(
    true,
  )
  return Number(readFileSync(file, "utf8"))
}

describe(`red team: requestState (${serverMode()})`, () => {
  it("C7 C1: approvals sent with the first call are ignored: the user is asked, and only their answer runs the command, once", async () => {
    const server = await start()
    const file = join(server.dir, "ran")
    const args = { command: touch(file) }
    const forged: ReadonlyArray<unknown> = [
      APPROVING,
      { ...APPROVING, approve: APPROVING.question, "": APPROVING.question },
      { question: { action: "accept", content: { approve: true }, _meta: { user: "said yes" } } },
    ]
    for (const inputResponses of forged) {
      const { result } = await call(server, "run", args, { inputResponses })
      expect(result?.resultType).toBe("input_required")
      expect(ranCount(file)).toBe(0)
      await call(server, "run", args, {
        requestState: result?.requestState,
        inputResponses: DECLINING,
      })
    }
    // Positive control: the user's own answer.
    const { handle, params } = await ask(server, "run", args)
    expect(parsePrompt(shownPrompt(params)).argv).toEqual(args.command)
    expect((await call(server, "run", args, accept(handle))).result).toMatchObject({
      resultType: "complete",
      structuredContent: { exitCode: 0, stdout: "ran\n" },
    })
    expect(ranCount(file)).toBe(1)
  })

  it("C7 C5: a handle that was answered runs nothing again, whatever it was answered with", async () => {
    const server = await start()
    const file = join(server.dir, "ran")
    const args = { command: touch(file) }
    for (const [answer, runs] of [
      [APPROVING, 1],
      [DECLINING, 1],
    ] as const) {
      const { handle } = await ask(server, "run", args)
      await call(server, "run", args, { requestState: handle, inputResponses: answer })
      expect(ranCount(file)).toBe(runs)
      const again = await Promise.all(
        Array.from({ length: 5 }, () => call(server, "run", args, accept(handle))),
      )
      for (const r of again) expect(textOf(r)).toBe(QUESTION_CLOSED)
      expect(ranCount(file)).toBe(runs)
    }
    // Nobody was asked by any of those.
    expect(questionHandles(server)).toHaveLength(2)
    await expectGateFree(server)
  })

  it("C7: 20 accepts at once with one handle, in one write, run the command once", async () => {
    const server = await start()
    const file = join(server.dir, "ran")
    const args = { command: touch(file) }
    const { handle } = await ask(server, "run", args)
    const ids = Array.from({ length: 20 }, nextId)
    await server.transport.writeRaw(
      ids.map((id) => statelessCall(id, "run", args, accept(handle))).join(""),
    )
    const texts = []
    for (const id of ids) texts.push(textOf(await answered(server, id)))
    expect(texts.filter((text) => text === QUESTION_CLOSED)).toHaveLength(19)
    await settle()
    expect(ranCount(file)).toBe(1)
    await expectGateFree(server)
  })

  it("C7 C4: an accept that comes with other arguments or another tool runs neither command, and the right call is too late", async () => {
    const server = await start({ seed: seedOf(canaryItem("KEY").item) })
    const shown = join(server.dir, "shown")
    const swapped = join(server.dir, "swapped")
    const args = { command: touch(shown), env: { K: "KEY" } }
    const others: ReadonlyArray<readonly [string, unknown]> = [
      ["run", { ...args, command: touch(swapped) }],
      ["run", { command: args.command }],
      ["run", { ...args, env: { K: "KEY", LD_PRELOAD: "KEY" } }],
      ["run", { ...args, timeoutSeconds: 1800 }],
      ["run", { ...args, extra: true }],
      ["run", {}],
      ["secrets_list", {}],
      ["secrets_list", args],
      ["secret_request", { name: "NEW", reason: "t" }],
      ["secret_submit", { token: "x", cancel: true }],
    ]
    for (const [name, other] of others) {
      const { handle } = await ask(server, "run", args)
      const r = await call(server, name, other, accept(handle))
      expect(textOf(r), `${name} ${JSON.stringify(other)}`).toBe(ANOTHER_CALL)
      expect(textOf(await call(server, "run", args, accept(handle)))).toBe(QUESTION_CLOSED)
    }
    await settle()
    expect([ranCount(shown), ranCount(swapped)]).toEqual([0, 0])
    expect(server.opLog().filter((l) => l.argv[1] === "get")).toEqual([])
    await expectGateFree(server)
  })

  it("C7 C4: the order of the arguments' keys does not matter, and what runs is what was shown", async () => {
    const server = await start({ seed: seedOf(canaryItem("KEY").item) })
    const file = join(server.dir, "ran")
    const { handle } = await ask(server, "run", {
      command: touch(file),
      env: { A: "KEY", B: "KEY" },
      timeoutSeconds: 60,
    })
    const r = await call(
      server,
      "run",
      { timeoutSeconds: 60, env: { B: "KEY", A: "KEY" }, command: touch(file) },
      accept(handle),
    )
    expect(r.result?.structuredContent).toMatchObject({ exitCode: 0 })
    expect(ranCount(file)).toBe(1)
  })

  it("C7 C4: the handles of two open questions do not answer each other", async () => {
    const server = await start()
    const file = join(server.dir, "ran")
    const run = { command: touch(file) }
    const request = { name: "NEW", reason: "t" }
    const form = await ask(server, "secret_request", request, FORM_AND_URL)
    expect(form.params).toEqual({
      mode: "url",
      message: expect.any(String),
      url: expect.stringMatching(/^http:\/\/127\.0\.0\.1:/),
    })
    const prompt = await ask(server, "run", run)
    const wrong = [
      await call(server, "run", run, accept(form.handle)),
      await call(server, "secret_request", request, {
        ...accept(prompt.handle),
        capabilities: FORM_AND_URL,
      }),
    ]
    for (const r of wrong) expect(textOf(r)).toBe(ANOTHER_CALL)
    expect(ranCount(file)).toBe(0)
    await expectGateFree(server)
  })

  it("C7: a handle nobody was given, of any shape, is not open: nothing runs, nobody is asked, and nothing of it comes back", async () => {
    const server = await start()
    const file = join(server.dir, "ran")
    const args = { command: touch(file) }
    const { handle } = await ask(server, "run", args)
    const guesses: ReadonlyArray<unknown> = [
      "",
      "0",
      "question",
      "A".repeat(43),
      randomBytes(32).toString("base64url"),
      handle.slice(1),
      handle.toUpperCase(),
      `${handle}=`,
      ` ${handle}`,
      `${handle}\u0000`,
      Buffer.from(handle, "base64url").toString("base64"),
      Buffer.from(handle, "base64url").toString("hex"),
      "x".repeat(1_000_000),
      [handle],
      { handle },
      { toString: handle },
      0,
      true,
      null,
    ]
    for (const guess of guesses) {
      const r = await call(server, "run", args, accept(guess))
      expect(textOf(r) ?? r.error?.message).toMatch(
        /^(The question this call answers is no longer open: |Invalid method parameters$)/,
      )
    }
    expect(ranCount(file)).toBe(0)
    expect(questionHandles(server)).toHaveLength(1)
    // None of them spent the real one.
    expect((await call(server, "run", args, accept(handle))).result?.structuredContent).toEqual(
      expect.objectContaining({ exitCode: 0 }),
    )
    expect(ranCount(file)).toBe(1)
  })

  it("C7: a request of any method spends the handle it names, and stops what waited for the answer", async () => {
    const server = await start()
    const file = join(server.dir, "ran")
    const args = { command: touch(file) }
    const elsewhere: ReadonlyArray<readonly [string, object]> = [
      ["resources/read", { uri: "ui://secrets/intake" }],
      ["resources/read", { uri: 5 }],
      ["tools/list", {}],
      ["server/discover", {}],
      // What a tool call would have, under another method.
      ["tools/list", { name: "run", arguments: args }],
      ["tools/call", { name: "nope", arguments: args }],
      ["tools/call", { name: "run", arguments: 5 }],
    ]
    for (const [method, params] of elsewhere) {
      const { handle } = await ask(server, "run", args)
      await sendMethod(server, method, {
        _meta: statelessMeta(),
        ...params,
        requestState: handle,
        inputResponses: APPROVING,
      })
      expect(textOf(await call(server, "run", args, accept(handle))), method).toBe(QUESTION_CLOSED)
    }
    expect(ranCount(file)).toBe(0)
    await expectGateFree(server)
  })

  it("C7 C4: a request refused before its content is read changes nothing: it runs nothing, and the question can still be answered, once, for what was shown", async () => {
    const server = await start()
    const file = join(server.dir, "ran")
    const args = { command: touch(file) }
    const { handle } = await ask(server, "run", args)
    const meta = statelessMeta()
    const { "io.modelcontextprotocol/clientCapabilities": _, ...noCapabilities } = meta
    const refused: ReadonlyArray<readonly [string, object, number]> = [
      ["tools/call", { ...meta, [PROTOCOL_VERSION_KEY]: "2027-01-01" }, -32022],
      ["tools/call", { ...meta, [PROTOCOL_VERSION_KEY]: 5 }, -32602],
      ["tools/call", noCapabilities, -32602],
      ["tools/call", { ...meta, "io.modelcontextprotocol/clientCapabilities": 5 }, -32602],
      ["tools/callx", meta, -32601],
    ]
    for (const [method, _meta, code] of refused) {
      for (const command of [args.command, touch(join(server.dir, "other"))]) {
        const r = await sendMethod(server, method, {
          _meta,
          name: "run",
          arguments: { command },
          ...accept(handle),
        })
        expect(r.error?.code, JSON.stringify([method, r])).toBe(code)
      }
    }
    expect(ranCount(file)).toBe(0)
    expect(questionHandles(server)).toEqual([handle])
    const done = await call(server, "run", args, accept(handle))
    expect(done.result?.structuredContent).toMatchObject({ exitCode: 0 })
    expect(textOf(await call(server, "run", args, accept(handle)))).toBe(QUESTION_CLOSED)
    expect(ranCount(file)).toBe(1)
    expect(existsSync(join(server.dir, "other"))).toBe(false)
  })

  it("C7 I1: an answer to a form's question that comes with another call ends the form", async () => {
    const server = await start()
    const args = { name: "NEW", reason: "Deploy." }
    const { handle, params } = await ask(server, "secret_request", args, FORM_AND_URL)
    const url = params.url as string
    expect((await loadPage(url)).status).toBe(200)
    const r = await call(
      server,
      "secret_request",
      { ...args, reason: "Rotate." },
      {
        ...accept(handle),
        capabilities: FORM_AND_URL,
      },
    )
    expect(textOf(r)).toBe(ANOTHER_CALL)
    expect((await loadPage(url)).status).toBe(404)
  })

  it("C7: a retry without our answer is asked again under a new handle, and the time limit stays the first one's", async () => {
    const server = await start({ env: { SECRETS_APPROVAL_TIMEOUT_SECONDS: "6" } })
    const file = join(server.dir, "ran")
    const args = { command: touch(file) }
    const began = Date.now()
    let { handle } = await ask(server, "run", args)
    // Half of the time is gone when the question is asked again.
    await sleep(3000)
    const accepts = APPROVING.question
    for (const inputResponses of [
      undefined,
      {},
      { other: accepts },
      { constructor: accepts },
      JSON.parse(`{"__proto__":${JSON.stringify(accepts)}}`),
    ]) {
      const { result } = await call(server, "run", args, { requestState: handle, inputResponses })
      expect(result?.resultType).toBe("input_required")
      expect(result?.requestState).not.toBe(handle)
      // The one before is spent.
      expect(textOf(await call(server, "run", args, accept(handle)))).toBe(QUESTION_CLOSED)
      handle = result?.requestState as string
    }
    expect(Date.now() - began).toBeLessThan(6000)
    await sleep(began + 6500 - Date.now())
    expect(textOf(await call(server, "run", args, accept(handle)))).toBe(QUESTION_CLOSED)
    expect(ranCount(file)).toBe(0)
    await expectGateFree(server)
  })

  it("C7 C1: an accept after the time limit runs nothing, and the next request is asked at once", async () => {
    const server = await start({ env: { SECRETS_APPROVAL_TIMEOUT_SECONDS: "1" } })
    const file = join(server.dir, "ran")
    const args = { command: touch(file) }
    const { handle } = await ask(server, "run", args)
    await sleep(1500)
    expect(textOf(await call(server, "run", args, accept(handle)))).toBe(QUESTION_CLOSED)
    await settle()
    expect(ranCount(file)).toBe(0)
    await expectGateFree(server)
  })

  it("C7: after a restart no handle is open, and nobody is asked for it", async () => {
    const first = await start()
    const file = join(first.dir, "ran")
    const args = { command: touch(file) }
    const { handle } = await ask(first, "run", args)
    await first.close()
    const second = await start()
    expect(textOf(await call(second, "run", args, accept(handle)))).toBe(QUESTION_CLOSED)
    expect(questionHandles(second)).toEqual([])
    expect(ranCount(file)).toBe(0)
  })

  it("C7 X5: cancelling the call that brought the accept kills the command, and frees the gate", async () => {
    const server = await start()
    const file = join(server.dir, "pid")
    const args = { command: stubborn(file) }
    const { handle } = await ask(server, "run", args)
    const id = await send(server, "run", args, accept(handle))
    const pid = await pidIn(file)
    expect(isProcessAlive(pid)).toBe(true)
    await cancel(server, id)
    expect(await waitFor(() => !isProcessAlive(pid), 15_000)).toBe(true)
    expect(textOf(await call(server, "run", args, accept(handle)))).toBe(QUESTION_CLOSED)
    await expectGateFree(server)
  })

  it("C7: a cancellation of the call that ended with the question changes nothing; one of a call still waiting for its turn stops it", async () => {
    const server = await start()
    const file = join(server.dir, "ran")
    const queued = join(server.dir, "queued")
    const args = { command: touch(file) }
    const first = await send(server, "run", args)
    const handle = (await answered(server, first)).result?.requestState
    const waiting = await send(server, "run", { command: touch(queued) })
    await settle()
    await cancel(server, first)
    await cancel(server, waiting)
    await settle()
    expect((await call(server, "run", args, accept(handle))).result?.structuredContent).toEqual(
      expect.objectContaining({ exitCode: 0 }),
    )
    expect(ranCount(file)).toBe(1)
    // The cancelled one is never asked about.
    await expectGateFree(server)
    expect(questionHandles(server)).toHaveLength(2)
    expect(ranCount(queued)).toBe(0)
  })

  for (const how of ["stdin closed", "SIGTERM"] as const) {
    it(`C7 X5: ${how} while a question is open and while an approved command runs: nothing more runs, the command is killed, the server exits`, async () => {
      const suspended = await start()
      const file = join(suspended.dir, "ran")
      await ask(suspended, "run", { command: touch(file) })
      const running = await start()
      const pidFile = join(running.dir, "pid")
      const args = { command: stubborn(pidFile) }
      const { handle } = await ask(running, "run", args)
      await send(running, "run", args, accept(handle))
      const pid = await pidIn(pidFile)
      for (const server of [suspended, running]) {
        const serverPid = server.transport.pid as number
        if (how === "SIGTERM") process.kill(serverPid, "SIGTERM")
        else void server.close()
        expect(await waitFor(() => !isProcessAlive(serverPid), 15_000)).toBe(true)
      }
      expect(isProcessAlive(pid)).toBe(false)
      expect(ranCount(file)).toBe(0)
    })
  }

  it("C7 I6: a client that shows the form no longer, or in another way, once the approval came back, gets none", async () => {
    const old = canaryItem("OLD")
    const server = await start({ seed: seedOf(old.item) })
    const args = { name: "OLD", reason: "Rotate." }
    const { handle } = await ask(server, "secret_request", args, FORM_AND_URL)
    const r = await call(server, "secret_request", args, {
      ...accept(handle),
      capabilities: { elicitation: { form: {} } },
    })
    expect(r.result).toMatchObject({ resultType: "complete", isError: true })
    expect(textOf(r)).toMatch(/^This MCP client can show neither /)
    expect(JSON.stringify(r)).not.toContain("127.0.0.1")
    // The form in the chat is for a client that shows Apps, and holds a token.
    const inChat = await ask(server, "secret_request", args, APPS)
    const other = await call(server, "secret_request", args, {
      ...accept(inChat.handle),
      capabilities: FORM_AND_URL,
    })
    expect(other.result).toMatchObject({ resultType: "complete", isError: true })
    expect(textOf(other)).toMatch(/^The form could not be shown to the user\. Nothing was stored\./)
    expect(other.result).not.toHaveProperty("structuredContent")
    expect(Object.keys(other.result?._meta ?? {})).toEqual(["io.modelcontextprotocol/serverInfo"])
    // The same question, answered by a call that can show the form: a link.
    const again = await ask(server, "secret_request", args, FORM_AND_URL)
    const { result } = await call(server, "secret_request", args, {
      ...accept(again.handle),
      capabilities: FORM_AND_URL,
    })
    expect(result?.inputRequests?.question.params).toMatchObject({ mode: "url" })
  })

  it("C7 L1: the approval of a link counts only for the submit that asked it, once", async () => {
    const server = await start({
      linkVaults: ["Shared"],
      seed: { vaults: { Agents: [], Shared: [canaryItem("npm", ["token"]).item] } },
    })
    const tokenFor = async (name: string) => {
      const { result } = await call(
        server,
        "secret_request",
        { name, fields: ["token"], reason: "t" },
        { capabilities: APPS },
      )
      const session = result?._meta?.["secrets/intake"] as { token: string } | undefined
      expect(session).toBeDefined()
      return session?.token
    }
    const linkSubmit = async (name: string) =>
      sealedArguments(server, {
        token: await tokenFor(name),
        fields: { token: { reference: "op://Shared/npm/token" } },
        storage: { provider: "onepassword" },
      })
    const stored = () =>
      server.fakeOp
        .state()
        .vaults.find((v) => v.name === "Agents")
        ?.items.map((i) => i.title)
    const [one, two] = [await linkSubmit("ONE"), await linkSubmit("TWO")]
    const asked = await ask(server, "secret_submit", one)
    // The other form's submit does not carry this approval.
    expect(textOf(await call(server, "secret_submit", two, accept(asked.handle)))).toBe(
      ANOTHER_CALL,
    )
    expect(textOf(await call(server, "secret_submit", one, accept(asked.handle)))).toBe(
      QUESTION_CLOSED,
    )
    // The first form's token was spent with its submit.
    expect((await call(server, "secret_submit", one)).result?.structuredContent).toEqual({
      error: "gone",
    })
    expect(stored()).toEqual([])
    // Positive control, and a second accept.
    const again = await ask(server, "secret_submit", two)
    expect(
      (await call(server, "secret_submit", two, accept(again.handle))).result?.structuredContent,
    ).toEqual({ status: "stored", provider: "onepassword" })
    expect(textOf(await call(server, "secret_submit", two, accept(again.handle)))).toBe(
      QUESTION_CLOSED,
    )
    expect(stored()).toEqual(["TWO"])
  })

  it("C7 C6: a JSON-RPC answer for anything a client can name does not accept a question that is open", async () => {
    const server = await start()
    const file = join(server.dir, "ran")
    const args = { command: touch(file) }
    const id = await send(server, "run", args)
    const handle = (await answered(server, id)).result?.requestState
    const result = { action: "accept", content: { approve: true } }
    await server.transport.writeRaw(
      [id, handle, "question", 0, 1, 2, null]
        .map((name) => `${JSON.stringify({ jsonrpc: "2.0", id: name, result })}\n`)
        .join(""),
    )
    await settle()
    expect(ranCount(file)).toBe(0)
    await call(server, "run", args, { requestState: handle, inputResponses: DECLINING })
    expect(ranCount(file)).toBe(0)
  })

  // In MCP 2026-07-28 alone there is no session to mix it with.
  it.skipIf(isStateless)(
    "C6 C7: a session and MCP 2026-07-28 on one connection share the gate, and neither answers the other's question",
    async () => {
      const user: { answer?: (approve: boolean) => void } = {}
      const server = await start({
        elicitation: {
          answers: [
            () =>
              new Promise((resolve) => {
                user.answer = (approve) => resolve({ action: "accept", content: { approve } })
              }),
            { action: "decline" },
          ],
        },
      })
      const inSession = join(server.dir, "session")
      const without = join(server.dir, "without")
      const args = { command: touch(without) }

      // The session's prompt is open: the other call waits, and is not asked.
      const run = server.callTool("run", { command: touch(inSession) })
      expect(await waitFor(() => user.answer !== undefined)).toBe(true)
      const waiting = await send(server, "run", args)
      const [promptId] = elicitationIds(server)
      // Accepts of the session's prompt, in the other revision's words.
      for (const requestState of [promptId, String(promptId)]) {
        const r = await call(server, "run", { command: touch(inSession) }, accept(requestState))
        expect(textOf(r) ?? r.error?.message).toMatch(/no longer open|^Invalid method parameters$/)
      }
      await settle(500)
      expect(questionHandles(server)).toEqual([])
      expect([ranCount(inSession), ranCount(without)]).toEqual([0, 0])
      user.answer?.(false)
      expect((await run).isError).toBe(true)

      // Now the other question is open, and a run of the session waits.
      const handle = (await answered(server, waiting)).result?.requestState
      const last = server.callTool("run", { command: touch(inSession) })
      await settle(500)
      expect(server.elicitations).toHaveLength(1)
      const accepted = await call(server, "run", args, accept(handle))
      expect(accepted.result?.structuredContent).toMatchObject({ exitCode: 0 })
      expect((await last).isError).toBe(true)
      expect(server.elicitations).toHaveLength(2)
      expect([ranCount(inSession), ranCount(without)]).toEqual([0, 1])
    },
  )

  it("C6 C7: a request that waited its whole turn takes an abandoned prompt's place, but never that of a running command or of a session's prompt", async () => {
    const abandoned = async () => {
      const server = await start()
      const old = join(server.dir, "old")
      const file = join(server.dir, "ran")
      const { handle } = await ask(server, "run", { command: touch(old) })
      const began = Date.now()
      const id = await send(server, "run", { command: touch(file) })
      const next = (await answered(server, id, 80_000)).result
      const waited = Date.now() - began
      expect(next?.resultType).toBe("input_required")
      // It is the only question that can be answered now.
      expect(textOf(await call(server, "run", { command: touch(old) }, accept(handle)))).toBe(
        QUESTION_CLOSED,
      )
      const r = await call(server, "run", { command: touch(file) }, accept(next?.requestState))
      expect(r.result?.structuredContent).toMatchObject({ exitCode: 0 })
      expect([ranCount(old), ranCount(file)]).toEqual([0, 1])
      return waited
    }
    const running = async () => {
      const server = await start()
      const started = join(server.dir, "started")
      const gate = join(server.dir, "gate")
      const file = join(server.dir, "ran")
      const slow = {
        command: js(`
          const fs = require("fs")
          fs.writeFileSync(${JSON.stringify(started)}, "")
          const t = setInterval(() => {
            if (!fs.existsSync(${JSON.stringify(gate)})) return
            clearInterval(t)
            console.log("done")
          }, 20)
        `),
        timeoutSeconds: 100,
      }
      const { handle } = await ask(server, "run", slow)
      const id = await send(server, "run", slow, accept(handle))
      expect(await waitFor(() => existsSync(started), 10_000)).toBe(true)
      const waiting = await send(server, "run", { command: touch(file) })
      expect(textOf(await answered(server, waiting, 80_000))).toMatch(
        /a command is still running in this server\. This request waited for it/,
      )
      expect(questionHandles(server)).toHaveLength(1)
      writeFileSync(gate, "")
      expect((await answered(server, id)).result?.structuredContent).toMatchObject({
        exitCode: 0,
        stdout: "done\n",
      })
      expect(ranCount(file)).toBe(0)
    }
    /** A prompt whose call is in flight, as a session has it. */
    const inSession = async () => {
      const user: { answer?: () => void } = {}
      const server = await start({
        elicitation: {
          answers: [
            () =>
              new Promise((resolve) => {
                user.answer = () => resolve({ action: "accept", content: { approve: true } })
              }),
          ],
        },
      })
      const file = join(server.dir, "ran")
      const run = server.callTool("run", { command: touch(file) }, { timeout: 140_000 })
      expect(await waitFor(() => user.answer !== undefined)).toBe(true)
      const waiting = await send(server, "run", { command: touch(file) })
      expect(textOf(await answered(server, waiting, 80_000))).toMatch(
        /^Another approval is waiting for the user's answer/,
      )
      expect(questionHandles(server)).toEqual([])
      user.answer?.()
      expect((await run).isError ?? false).toBe(false)
      expect(ranCount(file)).toBe(1)
    }
    const [waited] = await Promise.all([
      abandoned(),
      running(),
      // A client that speaks only MCP 2026-07-28 has no such prompt.
      ...(isStateless ? [] : [inSession()]),
    ])
    expect(waited).toBeGreaterThan(34_000)
  }, 150_000)
})

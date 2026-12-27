/**
 * Secret intake end to end: `secret_request`, `secret_submit` and the MCP App
 * resource on the real `secrets mcp` over stdio, with the official SDK client
 * acting as an MCP Apps host or as a URL-elicitation client, the fake `op`
 * as 1Password and, in URL mode, the real localhost server started by the
 * real binary.
 *
 * After every test the harness scans every byte the server wrote, and every
 * `secret_submit` the client sent (I12), for every canary, and checks that every form-mode elicitation asked only for the
 * boolean `approve` (I8).
 */
import { randomBytes } from "node:crypto"
import { existsSync } from "node:fs"
import type { CallToolResult } from "@modelcontextprotocol/sdk/types.js"
import { Effect } from "effect"
import { describe, expect, it } from "vitest"
import { LOCAL_EXPIRY_POLICY } from "../../src/domain/storage.ts"
import * as LocalStore from "../../src/provider/local/LocalStore.ts"
import { makeCanary } from "../support/canary.ts"
import { type FormContent, sealedArguments, submitForm } from "../support/e2e/app-form.ts"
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
import * as Page from "../support/e2e/intake-page.ts"
import { longBlock, shortParts, shownPrompt } from "../support/e2e/prompt.ts"
import {
  APPROVE,
  DECLINE,
  itemOf,
  js,
  linkTag,
  ok,
  QUESTION_CLOSED,
  questionIn,
  rawMeta,
  settle,
  sleep,
} from "../support/e2e/run-helpers.ts"
import {
  isMetadataOnlyOpCall,
  type LogRecord,
  type SeedItem,
  type SeedState,
  vaultOf,
} from "../support/fake-op/index.ts"
import { sealFor } from "../support/intake/seal.ts"
import { assertNoLeaks, scanForLeaks } from "../support/leak-scanner.ts"

const META_KEY = "secrets/intake"

interface AppSession {
  readonly token: string
  /** I12: what the App seals its submit for. */
  readonly submitKey: string
  readonly name: string
  readonly fields: ReadonlyArray<string>
  readonly reason: string
  readonly expiresAt: number
  readonly overwrite: boolean
}

/**
 * Accepts a link only when the server has withdrawn it, or if it cannot (MCP
 * 2026-07-28) when the form's time, `ttl` seconds, is over.
 */
const answersLate = async (ttl: number, signal: AbortSignal) => {
  await Promise.race([
    sleep(isStateless ? (ttl + 1) * 1000 : 15_000),
    new Promise((done) => signal.addEventListener("abort", done)),
  ])
  return { action: "accept" as const }
}

const status = (r: CallToolResult): unknown =>
  (r.structuredContent as { status?: unknown } | undefined)?.status

const appSession = (r: CallToolResult): AppSession => {
  const session = (r._meta as Record<string, unknown> | undefined)?.[META_KEY]
  expect(session, "the result's _meta carries the session").toBeDefined()
  return session as AppSession
}

const request = (
  server: E2EServer,
  args: Record<string, unknown>,
  options?: Parameters<E2EServer["callTool"]>[2],
) => server.callTool("secret_request", args, options)

/** I11: what the App sends with the harness's default store (1Password, which does not expire). */
const ONEPASSWORD = { provider: "onepassword" } as const

/**
 * `secret_submit` as the App sends it: a cancel, or what the user entered,
 * sealed (I12). `fields` without `storage` gets the harness default's choice
 * (`ONEPASSWORD`), as the App sends it when the user keeps the preselection.
 * Pass `storage` to send another choice; `submitRaw` sends the arguments
 * exactly as given.
 */
const submit = (server: E2EServer, args: FormContent) =>
  "cancel" in args ? submitRaw(server, args) : submitForm(server, { storage: ONEPASSWORD, ...args })

const submitRaw = (server: E2EServer, args: Record<string, unknown>) =>
  server.callTool("secret_submit", args)

/** I2, I11: the App's stored result with the harness default store. */
const STORED_1P = { status: "stored", provider: "onepassword" }

/**
 * A user who accepts too late for an approval timeout of 1 s: once the server
 * has withdrawn the prompt, or after 2.5 s in MCP 2026-07-28, where it cannot.
 */
const tooLate: ElicitationAnswer = (_params, { signal }) =>
  new Promise((resolve) => {
    const accept = () => resolve({ action: "accept", content: { approve: true } })
    signal.addEventListener("abort", accept)
    if (isStateless) setTimeout(accept, 2500)
  })

const writes = (server: E2EServer): ReadonlyArray<LogRecord> =>
  server
    .opLog()
    .filter((r) => r.argv[0] === "item" && (r.argv[1] === "create" || r.argv[1] === "edit"))

/** Field label -> { type, matches } without ever printing a value. */
const fieldsOf = (server: E2EServer, title: string, expected: Record<string, string>) => {
  const item = itemOf(server, title)
  expect(item, `item ${title}`).toBeDefined()
  const out: Record<string, { type: string; matches: boolean }> = {}
  for (const f of item?.fields ?? []) {
    const label = f.label
    if (label === undefined || !(label in expected)) continue
    out[label] = { type: f.type, matches: f.value === expected[label] }
  }
  return out
}

type FrameLike = Record<string, unknown> & {
  readonly method?: string
  readonly result?: Record<string, unknown>
}

/**
 * I5: every place the token appears in what the server emitted, except the
 * allowed one (`_meta["secrets/intake"]` of a tool result, or the `url` of a
 * URL-mode elicitation). Also counts raw occurrences on stdout against the
 * allowed ones, and scans all of stderr.
 */
const tokenElsewhere = (server: E2EServer, token: string): ReadonlyArray<string> => {
  const problems: Array<string> = []
  const stdout = server.transcript.stdout()
  let allowed = 0
  for (const line of stdout.split("\n")) {
    if (line === "") continue
    const frame = JSON.parse(line) as FrameLike
    const meta = frame.result?._meta as Record<string, unknown> | undefined
    const session = meta?.[META_KEY] as { token?: unknown } | undefined
    if (session?.token === token) {
      allowed++
      const { [META_KEY]: _, ...restMeta } = meta as Record<string, unknown>
      const stripped = { ...frame, result: { ...frame.result, _meta: restMeta } }
      if (scanForLeaks(JSON.stringify(stripped), [token]).length > 0) {
        problems.push("token in a tool result outside _meta")
      }
      continue
    }
    const asked = questionIn(frame)
    if (asked?.params.mode === "url") {
      const { url } = asked.params
      if (typeof url === "string" && url.endsWith(`/s/${token}`)) {
        allowed++
        const stripped = [asked.rest, { ...asked.params, url: "" }]
        if (scanForLeaks(JSON.stringify(stripped), [token]).length > 0) {
          problems.push("token in an elicitation outside its url")
        }
        continue
      }
    }
    if (scanForLeaks(line, [token]).length > 0)
      problems.push(`token in a frame: ${frame.method ?? "result"}`)
  }
  if (stdout.split(token).length - 1 !== allowed)
    problems.push("token appears more often than allowed")
  if (scanForLeaks(server.transcript.bytes("stderr"), [token]).length > 0) {
    problems.push("token on stderr")
  }
  return problems
}

describe(`secret intake (${serverMode()})`, () => {
  // -------------------------------------------------------------------------
  // MCP App mode
  // -------------------------------------------------------------------------

  it("I2/I5/S5/S6/S7: App mode, full flow: token only in _meta, values to op over stdin, then run masks them", async () => {
    const server = await startServer({
      apps: true,
      logLevel: "all",
      elicitation: { answers: [APPROVE] },
    })
    const username = makeCanary("appuser")
    const password = makeCanary("apppass")

    const requested = ok(
      await request(server, {
        name: "NEW_LOGIN",
        fields: ["username", "password"],
        reason: "Deploy the staging database.",
      }),
    )
    expect(status(requested)).toBe("pending")
    const session = appSession(requested)
    expect(session.token).toMatch(/^[A-Za-z0-9_-]{43}$/)
    expect(session).toMatchObject({
      name: "NEW_LOGIN",
      fields: ["username", "password"],
      reason: "Deploy the staging database.",
      overwrite: false,
    })
    // I5: the token is nowhere the model may read.
    expect(JSON.stringify(requested.content)).not.toContain(session.token)
    expect(JSON.stringify(requested.structuredContent)).not.toContain(session.token)
    expect(resultText(requested)).toContain("NEW_LOGIN")
    expect(resultText(requested)).toMatch(/form .* is now shown to the user/)
    // Nothing is written before the user submits.
    expect(writes(server)).toEqual([])

    // The App resource, as a host reads it.
    const resource = await server.client.readResource({ uri: "ui://secrets/intake" })
    expect(resource.contents).toHaveLength(1)
    const content = resource.contents[0] as { mimeType?: string; text?: string; _meta?: unknown }
    expect(content.mimeType).toBe("text/html;profile=mcp-app")
    expect(content.text?.startsWith("<!doctype html>")).toBe(true)
    expect(content._meta).toEqual({ ui: { prefersBorder: true } })

    // The App submits through the host: the user unticked "Secret" for the username.
    const submitted = ok(
      await submit(server, {
        token: session.token,
        fields: {
          username: { value: username, sensitive: false },
          password: { value: password, sensitive: true },
        },
      }),
    )
    expect(submitted.structuredContent).toEqual(STORED_1P)
    assertNoLeaks("secret_submit result", JSON.stringify(submitted))

    // The fake op saw one create, in the configured vault, values on stdin only.
    const [create, ...more] = writes(server)
    expect(more).toEqual([])
    expect(create?.argv.slice(0, 2)).toEqual(["item", "create"])
    expect(create?.argv[create.argv.indexOf("--vault") + 1]).toBe("Agents")
    expect(create?.stdin).toContain(username)
    expect(create?.stdin).toContain(password)
    expect(create?.argv.join(" ")).not.toContain(username)
    expect(fieldsOf(server, "NEW_LOGIN", { username, password })).toEqual({
      username: { type: "STRING", matches: true },
      password: { type: "CONCEALED", matches: true },
    })

    // The same token is single-use.
    const again = ok(
      await submit(server, {
        token: session.token,
        fields: {
          username: { value: username, sensitive: false },
          password: { value: password, sensitive: true },
        },
      }),
    )
    expect(again.structuredContent).toEqual({ error: "gone" })
    expect(writes(server)).toHaveLength(1)

    // Listed with the user's sensitivity choices, never values.
    const listed = ok(await server.callTool("secrets_list"))
    expect(listed.structuredContent).toMatchObject({
      secrets: [
        {
          name: "NEW_LOGIN",
          fields: [
            { name: "password", sensitive: true },
            { name: "username", sensitive: false },
          ],
        },
      ],
    })

    // Usable right away; the output is masked.
    const ran = ok(
      await server.callTool("run", {
        command: js("console.log(process.env.U + ' ' + process.env.P)"),
        env: { U: "NEW_LOGIN.username", P: "NEW_LOGIN.password" },
      }),
    )
    expect((ran.structuredContent as { stdout: string }).stdout).toBe(
      "[secret:NEW_LOGIN.username] [secret:NEW_LOGIN.password]\n",
    )

    await server.close()
    expect(tokenElsewhere(server, session.token)).toEqual([])
  })

  it("I1: App mode, Cancel through secret_submit ends the session; nothing is written", async () => {
    const server = await startServer({ apps: true })
    const session = appSession(ok(await request(server, { name: "TO_CANCEL", reason: "test" })))
    const cancelled = ok(await submit(server, { token: session.token, cancel: true }))
    expect(cancelled.structuredContent).toEqual({ status: "cancelled" })
    const late = ok(
      await submit(server, {
        token: session.token,
        fields: { value: { value: makeCanary("late"), sensitive: true } },
      }),
    )
    expect(late.structuredContent).toEqual({ error: "gone" })
    expect(writes(server)).toEqual([])
    expect(itemOf(server, "TO_CANCEL")).toBeUndefined()
  })

  it("I5: unknown, expired, used and cancelled tokens are indistinguishable through secret_submit; the token never reaches a log", async () => {
    const TTL_SECONDS = 3
    const server = await startServer({
      apps: true,
      logLevel: "all",
      env: { SECRETS_INTAKE_TTL_SECONDS: String(TTL_SECONDS) },
    })
    const fieldsFor = (label: string) => ({ value: { value: makeCanary(label), sensitive: true } })
    const used = appSession(ok(await request(server, { name: "USED", reason: "t" })))
    const cancelled = appSession(ok(await request(server, { name: "CANCELLED", reason: "t" })))
    const expiring = appSession(ok(await request(server, { name: "EXPIRING", reason: "t" })))
    expect(
      ok(await submit(server, { token: used.token, fields: fieldsFor("used1") })).structuredContent,
    ).toEqual(STORED_1P)
    expect(
      ok(await submit(server, { token: cancelled.token, cancel: true })).structuredContent,
    ).toEqual({ status: "cancelled" })

    const strip = (r: CallToolResult) => ({
      content: r.content,
      structuredContent: r.structuredContent,
      isError: r.isError ?? false,
      _meta: r._meta,
    })
    const unknownToken = Page.challenge() // 43 base64url characters, like a real token
    const submits = [
      await submit(server, { token: used.token, fields: fieldsFor("used2") }),
      await submit(server, { token: cancelled.token, fields: fieldsFor("cancelled") }),
      await submit(server, { token: unknownToken, fields: fieldsFor("unknown") }),
      await submit(server, { token: "short", fields: fieldsFor("short") }),
    ]
    const cancels = [
      await submit(server, { token: used.token, cancel: true }),
      await submit(server, { token: cancelled.token, cancel: true }),
      await submit(server, { token: unknownToken, cancel: true }),
    ]
    // Let the third session expire (nothing observable happens at expiry).
    await sleep(TTL_SECONDS * 1000 + 500)
    submits.push(await submit(server, { token: expiring.token, fields: fieldsFor("expired") }))
    cancels.push(await submit(server, { token: expiring.token, cancel: true }))

    for (const r of submits) expect(strip(r)).toEqual(strip(submits[0] as CallToolResult))
    for (const r of cancels) expect(strip(r)).toEqual(strip(submits[0] as CallToolResult))
    expect((submits[0] as CallToolResult).structuredContent).toEqual({ error: "gone" })
    expect(writes(server)).toHaveLength(1)

    await server.close()
    for (const s of [used, cancelled, expiring]) expect(tokenElsewhere(server, s.token)).toEqual([])
    // --log-level all did log the intake lifecycle (the check above is not vacuous).
    expect(server.transcript.stderr()).toMatch(/intake: session \d+ ended \(stored\)/)
  })

  it("S1/I2/I12: secret_submit with malformed shapes holding canaries, in the clear or sealed, at --log-level all, leaks nothing and stores nothing", async () => {
    const server = await startServer({ apps: true, logLevel: "all", plainSubmits: true })
    const session = appSession(
      ok(await request(server, { name: "MALFORMED", fields: ["value"], reason: "t" })),
    )
    const c = (label: string) => makeCanary(label)
    let deep: unknown = c("deep")
    for (let i = 0; i < 64; i++) deep = { a: [deep] }
    const shapes: ReadonlyArray<Record<string, unknown>> = [
      { token: c("astoken"), fields: { value: { value: c("v1"), sensitive: true } } },
      { token: { nested: c("tokenobj") }, fields: { value: { value: c("v2"), sensitive: true } } },
      { token: session.token, fields: c("fieldsstring") },
      { token: session.token, fields: [c("fieldsarray")] },
      { token: session.token, fields: { value: c("entrystring") } },
      { token: session.token, fields: { value: { value: c("v3"), sensitive: "yes" } } },
      { token: session.token, fields: { value: { value: [c("v4")], sensitive: true } } },
      {
        token: session.token,
        fields: { value: { value: c("v5"), sensitive: true, extra: c("x") } },
      },
      {
        token: session.token,
        fields: { value: { value: c("v6"), sensitive: true } },
        extra: c("e"),
      },
      { token: session.token, fields: { value: { value: deep, sensitive: true } } },
      { token: session.token, fields: { [c("keyname")]: { value: c("v7"), sensitive: true } } },
      { token: session.token, fields: { value: { value: `${c("nul")}\u0000`, sensitive: true } } },
      { token: session.token, fields: { value: { value: `${c("lone")}\uD800`, sensitive: true } } },
      { token: session.token, cancel: c("cancelvalue") },
      {
        token: session.token,
        cancel: true,
        fields: { value: { value: c("v8"), sensitive: true } },
      },
      { fields: { value: { value: c("v9"), sensitive: true } } },
      // I11: storage choices that are not the session's are refused and never echoed.
      { token: session.token, fields: { value: { value: c("v10"), sensitive: true } } },
      {
        token: session.token,
        fields: { value: { value: c("v11"), sensitive: true } },
        storage: { provider: c("provider") },
      },
      {
        token: session.token,
        fields: { value: { value: c("v12"), sensitive: true } },
        storage: { provider: "onepassword", ttlSeconds: 3600 },
      },
      {
        token: session.token,
        fields: { value: { value: c("v13"), sensitive: true } },
        storage: { provider: "local", ttlSeconds: 3600 },
      },
      {
        token: session.token,
        fields: { value: { value: c("v14"), sensitive: true } },
        storage: { provider: "onepassword", note: c("note") },
      },
    ]
    for (const shape of shapes) {
      // I12: in the clear, one fixed answer whatever the shape and the token.
      const plain = await submitRaw(server, shape)
      expect(plain.isError ?? false, resultText(plain)).toBe(false)
      expect(plain.structuredContent).toEqual({ error: "invalid", fields: {} })
      assertNoLeaks("secret_submit result", JSON.stringify(plain))
      // Sealed for the session, the server reads the shape itself.
      if (typeof shape.token !== "string") continue
      const sealed = await submitForm(server, shape as FormContent)
      expect(sealed.isError ?? false, resultText(sealed)).toBe(false)
      const { error } = sealed.structuredContent as { error?: string }
      expect(error).toBe(shape.token === session.token ? "invalid" : "gone")
      assertNoLeaks("secret_submit result", JSON.stringify(sealed))
    }
    expect(writes(server)).toEqual([])

    // Below the SDK: arguments that are not an object, and a frame that is not JSON.
    const before = server.transcript.stdout().length
    await server.transport.writeRaw(
      `${JSON.stringify({
        jsonrpc: "2.0",
        id: "raw-1",
        method: "tools/call",
        params: { ...rawMeta(), name: "secret_submit", arguments: c("rawargs") },
      })}\n`,
    )
    await server.transport.writeRaw(
      `${JSON.stringify({
        jsonrpc: "2.0",
        id: "raw-2",
        method: "tools/call",
        params: {
          ...rawMeta(),
          name: "secret_submit",
          arguments: { token: [c("rawtoken")], fields: 1 },
        },
      })}\n`,
    )
    await server.transport.writeRaw(
      `{"jsonrpc":"2.0","id":"raw-3","method":"tools/call","params":{"name":"secret_submit","arguments":{"token":"x","fields":{"value":{"value":"${c("broken")}"\n`,
    )
    expect(
      await waitFor(() => {
        const out = server.transcript.stdout().slice(before)
        return out.includes('"raw-1"') && out.includes('"raw-2"')
      }),
    ).toBe(true)
    // Effect answers the non-object arguments with a generic InvalidParams and
    // the broken line with a JSON-RPC parse error (id null); neither quotes input.
    const answered = server.transcript.stdout().slice(before)
    expect(answered).toContain(
      '"id":"raw-1","error":{"code":-32602,"message":"Invalid method parameters"}',
    )
    expect(answered).toContain('"id":null,"error":{"code":-32700,"message":"Parse error"}')
    // The session survived all of it and still works.
    const value = c("good")
    const stored = ok(
      await submit(server, { token: session.token, fields: { value: { value, sensitive: true } } }),
    )
    expect(stored.structuredContent).toEqual(STORED_1P)
    expect(writes(server)).toHaveLength(1)
    expect(fieldsOf(server, "MALFORMED", { credential: value })).toEqual({
      credential: { type: "CONCEALED", matches: true },
    })
  })

  it("I12: a submit in the clear stores nothing, whatever its token, and leaves the session to the user", async () => {
    const server = await startServer({ apps: true, plainSubmits: true })
    const session = appSession(ok(await request(server, { name: "PLAIN", reason: "t" })))
    const fields = { value: { value: makeCanary("plain"), sensitive: true } }
    const sealed = sealedArguments(server, { token: session.token, fields, storage: ONEPASSWORD })
    const answers = []
    for (const args of [
      { token: session.token, fields, storage: ONEPASSWORD },
      { token: session.token, fields },
      { ...sealed, fields },
      { ...sealed, storage: ONEPASSWORD },
      { token: Page.challenge(), fields, storage: ONEPASSWORD },
    ]) {
      const { content, structuredContent } = await submitRaw(server, args)
      answers.push({ content, structuredContent })
    }
    expect(answers[0]?.structuredContent).toEqual({ error: "invalid", fields: {} })
    // A live token and a made-up one get the same answer (I5).
    for (const answer of answers) expect(answer).toEqual(answers[0])
    expect(writes(server)).toEqual([])
    expect(ok(await submitRaw(server, sealed)).structuredContent).toEqual(STORED_1P)
    expect(writes(server)).toHaveLength(1)
  })

  it("I12: a sealed submit that was changed, sealed for another key or token, or cut short is refused without detail; the session still stores", async () => {
    const server = await startServer({ apps: true, logLevel: "all" })
    const session = appSession(ok(await request(server, { name: "TAMPERED", reason: "t" })))
    const other = appSession(ok(await request(server, { name: "OTHER", reason: "t" })))
    const value = makeCanary("kept")
    const content = {
      fields: { value: { value, sensitive: true } },
      storage: ONEPASSWORD,
    }
    const { token, sealed } = sealedArguments(server, { token: session.token, ...content })
    const { sealed: othersSubmit } = sealedArguments(server, { token: other.token, ...content })
    const flip = (text: string, at: number) =>
      `${text.slice(0, at)}${text[at] === "A" ? "B" : "A"}${text.slice(at + 1)}`
    expect(session.submitKey).not.toBe(other.submitKey)
    const refusals = []
    for (const bad of [
      othersSubmit,
      sealFor(other.submitKey, token, content),
      sealFor(session.submitKey, other.token, content),
      sealFor(session.submitKey, token, content, { aad: "" }),
      sealFor(session.submitKey, token, content, { info: "" }),
      { ...sealed, ct: flip(sealed.ct, 200) },
      { ...sealed, ct: sealed.ct.slice(0, -4) },
      { ...sealed, ct: "" },
      { ...sealed, enc: flip(sealed.enc, 20) },
      { ...sealed, enc: sealed.enc.slice(0, -2) },
      { ...sealed, enc: othersSubmit.enc },
    ]) {
      const r = ok(await submitRaw(server, { token, sealed: bad }))
      refusals.push({ content: r.content, structuredContent: r.structuredContent })
    }
    expect(refusals[0]?.structuredContent).toEqual({ error: "invalid", fields: {} })
    for (const refusal of refusals) expect(refusal).toEqual(refusals[0])
    expect(writes(server)).toEqual([])
    expect(ok(await submitRaw(server, { token, sealed })).structuredContent).toEqual(STORED_1P)
    // Kept by a client and sent again, it is worth nothing.
    expect(ok(await submitRaw(server, { token, sealed })).structuredContent).toEqual({
      error: "gone",
    })
    expect(writes(server)).toHaveLength(1)
    expect(fieldsOf(server, "TAMPERED", { credential: value })).toEqual({
      credential: { type: "CONCEALED", matches: true },
    })
  })

  it("I8: no client capability for a form: fixed guidance, no session, no op call at all", async () => {
    for (const elicitation of [{ supported: false }, { modes: ["form"] as const }]) {
      const server = await startServer({ elicitation })
      const r = await request(server, {
        name: "MANUAL_LOGIN",
        fields: ["username", "password"],
        reason: "t",
      })
      expect(r.isError).toBe(true)
      const text = resultText(r)
      expect(text).toContain('in the vault "Agents"')
      expect(text).toContain("titled exactly MANUAL_LOGIN")
      expect(text).toContain('"username", "password"')
      expect(text).toContain("Nothing was stored")
      expect(server.opLog()).toEqual([])
      expect(server.elicitations).toEqual([])
    }
  })

  it("I1: at most 8 requests pending; cancelling one makes room", async () => {
    const server = await startServer({ apps: true })
    const sessions: Array<AppSession> = []
    for (let i = 0; i < 8; i++) {
      sessions.push(appSession(ok(await request(server, { name: `PENDING_${i}`, reason: "t" }))))
    }
    const refused = await request(server, { name: "PENDING_8", reason: "t" })
    expect(refused.isError).toBe(true)
    expect(resultText(refused)).toMatch(/Too many secret requests.*at most 8/)
    expect(refused._meta?.[META_KEY]).toBeUndefined()
    ok(await submit(server, { token: (sessions[0] as AppSession).token, cancel: true }))
    ok(await request(server, { name: "PENDING_8", reason: "t" }))
  })

  it("P2: hostile secret_request arguments are refused before any op call, without quoting them", async () => {
    const server = await startServer({ apps: true })
    const canary = makeCanary("hostilearg")
    for (const args of [
      { name: `X${canary}`, reason: "t" },
      { name: "OK", fields: [canary], reason: "t" },
      { name: "OK", fields: ["value", "value"], reason: "t" },
      { name: "OK", fields: [], reason: "t" },
      { name: "OK", reason: "" },
      { name: "OK", reason: "x".repeat(1001) },
      { name: "OK", reason: "t", sensitive: false },
      { name: "OK", reason: "t", [canary]: 1 },
    ]) {
      const r = await request(server, args)
      expect(r.isError, JSON.stringify(Object.keys(args))).toBe(true)
      expect(resultText(r)).toMatch(/Nothing was stored\.$/)
      assertNoLeaks("secret_request error", JSON.stringify(r))
    }
    expect(server.opLog()).toEqual([])
  })

  // -------------------------------------------------------------------------
  // URL mode (the real localhost server, started by the real binary)
  // -------------------------------------------------------------------------

  /** The client is told that the form is done. MCP 2026-07-28 has neither the id nor the notification. */
  const expectCompleted = async (server: E2EServer, elicitationId: string) => {
    if (isStateless) {
      expect(elicitationId).toBe("")
      await settle()
      expect(server.elicitationCompletes()).toEqual([])
    } else {
      expect(await waitFor(() => server.elicitationCompletes().includes(elicitationId))).toBe(true)
    }
  }

  /** A scripted user who accepts the URL elicitation; exposes the URL and its id. */
  const urlUser = () => {
    let resolve: (v: { url: string; elicitationId: string; message: string }) => void = () => {}
    const seen = new Promise<{ url: string; elicitationId: string; message: string }>((r) => {
      resolve = r
    })
    const answer: ElicitationAnswer = (params) => {
      const p = params as { url?: string; elicitationId?: string; message?: string; mode?: string }
      expect(p.mode).toBe("url")
      resolve({ url: p.url ?? "", elicitationId: p.elicitationId ?? "", message: p.message ?? "" })
      return { action: "accept" }
    }
    return { answer, seen }
  }

  it("I2/I5/I10: URL mode, full flow over HTTP as the page does it: hello proof, submit, authenticated reply, then run", async () => {
    const user = urlUser()
    const server = await startServer({
      logLevel: "all",
      elicitation: { modes: ["form", "url"], answers: [user.answer, APPROVE] },
    })
    const value = makeCanary("urlvalue")
    const pending = request(server, { name: "URL_TOKEN", reason: "Call the staging API." })
    const { url, elicitationId, message } = await user.seen
    expect(url).toMatch(/^http:\/\/127\.0\.0\.1:\d+\/s\/[A-Za-z0-9_-]{43}$/)
    expect(message).toContain("URL_TOKEN")
    expect(message).not.toContain(url)
    expect(elicitationId).not.toContain(url.slice(-43))

    const page = await Page.loadPage(url)
    expect(page.status).toBe(200)
    expect(page.session).toMatchObject({ name: "URL_TOKEN", fields: ["value"], overwrite: false })
    const hi = await Page.hello(page)
    expect(hi.status).toBe(200)
    expect(hi.body.status).toBe("ready")
    expect(hi.proves("ready")).toBe(true)
    // I5: to the in-chat form's tool the page's token is an unknown one.
    const viaTool = await submitRaw(server, { token: url.slice(-43), cancel: true })
    expect(ok(viaTool).structuredContent).toEqual({ error: "gone" })
    const sent = await Page.submit(page, { value: { value, sensitive: true } })
    expect(sent.status).toBe(200)
    expect(sent.body.status).toBe("stored")
    expect(sent.proves("stored")).toBe(true)
    assertNoLeaks("intake reply", sent.raw)

    const result = ok(await pending)
    expect(status(result)).toBe("stored")
    expect(resultText(result)).toContain('Use it in run as "URL_TOKEN"')
    expect(result._meta?.[META_KEY]).toBeUndefined()
    await expectCompleted(server, elicitationId)

    // The used link is dead, and indistinguishable from any unknown one (I5).
    const after = await Page.loadPage(url)
    const unknown = await Page.loadPage(url.replace(/[A-Za-z0-9_-]{43}$/, Page.challenge()))
    expect(after.status).toBe(404)
    expect(after.html.replace(/nonce-[^']+|nonce="[^"]+"/g, "")).toBe(
      unknown.html.replace(/nonce-[^']+|nonce="[^"]+"/g, ""),
    )

    const [create] = writes(server)
    expect(create?.argv.slice(0, 2)).toEqual(["item", "create"])
    expect(fieldsOf(server, "URL_TOKEN", { credential: value })).toEqual({
      credential: { type: "CONCEALED", matches: true },
    })
    const ran = ok(
      await server.callTool("run", {
        command: js("console.log(process.env.T)"),
        env: { T: "URL_TOKEN" },
      }),
    )
    expect((ran.structuredContent as { stdout: string }).stdout).toBe("[secret:URL_TOKEN]\n")

    await server.close()
    expect(tokenElsewhere(server, url.slice(-43))).toEqual([])
  })

  it("I2 S6: op killed while it stores: nobody is told that nothing was stored, and the secret, which is there, is found with secrets_list", async () => {
    const user = urlUser()
    const server = await startServer({
      env: { SECRETS_INTAKE_WAIT_SECONDS: "0" },
      elicitation: { modes: ["url"], answers: [user.answer] },
    })
    server.fakeOp.setFailMode("killed", "item create")
    ok(await request(server, { name: "LOST", reason: "t" }))
    const page = await Page.loadPage((await user.seen).url)
    await Page.hello(page)
    const typed = { value: { value: makeCanary("lost"), sensitive: true } }
    const sent = await Page.submit(page, typed)
    expect([sent.status, sent.body.error]).toEqual([504, "unconfirmed"])
    expect(sent.proves("unconfirmed")).toBe(true)
    const listed = ok(await server.callTool("secrets_list"))
    expect(JSON.stringify(listed.structuredContent)).toContain('"LOST"')
    // Trying again does not store it twice.
    expect((await Page.submit(page, typed)).body.error).toBe("exists")
    expect(writes(server)).toHaveLength(1)
  })

  it("I2 S6: the same in App mode: the form gets no outcome, and the text claims none", async () => {
    const server = await startServer({ apps: true })
    server.fakeOp.setFailMode("killed", "item create")
    const session = appSession(ok(await request(server, { name: "LOST", reason: "t" })))
    const fields = { value: { value: makeCanary("lost"), sensitive: true } }
    const r = ok(await submit(server, { token: session.token, fields }))
    expect(r.structuredContent).toBeUndefined()
    expect(resultText(r)).toBe("The result could not be confirmed.")
    expect(writes(server)).toHaveLength(1)
  })

  it("I1: URL mode, the user declines or cancels the link: the session ends, nothing is written", async () => {
    for (const action of ["decline", "cancel"] as const) {
      let url = ""
      const server = await startServer({
        elicitation: {
          modes: ["url"],
          answers: [
            (params) => {
              url = (params as { url: string }).url
              return { action }
            },
          ],
        },
      })
      const r = ok(await request(server, { name: "NOPE", reason: "t" }))
      expect(status(r)).toBe(action === "decline" ? "declined" : "cancelled")
      // The client may have answered by itself: not said to be the user's no.
      expect(resultText(r)).toMatch(
        /was (declined|dismissed), by the user or by the client without asking them\. Nothing was stored there\./,
      )
      expect((await Page.loadPage(url)).status).toBe(404)
      expect(writes(server)).toEqual([])
    }
  })

  // In MCP 2026-07-28 no call is in flight while the link is open (C7).
  it.skipIf(isStateless)(
    "I1: URL mode, a call cancelled while the link is open ends the form",
    async () => {
      const abort = new AbortController()
      const shown = { url: "", before: 0 }
      const server = await startServer({
        elicitation: {
          modes: ["url"],
          answers: [
            async (params, { signal }) => {
              shown.url = (params as { url: string }).url
              shown.before = (await Page.loadPage(shown.url)).status
              const withdrawn = new Promise((done) => signal.addEventListener("abort", done))
              abort.abort()
              await withdrawn
              return { action: "accept" }
            },
          ],
        },
      })
      await expect(
        server.callTool(
          "secret_request",
          { name: "GONE", reason: "t" },
          { signal: abort.signal, timeout: 20_000 },
        ),
      ).rejects.toThrow(/abort/i)
      expect(shown.before).toBe(200)
      await settle()
      expect((await Page.loadPage(shown.url)).status).toBe(404)
      expect(writes(server)).toEqual([])
    },
  )

  it("I1 C7: URL mode, a client that never answers for the form: its question ends with the form's own time", async () => {
    const began = Date.now()
    const server = await startServer({
      env: { SECRETS_INTAKE_TTL_SECONDS: "2" },
      elicitation: { modes: ["url"], answers: [(_, { signal }) => answersLate(2, signal)] },
    })
    const r = await request(server, { name: "LATE", reason: "t" })
    if (isStateless) {
      expect(resultText(r)).toBe(QUESTION_CLOSED)
    } else {
      expect(status(ok(r))).toBe("expired")
      // The server ended it, not the client's answer.
      expect(Date.now() - began).toBeLessThan(12_000)
    }
    expect(writes(server)).toEqual([])
  })

  it("I1 C7: URL mode, a secret stored in time, whose client answers after the form's time: the agent is told, or told to look", async () => {
    const value = makeCanary("late")
    const server = await startServer({
      // The store that needs no other process: storing must not take the form's time.
      providers: ["local"],
      env: { SECRETS_INTAKE_TTL_SECONDS: "6" },
      elicitation: {
        modes: ["url"],
        answers: [
          async (params, { signal }) => {
            const page = await Page.loadPage((params as { url: string }).url)
            await Page.hello(page)
            const sent = await Page.submit(page, { value: { value, sensitive: true } })
            expect(sent.body.status).toBe("stored")
            return answersLate(6, signal)
          },
        ],
      },
    })
    const r = await request(server, { name: "LATE", reason: "t" })
    if (isStateless) {
      expect(resultText(r)).toBe(QUESTION_CLOSED)
      expect(QUESTION_CLOSED).toContain("look with secrets_list before you ask again")
    } else {
      expect(status(ok(r))).toBe("stored")
    }
    expect(resultText(await server.callTool("secrets_list"))).toContain("LATE")
  })

  it("I1: URL mode, the user has stored the secret before the client answers: any answer reports it as stored", async () => {
    for (const action of ["accept", "decline", "cancel"] as const) {
      const value = makeCanary("early")
      const server = await startServer({
        elicitation: {
          modes: ["url"],
          answers: [
            // A client may answer only when the user says that they are done.
            async (params) => {
              const page = await Page.loadPage((params as { url: string }).url)
              await Page.hello(page)
              await Page.submit(page, { value: { value, sensitive: true } })
              return { action }
            },
          ],
        },
      })
      const r = ok(await request(server, { name: "EARLY", reason: "t" }))
      expect(status(r), action).toBe("stored")
      expect(resultText(r)).toContain('Use it in run as "EARLY"')
      expect(fieldsOf(server, "EARLY", { credential: value })).toEqual({
        credential: { type: "CONCEALED", matches: true },
      })
    }
  })

  it("I1: URL mode, a slow user: the call returns pending, the page still works, completion is notified later", async () => {
    const user = urlUser()
    const server = await startServer({
      env: { SECRETS_INTAKE_WAIT_SECONDS: "0" },
      elicitation: { modes: ["url"], answers: [user.answer] },
    })
    const r = ok(await request(server, { name: "SLOW", fields: ["api_key"], reason: "t" }))
    expect(status(r)).toBe("pending")
    expect(resultText(r)).toMatch(/has not finished yet/)
    const { url, elicitationId } = await user.seen
    expect(server.elicitationCompletes()).toEqual([])
    const page = await Page.loadPage(url)
    expect((await Page.hello(page)).proves("ready")).toBe(true)
    const sent = await Page.submit(page, {
      api_key: { value: makeCanary("slow"), sensitive: true },
    })
    expect(sent.proves("stored")).toBe(true)
    await expectCompleted(server, elicitationId)
    const listed = ok(await server.callTool("secrets_list"))
    expect(JSON.stringify(listed.structuredContent)).toContain('"SLOW"')
  })

  it("I1/I7: URL mode expiry: the call reports expired, the link is dead, completion is notified", async () => {
    const user = urlUser()
    const server = await startServer({
      env: { SECRETS_INTAKE_TTL_SECONDS: "2" },
      elicitation: { modes: ["url"], answers: [user.answer] },
    })
    const r = ok(await request(server, { name: "EXPIRES", reason: "t" }))
    expect(status(r)).toBe("expired")
    const { url, elicitationId } = await user.seen
    await expectCompleted(server, elicitationId)
    // I7: the server answered until the latest expiry it handed out, then stopped.
    const after = await Page.loadPage(url).then(
      (page) => page.status,
      () => "refused",
    )
    expect([404, "refused"]).toContain(after)
    expect(writes(server)).toEqual([])
  })

  it.each([
    ["stdin closed", "close"],
    ["SIGTERM", "SIGTERM"],
  ] as const)(
    "I1/I7/X5: server shutdown (%s) with a session pending and the page open: the listener goes away, nothing is stored",
    async (_label, how) => {
      const user = urlUser()
      const server = await startServer({
        env: { SECRETS_INTAKE_WAIT_SECONDS: "0" },
        elicitation: { modes: ["url"], answers: [user.answer] },
      })
      ok(await request(server, { name: "LEFT_OPEN", reason: "t" }))
      const { url } = await user.seen
      const page = await Page.loadPage(url)
      expect((await Page.hello(page)).proves("ready")).toBe(true)
      if (how === "close") await server.close()
      else process.kill(server.transport.pid as number, "SIGTERM")
      expect(await waitFor(() => server.transport.exitStatus !== undefined, 10_000)).toBe(true)
      expect(server.transport.exitStatus?.code).toBe(how === "close" ? 0 : 130)
      // The page's next request finds nothing listening (it would show "not running").
      await expect(
        Page.submit(page, { value: { value: makeCanary("afterexit"), sensitive: true } }),
      ).rejects.toThrow()
      expect(writes(server)).toEqual([])
    },
  )

  // -------------------------------------------------------------------------
  // I6: existing secrets
  // -------------------------------------------------------------------------

  const existing = () => canaryItem("EXISTING")

  /** The overwrite prompt: the whole request in the message, the explanations in the note. */
  const expectOverwritePrompt = (server: E2EServer) => {
    const [first] = server.elicitations
    const { message, note } = shownPrompt(first)
    expect(shortParts(message)).toEqual([
      'REPLACE `EXISTING` in 1Password `"Agents"`',
      "ASKS FOR `value`",
      "REMOVES none known, maybe more",
    ])
    expect(note).toBe(
      "Decline unless you see \u25A0 REPLACE and \u25A0 END above. " +
        "Submitting the form replaces the whole item: every other field on it is removed, also any not listed here. " +
        "1Password keeps the previous version in the item's history. " +
        "The agent wants new values: a form opens next. Nothing changes until you submit it. " +
        'To allow this, tick "Replace this secret" and accept.',
    )
    expect(first?.params).toMatchObject({
      requestedSchema: { properties: { approve: { title: "Replace this secret" } } },
    })
  }

  it.each([
    ["decline", { action: "decline" }, "declined"],
    ["cancel", { action: "cancel" }, "cancelled"],
    ["accept with approve: false", { action: "accept", content: { approve: false } }, "declined"],
    ["a JSON-RPC error", { action: "error" }, "exists"],
    [
      "a malformed reply",
      { action: "raw", result: { action: "accept", content: { approve: "yes" } } },
      "exists",
    ],
  ] as const)(
    "I6: existing secret, the user answers the overwrite prompt with %s: untouched, no form",
    async (_label, answer, expected) => {
      const seed = existing()
      const server = await startServer({
        apps: true,
        seed: { vaults: { Agents: [seed.item] } },
        elicitation: { answers: [answer as ElicitationAnswer] },
      })
      const call = request(server, { name: "EXISTING", reason: "Rotate it." })
      if (isStateless && answer.action === "error") {
        // MCP 2026-07-28 has no such reply: the client gives the call up.
        await expect(call).rejects.toThrow()
        await settle()
      } else {
        const r = ok(await call)
        expect(status(r)).toBe(expected)
        expect(resultText(r)).toMatch(/already exists and was not changed/)
        expect(r._meta?.[META_KEY]).toBeUndefined()
      }
      expectOverwritePrompt(server)
      expect(writes(server)).toEqual([])
      for (const rec of server.opLog()) expect(isMetadataOnlyOpCall(rec.argv)).toBe(true)
      expect(
        fieldsOf(server, "EXISTING", seed.values as Record<string, string>).value?.matches,
      ).toBe(true)
    },
  )

  it("I6: existing secret, no answer before the approval timeout: expired, untouched", async () => {
    const seed = existing()
    const server = await startServer({
      apps: true,
      seed: { vaults: { Agents: [seed.item] } },
      env: { SECRETS_APPROVAL_TIMEOUT_SECONDS: "1" },
      elicitation: {
        answers: [tooLate],
      },
    })
    const r = await request(server, { name: "EXISTING", reason: "t" })
    // MCP 2026-07-28: the user's answer comes when the question has gone.
    if (isStateless) expect(resultText(r)).toBe(QUESTION_CLOSED)
    else expect(status(ok(r))).toBe("expired")
    expect(writes(server)).toEqual([])
  })

  it("I6: existing secret and a client without form elicitation: a clear 'already exists' error", async () => {
    const seed = existing()
    const server = await startServer({
      apps: true,
      seed: { vaults: { Agents: [seed.item] } },
      elicitation: { supported: false },
    })
    const r = await request(server, { name: "EXISTING", reason: "t" })
    expect(r.isError).toBe(true)
    expect(resultText(r)).toMatch(
      /EXISTING already exists in 1Password\. This MCP client cannot ask/,
    )
    expect(r._meta?.[META_KEY]).toBeUndefined()
    expect(writes(server)).toEqual([])
  })

  it("I6: existing secret, the user approves: the form edits the item in place", async () => {
    const seed = existing()
    const server = await startServer({
      apps: true,
      seed: { vaults: { Agents: [seed.item] } },
      elicitation: { answers: [APPROVE] },
    })
    const id = itemOf(server, "EXISTING")?.id
    const r = ok(await request(server, { name: "EXISTING", reason: "Rotate it." }))
    expectOverwritePrompt(server)
    const session = appSession(r)
    expect(session.overwrite).toBe(true)
    const value = makeCanary("rotated")
    expect(
      ok(
        await submit(server, {
          token: session.token,
          fields: { value: { value, sensitive: true } },
        }),
      ).structuredContent,
    ).toEqual(STORED_1P)
    const [edit, ...more] = writes(server)
    expect(more).toEqual([])
    expect(edit?.argv.slice(0, 2)).toEqual(["item", "edit"])
    expect(edit?.argv.at(-1)).toBe(id)
    expect(itemOf(server, "EXISTING")?.id).toBe(id)
    // The seed is an API Credential: `value` is stored in its built-in `credential` field.
    expect(fieldsOf(server, "EXISTING", { credential: value })).toEqual({
      credential: { type: "CONCEALED", matches: true },
    })
  })

  /** A hand-made Login with a custom field that metadata cannot see. */
  const handMadeLogin = () => {
    const values = {
      username: makeCanary("loginuser"),
      password: makeCanary("loginpass"),
      recovery_codes: makeCanary("loginrecovery"),
    }
    const item: SeedItem = {
      title: "SITE_LOGIN",
      category: "LOGIN",
      fields: [
        {
          label: "username",
          value: values.username,
          type: "STRING",
          purpose: "USERNAME",
          id: "username",
        },
        {
          label: "password",
          value: values.password,
          type: "CONCEALED",
          purpose: "PASSWORD",
          id: "password",
        },
        { label: "recovery_codes", value: values.recovery_codes, type: "CONCEALED" },
      ],
    }
    return { item, values }
  }

  it("I6: an overwrite of part of an item says the whole item is replaced and names the fields known to be removed, in the prompt and the App form", async () => {
    const { item } = handMadeLogin()
    const server = await startServer({
      apps: true,
      seed: { vaults: { Agents: [item] } },
      elicitation: { answers: [APPROVE] },
    })
    const r = ok(
      await request(server, { name: "SITE_LOGIN", fields: ["password"], reason: "Rotated." }),
    )
    const { message, note } = shownPrompt(server.elicitations[0])
    expect(shortParts(message)?.slice(1)).toEqual([
      "ASKS FOR `password`",
      "REMOVES `username` and maybe more",
    ])
    expect(note).toContain("every other field on it is removed, also any not listed here")
    // Metadata only (S8): nothing was read to find the fields.
    for (const rec of server.opLog()) expect(isMetadataOnlyOpCall(rec.argv)).toBe(true)
    const session = appSession(r) as unknown as { overwrite: boolean; removedFields?: unknown }
    expect(session.overwrite).toBe(true)
    expect(session.removedFields).toEqual(["username"])
    // Model-visible parts do not carry the form's data beyond names.
    expect(JSON.stringify(r.content)).not.toContain("removedFields")
  })

  it("I6: URL mode: the localhost form gets the fields known to be removed", async () => {
    const { item } = handMadeLogin()
    const user = urlUser()
    const server = await startServer({
      seed: { vaults: { Agents: [item] } },
      elicitation: { modes: ["form", "url"], answers: [APPROVE, user.answer] },
    })
    const pending = request(server, { name: "SITE_LOGIN", fields: ["password"], reason: "t" })
    const { url } = await user.seen
    const page = await Page.loadPage(url)
    expect(page.session?.overwrite).toBe(true)
    expect(page.session?.removedFields).toEqual(["username"])
    expect((await Page.cancel(page)).proves("cancelled")).toBe(true)
    expect(status(ok(await pending))).toBe("cancelled")
  })

  it("I6/I8: URL mode, existing secret: the yes/no prompt comes first, then the link", async () => {
    const seed = existing()
    const user = urlUser()
    const server = await startServer({
      seed: { vaults: { Agents: [seed.item] } },
      elicitation: { modes: ["form", "url"], answers: [APPROVE, user.answer] },
    })
    const pending = request(server, { name: "EXISTING", reason: "t" })
    const { url } = await user.seen
    const page = await Page.loadPage(url)
    expect(page.session?.overwrite).toBe(true)
    expect((await Page.hello(page)).proves("ready")).toBe(true)
    expect(
      (
        await Page.submit(page, { value: { value: makeCanary("urlrotated"), sensitive: true } })
      ).proves("stored"),
    ).toBe(true)
    expect(status(ok(await pending))).toBe("stored")
    expect(server.elicitations.map((e) => (e.params as { mode?: string }).mode ?? "form")).toEqual([
      "form",
      "url",
    ])
    expect(writes(server).map((r) => r.argv[1])).toEqual(["edit"])
  })

  // -------------------------------------------------------------------------
  // Concurrency
  // -------------------------------------------------------------------------

  it("X6: secret_request while a run is executing waits for the run's lock; then works", async () => {
    const { item } = canaryItem("RUN_KEY")
    const server = await startServer({
      apps: true,
      seed: { vaults: { Agents: [item] } },
      elicitation: { answers: [APPROVE] },
    })
    const start = `${server.dir}/start`
    const end = `${server.dir}/end`
    const running = server.callTool("run", {
      command: js(
        `const fs = require("fs"); fs.writeFileSync(${JSON.stringify(start)}, "1"); ` +
          `setTimeout(() => { fs.writeFileSync(${JSON.stringify(end)}, "1") }, 1500)`,
      ),
      env: { K: "RUN_KEY" },
    })
    expect(await waitFor(() => existsSync(start), 10_000)).toBe(true)
    const r = ok(await request(server, { name: "DURING_RUN", reason: "t" }))
    // The metadata check took the same lock: it ran only after the command ended.
    expect(existsSync(end)).toBe(true)
    ok(await running)
    const session = appSession(r)
    expect(
      ok(
        await submit(server, {
          token: session.token,
          fields: { value: { value: makeCanary("duringrun"), sensitive: true } },
        }),
      ).structuredContent,
    ).toEqual(STORED_1P)
  })

  it("I1/I6: two requests for the same name: one stores, the other ends as exists", async () => {
    const server = await startServer({ apps: true })
    const [a, b] = await Promise.all([
      request(server, { name: "TWICE", reason: "t" }),
      request(server, { name: "TWICE", reason: "t" }),
    ])
    const ta = appSession(ok(a as CallToolResult)).token
    const tb = appSession(ok(b as CallToolResult)).token
    const results = await Promise.all(
      [ta, tb].map((token) =>
        submit(server, {
          token,
          fields: { value: { value: makeCanary("twice"), sensitive: true } },
        }),
      ),
    )
    const bodies = results.map((r) => JSON.stringify(r.structuredContent)).sort()
    expect(bodies).toEqual(['{"error":"exists"}', '{"status":"stored","provider":"onepassword"}'])
    expect(writes(server).filter((r) => r.argv[1] === "create")).toHaveLength(1)
  })

  it("I1: secret_submit racing a cancel: exactly one wins, and what is stored matches", async () => {
    const server = await startServer({ apps: true })
    for (let i = 0; i < 5; i++) {
      const session = appSession(ok(await request(server, { name: `RACE_${i}`, reason: "t" })))
      const [stored, cancelled] = await Promise.all([
        submit(server, {
          token: session.token,
          fields: { value: { value: makeCanary("race"), sensitive: true } },
        }),
        submit(server, { token: session.token, cancel: true }),
      ])
      const s1 = JSON.stringify(stored.structuredContent)
      const s2 = JSON.stringify(cancelled.structuredContent)
      const wins = [
        s1 === '{"status":"stored","provider":"onepassword"}',
        s2 === '{"status":"cancelled"}',
      ]
      expect(wins.filter(Boolean)).toHaveLength(1)
      expect(wins[0] ? s2 : s1).toBe('{"error":"gone"}')
      expect(itemOf(server, `RACE_${i}`) !== undefined).toBe(wins[0])
    }
  })
})

// ---------------------------------------------------------------------------
// L1: links. The user links a field to an existing item; nothing is stored
// until they approve the link prompt, which is asked only inside a tool call
// the client has in flight.
// ---------------------------------------------------------------------------

describe(`secret links (${serverMode()})`, () => {
  const LINK_VAULT = "Shared"
  /** A unique item title: the reference must never reach a result or a log (L3). */
  const uniqueItem = () => `lnk_${randomBytes(12).toString("hex")}`
  const linkSeed = (item: string): SeedState => ({
    vaults: {
      Agents: [],
      [LINK_VAULT]: [{ title: item, fields: { token: makeCanary("target") } }],
    },
  })

  type Prompt = { message: string; requestedSchema: { properties: { approve: { title: string } } } }

  /**
   * A scripted user who answers the link prompt with `answer`, recording the
   * prompt and a snapshot of the `op` calls made while it was open.
   */
  const linkUser = (answer: ElicitationAnswer) => {
    const seen: { prompt?: Prompt; opWhileOpen?: ReadonlyArray<LogRecord> } = {}
    const respond: ElicitationAnswer = async (params, context) => {
      seen.prompt = params as unknown as Prompt
      seen.opWhileOpen = context.opLog()
      if (typeof answer === "function") return answer(params, context)
      if (answer.action === "accept") return { action: "accept", content: answer.content }
      if (answer.action === "decline" || answer.action === "cancel")
        return { action: answer.action }
      throw new Error("unsupported scripted answer")
    }
    return { respond, seen }
  }

  /** A URL-mode user who accepts the link to the form and hands over its URL. */
  const formUser = () => {
    let resolve: (url: string) => void = () => {}
    const url = new Promise<string>((r) => {
      resolve = r
    })
    const answer: ElicitationAnswer = (params) => {
      resolve((params as { url?: string }).url ?? "")
      return { action: "accept" }
    }
    return { answer, url }
  }

  /**
   * A link prompt without the request, where the reference belongs: the
   * message, and the note (the checkbox's description) of a long one, which
   * repeats it (C3).
   */
  const withoutRequest = (params: Record<string, unknown>) => {
    const prompt = shownPrompt(params)
    const bare = structuredClone(params) as {
      message: string
      requestedSchema: { properties: { approve: { description: string } } }
    }
    bare.message = ""
    if (shortParts(prompt.message) === undefined) {
      longBlock(prompt)
      bare.requestedSchema.properties.approve.description = ""
    }
    return bare
  }

  /**
   * I2, L3: where the reference text appears in what the server emitted:
   * only in the request a form-mode elicitation (the link prompt) shows is it allowed.
   */
  const referenceElsewhere = (server: E2EServer, needle: string): ReadonlyArray<string> => {
    const problems: Array<string> = []
    for (const line of server.transcript.stdout().split("\n")) {
      if (line === "" || !line.includes(needle)) continue
      const frame = JSON.parse(line) as FrameLike
      const asked = questionIn(frame)
      const prompt =
        asked !== undefined && asked.params.mode !== "url"
          ? [asked.rest, withoutRequest(asked.params)]
          : undefined
      if (prompt === undefined || JSON.stringify(prompt).includes(needle)) {
        problems.push(`reference in a frame: ${frame.method ?? "result"}`)
      }
    }
    if (server.transcript.bytes("stderr").includes(needle)) problems.push("reference on stderr")
    for (const rec of server.opLog()) {
      if (rec.argv.join(" ").includes(needle)) problems.push("item name in op argv")
    }
    return problems
  }

  const linkTags = (server: E2EServer, title: string) =>
    (itemOf(server, title)?.tags ?? []).filter((t) => t.startsWith("secrets/link/"))

  const linkVaultCalls = (records: ReadonlyArray<LogRecord>) =>
    records.filter((r) => vaultOf(r.argv) === LINK_VAULT)

  it("I12: refusing, retrying, overwriting, linking and cancelling, a client that logs every secret_submit has no value, no reference and no length", async () => {
    const item = uniqueItem()
    const existing = canaryItem("ROTATED")
    const seed = linkSeed(item)
    const server = await startServer({
      apps: true,
      linkVaults: [LINK_VAULT],
      seed: { vaults: { ...seed.vaults, Agents: [existing.item] } },
      elicitation: { answers: [APPROVE, APPROVE] },
    })
    const open = async (name: string, field = "value") =>
      appSession(ok(await request(server, { name, fields: [field], reason: "t" }))).token
    const one = (value: string) => ({ value: { value, sensitive: true } })
    const send = async (content: FormContent) => ok(await submit(server, content)).structuredContent

    // Refused as too short, then corrected: a value of several lines.
    const lines = `${makeCanary("line1")}\n${makeCanary("line2")}\n`
    const retried = await open("RETRIED")
    expect(await send({ token: retried, fields: one("short") })).toEqual({
      error: "invalid",
      fields: { value: "too_short" },
    })
    expect(await send({ token: retried, fields: one(lines) })).toEqual(STORED_1P)
    expect(fieldsOf(server, "RETRIED", { credential: lines })).toEqual({
      credential: { type: "CONCEALED", matches: true },
    })
    // An approved overwrite.
    const fresh = makeCanary("fresh")
    expect(await send({ token: await open("ROTATED"), fields: one(fresh) })).toEqual(STORED_1P)
    expect(itemOf(server, "ROTATED")?.fields?.some((field) => field.value === fresh)).toBe(true)
    // An approved link.
    const reference = `op://${LINK_VAULT}/${item}/token`
    expect(
      await send({ token: await open("LINKED", "token"), fields: { token: { reference } } }),
    ).toEqual(STORED_1P)
    expect(itemOf(server, "LINKED")?.tags).toContain(linkTag("token", reference))
    // A cancel.
    expect(await send({ token: await open("LEFT"), cancel: true })).toEqual({ status: "cancelled" })

    const sent = server.transcript.submitFrames()
    const submits = sent.map(
      (frame) =>
        (JSON.parse(frame) as { params: { arguments: Record<string, unknown> } }).params.arguments,
    )
    // MCP 2026-07-28: the link's approval comes with the same submit, sent again.
    if (isStateless) expect(submits.splice(4, 1)).toEqual([submits[3]])
    expect(submits).toHaveLength(5)
    const [refused, stored, overwritten, linked, cancelled] = submits
    expect(scanForLeaks(sent.join("\n"))).toEqual([])
    for (const frame of sent) {
      expect(frame).not.toContain(item)
      // Whole JSON strings: a short word turns up in ciphertext by chance.
      expect(frame).not.toMatch(
        /"(fields|value|sensitive|reference|storage|provider|onepassword)\\?"/,
      )
      expect(frame).not.toContain("op://")
    }
    const lengthOf = (args: Record<string, unknown> | undefined) =>
      (args?.sealed as { ct: string } | undefined)?.ct.length
    for (const args of [refused, stored, overwritten, linked]) {
      expect(Object.keys(args ?? {}).sort()).toEqual(["sealed", "token"])
      expect(lengthOf(args)).toBe(5483) // one block of 4096 bytes and its tag
    }
    expect(Object.keys(cancelled ?? {}).sort()).toEqual(["cancel", "token"])
  })

  it("L1, I2, I8: App mode, approve: the prompt names everything, nothing touches the link vault while it is open, then the link is stored", async () => {
    const item = uniqueItem()
    const ref = `op://${LINK_VAULT}/${item}/token`
    const user = linkUser(APPROVE)
    const server = await startServer({
      apps: true,
      logLevel: "all",
      linkVaults: [LINK_VAULT],
      seed: linkSeed(item),
      elicitation: { answers: [user.respond] },
    })
    const requested = ok(
      await request(server, {
        name: "NPM_LINK",
        fields: ["username", "token"],
        reason: "Publish.",
      }),
    )
    const session = appSession(requested) as AppSession & { link?: unknown }
    expect(session.link).toEqual({
      label: "1Password secret reference",
      prefix: "op://",
      example: "op://Private/npm/token",
    })
    const username = makeCanary("linkuser")
    const submitted = ok(
      await submit(server, {
        token: session.token,
        fields: {
          username: { value: username, sensitive: false },
          token: { reference: `  ${ref} ` },
        },
      }),
    )
    expect(submitted.structuredContent).toEqual(STORED_1P)

    const prompt = user.seen.prompt as Prompt
    const { message, note } = shownPrompt(prompt)
    expect(shortParts(message)).toEqual([
      `LINK new secret \`NPM_LINK\` in 1Password \`"Agents"\` field \`token\` to \`"${ref}"\``,
      "TYPED `username`",
      "DECLINE if you did not choose this link yourself",
    ])
    expect(note).toContain("If you did not choose this link yourself, decline")
    expect(note).toContain("receives the linked item's current value")
    expect(prompt.requestedSchema.properties.approve.title).toBe("Link to these items")
    // L1: nothing was written, and no call touched the link vault, before the answer.
    const before = user.seen.opWhileOpen ?? []
    expect(linkVaultCalls(before)).toEqual([])
    expect(before.filter((r) => r.argv[1] === "create" || r.argv[1] === "edit")).toEqual([])
    // After it: only metadata calls in the link vault (S8), then one create.
    const after = server.opLog()
    expect(linkVaultCalls(after).length).toBeGreaterThan(0)
    for (const r of linkVaultCalls(after)) expect(isMetadataOnlyOpCall(r.argv)).toBe(true)
    expect(writes(server)).toHaveLength(1)
    expect(linkTags(server, "NPM_LINK")).toEqual([linkTag("token", ref)])
    expect(fieldsOf(server, "NPM_LINK", { username })).toEqual({
      username: { type: "STRING", matches: true },
    })
    // The token was spent by the submit.
    const again = ok(
      await submit(server, {
        token: session.token,
        fields: { username: { value: "x", sensitive: false }, token: { reference: ref } },
      }),
    )
    expect(again.structuredContent).toEqual({ error: "gone" })

    await server.close()
    expect(referenceElsewhere(server, item)).toEqual([])
  })

  it("L1: App mode, a secret_request for the name while the link prompt is open neither takes nor ends the approval; the user's link is stored", async () => {
    const item = uniqueItem()
    const ref = `op://${LINK_VAULT}/${item}/token`
    let release: () => void = () => {}
    const held = new Promise<void>((r) => {
      release = r
    })
    const server = await startServer({
      apps: true,
      linkVaults: [LINK_VAULT],
      seed: linkSeed(item),
      elicitation: {
        answers: [
          async () => {
            await held
            return { action: "accept", content: { approve: true } }
          },
        ],
      },
    })
    const session = appSession(
      ok(await request(server, { name: "HELD", fields: ["token"], reason: "t" })),
    )
    const submitting = submit(server, {
      token: session.token,
      fields: { token: { reference: ref } },
    })
    expect(await waitFor(() => server.elicitations.length === 1)).toBe(true)
    // The agent asks for the same name while the user reads the prompt: it
    // gets a form of its own, never the approval (it belongs to secret_submit).
    const second = ok(await request(server, { name: "HELD", fields: ["token"], reason: "t" }))
    expect(second.structuredContent).toMatchObject({ status: "pending" })
    expect(resultText(second)).not.toContain("already being asked")
    expect(appSession(second).token).not.toBe(session.token)
    expect(server.elicitations).toHaveLength(1)
    release()
    expect(ok(await submitting).structuredContent).toEqual(STORED_1P)
    expect(linkTags(server, "HELD")).toEqual([linkTag("token", ref)])
  })

  it.each([
    ["decline", DECLINE],
    ["accept with approve: false", { action: "accept", content: { approve: false } }],
    ["cancel", { action: "cancel" }],
    ["a malformed reply", { action: "accept", content: { approve: "yes" } }],
  ] as const)(
    "L1: App mode, the user answers the link prompt with %s: declined, nothing stored, no call to the link vault",
    async (_label, answer) => {
      const item = uniqueItem()
      const user = linkUser(answer as ElicitationAnswer)
      const server = await startServer({
        apps: true,
        linkVaults: [LINK_VAULT],
        seed: linkSeed(item),
        elicitation: { answers: [user.respond] },
      })
      const session = appSession(
        ok(await request(server, { name: "NOPE", fields: ["token"], reason: "t" })),
      )
      const r = ok(
        await submit(server, {
          token: session.token,
          fields: { token: { reference: `op://${LINK_VAULT}/${item}/token` } },
        }),
      )
      expect(r.structuredContent).toEqual({ status: "declined" })
      expect(writes(server)).toEqual([])
      expect(linkVaultCalls(server.opLog())).toEqual([])
      expect(itemOf(server, "NOPE")).toBeUndefined()
      await server.close()
      expect(referenceElsewhere(server, item)).toEqual([])
    },
  )

  it("L1: App mode, no answer before the approval timeout: declined, nothing stored", async () => {
    const item = uniqueItem()
    const server = await startServer({
      apps: true,
      linkVaults: [LINK_VAULT],
      seed: linkSeed(item),
      env: { SECRETS_APPROVAL_TIMEOUT_SECONDS: "1" },
      elicitation: {
        answers: [tooLate],
      },
    })
    const session = appSession(
      ok(await request(server, { name: "SLOWPOKE", fields: ["token"], reason: "t" })),
    )
    const r = await submit(server, {
      token: session.token,
      fields: { token: { reference: `op://${LINK_VAULT}/${item}/token` } },
    })
    // MCP 2026-07-28: the user's answer comes when the question has gone.
    if (isStateless) expect(resultText(r)).toBe(QUESTION_CLOSED)
    else expect(ok(r).structuredContent).toEqual({ status: "declined" })
    expect(writes(server)).toEqual([])
    expect(linkVaultCalls(server.opLog())).toEqual([])
  })

  it("L1: a client without form elicitation is not offered linking, and a link submit is link_not_allowed", async () => {
    const item = uniqueItem()
    const server = await startServer({
      apps: true,
      linkVaults: [LINK_VAULT],
      seed: linkSeed(item),
      elicitation: { supported: false },
    })
    const session = appSession(
      ok(await request(server, { name: "NOFORM", fields: ["token"], reason: "t" })),
    )
    expect((session as { link?: unknown }).link).toBeUndefined()
    const r = ok(
      await submit(server, {
        token: session.token,
        fields: { token: { reference: `op://${LINK_VAULT}/${item}/token` } },
      }),
    )
    expect(r.structuredContent).toEqual({ error: "invalid", fields: { token: "link_not_allowed" } })
    expect(writes(server)).toEqual([])
    expect(linkVaultCalls(server.opLog())).toEqual([])
  })

  it("L4: without SECRETS_LINK_VAULTS linking is off: no offer, and a link submit is link_not_allowed", async () => {
    const server = await startServer({ apps: true })
    const session = appSession(
      ok(await request(server, { name: "NOLINKS", fields: ["token"], reason: "t" })),
    )
    expect((session as { link?: unknown }).link).toBeUndefined()
    const r = ok(
      await submit(server, {
        token: session.token,
        fields: { token: { reference: "op://Shared/npm/token" } },
      }),
    )
    expect(r.structuredContent).toEqual({ error: "invalid", fields: { token: "link_not_allowed" } })
  })

  it("L1: App mode, an approved link whose target is missing fails: status failed, nothing stored, no reference in the result", async () => {
    const item = uniqueItem()
    const server = await startServer({
      apps: true,
      logLevel: "all",
      linkVaults: [LINK_VAULT],
      seed: linkSeed(item),
      elicitation: { answers: [APPROVE] },
    })
    const session = appSession(
      ok(await request(server, { name: "MISSING", fields: ["token"], reason: "t" })),
    )
    const r = ok(
      await submit(server, {
        token: session.token,
        fields: { token: { reference: `op://${LINK_VAULT}/${item}_gone/token` } },
      }),
    )
    expect(r.structuredContent).toEqual({ status: "failed" })
    expect(writes(server)).toEqual([])
    await server.close()
    expect(referenceElsewhere(server, item)).toEqual([])
  })

  it("L1, I10: URL mode, the link approval is asked inside the secret_request call still waiting", async () => {
    const item = uniqueItem()
    const ref = `op://${LINK_VAULT}/${item}/token`
    const form = formUser()
    const user = linkUser(APPROVE)
    const server = await startServer({
      logLevel: "all",
      linkVaults: [LINK_VAULT],
      seed: linkSeed(item),
      elicitation: { modes: ["form", "url"], answers: [form.answer, user.respond] },
    })
    const pending = request(server, { name: "URL_LINK", fields: ["token"], reason: "t" })
    const page = await Page.loadPage(await form.url)
    expect(page.session?.link).toMatchObject({ prefix: "op://" })
    expect((await Page.hello(page)).proves("ready")).toBe(true)
    const sent = await Page.submit(page, { token: { reference: ref } })
    expect(sent.status).toBe(202)
    expect(sent.body.status).toBe("confirming")
    expect(sent.proves("confirming")).toBe(true)
    expect(sent.raw.includes(item)).toBe(false)
    const result = ok(await pending)
    expect(status(result)).toBe("stored")
    expect(shortParts(user.seen.prompt?.message ?? "")?.[0]).toBe(
      `LINK new secret \`URL_LINK\` in 1Password \`"Agents"\` field \`token\` to \`"${ref}"\``,
    )
    expect(linkVaultCalls(user.seen.opWhileOpen ?? [])).toEqual([])
    expect(linkTags(server, "URL_LINK")).toEqual([linkTag("token", ref)])
    // I5: the spent token is gone, like any unknown one.
    expect((await Page.loadPage(page.url)).status).toBe(404)
    await server.close()
    expect(referenceElsewhere(server, item)).toEqual([])
  })

  it("L1: URL mode, after the call returned pending, the next secret_request call asks the approval; a decline stores nothing", async () => {
    const item = uniqueItem()
    const form = formUser()
    const user = linkUser(DECLINE)
    const server = await startServer({
      linkVaults: [LINK_VAULT],
      seed: linkSeed(item),
      env: { SECRETS_INTAKE_WAIT_SECONDS: "0" },
      elicitation: { modes: ["form", "url"], answers: [form.answer, user.respond] },
    })
    const first = ok(await request(server, { name: "LATER", fields: ["token"], reason: "t" }))
    expect(status(first)).toBe("pending")
    expect(resultText(first)).toMatch(/call secret_request again with the same name/)
    const page = await Page.loadPage(await form.url)
    expect((await Page.hello(page)).proves("ready")).toBe(true)
    const sent = await Page.submit(page, {
      token: { reference: `op://${LINK_VAULT}/${item}/token` },
    })
    expect(sent.proves("confirming")).toBe(true)
    // No elicitation was sent without a call in flight.
    expect(server.elicitations).toHaveLength(1)
    const second = ok(await request(server, { name: "LATER", fields: ["token"], reason: "t" }))
    expect(status(second)).toBe("declined")
    expect(resultText(second)).toMatch(/did not approve linking the secret LATER/)
    expect(server.elicitations).toHaveLength(2)
    expect(writes(server)).toEqual([])
    expect(linkVaultCalls(server.opLog())).toEqual([])
    await server.close()
    expect(referenceElsewhere(server, item)).toEqual([])
  })

  it("L1: URL mode, a client that cannot show form elicitation is not offered linking", async () => {
    const form = formUser()
    const server = await startServer({
      linkVaults: [LINK_VAULT],
      seed: linkSeed(uniqueItem()),
      env: { SECRETS_INTAKE_WAIT_SECONDS: "0" },
      elicitation: { modes: ["url"], answers: [form.answer] },
    })
    ok(await request(server, { name: "URL_ONLY", fields: ["token"], reason: "t" }))
    const page = await Page.loadPage(await form.url)
    expect(page.session?.link).toBeUndefined()
    expect((await Page.hello(page)).proves("ready")).toBe(true)
    const sent = await Page.submit(page, { token: { reference: "op://Shared/npm/token" } })
    expect(sent.status).toBe(400)
    expect(sent.proves("invalid:token=link_not_allowed")).toBe(true)
  })
})

// ---------------------------------------------------------------------------
// I11: where a secret is kept, and for how long, is the user's choice. The
// session offers the enabled stores (only the holding one for an overwrite,
// I6); the submit carries the choice; anything else stores nothing.
// ---------------------------------------------------------------------------

describe(`where a secret is kept (${serverMode()})`, () => {
  const DAY = 86_400
  const BOTH = ["local", "onepassword"] as const

  /**
   * The local store's listing through the real code (`src/provider/local/`):
   * metadata only (names, fields, expiry), never a value.
   */
  const localEntries = (server: E2EServer) =>
    Effect.runPromise(
      Effect.flatMap(
        LocalStore.make({
          dir: server.storeDir,
          uid: process.getuid?.() ?? -1,
          ttl: LOCAL_EXPIRY_POLICY,
        }),
        (store) => store.list,
      ),
    )

  const offerOf = (r: CallToolResult) =>
    (appSession(r) as AppSession & { storage?: unknown; link?: unknown }).storage

  const one = (label: string) => ({ value: { value: makeCanary(label), sensitive: true } })

  it("I11: secret_request takes no store or lifetime: provider, storage, ttl and ttlSeconds are refused, and nothing is created", async () => {
    const server = await startServer({ apps: true, providers: [...BOTH] })
    for (const extra of [
      { provider: "local" },
      { provider: "onepassword" },
      { storage: { provider: "onepassword" } },
      { ttl: "7d" },
      { ttlSeconds: 60 },
    ]) {
      const r = await request(server, { name: "CHOSEN", reason: "t", ...extra })
      expect(r.isError, JSON.stringify(extra)).toBe(true)
      expect(resultText(r)).toContain("where the secret is kept and for how long")
      expect(resultText(r)).toMatch(/Nothing was stored\.$/)
      expect(r._meta?.[META_KEY]).toBeUndefined()
    }
    expect(server.opLog()).toEqual([])
    expect(await localEntries(server)).toEqual([])
  })

  it("I11, I2: local store only, App mode: the default store and lifetime are offered and honoured; stored says where and until when", async () => {
    const server = await startServer({
      apps: true,
      providers: ["local"],
      elicitation: { answers: [APPROVE] },
    })
    const requested = ok(await request(server, { name: "LOCAL_KEY", reason: "Try the API." }))
    expect(offerOf(requested)).toEqual({
      providers: [
        {
          id: "local",
          label: "local store",
          expiry: { defaultSeconds: DAY, minSeconds: 60, maxSeconds: 604_800 },
          links: false,
        },
      ],
      defaultProvider: "local",
    })
    const before = Date.now()
    const stored = ok(
      await submit(server, {
        token: appSession(requested).token,
        fields: one("localvalue"),
        storage: { provider: "local", ttlSeconds: DAY },
      }),
    )
    const after = Date.now()
    const body = stored.structuredContent as {
      status: string
      provider: string
      storedUntil: string
    }
    expect(Object.keys(body).sort()).toEqual(["provider", "status", "storedUntil"])
    expect(body.status).toBe("stored")
    expect(body.provider).toBe("local")
    expect(body.storedUntil).toMatch(/^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}\.\d{3}Z$/)
    const until = Date.parse(body.storedUntil)
    expect(until).toBeGreaterThanOrEqual(before + DAY * 1000)
    expect(until).toBeLessThanOrEqual(after + DAY * 1000)
    // The entry really is in the local store, with that lifetime (never later than said + slack).
    const [entry, ...more] = await localEntries(server)
    expect(more).toEqual([])
    expect(entry?.name).toBe("LOCAL_KEY")
    const expires = Date.parse(entry?.expiresAt ?? "")
    expect(expires).toBeGreaterThanOrEqual(until)
    expect(expires - until).toBeLessThan(5000)
    // 1Password is not enabled: op was never started.
    expect(server.opLog()).toEqual([])
    // And it is usable, masked.
    const ran = ok(
      await server.callTool("run", {
        command: js("console.log(process.env.K)"),
        env: { K: "LOCAL_KEY" },
      }),
    )
    expect((ran.structuredContent as { stdout: string }).stdout).toBe("[secret:LOCAL_KEY]\n")
  })

  it("I11, I2: local store, URL mode with SECRETS_LOCAL_TTL_SECONDS: the page preselects that lifetime; secret_request's stored result names the store and storedUntil", async () => {
    const user = (() => {
      let resolve: (url: string) => void = () => {}
      const url = new Promise<string>((r) => {
        resolve = r
      })
      const answer: ElicitationAnswer = (params) => {
        resolve((params as { url?: string }).url ?? "")
        return { action: "accept" }
      }
      return { answer, url }
    })()
    const server = await startServer({
      providers: ["local"],
      env: { SECRETS_LOCAL_TTL_SECONDS: "3600" },
      elicitation: { modes: ["form", "url"], answers: [user.answer] },
    })
    const pending = request(server, { name: "URL_LOCAL", reason: "t" })
    const page = await Page.loadPage(await user.url)
    expect(page.session?.storage).toEqual({
      providers: [
        {
          id: "local",
          label: "local store",
          expiry: { defaultSeconds: 3600, minSeconds: 60, maxSeconds: 604_800 },
          links: false,
        },
      ],
      defaultProvider: "local",
    })
    expect((await Page.hello(page)).proves("ready")).toBe(true)
    // A refused choice first: proven invalid, the page stays usable.
    const refused = await Page.submit(page, one("refusedurl"), { provider: "local" })
    expect(refused.status).toBe(400)
    expect(refused.proves("invalid:")).toBe(true)
    expect(await localEntries(server)).toEqual([])
    const sent = await Page.submit(page, one("urllocal"))
    expect(sent.status).toBe(200)
    // The localhost reply stays exactly {status, proof}.
    expect(Object.keys(sent.body).sort()).toEqual(["proof", "status"])
    expect(sent.proves("stored")).toBe(true)
    const result = ok(await pending)
    const content = result.structuredContent as Record<string, unknown>
    expect(content).toMatchObject({ status: "stored", name: "URL_LOCAL", provider: "local" })
    const until = Date.parse(String(content.storedUntil))
    expect(resultText(result)).toContain(
      `in the local store on their computer, until ${String(content.storedUntil)}`,
    )
    const [entry] = await localEntries(server)
    expect(Date.parse(entry?.expiresAt ?? "") - until).toBeGreaterThanOrEqual(0)
    expect(Date.parse(entry?.expiresAt ?? "") - until).toBeLessThan(5000)
    expect(until - Date.now()).toBeLessThanOrEqual(3600 * 1000)
    expect(until - Date.now()).toBeGreaterThan(3500 * 1000)
  })

  it("I11: both stores: every choice the session did not offer is refused and nothing is stored anywhere; the offered ones go where chosen", async () => {
    const server = await startServer({ apps: true, providers: [...BOTH], logLevel: "all" })
    const requested = ok(await request(server, { name: "BOTH_KEY", reason: "t" }))
    expect(offerOf(requested)).toEqual({
      providers: [
        {
          id: "local",
          label: "local store",
          expiry: { defaultSeconds: DAY, minSeconds: 60, maxSeconds: 604_800 },
          links: false,
        },
        { id: "onepassword", label: "1Password", location: "Agents", links: false },
      ],
      defaultProvider: "local",
    })
    const token = appSession(requested).token
    const c = makeCanary("choice")
    for (const storage of [
      { provider: "inmemory" },
      { provider: c },
      { provider: "local", ttlSeconds: 59 },
      { provider: "local", ttlSeconds: 604_801 },
      { provider: "local", ttlSeconds: 3600.5 },
      { provider: "onepassword", ttlSeconds: 3600 },
      { provider: "local" },
      { provider: "local", ttlSeconds: 3600, note: c },
      { provider: "onepassword", extra: true },
      { provider: 1 },
      { provider: "local", ttlSeconds: "3600" },
      "local",
      null,
      [],
    ]) {
      const r = ok(await submit(server, { token, fields: one("refused"), storage }))
      expect(r.structuredContent, JSON.stringify(storage)).toEqual({ error: "invalid", fields: {} })
      assertNoLeaks("secret_submit result", JSON.stringify(r))
      expect(JSON.stringify(r)).not.toContain(c)
    }
    expect(writes(server)).toEqual([])
    expect(await localEntries(server)).toEqual([])
    // The same session still works: 1Password chosen, so 1Password it is.
    const op = ok(await submit(server, { token, fields: one("toop"), storage: ONEPASSWORD }))
    expect(op.structuredContent).toEqual(STORED_1P)
    expect(writes(server).map((r) => r.argv.slice(0, 2))).toEqual([["item", "create"]])
    expect(await localEntries(server)).toEqual([])
    // Another secret, the local store with one hour.
    const second = appSession(ok(await request(server, { name: "LOCAL_HOUR", reason: "t" })))
    const local = ok(
      await submit(server, {
        token: second.token,
        fields: one("tolocal"),
        storage: { provider: "local", ttlSeconds: 3600 },
      }),
    )
    expect(local.structuredContent).toMatchObject({ status: "stored", provider: "local" })
    expect(writes(server)).toHaveLength(1)
    const entries = await localEntries(server)
    expect(entries.map((e) => e.name)).toEqual(["LOCAL_HOUR"])
    const left = Date.parse(entries[0]?.expiresAt ?? "") - Date.now()
    expect(left).toBeGreaterThan(3500 * 1000)
    expect(left).toBeLessThanOrEqual(3600 * 1000)
    expect(server.transcript.stderr()).not.toContain(c)
  })

  it("I6, I11: an overwrite is pinned to the store that holds the secret: the prompt names it, the other store is refused", async () => {
    const seed = canaryItem("HELD_1P")
    const server = await startServer({
      apps: true,
      providers: [...BOTH],
      seed: { vaults: { Agents: [seed.item] } },
      elicitation: { answers: [APPROVE, APPROVE] },
    })
    // 1. Held by 1Password.
    const r = ok(await request(server, { name: "HELD_1P", reason: "Rotate." }))
    const prompt = shownPrompt(server.elicitations[0])
    expect(shortParts(prompt.message)?.[0]).toBe('REPLACE `HELD_1P` in 1Password `"Agents"`')
    expect(prompt.note).toContain("1Password keeps the previous version in the item's history.")
    expect(offerOf(r)).toEqual({
      providers: [{ id: "onepassword", label: "1Password", location: "Agents", links: false }],
      defaultProvider: "onepassword",
    })
    const token = appSession(r).token
    const moved = ok(
      await submit(server, {
        token,
        fields: one("moved"),
        storage: { provider: "local", ttlSeconds: 3600 },
      }),
    )
    expect(moved.structuredContent).toEqual({ error: "invalid", fields: {} })
    expect(await localEntries(server)).toEqual([])
    expect(writes(server)).toEqual([])
    const edited = ok(await submit(server, { token, fields: one("rotated"), storage: ONEPASSWORD }))
    expect(edited.structuredContent).toEqual(STORED_1P)
    expect(writes(server).map((w) => w.argv.slice(0, 2))).toEqual([["item", "edit"]])

    // 2. Held by the local store: stored there first, then replaced there with a new lifetime.
    const first = appSession(ok(await request(server, { name: "HELD_LOCAL", reason: "t" })))
    ok(
      await submit(server, {
        token: first.token,
        fields: one("localfirst"),
        storage: { provider: "local", ttlSeconds: 3600 },
      }),
    )
    const again = ok(await request(server, { name: "HELD_LOCAL", reason: "Rotate." }))
    const localPrompt = shownPrompt(server.elicitations[1])
    expect(shortParts(localPrompt.message)?.[0]).toMatch(
      /^REPLACE `HELD_LOCAL` in local store \((59 min|1h 0m) left\)$/,
    )
    expect(localPrompt.note).toContain("new lifetime")
    expect(localPrompt.note).not.toContain("item's history")
    expect(offerOf(again)).toMatchObject({
      providers: [{ id: "local" }],
      defaultProvider: "local",
    })
    const againToken = appSession(again).token
    const toOp = ok(
      await submit(server, { token: againToken, fields: one("toop"), storage: ONEPASSWORD }),
    )
    expect(toOp.structuredContent).toEqual({ error: "invalid", fields: {} })
    const replaced = ok(
      await submit(server, {
        token: againToken,
        fields: one("localsecond"),
        storage: { provider: "local", ttlSeconds: 7 * DAY },
      }),
    )
    expect(replaced.structuredContent).toMatchObject({ status: "stored", provider: "local" })
    const [entry] = await localEntries(server)
    expect(entry?.name).toBe("HELD_LOCAL")
    expect(Date.parse(entry?.expiresAt ?? "") - Date.now()).toBeGreaterThan((7 * DAY - 100) * 1000)
    // Nothing reached 1Password for it.
    expect(writes(server)).toHaveLength(1)
    expect(itemOf(server, "HELD_LOCAL")).toBeUndefined()
  })

  it("L1, I11: with both stores and linking on, only 1Password takes links; a link for the local store is link_not_allowed and nothing is asked or stored", async () => {
    const server = await startServer({
      apps: true,
      providers: [...BOTH],
      linkVaults: ["Shared"],
      seed: { vaults: { Agents: [], Shared: [] } },
    })
    const r = ok(await request(server, { name: "LINKS", fields: ["token"], reason: "t" }))
    const session = appSession(r) as AppSession & { link?: unknown }
    // The link offer is there whenever an offered store takes links.
    expect(session.link).toBeDefined()
    expect(offerOf(r)).toMatchObject({
      providers: [
        { id: "local", links: false },
        { id: "onepassword", links: true },
      ],
    })
    const linked = ok(
      await submit(server, {
        token: session.token,
        fields: { token: { reference: "op://Shared/npm/token" } },
        storage: { provider: "local", ttlSeconds: 3600 },
      }),
    )
    expect(linked.structuredContent).toEqual({
      error: "invalid",
      fields: { token: "link_not_allowed" },
    })
    expect(server.elicitations).toEqual([])
    expect(writes(server)).toEqual([])
    expect(await localEntries(server)).toEqual([])
  })

  it("I11: the no-capability guidance names the enabled stores, never a password manager", async () => {
    const server = await startServer({ providers: [...BOTH], elicitation: { supported: false } })
    const r = await request(server, { name: "BY_HAND", fields: ["user", "pass"], reason: "t" })
    expect(r.isError).toBe(true)
    const text = resultText(r)
    expect(text).toContain("`secrets add BY_HAND --field user --field pass`")
    expect(text).toContain('in the vault "Agents"')
    expect(text).not.toMatch(/password manager/)
    expect(server.opLog()).toEqual([])
  })
})

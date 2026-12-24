/**
 * Small helpers shared by the e2e suites (`test/e2e/`) and the MCP red-team
 * suite (re-exported by `test/redteam/mcp/support.ts`): approval answers,
 * Node one-liner commands, seeds, the `run` result shape, stdout frames.
 */
import { spawnSync } from "node:child_process"
import { readFileSync } from "node:fs"
import type { CallToolResult } from "@modelcontextprotocol/sdk/types.js"
import { Effect, Redacted } from "effect"
import { TestClock } from "effect/testing"
import { expect } from "vitest"
import type { FieldName, SecretName } from "../../../src/domain/names.ts"
import { LOCAL_EXPIRY_POLICY } from "../../../src/domain/storage.ts"
import * as LocalStore from "../../../src/provider/local/LocalStore.ts"
import { makeCanary } from "../canary.ts"
import type { SeedItem, SeedState } from "../fake-op/index.ts"
import { isStateless, statelessMeta } from "./client.ts"
import { type E2EServer, type ElicitationAnswer, resultText } from "./harness.ts"

// ---------------------------------------------------------------------------
// The scripted user
// ---------------------------------------------------------------------------

export const APPROVE: ElicitationAnswer = { action: "accept", content: { approve: true } }
export const DECLINE: ElicitationAnswer = { action: "decline" }

// ---------------------------------------------------------------------------
// Commands
// ---------------------------------------------------------------------------

/** The Node running the tests: commands are Node one-liners, exact and portable. */
export const NODE = process.execPath

/** argv running a Node script. */
export const js = (code: string): Array<string> => [NODE, "-e", code]

/** argv that appends a line `ran` to `path` and prints `ran` (see `ranCount`). */
export const touch = (path: string): Array<string> =>
  js(`require("fs").appendFileSync(${JSON.stringify(path)}, "ran\\n"); console.log("ran")`)

/** How many times a `touch(path)` command ran (0 when the file does not exist). */
export const ranCount = (path: string): number => {
  try {
    return readFileSync(path, "utf8")
      .split("\n")
      .filter((l) => l === "ran").length
  } catch {
    return 0
  }
}

// ---------------------------------------------------------------------------
// Platform
// ---------------------------------------------------------------------------

export const isLinux = process.platform === "linux"
export const hasPython = spawnSync("python3", ["-c", "pass"]).status === 0

// ---------------------------------------------------------------------------
// Seeds and the fake op's state
// ---------------------------------------------------------------------------

/** A fake-op state with these items in the `Agents` vault. */
export const seedOf = (...items: ReadonlyArray<SeedItem>): SeedState => ({
  vaults: { Agents: items },
})

/**
 * The 1Password tag that makes `field` of an item a link to `reference`
 * (L3): `secrets/link/<field>/<N>x<hex>`, where `<hex>` is the lowercase hex
 * of the UTF-8 reference and `<N>` its length in decimal. Written here
 * independently of the provider's own encoder.
 */
export const linkTag = (field: string, reference: string): string => {
  const hex = Buffer.from(reference, "utf8").toString("hex")
  return `secrets/link/${field}/${hex.length}x${hex}`
}

/**
 * An item in the configured vault whose fields are links only (no stored
 * field): `{ field: reference }`. Category as `put` makes it.
 */
export const linkedItem = (title: string, links: Readonly<Record<string, string>>): SeedItem => ({
  title,
  category: "SECURE_NOTE",
  fields: [],
  tags: Object.entries(links).map(([field, reference]) => linkTag(field, reference)),
})

/** Provider credentials as an MCP client config would pass them to the server (canaries). */
export const credentials = () => ({
  OP_SERVICE_ACCOUNT_TOKEN: makeCanary(),
  OP_SESSION_myaccount: makeCanary(),
  OP_CONNECT_TOKEN: makeCanary(),
})

/** The item titled `title` in the fake op's `vault` now (the first one), if any. */
export const itemOf = (server: E2EServer, title: string, vault = "Agents") =>
  server.fakeOp
    .state()
    .vaults.find((v) => v.name === vault)
    ?.items.find((i) => i.title === title)

// ---------------------------------------------------------------------------
// The local store
// ---------------------------------------------------------------------------

/** What `writeLocal` wrote: the canary value of each field, and the entry's times. */
export interface WrittenEntry {
  readonly values: Readonly<Record<string, string>>
  /** Epoch ms, as the store recorded them. */
  readonly createdAt: number
  readonly expiresAt: number
}

/**
 * Write (or, with `overwrite`, replace) an entry in the server's local store
 * from the test process, through the store's own code (`LocalStore.put`),
 * never a hand-written file. Each field gets a fresh canary, sensitive.
 * `createdAt` (epoch ms, default now) backdates the entry, so one can be
 * written that expires `createdAt + ttlSeconds` from now without waiting
 * out the minimum lifetime.
 */
export const writeLocal = (
  server: E2EServer,
  name: string,
  options: {
    readonly fields?: ReadonlyArray<string>
    readonly ttlSeconds?: number
    readonly createdAt?: number
    readonly overwrite?: boolean
  } = {},
): Promise<WrittenEntry> => {
  const fields = options.fields ?? ["value"]
  const ttlSeconds = options.ttlSeconds ?? LOCAL_EXPIRY_POLICY.defaultSeconds
  const createdAt = options.createdAt ?? Date.now()
  const values = Object.fromEntries(
    fields.map((f) => [f, makeCanary(`${name}${f}`.replace(/[^A-Za-z0-9]/g, ""))]),
  )
  const uid = process.getuid?.()
  if (uid === undefined) throw new Error("writeLocal: no uid on this platform")
  return Effect.runPromise(
    Effect.gen(function* () {
      const store = yield* LocalStore.make({
        dir: server.storeDir,
        uid,
        ttl: LOCAL_EXPIRY_POLICY,
      })
      yield* TestClock.setTime(createdAt)
      yield* store.put(
        name as SecretName,
        fields.map((f) => ({
          name: f as FieldName,
          sensitive: true,
          value: Redacted.make(values[f] as string),
        })),
        { overwrite: options.overwrite ?? false, ttlSeconds },
      )
      return { values, createdAt, expiresAt: createdAt + ttlSeconds * 1000 }
    }).pipe(Effect.provide(TestClock.layer())),
  )
}

// ---------------------------------------------------------------------------
// Tool results
// ---------------------------------------------------------------------------

/** Assert a tool result is not an error (showing its text if it is); returns it. */
export const ok = (r: CallToolResult): CallToolResult => {
  expect(r.isError ?? false, resultText(r)).toBe(false)
  return r
}

/** `structuredContent` of a successful `run` (src/mcp/run.ts). */
export interface RunOutput {
  readonly exitCode: number | null
  readonly signal: string | null
  readonly timedOut: boolean
  readonly truncated: boolean
  readonly invalidUtf8: boolean
  readonly stdout: string
  readonly stderr: string
  readonly secrets: ReadonlyArray<{ env: string; secret: string; masked: boolean }>
  readonly notes: ReadonlyArray<string>
}

/** The output of a `run` that must have succeeded. */
export const output = (r: CallToolResult): RunOutput =>
  ok(r).structuredContent as unknown as RunOutput

// ---------------------------------------------------------------------------
// What the server wrote
// ---------------------------------------------------------------------------

/** JSON-RPC frames the server wrote so far, parsed (lines that are not JSON are skipped). */
export const frames = (server: E2EServer): ReadonlyArray<Record<string, unknown>> =>
  server.transcript.jsonLines()

/** Ids of the `elicitation/create` requests the server sent, in order. None in MCP 2026-07-28. */
export const elicitationIds = (server: E2EServer): ReadonlyArray<string | number> =>
  frames(server)
    .filter((f) => f.method === "elicitation/create")
    .map((f) => f.id as string | number)

/**
 * The question a frame asks the user, and the rest of that frame: the frame is
 * a request of the server, or in MCP 2026-07-28 the result a call ended with.
 */
export const questionIn = (
  frame: Record<string, unknown>,
): { readonly params: Record<string, unknown>; readonly rest: unknown } | undefined => {
  if (frame.method === "elicitation/create") {
    const { params, ...rest } = frame
    return { params: params as Record<string, unknown>, rest }
  }
  const result = frame.result as Record<string, unknown> | undefined
  if (result?.resultType !== "input_required") return undefined
  const { inputRequests, ...restOfResult } = result
  const requests = Object.entries(inputRequests as Record<string, { params: object }>)
  expect(requests, "one question in a result").toHaveLength(1)
  const [key, request] = requests[0] as [string, { params: Record<string, unknown> }]
  const { params, ...restOfRequest } = request
  return { params, rest: { ...frame, result: { ...restOfResult, [key]: restOfRequest } } }
}

/** The handles (`requestState`) of the questions so far, in order: MCP 2026-07-28 only (C7). */
export const questionHandles = (server: E2EServer): ReadonlyArray<string> =>
  server.transcript.questions().map((question) => question.requestState as string)

// ---------------------------------------------------------------------------
// Raw calls
// ---------------------------------------------------------------------------

/** What an MCP 2026-07-28 call adds to bring an answer: any JSON, so that tests can lie. */
export interface Retry {
  readonly requestState?: unknown
  readonly inputResponses?: unknown
  /** The client's capabilities. Default: form elicitation. */
  readonly capabilities?: unknown
}

/** `inputResponses` that approve the server's question, whichever it is. */
export const APPROVING = {
  question: { action: "accept", content: { approve: true } },
} as const

/** A `tools/call` frame of MCP 2026-07-28, as one line: an answer when `retry` has one. */
export const statelessCall = (id: unknown, name: unknown, args: unknown, retry: Retry = {}) => {
  const { capabilities, ...answer } = retry
  return `${JSON.stringify({
    jsonrpc: "2.0",
    id,
    method: "tools/call",
    params: { _meta: statelessMeta(capabilities), name, arguments: args, ...answer },
  })}\n`
}

/** C7: the answer to a handle that is not open. Written out, not imported. */
export const QUESTION_CLOSED =
  "The question this call answers is no longer open: it was answered already, its time ran out, " +
  "another request took its place, or the server was restarted. The answer was ignored and this " +
  "call did nothing. If it was to store a secret, look with secrets_list before you ask again: the " +
  "user may have stored it. To ask the user again, call the tool again."

/** C7: the answer to a handle that came back with another call. Written out, not imported. */
export const ANOTHER_CALL =
  "The answer came with another tool or other arguments than the call the user was asked about, " +
  "so it was ignored and that call was stopped. No command was run. If it was to store a secret, " +
  "look with secrets_list before you ask again."

/** What a raw request says about itself in `params`: this run's revision, when that has no session. */
export const rawMeta = (): { readonly _meta?: object } =>
  isStateless ? { _meta: statelessMeta() } : {}

/** The server's answer to the raw request `id`, if it came. */
export const answerTo = (server: E2EServer, id: unknown): Record<string, unknown> | undefined =>
  frames(server).find((f) => f.id === id && f.method === undefined)

// ---------------------------------------------------------------------------
// Time
// ---------------------------------------------------------------------------

/**
 * Wait a fixed time. Only for pacing a scripted user or an attack; to wait
 * for something to happen use the harness's `waitFor`, and to give something
 * that must not happen the chance to, use `settle`.
 */
export const sleep = (ms: number) => new Promise<void>((r) => setTimeout(r, ms))

/**
 * Give something that must NOT happen time to happen before asserting that
 * it did not (a late run, a late write). The wait is the point of the test.
 */
export const settle = (ms = 300) => sleep(ms)

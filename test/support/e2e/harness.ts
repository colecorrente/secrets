/**
 * E2E harness: run the real `secrets mcp` and drive it over stdio with an
 * official MCP client, of the revision `SECRETS_TEST_PROTOCOL` names
 * (`client.ts`).
 *
 * - Runs the source entrypoint (`bun src/bin.ts mcp`) by default, or the
 *   compiled binary when `SECRETS_BIN` is set.
 * - Each server gets a temp dir with a fake `op` first on PATH, a fake-op
 *   state file (seeded from `seed`) and an invocation log.
 * - The servers of one test share a private per-user lock directory
 *   (`XDG_RUNTIME_DIR`), never the developer's real one; `env` overrides it.
 *   The local store lives inside it (`storeDir`), so it is isolated too.
 * - Stores: `providers` (default `["onepassword"]` with the vault `Agents`,
 *   as before the local store existed); pass `["local"]` to test the local
 *   store, whose directory is then `storeDir`, or `"unset"` for the true
 *   default (no store setting at all).
 * - Every byte the server writes to stdout and stderr is recorded.
 * - After every test (see ./setup.ts), each server started in that test is
 *   closed and its transcript checked: no canary in any S2 form on stdout or
 *   stderr, in a `secret_submit` the client sent (I12; that one must also be
 *   sealed; `plainSubmits` turns both off) or in any `op` argv, stdout holds only
 *   JSON-RPC frames, every scripted elicitation answer was used, and (for the
 *   real server) every form-mode elicitation asked only for the boolean
 *   `approve` (I8). In MCP 2026-07-28 also: every question has only what the
 *   revision's schema has, and its `requestState` is a fresh handle that
 *   appears nowhere else (C7). And the client and the server spoke the
 *   revision the test project is for, which it says a second time for this
 *   check (`mcpRevision` in vitest.config.ts). Any problem fails the test.
 *
 * Elicitation: pass `elicitation.answers` to script the user's replies in
 * order. A request that arrives with no answer left is declined (fail closed)
 * and fails the test.
 */
import { chmodSync, existsSync, mkdirSync, mkdtempSync, readFileSync, rmSync } from "node:fs"
import { tmpdir } from "node:os"
import { delimiter, dirname, join, resolve } from "node:path"
import { fileURLToPath } from "node:url"
import type { RequestOptions } from "@modelcontextprotocol/sdk/shared/protocol.js"
import {
  type CallToolResult,
  CallToolResultSchema,
  type ClientCapabilities,
  type ElicitRequest,
  type ElicitResult,
} from "@modelcontextprotocol/sdk/types.js"
import { bunExecutable } from "../bun.ts"
import { makeCanary } from "../canary.ts"
import {
  type FailMode,
  type FakeOp,
  type LogRecord,
  type SeedItem,
  type SeedState,
  setupFakeOp,
} from "../fake-op/index.ts"
import { scanForLeaks } from "../leak-scanner.ts"
import {
  type E2EClient,
  makeClient,
  PROTOCOL_VERSION_KEY,
  type OnQuestion,
  SESSION_PROTOCOL,
  STATELESS_PROTOCOL,
  TEST_PROTOCOL,
  type TestProtocol,
} from "./client.ts"
import { RecordingStdioTransport, type Transcript } from "./transport.ts"

export const REPO_ROOT = resolve(dirname(fileURLToPath(import.meta.url)), "../../..")

// ---------------------------------------------------------------------------
// Which server to run
// ---------------------------------------------------------------------------

/** Re-exported: the single way to find Bun (../bun.ts). */
export { bunExecutable }

export type ServerMode = "source" | "binary"

export const serverMode = (): ServerMode =>
  process.env.SECRETS_BIN === undefined || process.env.SECRETS_BIN === "" ? "source" : "binary"

/** argv for `secrets mcp` in the current mode. */
export const secretsCommand = (): ReadonlyArray<string> => {
  if (serverMode() === "binary") {
    const bin = resolve(process.env.SECRETS_BIN as string)
    if (!existsSync(bin)) throw new Error(`e2e: SECRETS_BIN does not exist: ${bin}`)
    return [bin, "mcp"]
  }
  return [bunExecutable(), join(REPO_ROOT, "src", "bin.ts"), "mcp"]
}

// ---------------------------------------------------------------------------
// Elicitation scripting
// ---------------------------------------------------------------------------

export type ElicitationAnswer =
  | { readonly action: "accept"; readonly content: ElicitResult["content"] }
  | { readonly action: "decline" }
  | { readonly action: "cancel" }
  /**
   * The client fails to ask. With a session it replies with a JSON-RPC error
   * instead of a result. MCP 2026-07-28 has no such reply: the client gives
   * the call up (it rejects) and never brings an answer.
   */
  | { readonly action: "error"; readonly message?: string }
  /**
   * Send exactly this JSON as the answer (the response's `result`, or in MCP
   * 2026-07-28 our entry of `inputResponses`), bypassing the client's own
   * validation of elicitation results: a broken or hostile client. (The
   * client sees a placeholder; the transport swaps it on the wire.)
   */
  | { readonly action: "raw"; readonly result: unknown }
  /**
   * Decide from the request (for example to answer based on its message).
   * `context` gives a view of the server's state at the moment the request
   * arrived (e.g. the fake `op` log, to prove nothing was resolved yet).
   */
  | ((
      params: ElicitRequest["params"],
      context: AnswerContext,
    ) => ElicitResult | Promise<ElicitResult>)

export interface AnswerContext {
  /** The fake `op` invocation log, read now. */
  readonly opLog: () => ReadonlyArray<LogRecord>
  /** The server's temp dir (also its working directory). */
  readonly dir: string
  /**
   * Aborted when the server cancels this elicitation
   * (`notifications/cancelled`; it cannot in MCP 2026-07-28), and when the
   * test aborts the call.
   */
  readonly signal: AbortSignal
}

export interface ElicitationOptions {
  /** `false`: the client declares no elicitation capability at all. Default `true`. */
  readonly supported?: boolean
  /** Elicitation modes to declare. Default `["form"]`. */
  readonly modes?: ReadonlyArray<"form" | "url">
  /** Declare `form.applyDefaults`: the SDK fills unset fields from schema defaults on accept. */
  readonly applyDefaults?: boolean
  /** The user's replies, consumed in order. */
  readonly answers?: ReadonlyArray<ElicitationAnswer>
  /** Do not fail the test when scripted answers are left over. */
  readonly allowUnused?: boolean
}

export interface ReceivedElicitation {
  readonly params: ElicitRequest["params"]
  /** What the scripted user answered; `"unexpected"` if no answer was left. */
  readonly answer: ElicitationAnswer | "unexpected"
}

// ---------------------------------------------------------------------------
// Starting servers
// ---------------------------------------------------------------------------

/** A store the server can enable (`SECRETS_PROVIDERS`). */
export type E2EProvider = "local" | "onepassword"

export interface StartOptions {
  /**
   * SECRETS_PROVIDERS, joined with commas. Default `["onepassword"]`, so a
   * test written before the local store keeps running against 1Password.
   * `"unset"`: neither SECRETS_PROVIDERS nor SECRETS_VAULT is set, which is
   * what a user who configures nothing gets (the local store alone).
   */
  readonly providers?: ReadonlyArray<E2EProvider> | "unset"
  /** The server's working directory. Default: its own temporary directory. */
  readonly cwd?: string
  /** Fake-op state. Default: an empty `Agents` vault. */
  readonly seed?: SeedState
  /** SECRETS_VAULT. Default `Agents` when `onepassword` is enabled, else unset. */
  readonly vault?: string
  /** SECRETS_LINK_VAULTS, joined with commas (L4). Default unset: linking off. */
  readonly linkVaults?: ReadonlyArray<string>
  /** Extra environment for the server process. */
  readonly env?: Readonly<Record<string, string>>
  readonly failMode?: FailMode
  readonly elicitation?: ElicitationOptions
  /**
   * Run this argv instead of `secrets mcp`: a test fixture that speaks
   * 2025-11-25, or with `protocol` the real server behind something.
   */
  readonly command?: ReadonlyArray<string>
  /** The client's revision. Default: the one this run is for (`SECRETS_TEST_PROTOCOL`). */
  readonly protocol?: TestProtocol
  /**
   * Act as an MCP Apps host: declare the extension
   * (`capabilities.extensions["io.modelcontextprotocol/ui"]`) with the HTML
   * App MIME type. Default `false`.
   */
  readonly apps?: boolean
  /**
   * The test sends `secret_submit` frames with canaries in the clear, as no
   * App does, to see them refused: do not check those frames (I12). Default
   * `false`: a submit is sealed (`submitForm` in `./app-form.ts`).
   */
  readonly plainSubmits?: boolean
  /** Pass `--log-level <level>` to `secrets mcp` (e.g. `"all"`). */
  readonly logLevel?: string
}

/** ext-apps (stable 2026-01-26): the extension key and the App MIME type. Written out, not imported. */
export const MCP_APPS_EXTENSION = "io.modelcontextprotocol/ui"
export const MCP_APP_MIME_TYPE = "text/html;profile=mcp-app"

export interface E2EServer {
  readonly client: E2EClient
  readonly transport: RecordingStdioTransport
  readonly transcript: Transcript
  readonly fakeOp: FakeOp
  readonly dir: string
  /**
   * Where the server keeps its local store: `secrets/store` inside the
   * test's per-user lock directory (`XDG_RUNTIME_DIR`, a runtime directory
   * to `userLock`). Exists only once the store has created it. Assumes the
   * lock anchors there: an `env` whose `XDG_RUNTIME_DIR` is not a private
   * directory moves the lock, and the store, to `/run/user/<uid>` (the
   * developer's real one) or the home directory from the user database
   * (not `HOME`), so never pass one.
   */
  readonly storeDir: string
  readonly elicitations: ReadonlyArray<ReceivedElicitation>
  /** The fake `op` invocation log. */
  readonly opLog: () => ReadonlyArray<LogRecord>
  /**
   * Call a tool. `options.signal` aborts the call, which makes the SDK send
   * `notifications/cancelled` for it (and reject with an AbortError).
   */
  readonly callTool: (
    name: string,
    args?: Record<string, unknown>,
    options?: RequestOptions,
  ) => Promise<CallToolResult>
  /** Close the client and wait for the server process to exit. Idempotent. */
  readonly close: () => Promise<void>
  /** Every `notifications/elicitation/complete` the server sent, by `elicitationId`. */
  readonly elicitationCompletes: () => ReadonlyArray<string>
}

interface Active {
  readonly server: E2EServer
  readonly unusedAnswers: () => number
  readonly unexpected: () => number
  readonly allowUnused: boolean
  /** A server of our own that is no `secrets mcp`: it speaks 2025-11-25 and asks what it likes. */
  readonly fixture: boolean
  /** Scan what the client sent in `secret_submit` (I12). */
  readonly scanSubmits: boolean
}

const active: Array<Active> = []

/**
 * The per-user lock directory (`XDG_RUNTIME_DIR`) of the servers started in
 * the current test: a fresh 0700 directory inside the first one's temp dir,
 * shared by every later server of the same test (two servers of one user
 * share one lock, as in real use) and forgotten by `finishServers`. Without
 * it every server would lock `/run/user/<uid>`: the lock of any real
 * `secrets mcp` the developer runs, and one that makes test files wait for
 * each other.
 */
let testRuntimeDir: string | undefined

const runtimeDirFor = (serverDir: string): string => {
  if (testRuntimeDir === undefined || !existsSync(testRuntimeDir)) {
    testRuntimeDir = privateRuntimeDir(serverDir)
  }
  return testRuntimeDir
}

/**
 * A fresh private (0700, whatever the umask) `runtime` directory inside
 * `parent`, for `XDG_RUNTIME_DIR`. Every process a test starts from the
 * `secrets` binary or source gets one: without it the per-user lock, and
 * with the local store enabled the store itself, land in the developer's
 * real `/run/user/<uid>` (`src/process/userLock.ts`).
 */
export const privateRuntimeDir = (parent: string): string => {
  const dir = join(parent, "runtime")
  mkdirSync(dir, { mode: 0o700 })
  chmodSync(dir, 0o700)
  return dir
}

/**
 * Source mode only: Bun's runtime transpiler cache off. Without it every
 * `bun src/bin.ts` writes about 7 MB under `$HOME/.bun/install/cache`, in
 * each test's private home (or in `/tmp/.bun` for a test whose HOME is the
 * temp directory). An empty value is what a client config may set; the
 * server accepts it (X8) and it changes nothing else.
 */
export const noTranspilerCacheEnv = (): Readonly<Record<string, string>> =>
  serverMode() === "source" ? { BUN_RUNTIME_TRANSPILER_CACHE_PATH: "" } : {}

/** Directories made by `isolatedProcessEnv`, removed by `finishServers` after the test. */
const scratchRuntimes: Array<string> = []

/**
 * For a test that spawns `secrets` itself instead of through `startServer`:
 * `XDG_RUNTIME_DIR` naming a fresh private runtime directory (so the lock and
 * the store are never the developer's real ones), and no transpiler cache
 * (`noTranspilerCacheEnv`). The directory is removed after the test (by
 * `finishServers`, which the e2e setup runs), whether it passed or not.
 */
export const isolatedProcessEnv = (): Readonly<Record<string, string>> => {
  const parent = mkdtempSync(join(process.env.SECRETS_E2E_TMPDIR || tmpdir(), "secrets-e2e-rt-"))
  scratchRuntimes.push(parent)
  return { XDG_RUNTIME_DIR: privateRuntimeDir(parent), ...noTranspilerCacheEnv() }
}

export const startServer = async (options: StartOptions = {}): Promise<E2EServer> => {
  const fixture = options.command !== undefined && options.protocol === undefined
  // SECRETS_E2E_TMPDIR lets a caller (the negative-control meta-test) collect
  // and remove the dirs kept for failing tests.
  const dir = mkdtempSync(join(process.env.SECRETS_E2E_TMPDIR || tmpdir(), "secrets-e2e-"))
  const home = join(dir, "home")
  mkdirSync(home)
  const fakeOp = setupFakeOp(options.seed ?? { vaults: { Agents: [] } }, dir)
  if (options.failMode !== undefined) fakeOp.setFailMode(options.failMode)

  const [command, ...args] = options.command ?? [
    ...secretsCommand(),
    ...(options.logLevel === undefined ? [] : ["--log-level", options.logLevel]),
  ]
  if (command === undefined) throw new Error("e2e: empty command")
  const providers = options.providers ?? ["onepassword"]
  const stores: ReadonlyArray<E2EProvider> = providers === "unset" ? [] : providers
  const testRuntime = runtimeDirFor(dir)
  const runtimeDir = options.env?.XDG_RUNTIME_DIR ?? testRuntime
  const transport = new RecordingStdioTransport({
    command,
    args,
    cwd: options.cwd ?? dir,
    // A clean environment: no inherited OP_* credentials, fake op first on PATH.
    env: {
      PATH: [fakeOp.binDir, "/usr/bin", "/bin"].join(delimiter),
      HOME: home,
      TMPDIR: dir,
      LANG: "C.UTF-8",
      ...(providers === "unset" ? {} : { SECRETS_PROVIDERS: providers.join(",") }),
      ...(options.vault !== undefined
        ? { SECRETS_VAULT: options.vault }
        : stores.includes("onepassword")
          ? { SECRETS_VAULT: "Agents" }
          : {}),
      ...(options.linkVaults === undefined
        ? {}
        : { SECRETS_LINK_VAULTS: options.linkVaults.join(",") }),
      // Overridden by `options.env` (tests of the lock itself pass their own).
      XDG_RUNTIME_DIR: runtimeDir,
      ...noTranspilerCacheEnv(),
      ...fakeOp.env,
      ...options.env,
    },
  })

  const elicitation = options.elicitation ?? {}
  const supported = elicitation.supported ?? true
  const answers = [...(elicitation.answers ?? [])]
  const received: Array<ReceivedElicitation> = []
  let unexpected = 0

  const capabilities: ClientCapabilities = {
    ...(supported
      ? {
          elicitation: Object.fromEntries(
            (elicitation.modes ?? ["form"]).map((m) => [
              m,
              m === "form" && elicitation.applyDefaults === true ? { applyDefaults: true } : {},
            ]),
          ),
        }
      : {}),
    ...(options.apps === true
      ? { extensions: { [MCP_APPS_EXTENSION]: { mimeTypes: [MCP_APP_MIME_TYPE] } } }
      : {}),
  }
  const onQuestion: OnQuestion = async (params, { signal, sendRaw }) => {
    const answer = answers.shift()
    received.push({ params, answer: answer ?? "unexpected" })
    if (answer === undefined) {
      unexpected++
      return { action: "decline" }
    }
    if (typeof answer === "function") {
      return answer(params, { opLog: () => fakeOp.log(), dir, signal })
    }
    if (answer.action === "error") throw new Error(answer.message ?? "scripted elicitation error")
    return answer.action === "raw" ? sendRaw(answer.result) : answer
  }
  const client = makeClient({
    protocol: options.protocol ?? (fixture ? SESSION_PROTOCOL : TEST_PROTOCOL),
    capabilities,
    transport,
    onQuestion: supported ? onQuestion : undefined,
  })

  let closed: Promise<void> | undefined
  const server: E2EServer = {
    client,
    transport,
    transcript: transport.transcript,
    fakeOp,
    dir,
    storeDir: join(runtimeDir, "secrets", "store"),
    elicitations: received,
    opLog: () => fakeOp.log(),
    callTool: async (name, toolArgs = {}, requestOptions) =>
      (await client.callTool(
        { name, arguments: toolArgs },
        CallToolResultSchema,
        requestOptions,
      )) as CallToolResult,
    elicitationCompletes: () =>
      transport.transcript.jsonLines().flatMap((frame) => {
        const id = (frame.params as { elicitationId?: unknown } | undefined)?.elicitationId
        return frame.method === "notifications/elicitation/complete" && typeof id === "string"
          ? [id]
          : []
      }),
    close: () => {
      closed ??= (async () => {
        try {
          await client.close()
        } finally {
          await transport.close()
        }
      })()
      return closed
    },
  }
  active.push({
    server,
    unusedAnswers: () => answers.length,
    unexpected: () => unexpected,
    allowUnused: elicitation.allowUnused ?? false,
    fixture,
    scanSubmits: options.plainSubmits !== true,
  })

  await client.connect()
  return server
}

/**
 * Close every server started since the last call and check its transcript.
 * Returns the problems found (empty when clean). Called from ./setup.ts after
 * every e2e test, with the revision the project is for.
 */
export const finishServers = async (
  revision: TestProtocol | undefined,
): Promise<ReadonlyArray<string>> => {
  const problems: Array<string> = []
  const servers = active.splice(0, active.length)
  testRuntimeDir = undefined
  for (const dir of scratchRuntimes.splice(0)) rmSync(dir, { recursive: true, force: true })
  for (const entry of servers) {
    const { server } = entry
    try {
      await server.close()
    } catch (error) {
      problems.push(`closing the server failed: ${String(error)}`)
    }
    problems.push(...checkServer(entry, revision))
    if (problems.length === 0) rmSync(server.dir, { recursive: true, force: true })
    else problems.push(`(transcript and fake-op files kept in ${server.dir})`)
  }
  return problems
}

const checkServer = (entry: Active, revision: TestProtocol | undefined): ReadonlyArray<string> => {
  const { server } = entry
  const problems: Array<string> = []
  const describeLeaks = (where: string, bytes: Buffer | string) => {
    const findings = scanForLeaks(bytes)
    if (findings.length > 0) {
      const forms = [...new Set(findings.map((f) => f.form))].join(", ")
      problems.push(`LEAK DETECTED in ${where}: ${findings.length} occurrence(s); forms: ${forms}`)
    }
  }
  describeLeaks("server stdout", server.transcript.bytes("stdout"))
  describeLeaks("server stderr", server.transcript.bytes("stderr"))
  if (entry.scanSubmits) {
    describeLeaks("a secret_submit the client sent", server.transcript.submitFrames().join("\n"))
    const plain = server.transcript.plainSubmitCount()
    if (plain > 0) problems.push(`PLAIN SUBMIT: ${plain} secret_submit call(s) not sealed (I12)`)
  }
  for (const rec of server.opLog())
    describeLeaks(`op argv ${JSON.stringify(rec.argv[0])}`, rec.argv.join("\0"))
  for (const p of server.transcript.frameProblems()) problems.push(`INVALID STDOUT: ${p}`)
  if (!entry.fixture) {
    for (const params of server.transcript.elicitations()) {
      const problem = formSchemaProblem(params)
      if (problem !== undefined) problems.push(`I8 VIOLATION: ${problem}`)
    }
  }
  problems.push(...revisionProblems(server, entry.fixture ? SESSION_PROTOCOL : revision))
  problems.push(...questionProblems(server))
  if (entry.unexpected() > 0) {
    problems.push(
      `UNEXPECTED ELICITATION: ${entry.unexpected()} request(s) with no scripted answer`,
    )
  }
  if (!entry.allowUnused && entry.unusedAnswers() > 0) {
    problems.push(
      `UNUSED ELICITATION ANSWERS: ${entry.unusedAnswers()} scripted answer(s) never requested`,
    )
  }
  return problems
}

/**
 * The official client and the server spoke `revision`, as the wire shows it:
 * without this check a project whose client lost its setting would stay green
 * on the other generation. Frames a test wrote by hand do not count.
 */
const revisionProblems = (
  server: E2EServer,
  revision: TestProtocol | undefined,
): ReadonlyArray<string> => {
  interface Sent {
    readonly protocolVersion?: unknown
    readonly _meta?: Readonly<Record<string, unknown>>
  }
  const requests = server.transcript.sent.filter((f) => "method" in f && "id" in f)
  const [first] = requests
  const claims = new Set(
    requests.map((r) => (r.params as Sent | undefined)?._meta?.[PROTOCOL_VERSION_KEY]),
  )
  const said =
    first?.method === "initialize"
      ? claims.size === 1 && claims.has(undefined)
        ? (first.params as Sent | undefined)?.protocolVersion
        : "a session's, and another's"
      : claims.size === 1
        ? [...claims][0]
        : "several"
  // None if the server ended before it answered, as some tests want it to.
  const answer = server.transcript.jsonLines().find((f) => f.id === first?.id && "result" in f)
    ?.result as Record<string, unknown> | undefined
  const answered =
    answer === undefined ||
    (revision === STATELESS_PROTOCOL
      ? answer.resultType !== undefined
      : answer.protocolVersion === revision)
  return revision !== undefined && said === revision && answered
    ? []
    : [
        `WRONG MCP REVISION: this project is for ${revision}, the client spoke ${String(said)}` +
          (answered ? "" : ", and the server answered in another"),
      ]
}

const HANDLE = /^[A-Za-z0-9_-]{43}$/

const keysOf = (value: unknown) =>
  Object.keys(value ?? {})
    .toSorted()
    .join(",")

/**
 * C7: the questions of MCP 2026-07-28. Each result has one, with only the
 * members the revision's schema has (no `elicitationId`), and a handle that no
 * other question has and that is nowhere else in what the server wrote.
 */
const questionProblems = (server: E2EServer): ReadonlyArray<string> => {
  const problems: Array<string> = []
  const stdout = server.transcript.stdout()
  const stderr = server.transcript.stderr()
  for (const result of server.transcript.questions()) {
    const requests = Object.values((result.inputRequests ?? {}) as Record<string, unknown>)
    const request = requests[0] as { method?: unknown; params?: { mode?: unknown } } | undefined
    const expected =
      request?.params?.mode === "url" ? "message,mode,url" : "message,mode,requestedSchema"
    if (
      keysOf(result) !== "_meta,inputRequests,requestState,resultType" ||
      requests.length !== 1 ||
      keysOf(request) !== "method,params" ||
      request?.method !== "elicitation/create" ||
      keysOf(request?.params) !== expected
    ) {
      problems.push("C7 VIOLATION: a question with other members than the schema's")
    }
    const handle = result.requestState
    if (typeof handle !== "string" || !HANDLE.test(handle)) {
      problems.push("C7 VIOLATION: a requestState that is not 256 bits of base64url")
    } else if (stdout.split(handle).length !== 2 || stderr.includes(handle)) {
      problems.push("C7 VIOLATION: a requestState appears twice in what the server wrote")
    }
  }
  return problems
}

/**
 * I8: a form-mode elicitation may only ask the yes/no approval: exactly one
 * required boolean property `approve`, default `false`, with one of the fixed
 * labels, the prompt's note as its description (C3) and no other keyword.
 * `undefined` when the request is URL mode or conforms.
 */
const formSchemaProblem = (
  p: Readonly<{ mode?: unknown; requestedSchema?: unknown }>,
): string | undefined => {
  if (p.mode === "url") return undefined
  const schema = p.requestedSchema as
    | { type?: unknown; properties?: Record<string, unknown>; required?: unknown }
    | undefined
  const keys = Object.keys(schema?.properties ?? {})
  const approve = schema?.properties?.approve as
    | { type?: unknown; title?: unknown; description?: unknown; default?: unknown }
    | undefined
  const titles = ["Run this command", "Replace this secret", "Link to these items"]
  const ok =
    schema?.type === "object" &&
    keys.length === 1 &&
    keys[0] === "approve" &&
    approve !== undefined &&
    Object.keys(approve).every((k) => ["type", "title", "description", "default"].includes(k)) &&
    approve.type === "boolean" &&
    titles.includes(approve.title as string) &&
    typeof approve.description === "string" &&
    approve.default === false &&
    Array.isArray(schema.required) &&
    schema.required.length === 1 &&
    schema.required[0] === "approve"
  return ok ? undefined : `form elicitation with properties [${keys.join(", ")}]`
}

// ---------------------------------------------------------------------------
// Seeding helpers
// ---------------------------------------------------------------------------

/**
 * A fake-op item whose every field value is a fresh canary.
 * Returns the item and its values by field label.
 */
export const canaryItem = (
  title: string,
  fields: ReadonlyArray<string> = ["value"],
): { readonly item: SeedItem; readonly values: Readonly<Record<string, string>> } => {
  const values = Object.fromEntries(
    fields.map((f) => [f, makeCanary(`${title}.${f}`.replace(/[^A-Za-z0-9]/g, ""))]),
  )
  return { item: { title, fields: values }, values }
}

/** Text of every text content block in a tool result. */
export const resultText = (result: CallToolResult): string =>
  result.content
    .filter((c): c is { type: "text"; text: string } => c.type === "text")
    .map((c) => c.text)
    .join("\n")

// ---------------------------------------------------------------------------
// Processes and timing
// ---------------------------------------------------------------------------

/** Whether a process with this pid is running. A zombie (dead, not yet reaped) is not. */
export const isProcessAlive = (pid: number): boolean => {
  try {
    process.kill(pid, 0)
  } catch (error) {
    return (error as NodeJS.ErrnoException).code === "EPERM"
  }
  try {
    // Linux: field 3 of /proc/<pid>/stat is the state; Z = zombie, X = dead.
    const stat = readFileSync(`/proc/${pid}/stat`, "utf8")
    const state = stat.slice(stat.lastIndexOf(")") + 2, stat.lastIndexOf(")") + 3)
    return state !== "Z" && state !== "X"
  } catch (error) {
    // Gone between the two checks, or no /proc (not Linux): trust kill(0).
    return !((error as NodeJS.ErrnoException).code === "ENOENT" && existsSync("/proc/self"))
  }
}

/** Poll `predicate` every 25 ms until it holds; false after `timeoutMs`. */
export const waitFor = async (predicate: () => boolean, timeoutMs = 5000): Promise<boolean> => {
  const deadline = Date.now() + timeoutMs
  for (;;) {
    if (predicate()) return true
    if (Date.now() > deadline) return false
    await new Promise((r) => setTimeout(r, 25))
  }
}

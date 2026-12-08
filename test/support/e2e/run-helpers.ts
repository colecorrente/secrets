/**
 * Small helpers shared by the e2e suites (`test/e2e/`) and the MCP red-team
 * suite (re-exported by `test/redteam/mcp/support.ts`): approval answers,
 * Node one-liner commands, seeds, the `run` result shape, stdout frames.
 */
import { spawnSync } from "node:child_process"
import { readFileSync } from "node:fs"
import type { CallToolResult } from "@modelcontextprotocol/sdk/types.js"
import { expect } from "vitest"
import { makeCanary } from "../canary.ts"
import type { SeedItem, SeedState } from "../fake-op/index.ts"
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

/** Ids of the `elicitation/create` requests the server sent, in order. */
export const elicitationIds = (server: E2EServer): ReadonlyArray<string | number> =>
  frames(server)
    .filter((f) => f.method === "elicitation/create")
    .map((f) => f.id as string | number)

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

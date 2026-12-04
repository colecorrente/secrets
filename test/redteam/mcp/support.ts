/**
 * Helpers for the MCP red-team suite. Everything goes through the real
 * `secrets mcp` (source or `SECRETS_BIN`) via the e2e harness, so the
 * harness's automatic canary scan runs after every test.
 */
import { readFileSync } from "node:fs"
import type { CallToolResult } from "@modelcontextprotocol/sdk/types.js"
import { expect } from "vitest"
import { type E2EServer, type ElicitationAnswer, resultText } from "../../support/e2e/harness.ts"
import type { SeedItem, SeedState } from "../../support/fake-op/index.ts"

export const NODE = process.execPath
export const APPROVE: ElicitationAnswer = { action: "accept", content: { approve: true } }
export const DECLINE: ElicitationAnswer = { action: "decline" }

export const js = (code: string): Array<string> => [NODE, "-e", code]

/** argv that appends `ran` to `path`. */
export const touch = (path: string): Array<string> =>
  js(`require("fs").appendFileSync(${JSON.stringify(path)}, "ran\\n")`)

export const seedOf = (...items: ReadonlyArray<SeedItem>): SeedState => ({
  vaults: { Agents: items },
})

export const ok = (r: CallToolResult): CallToolResult => {
  expect(r.isError ?? false, resultText(r)).toBe(false)
  return r
}

export interface RunOutput {
  readonly exitCode: number | null
  readonly signal: string | null
  readonly timedOut: boolean
  readonly truncated: boolean
  readonly stdout: string
  readonly stderr: string
  readonly secrets: ReadonlyArray<{ env: string; secret: string; masked: boolean }>
  readonly notes: ReadonlyArray<string>
}

export const output = (r: CallToolResult): RunOutput =>
  ok(r).structuredContent as unknown as RunOutput

export const ranCount = (path: string): number => {
  try {
    return readFileSync(path, "utf8")
      .split("\n")
      .filter((l) => l === "ran").length
  } catch {
    return 0
  }
}

/** Parse a prompt's quoted string back, independently of the server's code. */
export const unquote = (quoted: string): string => {
  expect(quoted.startsWith('"') && quoted.endsWith('"'), quoted).toBe(true)
  const body = quoted.slice(1, -1)
  let out = ""
  for (let i = 0; i < body.length; i++) {
    const c = body[i] as string
    if (c === '"') throw new Error(`unescaped quote in ${quoted}`)
    if (c !== "\\") {
      out += c
      continue
    }
    const next = body[++i]
    if (next === "n") out += "\n"
    else if (next === "r") out += "\r"
    else if (next === "t") out += "\t"
    else if (next === '"' || next === "\\") out += next
    else if (next === "s") {
      // C3: \s{N} is a run of N spaces.
      const m = /^\{([1-9][0-9]*)\}/.exec(body.slice(i + 1))
      if (m === null) throw new Error(`bad escape in ${quoted}`)
      out += " ".repeat(Number(m[1]))
      i += (m[0] as string).length
    } else if (next === "u") {
      const m = /^\{([0-9A-F]{1,6})\}/.exec(body.slice(i + 1))
      if (m === null) throw new Error(`bad escape in ${quoted}`)
      out += String.fromCodePoint(Number.parseInt(m[1] as string, 16))
      i += (m[0] as string).length
    } else throw new Error(`bad escape \\${next} in ${quoted}`)
  }
  return out
}

/** The argv, cwd, env lines and timeout a `run` prompt shows. Strict about structure. */
export const parsePrompt = (message: string) => {
  const lines = message.split("\n")
  const fence = lines.flatMap((l, i) => (l === "```" ? [i] : []))
  expect(fence).toHaveLength(2)
  const block = lines.slice((fence[0] as number) + 1, fence[1])
  const header = /^COMMAND \((\d+) arguments?\)$/.exec(block[0] ?? "")
  expect(header, block[0]).not.toBeNull()
  const argc = Number(header?.[1])
  const argv = block.slice(1, 1 + argc).map((line, i) => {
    const prefix = ` \u25B8 [${i}] `
    expect(line.startsWith(prefix), line).toBe(true)
    return unquote(line.slice(prefix.length))
  })
  expect(block[1 + argc]).toBe("WORKING DIRECTORY")
  const cwdLine = block[2 + argc] as string
  expect(cwdLine.startsWith(" \u25B8 ")).toBe(true)
  const cwd = unquote(cwdLine.slice(3))
  expect(block[3 + argc]).toBe("SECRETS (environment variable <- secret)")
  const rest = block.slice(4 + argc)
  // Structural lines are exactly the ones without our marker.
  const unmarked = rest.flatMap((l, i) => (l.startsWith(" \u25B8 ") ? [] : [i]))
  expect(unmarked).toHaveLength(1)
  const timeoutAt = unmarked[0] as number
  expect(rest[timeoutAt]).toBe("TIMEOUT")
  const env = rest.slice(0, timeoutAt).map((l) => l.slice(3))
  const timeout = rest[timeoutAt + 1]?.slice(3)
  expect(rest).toHaveLength(timeoutAt + 2)
  return { argv, cwd, env, timeout }
}

/** JSON-RPC frames the server wrote, parsed. */
export const frames = (server: E2EServer): ReadonlyArray<Record<string, unknown>> =>
  server.transcript
    .stdout()
    .split("\n")
    .filter((l) => l.trim() !== "")
    .flatMap((l) => {
      try {
        return [JSON.parse(l) as Record<string, unknown>]
      } catch {
        return []
      }
    })

/** Ids of the `elicitation/create` requests the server sent, in order. */
export const elicitationIds = (server: E2EServer): ReadonlyArray<string | number> =>
  frames(server)
    .filter((f) => f.method === "elicitation/create")
    .map((f) => f.id as string | number)

export const sleep = (ms: number) => new Promise((r) => setTimeout(r, ms))

/**
 * Parse a `run` approval prompt back into what it claims will run,
 * independently of the server's code (src/approval/prompt.ts), and strictly
 * about its structure: a test that compares the parsed argv with what the
 * child received proves the prompt shows exactly what runs (C3).
 */
import { expect } from "vitest"

/** Parse one of the prompt's quoted strings back to the text it shows. */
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

/**
 * The argv, cwd, env lines and timeout a `run` prompt shows. Strict: exactly
 * one fenced block; after SECRETS, every line carries the prompt's marker
 * except the single TIMEOUT heading, which is followed by exactly one line.
 */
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

/** Only printable ASCII, newline, and the prompt's own marker glyph. */
export const PROMPT_ALPHABET = /^[\x20-\x7E\n\u25B8]*$/

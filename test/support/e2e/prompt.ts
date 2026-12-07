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

/** The stores a `SECRETS` line can name (C3), by their fixed labels. */
export type ShownStore = "local store" | "1Password"

/**
 * One `SECRETS` line, parsed (C3):
 * `ENV <- SECRET from local store, expires YYYY-MM-DD HH:MM UTC (in ...)` or
 * `ENV <- SECRET from 1Password "VAULT"`, either optionally followed by
 * ` linked to "REF"`.
 */
export interface ShownBinding {
  readonly env: string
  readonly secret: string
  /** The store the line says the secret is read from. */
  readonly store: ShownStore
  /** 1Password's vault, unquoted; absent when the line names none. */
  readonly location?: string
  /** The expiry as shown (`YYYY-MM-DD HH:MM`, UTC), as epoch ms; absent when none is shown. */
  readonly expiresAt?: number
  /** The time left as shown, after `in ` (`23 h 59 min`, `less than 1 min`). */
  readonly timeLeft?: string
  /** The reference a linked secret reads, unquoted; absent for a secret that is not a link. */
  readonly link?: string
}

/** A quoted string as the prompt writes it: no raw quote inside, every backslash escapes one character. */
const QUOTED = String.raw`"(?:[^"\\]|\\.)*"`

const BINDING_LINE = new RegExp(
  String.raw`^([A-Za-z_][A-Za-z0-9_]*) <- ([A-Za-z][A-Za-z0-9_-]*(?:\.[a-z][a-z0-9_]*)?)` +
    String.raw` from (local store|1Password)(?: (${QUOTED}))?` +
    String.raw`(?:, expires (\d{4})-(\d{2})-(\d{2}) (\d{2}):(\d{2}) UTC \(in (less than 1 min|(?:[1-9]\d* d )?(?:\d+ h )?\d+ min)\))?` +
    String.raw`(?: linked to (${QUOTED}))?$`,
)

/** Parse one marked `SECRETS` line (without the marker). Strict: anything else fails. */
export const parseBinding = (line: string): ShownBinding => {
  const m = BINDING_LINE.exec(line)
  expect(m, line).not.toBeNull()
  const [, env, secret, store, location, y, mo, d, h, mi, timeLeft, link] = m as unknown as [
    string,
    string,
    string,
    ShownStore,
    ...Array<string | undefined>,
  ]
  return {
    env,
    secret,
    store,
    ...(location === undefined ? {} : { location: unquote(location) }),
    ...(y === undefined
      ? {}
      : {
          expiresAt: Date.UTC(Number(y), Number(mo) - 1, Number(d), Number(h), Number(mi)),
          timeLeft: timeLeft as string,
        }),
    ...(link === undefined ? {} : { link: unquote(link) }),
  }
}

/** The fixed sentence a prompt with a linked secret carries before the fence (C3). */
export const LINKED_NOTICE = "are read from other items in that store"

/**
 * The fixed sentence every run prompt carries before the fence while the
 * local store is enabled (C3), written here independently of the server.
 */
export const LOCAL_STORE_NOTICE =
  "Like any program running as you, this command can read every secret in the local store, " +
  "not only the ones listed under SECRETS."

/**
 * The argv, cwd, env lines and timeout a `run` prompt shows. Strict: exactly
 * one fenced block; after SECRETS, every line carries the prompt's marker
 * except the single TIMEOUT heading, which is followed by exactly one line.
 * `bindings` parses each env line (`parseBinding`); a prompt that shows a
 * link must say before the fence what links are, and one without must not.
 * `localStoreNotice` says whether the local-store sentence is before the
 * fence (it may appear nowhere else).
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
  const bindings = env.length === 1 && env[0] === "none" ? [] : env.map(parseBinding)
  const before = lines.slice(0, fence[0]).join("\n")
  expect(before.includes(LINKED_NOTICE)).toBe(bindings.some((b) => b.link !== undefined))
  expect(lines.slice((fence[1] as number) + 1).join("\n")).not.toContain(LINKED_NOTICE)
  const localStoreNotice = lines.slice(0, fence[0]).includes(LOCAL_STORE_NOTICE)
  expect(lines.slice(fence[0]).join("\n")).not.toContain(LOCAL_STORE_NOTICE)
  return { argv, cwd, env, bindings, timeout, localStoreNotice }
}

/** Only printable ASCII, newline, and the prompt's own marker glyph. */
export const PROMPT_ALPHABET = /^[\x20-\x7E\n\u25B8]*$/

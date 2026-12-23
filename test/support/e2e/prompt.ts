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

/** The fixed sentence a prompt with a linked secret carries after the request (C3). */
export const LINKED_NOTICE =
  'Secrets "linked to" a reference are read from other items in that store when the command runs.'

/**
 * The fixed sentence every run prompt carries after the request while the
 * local store is enabled (C3), written here independently of the server.
 */
export const LOCAL_STORE_NOTICE =
  "Like any program running as you, this command can read every secret in the local store, " +
  "not only the ones listed under SECRETS."

/** The last line of the request in every prompt (C3), written here independently of the server. */
export const LAST_LINE = "\u25A0 END OF REQUEST"

/** `1 secret`, `2 secrets`. */
const count = (n: number, noun: string) => `${n} ${noun}${n === 1 ? "" : "s"}`

/**
 * The argv, cwd, env lines and timeout a `run` prompt shows. Strict about
 * the whole structure: the title; the line that counts what follows and
 * names the last line; one line naming every long argument, link reference and
 * working directory with its length, exactly when there is one; then exactly
 * one fenced block, which holds the headings in their order, items that all
 * carry the prompt's marker, and `LAST_LINE` at its end and nowhere else.
 * `bindings` parses each env line (`parseBinding`); a prompt that shows a link
 * must say after the block what links are, and one without must not.
 * `localStoreNotice` says whether the local-store sentence is after the block
 * (it may appear nowhere else).
 */
export const parsePrompt = (message: string) => {
  const lines = message.split("\n")
  const fence = lines.flatMap((l, i) => (l === "```" ? [i] : []))
  expect(fence).toHaveLength(2)
  const [open, close] = fence as [number, number]
  const block = lines.slice(open + 1, close)
  expect(block.pop()).toBe(LAST_LINE)
  let at = 0
  /** The marked lines from `at` on, without the marker. */
  const items = (): ReadonlyArray<string> => {
    const start = at
    while (block[at]?.startsWith(" \u25B8 ") === true) at++
    return block.slice(start, at).map((l) => l.slice(3))
  }
  const heading = (text: string) => expect(block[at++]).toBe(text)
  const one = (): string => {
    const found = items()
    expect(found).toHaveLength(1)
    return found[0] as string
  }

  const header = /^COMMAND \((\d+) arguments?\)$/.exec(block[at++] ?? "")
  expect(header, block[0]).not.toBeNull()
  const shown = items().map((line, i) => {
    const prefix = `[${i}] `
    expect(line.startsWith(prefix), line).toBe(true)
    return line.slice(prefix.length)
  })
  const argv = shown.map(unquote)
  expect(argv).toHaveLength(Number(header?.[1]))
  heading("SECRETS (environment variable <- secret)")
  const env = items()
  const bindings = env.length === 1 && env[0] === "none" ? [] : env.map(parseBinding)
  heading("WORKING DIRECTORY")
  const folder = one()
  const cwd = unquote(folder)
  heading("TIMEOUT")
  const timeout = one()
  let passedThrough: ReadonlyArray<string> = []
  if (at < block.length) {
    heading("PASSED THROUGH (your variables, not masked)")
    passedThrough = one().split(", ")
    for (const name of passedThrough) expect(name).toMatch(/^[A-Za-z_][A-Za-z0-9_]*$/)
  }
  expect(block.slice(at)).toEqual([])

  const quoted: ReadonlyArray<readonly [string, string | undefined]> = [
    ...shown.map((q, i) => [`[${i}]`, q] as const),
    ...env.map(
      (l, i) => [`reference of secret ${i + 1}`, / linked to (".*")$/.exec(l)?.[1]] as const,
    ),
    ["working directory", folder],
  ]
  const long = quoted.flatMap(([name, q]) =>
    q !== undefined && q.length > 100 ? [`${name} (${q.length} characters)`] : [],
  )
  expect(lines.slice(0, open)).toEqual([
    "Run this command with your secrets?",
    [
      count(argv.length, "argument"),
      count(bindings.length, "secret"),
      ...(passedThrough.length === 0 ? [] : [`${passedThrough.length} passed through`]),
    ].join(", ") + `. Approve only if you see "${LAST_LINE}" below.`,
    ...(long.length === 0 ? [] : [`Long, read to the closing quote: ${long.join(", ")}.`]),
    "",
  ])
  const after = lines.slice(close + 1)
  expect(after.includes(LINKED_NOTICE)).toBe(bindings.some((b) => b.link !== undefined))
  const localStoreNotice = after.includes(LOCAL_STORE_NOTICE)
  return { argv, cwd, env, bindings, timeout, passedThrough, localStoreNotice }
}

/** Only printable ASCII, newline, and the prompt's own two glyphs. */
export const PROMPT_ALPHABET = /^[\x20-\x7E\n\u25A0\u25B8]*$/

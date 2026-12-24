/**
 * Parse an approval prompt back into what it claims will run, independently
 * of the server's code (src/approval/), and strictly about its structure: a
 * test that compares the parsed argv with what the child received proves the
 * prompt shows exactly what runs (C3).
 *
 * A prompt is a message and a note (the description of the form's checkbox),
 * in one of two forms (docs/design.md, 4.2). `parsePrompt` reads both forms
 * of a `run` prompt; `shortParts` and `longBlock` read the request of any
 * prompt.
 */
import { expect } from "vitest"

/** The two texts of a prompt, as the client got them. */
export interface ShownPrompt {
  readonly message: string
  readonly note: string
}

/** The texts of a form-mode elicitation: its params, or a recorded elicitation. */
export const shownPrompt = (elicitation: unknown): ShownPrompt => {
  const e = elicitation as { readonly params?: unknown } | undefined
  const params = (e?.params ?? e) as {
    readonly message?: unknown
    readonly requestedSchema?: { properties?: { approve?: { description?: unknown } } }
  }
  const message = params?.message
  const note = params?.requestedSchema?.properties?.approve?.description
  if (typeof message !== "string" || typeof note !== "string") throw new Error("not a prompt")
  return { message, note }
}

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
 * One bound secret, parsed (C3). In the long form a line
 * `ENV <- SECRET from local store, expires YYYY-MM-DD HH:MM UTC (in ...)` or
 * `ENV <- SECRET from 1Password "VAULT"`, either optionally followed by
 * ` linked to "REF"`; in the short form the same with code spans, and only the
 * time left.
 */
export interface ShownBinding {
  readonly env: string
  readonly secret: string
  /** The store the line says the secret is read from. */
  readonly store: ShownStore
  /** 1Password's vault, unquoted; absent when the line names none. */
  readonly location?: string
  /** The expiry (`YYYY-MM-DD HH:MM`, UTC), as epoch ms; the long form only. */
  readonly expiresAt?: number
  /** The time left as shown (`23 h 59 min`, in the short form `23h 59m`; `less than 1 min`). */
  readonly timeLeft?: string
  /** The reference a linked secret reads, unquoted; absent for a secret that is not a link. */
  readonly link?: string
}

/** A quoted string as the prompt writes it: no raw quote inside, every backslash escapes one character. */
const QUOTED = String.raw`"(?:[^"\\]|\\.)*"`

/** A `SECRETS` line of the long form. */
const BINDING_LINE = new RegExp(
  String.raw`^([A-Za-z_][A-Za-z0-9_]*) <- ([A-Za-z][A-Za-z0-9_-]*(?:\.[a-z][a-z0-9_]*)?)` +
    String.raw` from (local store|1Password)(?: (${QUOTED}))?` +
    String.raw`(?:, expires (\d{4})-(\d{2})-(\d{2}) (\d{2}):(\d{2}) UTC \(in (less than 1 min|(?:[1-9]\d* d )?(?:\d+ h )?\d+ min)\))?` +
    String.raw`(?: linked to (${QUOTED}))?$`,
)

/** Parse one marked `SECRETS` line of the long form (without the marker). Strict: anything else fails. */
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

/** The fixed sentence a prompt with a linked secret carries (C3). */
export const LINKED_NOTICE = 'A "linked to" secret is read from that item when the command runs.'

/**
 * The fixed sentence every run prompt carries while the local store is
 * enabled (C3), in each form, written here independently of the server.
 */
export const LOCAL_STORE_NOTICE = {
  short: "It can read every secret in the local store, listed or not.",
  long: "Like any program you run, it can read every secret in the local store, listed or not.",
}

/** The fixed sentence about what `SECRETS_PASS_ENV` passes through (X7). */
export const PASSED_THROUGH_NOTICE = {
  short: "It can also read and send your PASSED THROUGH variables.",
  long:
    "Your SECRETS_PASS_ENV setting also gives it the variables at PASSED THROUGH: it can read and " +
    "send their values, which are not masked in the output the agent sees.",
}

/** What the command's environment is (X7). */
export const ENVIRONMENT_NOTICE = {
  short: "No shell, and only basic variables such as PATH and HOME.",
  long:
    "No shell; minimal environment: PATH, HOME, USER, LOGNAME, SHELL, TMPDIR, TERM, TZ, LANG, " +
    "LANGUAGE, LC_*.",
}

/** The first and the last line of a long request (C3). */
export const FIRST_LINE = "\u25A0 START OF REQUEST"
export const LAST_LINE = "\u25A0 END OF REQUEST"

/** The last words of a short request (C3): no more than the check names. */
export const SHORT_END = "\u25A0 END"

/** The second line of a long prompt (C3). */
export const SEE_BOTH =
  "Approve only if you see both the \u25A0 START and the \u25A0 END of the request."

/**
 * The two words a note tells the user to look for, read from the note: a test
 * that asks what such a user sees must look for these, not for more.
 */
export const lookedFor = (note: string): readonly [first: string, last: string] => {
  const check = /(?:^|\n)Decline unless you see (\u25A0 [A-Z]+) and (\u25A0 [A-Z]+) above\./.exec(
    note,
  )
  if (check === null) throw new Error("the note does not say what to look for")
  return [check[1] as string, check[2] as string]
}

/** The third line of a long `run` prompt: when Claude Code's transcript shows enough, and when not. */
export const READ_COMMAND = "Cut off? Decline or press ctrl+o for the command only (Claude Code)."
export const ASK_SHORTER = "Cut off? Decline, and ask the agent for a shorter request."

/** The check in a note, naming the first sign of the request. */
export const seeAbove = (first: "RUN" | "REPLACE" | "LINK" | "START") =>
  `Decline unless you see \u25A0 ${first} and \u25A0 END above.`

/** The note of a long prompt that does not fit there; it ends with the prompt's third line. */
export const tooLongNote = (cutOff: string) =>
  `${seeAbove("START")} The request is too long for this box. ${cutOff}`

/** How wide a line is at most, each of the prompt's signs counted as two columns. */
const COLUMNS = 74
export const columnsOf = (line: string) =>
  line.length + (line.match(/[\u25A0\u25B8]/g) ?? []).length

/** `1 secret`, `2 secrets`. */
const count = (n: number, noun: string) => `${n} ${noun}${n === 1 ? "" : "s"}`

/** The escapes `request` contains, each by the character after its backslash. */
const escapesOf = (request: string): ReadonlySet<string> => {
  const used = new Set<string>()
  for (let i = 0; i < request.length; i++) if (request[i] === "\\") used.add(request[++i] as string)
  return used
}

/** The sentence that explains the escapes `request` contains; none when it has none. */
const legendOf = (request: string): ReadonlyArray<string> => {
  const meanings = {
    '"': '\\" = quote',
    "\\": "\\\\ = backslash",
    n: "\\n = newline",
    r: "\\r = carriage return",
    t: "\\t = tab",
    s: "\\s{N} = N spaces",
    u: "\\u{...} = other character",
  }
  const used = escapesOf(request)
  const shown = Object.entries(meanings).flatMap(([ch, meaning]) => (used.has(ch) ? [meaning] : []))
  expect([...used].every((ch) => ch in meanings)).toBe(true)
  return shown.length === 0 ? [] : [`In quotes, ${shown.join(", ")}.`]
}

/** Whole characters and escapes only: what a code span holds, also one that goes on in the next line. */
const WHOLE = /^(?:[^\\]|\\(?:["\\nrt]|s\{[1-9][0-9]*\}|u\{[0-9A-F]{1,6}\}))*$/

/**
 * The parts of a short prompt's request, without their sign and with the
 * line breaks undone; `undefined` when the message is not in the short form.
 * Strict: at most 4 lines of 74 columns; each starts with one of the prompt's
 * two signs, or holds the end alone; nowhere two spaces in a row; every code
 * span holds whole escapes, starts with no space, and ends with one exactly
 * when it goes on in the next line, so a break stands for that one space;
 * `SHORT_END` ends the message, no line reaches further right, whether a sign
 * is one column wide or two, and it is moved no further than that takes.
 */
export const shortParts = (message: string): ReadonlyArray<string> | undefined => {
  if (!/^\u25A0 (?:RUN|REPLACE|LINK)[ \n]/.test(message)) return undefined
  const lines = message.split("\n")
  expect(lines.length).toBeLessThanOrEqual(4)
  for (const line of lines) expect(columnsOf(line), line).toBeLessThanOrEqual(COLUMNS)
  const last = lines.pop() as string
  expect(last.endsWith(` ${SHORT_END}`), last).toBe(true)
  const spare = Math.min(
    ...lines.flatMap((l) => [last.length - l.length, columnsOf(last) - columnsOf(l)]),
  )
  expect(spare).toBeGreaterThanOrEqual(0)
  const beforeEnd = last.slice(0, -SHORT_END.length).trimEnd()
  if (last.length > beforeEnd.length + SHORT_END.length + 1) expect(spare).toBe(0)
  if (beforeEnd !== "") lines.push(beforeEnd)
  for (const [at, line] of lines.entries()) {
    expect(line).toMatch(/^(?:\u25A0| \u25B8) [^\u25B8]+$/)
    expect(line).not.toMatch(/ {2}| $/)
    const spans = line.split("`")
    expect(spans.length % 2, line).toBe(1)
    for (const [i, span] of spans.entries()) {
      if (i % 2 === 0) continue
      expect(span).toMatch(WHOLE)
      expect(span).toMatch(/^[^ \u25A0]/)
      expect(span).not.toContain("\u25A0")
      const goesOn = i === spans.length - 2 && spans.at(-1) === ""
      if (span.endsWith(" ")) {
        expect(goesOn && lines[at + 1]?.startsWith(" \u25B8 `"), line).toBe(true)
      }
    }
  }
  return lines
    .join("\n")
    .replaceAll(" `\n \u25B8 `", " ")
    .replaceAll("\n \u25B8 ", " ")
    .replaceAll("\n", " ")
    .slice(2)
    .split(" \u25A0 ")
}

/**
 * A long prompt's lines before, inside and after its one fence, the first and
 * the last line of the request taken off. Strict about the note, too: the
 * whole block again and how to see that it is whole, or, when that is over
 * 1,900 characters, fixed text that ends with the message's third line.
 */
export const longBlock = ({ message, note }: ShownPrompt) => {
  const lines = message.split("\n")
  const fence = lines.flatMap((l, i) => (l === "```" ? [i] : []))
  expect(fence, message).toHaveLength(2)
  const [open, close] = fence as [number, number]
  const fenced = lines.slice(open, close + 1).join("\n")
  const again = `${fenced}\n${seeAbove("START")}`
  expect(note).toBe(again.length <= 1900 ? again : tooLongNote(lines[2] as string))
  const block = lines.slice(open + 1, close)
  expect(block.shift()).toBe(FIRST_LINE)
  expect(block.pop()).toBe(LAST_LINE)
  for (const line of lines.slice(0, 3)) expect(columnsOf(line)).toBeLessThanOrEqual(COLUMNS)
  expect(lines[1]).toBe(SEE_BOTH)
  return { before: lines.slice(0, open), block, after: lines.slice(close + 1) }
}

/** Which of the three prompts this is, from the first words of either form. */
export const promptKind = (prompt: ShownPrompt): "run" | "overwrite" | "link" => {
  const kinds = {
    RUN: "run",
    REPLACE: "overwrite",
    LINK: "link",
    "Run this command?": "run",
    "Replace an existing secret?": "overwrite",
    "Link a secret to an existing item?": "link",
  } as const
  const first = shortParts(prompt.message)?.[0] ?? longBlock(prompt).before[0] ?? ""
  const found = Object.entries(kinds).filter(([words]) => first.startsWith(`${words} `))
  expect(found, first).toHaveLength(1)
  return (found[0] as (typeof found)[0])[1]
}

/** What a `run` prompt shows, in either form. */
interface ShownRun {
  readonly argv: ReadonlyArray<string>
  readonly cwd: string
  /** One text per bound secret as shown, without code spans; `["none"]` for none. */
  readonly env: ReadonlyArray<string>
  readonly bindings: ReadonlyArray<ShownBinding>
  /** `60 seconds`, as the long form says it; the short one says `60 s`. */
  readonly timeout: string
  readonly passedThrough: ReadonlyArray<string>
}

/** One bound secret of the short form. */
const SHORT_BINDING = new RegExp(
  String.raw`^\x60([A-Za-z_][A-Za-z0-9_]*) <- ([A-Za-z][A-Za-z0-9_-]*(?:\.[a-z][a-z0-9_]*)?)\x60` +
    String.raw` from (local store|1Password)(?: \x60(${QUOTED})\x60)?` +
    String.raw`(?: \((less than 1 min|(?:[1-9]\d*d )?\d+h \d+m|\d+ min) left\))?` +
    String.raw`(?: linked to \x60(${QUOTED})\x60)?(?: and |$)`,
)

const parseShort = (parts: ReadonlyArray<string>): ShownRun => {
  const others = [...parts]
  const folder = others.pop()
  const [run, secrets, passed, ...more] = others
  expect(more).toEqual([])
  const command = new RegExp(`^RUN \x60(${QUOTED}(?: ${QUOTED})*)\x60$`).exec(run ?? "")
  expect(command, run).not.toBeNull()
  const argv = ((command as RegExpExecArray)[1]?.match(new RegExp(QUOTED, "g")) ?? []).map(unquote)

  expect(secrets).toMatch(/^SECRETS /)
  let rest = (secrets as string).slice("SECRETS ".length)
  const env: Array<string> = []
  const bindings: Array<ShownBinding> = []
  if (rest === "none") env.push("none")
  else {
    while (rest !== "") {
      const m = SHORT_BINDING.exec(rest)
      expect(m, rest).not.toBeNull()
      const [all, name, secret, store, location, timeLeft, link] = m as unknown as [
        string,
        string,
        string,
        ShownStore,
        ...Array<string | undefined>,
      ]
      env.push(all.replace(/ and $/, "").replaceAll("`", ""))
      bindings.push({
        env: name,
        secret,
        store,
        ...(location === undefined ? {} : { location: unquote(location) }),
        ...(timeLeft === undefined ? {} : { timeLeft }),
        ...(link === undefined ? {} : { link: unquote(link) }),
      })
      rest = rest.slice(all.length)
      if (rest === "") expect(all).not.toMatch(/ and $/)
    }
  }

  const where = new RegExp(`^IN \x60(${QUOTED})\x60 for up to (\\d+) s$`).exec(folder ?? "")
  expect(where, folder).not.toBeNull()
  const [, cwd, timeout] = where as unknown as [string, string, string]
  const names = /^PASSED THROUGH `([^`]+)` \(not masked\)$/.exec(passed ?? "")
  if (passed !== undefined) expect(names, passed).not.toBeNull()
  return {
    argv,
    cwd: unquote(cwd),
    env,
    bindings,
    timeout: count(Number(timeout), "second"),
    passedThrough: names?.[1]?.split(", ") ?? [],
  }
}

const parseLong = (block: ReadonlyArray<string>, before: ReadonlyArray<string>): ShownRun => {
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
  let passedThrough: ReadonlyArray<string> = []
  if (block[at] !== "WORKING DIRECTORY") {
    heading("PASSED THROUGH (your variables, not masked)")
    passedThrough = one().split(", ")
  }
  heading("WORKING DIRECTORY")
  const folder = one()
  heading("TIMEOUT")
  const timeout = one()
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
  const linked = bindings.filter((b) => b.link !== undefined).length
  const counts = [
    count(argv.length, "argument"),
    count(bindings.length, "secret") + (linked === 0 ? "" : ` (${linked} linked)`),
    ...(passedThrough.length === 0 ? [] : [`${passedThrough.length} passed through`]),
  ]
  const transcriptIsEnough =
    linked === 0 &&
    passedThrough.length === 0 &&
    !escapesOf(block.join("\n")).has("u") &&
    ![...argv, unquote(folder)].some((text) => text.includes(" ".repeat(17)))
  expect(before).toEqual([
    `Run this command? ${counts.join(", ")}.`,
    SEE_BOTH,
    transcriptIsEnough ? READ_COMMAND : ASK_SHORTER,
    ...(long.length === 0 ? [] : [`Long, read to the closing quote: ${long.join(", ")}.`]),
    "",
  ])
  return { argv, cwd: unquote(folder), env, bindings, timeout, passedThrough }
}

/**
 * What a `run` prompt shows, in either form (`form`). Strict about the whole
 * structure (`shortParts`, `longBlock`), and about every fixed sentence: in
 * the short form they are the note, in the long one they follow the request.
 * `localStoreNotice` says whether the local-store sentence is among them; it
 * is the only one the request itself does not decide.
 */
export const parsePrompt = (prompt: ShownPrompt) => {
  const parts = shortParts(prompt.message)
  const long = parts === undefined ? longBlock(prompt) : undefined
  const shown =
    parts === undefined ? parseLong(long?.block ?? [], long?.before ?? []) : parseShort(parts)
  for (const name of shown.passedThrough) expect(name).toMatch(/^[A-Za-z_][A-Za-z0-9_]*$/)
  const said = long === undefined ? prompt.note : long.after.join("\n")
  const form = long === undefined ? "short" : "long"
  const localStoreNotice = said.includes(LOCAL_STORE_NOTICE[form])
  const sentences = [
    shown.bindings.length === 0
      ? "The command gets no secrets."
      : "The command gets these secrets and could send them anywhere.",
    ...(localStoreNotice ? [LOCAL_STORE_NOTICE[form]] : []),
    ...(shown.bindings.some((b) => b.link !== undefined) ? [LINKED_NOTICE] : []),
    ...(shown.passedThrough.length === 0 ? [] : [PASSED_THROUGH_NOTICE[form]]),
    ENVIRONMENT_NOTICE[form],
    ...legendOf(long === undefined ? prompt.message : long.block.join("\n")),
  ]
  const decision = 'Only if you expect exactly this, tick "Run this command" and accept.'
  expect(said).toBe(
    long === undefined
      ? [seeAbove("RUN"), ...sentences, decision].join(" ")
      : ["", ...sentences, "", decision].join("\n"),
  )
  // What fits in a window of 80 by 24 with 4 lines of message.
  if (long === undefined) expect(prompt.note.length).toBeLessThanOrEqual(500)
  return { form, ...shown, localStoreNotice } as const
}

/** Only printable ASCII, newline, and the prompt's own two signs. */
export const PROMPT_ALPHABET = /^[\x20-\x7E\n\u25A0\u25B8]*$/

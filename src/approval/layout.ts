/**
 * C3: how an approval prompt is laid out, for all three prompts (`prompt.ts`,
 * `linkPrompt.ts`).
 *
 * A prompt is two texts: the elicitation's `message`, and the `note`, which is
 * the description of the form's one checkbox. A client may cut off either, so
 * the rule is: the user sees the whole request, from its first line to its
 * end, or can tell that they do not. The limits below come from
 * Claude Code, whose dialog was measured (docs/design.md, 4.2): it shows at
 * most four lines of a message, or three and a count, cuts each at the right
 * edge, and has no key to show the rest. Nothing here depends on which client
 * it is.
 *
 * - **The short form**, whenever the request fits: the message is the request
 *   on at most `SHORT_LINES` lines of `LINE_COLUMNS` columns, with a fixed
 *   warning when there is one the user must not miss. Everything else there is
 *   to explain is in the note.
 * - **The long form**, for everything else: three fixed lines that say what is
 *   asked, how to see that something is missing and what to do then; the
 *   request in a code fence; the explanations. The note repeats the request
 *   when it fits there whole, and never holds a part of one.
 *
 * A client may hide the top of a prompt or its end, so a long one says at both
 * how to see that nothing is missing. Every such sentence names the signs
 * below: the words alone are something agent text can show.
 *
 * What agent text can do in either is limited by two signs it cannot contain
 * (`quoteForPrompt` escapes everything outside printable ASCII, and the
 * backtick): `U+25A0` starts every part of the short form and stands on the
 * first and the last line of the long one, and `U+25B8` starts every line
 * that carries text of the agent's. In the short form such text is only ever
 * inside a code span, in the long form inside the fence.
 */

/** The two texts of an approval prompt. */
export interface ApprovalPrompt {
  /** The elicitation's `message`. */
  readonly message: string
  /** The description of the form's checkbox. */
  readonly note: string
}

/**
 * The longest message. A longer request is refused, never cut. Below 4,000,
 * the length Claude's documentation gives for a form's message.
 */
export const MAX_PROMPT_CHARS = 3900

/** The longest note. Below 2,000, where Claude Code cuts a description. */
export const MAX_NOTE_CHARS = 1900

/**
 * The longest note of a short form: with it, the whole prompt fits in a
 * window of 80 by 24, where Claude Code hides the top of a taller dialog.
 */
export const MAX_SHORT_NOTE_CHARS = 500

/** The short form: Claude Code shows all of a message of up to this many lines. */
export const SHORT_LINES = 4

/**
 * The widest line of the short form, and of the fixed ones of the long form:
 * what Claude Code shows in a window of 80 columns. A sign counts as two
 * (`columnsOf`), as some terminals draw it.
 */
export const LINE_COLUMNS = 74

/**
 * A quoted text longer than this is named above a long request with its
 * length, so the user knows to read to its end.
 */
export const LONG_TEXT_CHARS = 100

const SIGN = "\u25A0"
const CONTINUED = " \u25B8"

/** Starts every line of the long form that carries text of the agent's or the vault's. */
export const MARK = `${CONTINUED} `

/** C3: the first line of a long request. */
export const START_OF_REQUEST = `${SIGN} START OF REQUEST`

/**
 * C3: the last line of a long request. Agent text can show neither the sign
 * nor the words (`quoteForPrompt`).
 */
export const END_OF_REQUEST = `${SIGN} END OF REQUEST`

/**
 * C3: the last words of a short request: exactly what the check names
 * (`seeAbove`). Were there more of them, a window could cut the rest, and the
 * end of a line with it, while the user sees all they are told to look for.
 */
export const END = `${SIGN} END`

const columnsOf = (text: string) => text.length + (text.match(/[\u25A0\u25B8]/g)?.length ?? 0)

// --- What a prompt is made of ----------------------------------------------

/**
 * Text the agent, the vault or the configuration chose: quoted
 * (`quoteForPrompt`) or validated names, so never two spaces in a row.
 */
export interface Code {
  readonly code: string
  /** Not to be broken over rows, not even after a space. */
  readonly whole?: boolean
}

/** What a line of the short form holds: fixed text, or `Code` for a code span. */
export type Segment = string | Code

export const code = (text: string): Code => ({ code: text })
export const wholeCode = (text: string): Code => ({ code: text, whole: true })

/** Fixed text that starts a part of the short form. */
const heading = (text: string) => `${SIGN} ${text}`

/** A fixed sentence that explains; `short` where the short form says it in fewer words. */
export type Explanation = string | { readonly short: string; readonly long: string }

/** One part of a request, as both forms show it. */
export interface Part {
  /** The long form: a fixed heading, then each item on a marked line. */
  readonly heading: string
  readonly items: ReadonlyArray<string>
  /**
   * The short form, one entry per line, each starting with fixed text; none
   * when another part says it, or there is nothing to say.
   */
  readonly short: ReadonlyArray<readonly [string, ...ReadonlyArray<Segment>]>
}

export interface Request {
  /** What is asked, and how much the request holds: fixed text and numbers (the long form's first line). */
  readonly title: string
  /** What to do when the request is cut off (the long form's third line, and its note when that is fixed text). */
  readonly cutOff: string
  readonly parts: ReadonlyArray<Part>
  /**
   * A fixed warning that must not depend on the note: the short form's last
   * line. In the long form `cutOff` says it.
   */
  readonly warning?: string
  /** Quoted texts that may be long, each with a fixed name (`longTextNotice`). */
  readonly quoted: ReadonlyArray<{ readonly name: string; readonly text: string }>
  /** The most important first. */
  readonly explanations: ReadonlyArray<Explanation>
  /** How to approve: fixed text that names the box by its label. */
  readonly decision: string
}

export const plural = (n: number, one: string, many: string) => `${n} ${n === 1 ? one : many}`

/** What each escape of `quoteForPrompt` means, by the character after its backslash. */
const ESCAPES: ReadonlyArray<readonly [string, string]> = [
  ['"', '\\" = quote'],
  ["\\", "\\\\ = backslash"],
  ["n", "\\n = newline"],
  ["r", "\\r = carriage return"],
  ["t", "\\t = tab"],
  ["s", "\\s{N} = N spaces"],
  ["u", "\\u{...} = other character"],
]

/** The escapes `text` contains, each by the character after its backslash. */
export const escapesIn = (text: string): ReadonlySet<string | undefined> =>
  new Set(Array.from(text.matchAll(/\\(.)/g), (m) => m[1]))

/**
 * How to see that nothing of the request is missing. The verb comes first,
 * since a narrow window shows only the start, and both signs are named.
 */
const seeAbove = (first: string) => `Decline unless you see ${first} and ${END} above.`

/** How to read the escapes the request contains; nothing when it has none. */
const legend = (request: string): ReadonlyArray<string> => {
  const used = escapesIn(request)
  const meanings = ESCAPES.flatMap(([ch, meaning]) => (used.has(ch) ? [meaning] : []))
  return meanings.length === 0 ? [] : [`In quotes, ${meanings.join(", ")}.`]
}

// --- The short form -----------------------------------------------------------

/**
 * `segments` on as many rows of `columns` as they need. A row starts with a heading, which
 * is never broken, or with `CONTINUED`. Code is broken after a space only, and
 * has no two in a row, so a break always stands for exactly one space, also in
 * a client that joins the rows and drops white space. A row is too long only
 * when something on it cannot be broken.
 */
const fill = (segments: ReadonlyArray<Segment>, columns: number): ReadonlyArray<string> => {
  const rows: Array<string> = []
  let row = CONTINUED
  /** What still fits on the row after a space. */
  const room = () => columns - columnsOf(row) - 1
  const next = (start: string) => {
    if (row !== CONTINUED) rows.push(row)
    row = start
  }
  for (const segment of segments) {
    if (typeof segment !== "string") {
      let rest = segment.code
      while (rest !== "") {
        const free = room() - 2
        const spaced = segment.whole === true ? 0 : rest.lastIndexOf(" ", free - 1) + 1
        const fits = rest.length <= free ? rest.length : spaced
        if (fits === 0 && row !== CONTINUED) {
          next(CONTINUED)
          continue
        }
        const shown = rest.slice(0, fits === 0 ? rest.length : fits)
        row += ` \`${shown}\``
        rest = rest.slice(shown.length)
        if (rest !== "") next(CONTINUED)
      }
    } else if (segment.startsWith(SIGN)) {
      if (row === CONTINUED || columnsOf(segment) > room()) next(segment)
      else row += ` ${segment}`
    } else {
      for (const word of segment.split(" ")) {
        if (word.length > room()) next(CONTINUED)
        row += ` ${word}`
      }
    }
  }
  return [...rows, row]
}

/**
 * Put `END` after the last line, or on a line of its own, so that no line
 * reaches further right, whether a sign is one column wide or two: a window
 * that is too narrow for any line cuts these words too.
 */
const withEnd = (lines: ReadonlyArray<string>): ReadonlyArray<string> => {
  const ended = (line: string) => {
    const last = `${line} ${END}`
    const missing = lines.map((l) =>
      Math.max(l.length - last.length, columnsOf(l) - columnsOf(last)),
    )
    return line + " ".repeat(Math.max(0, ...missing)) + ` ${END}`
  }
  const last = ended(lines.at(-1) ?? "")
  return columnsOf(last) <= LINE_COLUMNS ? [...lines.slice(0, -1), last] : [...lines, ended("")]
}

/** Whether `lines` fit in a short form. */
const fit = (lines: ReadonlyArray<string>) =>
  lines.length <= SHORT_LINES && lines.every((l) => columnsOf(l) <= LINE_COLUMNS)

/**
 * How much narrower than `LINE_COLUMNS` the rows may be broken: as many columns
 * as the last line can have signs more than another, which it needs to reach
 * as far right as that one (`withEnd`).
 */
const NARROWER = [0, 1, 2, 3]

/**
 * The request on at most `SHORT_LINES` lines: each entry of `Part.short` on
 * lines of its own, or, when that takes too many, the last ones one after the
 * other, as few as needed. `undefined` when it does not fit even so, or its
 * note does not.
 */
const shortForm = (request: Request): ApprovalPrompt | undefined => {
  const parts = [
    ...request.parts.flatMap((p) =>
      p.short.map(([first, ...more], i) => [i === 0 ? heading(first) : first, ...more]),
    ),
    ...(request.warning === undefined ? [] : [[heading(request.warning)]]),
  ]
  // Before any work on a text that may be long.
  const size = parts.flat().reduce((n, s) => n + (typeof s === "string" ? s : s.code).length, 0)
  if (size > SHORT_LINES * LINE_COLUMNS) return undefined
  const lines = parts
    .map((_, i) => [...parts.slice(0, -1 - i), parts.slice(-1 - i).flat()])
    .flatMap((rows) => NARROWER.map((n) => rows.flatMap((r) => fill(r, LINE_COLUMNS - n))))
    .map(withEnd)
    .find(fit)
  if (lines === undefined) return undefined
  const message = lines.join("\n")
  const note = [
    // First, since some clients show no more than the start of a description.
    seeAbove(message.split(/[ \n]/, 2).join(" ")),
    ...request.explanations.map((e) => (typeof e === "string" ? e : e.short)),
    ...legend(message),
    request.decision,
  ].join(" ")
  return note.length <= MAX_SHORT_NOTE_CHARS ? { message, note } : undefined
}

// --- The long form ------------------------------------------------------------

/** The long form's second line. It spells out neither line, so that only the real ones show the words. */
const SEE_BOTH = `Approve only if you see both the ${SIGN} START and the ${END} of the request.`

/**
 * The end of a note that repeats the request, for a client that hides the top
 * of a long form and shows its end, and the start of one that cannot.
 */
const SEE_ABOVE = seeAbove(`${SIGN} START`)

/**
 * C3: names each quoted text longer than `LONG_TEXT_CHARS`, with its length,
 * so the user knows to read it to its closing quote (a client that cuts lines
 * at the right edge hides its tail). The line is outside the fence, so a text
 * is named by its position, not by a name the agent chose.
 */
const longTextNotice = (quoted: Request["quoted"]): ReadonlyArray<string> => {
  const long = quoted.flatMap(({ name, text }) =>
    text.length > LONG_TEXT_CHARS ? [`${name} (${text.length} characters)`] : [],
  )
  return long.length === 0 ? [] : [`Long, read to the closing quote: ${long.join(", ")}.`]
}

const longForm = (request: Request): ApprovalPrompt => {
  const block = [
    "```",
    START_OF_REQUEST,
    ...request.parts.flatMap((p) => [p.heading, ...p.items.map((item) => MARK + item)]),
    END_OF_REQUEST,
    "```",
  ].join("\n")
  const again = `${block}\n${SEE_ABOVE}`
  return {
    message: [
      request.title,
      SEE_BOTH,
      request.cutOff,
      ...longTextNotice(request.quoted),
      "",
      block,
      "",
      ...request.explanations.map((e) => (typeof e === "string" ? e : e.long)),
      ...legend(block),
      "",
      request.decision,
    ].join("\n"),
    note:
      again.length <= MAX_NOTE_CHARS
        ? again
        : `${SEE_ABOVE} The request is too long for this box. ${request.cutOff}`,
  }
}

/** Lay `request` out: the short form if it fits, the long one if not. The caller checks the length. */
export const layOut = (request: Request): ApprovalPrompt => shortForm(request) ?? longForm(request)

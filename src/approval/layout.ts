/**
 * C3: how an approval prompt is laid out, for all three prompts (`prompt.ts`,
 * `linkPrompt.ts`).
 *
 * A prompt is two texts: the elicitation's `message`, and the `note`, which is
 * the description of the form's one checkbox. A client may cut off either, so
 * the rule is: the user sees the whole request, from its first line to
 * `END_OF_REQUEST`, or can tell that they do not. The limits below come from
 * Claude Code, whose dialog was measured (docs/design.md, 4.2): it shows at
 * most four lines of a message, or three and a count, cuts each at the right
 * edge, and has no key to show the rest. Nothing here depends on which client
 * it is.
 *
 * - **The short form**, whenever the request fits: the message is the request
 *   and nothing else, on at most `SHORT_LINES` lines of `SHORT_COLUMNS`
 *   characters. Everything there is to explain is in the note.
 * - **The long form**, for everything else: three fixed lines that say what is
 *   asked, how to see that something is missing and what to do then; the
 *   request in a code fence; the explanations. The note repeats the request
 *   when it fits there whole, and never holds a part of one.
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

/** The short form: Claude Code shows all of a message of up to this many lines. */
export const SHORT_LINES = 4

/**
 * The short form: the longest line. Claude Code shows 74 characters in a
 * window of 80 columns; two are left for terminals that draw the signs two
 * columns wide (no line has more than two).
 */
export const SHORT_COLUMNS = 72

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
 * C3: the last words of every request. Agent text can show neither the sign
 * nor the words (`quoteForPrompt`).
 */
export const END_OF_REQUEST = `${SIGN} END OF REQUEST`

// --- What a prompt is made of ----------------------------------------------

/**
 * Text the agent, the vault or the configuration chose, for a code span. It
 * may be broken over lines after any match of `piece`.
 */
export interface Code {
  readonly text: string
  readonly piece: RegExp
}

/** Fixed text, which may be broken at its spaces, or `Code`. */
export type Segment = string | Code

/**
 * Quoted text (`quoteForPrompt`): may be broken after any character or
 * escape, but not inside an escape and not before a space. So no code span
 * starts with a space, and Markdown, which strips one from each end when both
 * ends have one, strips none.
 */
export const quotedCode = (text: string): Code => ({
  text,
  piece: /(?:\\[su]\{[0-9A-F]+\}|\\.|[^]) */g,
})

/** Validated names: may be broken after a space only, so a name is never shown in halves. */
export const namesCode = (text: string): Code => ({ text, piece: /[^ ]+ */g })

/** One part of a request, as both forms show it. */
export interface Part {
  /** The long form: a fixed heading, then each item on a marked line. */
  readonly heading: string
  readonly items: ReadonlyArray<string>
  /** The short form, one entry per line; none when another part says it. */
  readonly short: ReadonlyArray<ReadonlyArray<Segment>>
}

export interface Request {
  /** What is asked, and how much the request holds: fixed text and numbers (the long form's first line). */
  readonly title: string
  /** What to do when the request is cut off (the long form's third line). */
  readonly cutOff: string
  readonly parts: ReadonlyArray<Part>
  /** Quoted texts that may be long, each with a fixed name (`longTextNotice`). */
  readonly quoted: ReadonlyArray<{ readonly name: string; readonly text: string }>
  /** Fixed sentences, the most important first. */
  readonly explanations: ReadonlyArray<string>
  /** How to approve: fixed text that names the box by its label. */
  readonly decision: string
}

export const plural = (n: number, one: string, many: string) => `${n} ${n === 1 ? one : many}`

/** What each escape of `quoteForPrompt` means, by the character after its backslash. */
const ESCAPES: ReadonlyArray<readonly [string, string]> = [
  ['"', '\\" is a quote'],
  ["\\", "\\\\ is a backslash"],
  ["n", "\\n is a newline"],
  ["r", "\\r is a carriage return"],
  ["t", "\\t is a tab"],
  ["s", "\\s{N} is N spaces"],
  ["u", "\\u{...} is another character"],
]

/** How to read the escapes the request contains; nothing when it has none. */
const legend = (request: string): ReadonlyArray<string> => {
  const used = new Set(Array.from(request.matchAll(/\\(.)/g), (m) => m[1]))
  const meanings = ESCAPES.flatMap(([ch, meaning]) => (used.has(ch) ? [meaning] : []))
  return meanings.length === 0 ? [] : [`In quotes, ${meanings.join(", ")}.`]
}

// --- The short form -----------------------------------------------------------

const lengthOf = (pieces: ReadonlyArray<string>) => pieces.reduce((n, p) => n + p.length, 0)

/** How many of `pieces`, from the first on, fit in `room` characters. */
const fitting = (pieces: ReadonlyArray<string>, room: number): number => {
  let left = room
  const over = pieces.findIndex((p) => (left -= p.length) < 0)
  return over === -1 ? pieces.length : over
}

/**
 * One line of the short form, `segments` after `start`, on as many rows as it
 * needs. Every further row starts with `CONTINUED`. Text is broken after a
 * space if that fills at least half of the row; if not, it goes whole to a row
 * of its own if it fits there (but never leaves the heading alone); if not,
 * it is broken where the row ends. A row is too long only when a single name
 * is.
 */
const fill = (start: string, segments: ReadonlyArray<Segment>): ReadonlyArray<string> => {
  const rows: Array<string> = []
  let row = start
  const room = () => SHORT_COLUMNS - row.length - 1
  const next = () => {
    rows.push(row)
    row = CONTINUED
  }
  segments.forEach((segment, at) => {
    if (typeof segment === "string") {
      for (const word of segment.split(" ")) {
        if (word.length > room()) next()
        row += ` ${word}`
      }
      return
    }
    let pieces: ReadonlyArray<string> = segment.text.match(segment.piece) ?? []
    while (pieces.length > 0) {
      const free = room() - 2
      let n = fitting(pieces, free)
      if (n < pieces.length) {
        const spaced = pieces.slice(0, n).findLastIndex((p) => p.endsWith(" ")) + 1
        const alone = SHORT_COLUMNS - MARK.length - 2
        if (lengthOf(pieces.slice(0, spaced)) * 2 >= free) n = spaced
        else if (at > 1 && lengthOf(pieces) <= alone) n = 0
      }
      if (n === 0 && row !== CONTINUED) {
        next()
        continue
      }
      row += ` \`${pieces.slice(0, Math.max(n, 1)).join("")}\``
      pieces = pieces.slice(Math.max(n, 1))
      if (pieces.length > 0) next()
    }
  })
  return [...rows, row]
}

/**
 * Put `END_OF_REQUEST` after the last line, or on one of its own, so that no
 * line reaches further right: a window that is too narrow for any line cuts
 * these words too.
 */
const withEnd = (lines: ReadonlyArray<string>): ReadonlyArray<string> => {
  const last = lines.at(-1) ?? ""
  const longest = Math.max(...lines.map((l) => l.length))
  const width = Math.max(longest, last.length + 1 + END_OF_REQUEST.length)
  return width <= SHORT_COLUMNS
    ? [...lines.slice(0, -1), last.padEnd(width - END_OF_REQUEST.length) + END_OF_REQUEST]
    : [...lines, END_OF_REQUEST.padStart(longest)]
}

/** The request on at most `SHORT_LINES` lines, or `undefined` when it does not fit. */
const shortForm = (request: Request): ApprovalPrompt | undefined => {
  const parts = request.parts.flatMap((p) =>
    p.short.map((segments, i) => ({ start: i === 0 ? SIGN : CONTINUED, segments })),
  )
  // Before any work on a text that may be long.
  const size = parts
    .flatMap((p) => p.segments)
    .reduce((n, s) => n + (typeof s === "string" ? s : s.text).length, 0)
  if (size > SHORT_LINES * SHORT_COLUMNS) return undefined
  const lines = withEnd(parts.flatMap((p) => fill(p.start, p.segments)))
  if (lines.length > SHORT_LINES || lines.some((l) => l.length > SHORT_COLUMNS)) return undefined
  const message = lines.join("\n")
  const first = message.slice(0, message.indexOf(" ", SIGN.length + 1))
  return {
    message,
    note: [
      // In the first 50 characters: some clients show no more of a description.
      `No ${first} or no ${END_OF_REQUEST} above? Decline.`,
      ...request.explanations,
      ...legend(message),
      request.decision,
    ].join(" "),
  }
}

// --- The long form ------------------------------------------------------------

/** The long form's second line. It spells out neither line, so that only the real ones show the words. */
const SEE_BOTH = `Approve only if you see both the ${SIGN} START and the ${SIGN} END of the request.`

/** The note's last line, for a client that hides the top of a long form and shows its end. */
const SEE_START = "Approve only if the START line is visible above, too."

const TOO_LONG_FOR_NOTE = "Too long for this box. Read the whole request first, or decline."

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
  const again = `${block}\n${SEE_START}`
  return {
    message: [
      request.title,
      SEE_BOTH,
      request.cutOff,
      ...longTextNotice(request.quoted),
      "",
      block,
      "",
      ...request.explanations,
      ...legend(block),
      "",
      request.decision,
    ].join("\n"),
    note: again.length <= MAX_NOTE_CHARS ? again : TOO_LONG_FOR_NOTE,
  }
}

/** Lay `request` out: the short form if it fits, the long one if not. The caller checks the length. */
export const layOut = (request: Request): ApprovalPrompt => shortForm(request) ?? longForm(request)

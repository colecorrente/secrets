/**
 * C3: the text of the approval prompt.
 *
 * The prompt must show exactly what will run, and hostile text in the
 * request must not be able to make it show anything else. The rules:
 *
 * - Every string the agent chose (each argument, the working directory) is
 *   shown in double quotes, one per line, with every character outside
 *   printable ASCII escaped visibly: `\"`, `\\`, `\n`, `\r`, `\t`, and
 *   `\u{HEX}` for everything else (control characters, ESC, DEL, bidi
 *   overrides, zero-width and non-ASCII look-alike characters). The backtick
 *   is escaped too, so agent text can never open or close a code span or a
 *   code fence. The agent therefore cannot produce a newline, a raw non-ASCII
 *   character, or a backtick in the prompt. A run of three or more spaces is
 *   shown as `\s{N}`, so padding cannot push the rest of an argument out of
 *   view, and every argument longer than `LONG_ARGUMENT_CHARS` as shown is
 *   named with its length above the command, so the user knows to read to
 *   its end.
 * - Secret references and env var names are shown as they are: they are
 *   validated (`[A-Za-z0-9_.-]`) before rendering.
 * - A bound secret that is a link (L3) also shows the reference it reads,
 *   quoted like an argument (` linked to "op://..."`). The reference is
 *   hostile display input (anyone who can write the vault can write one), so
 *   it goes through `quoteForPrompt` although the grammar already keeps it to
 *   printable ASCII without a backtick. Fixed text before the fence says
 *   that linked secrets are read from other items.
 * - All agent-influenced lines sit inside a fenced code block, and every one
 *   of them starts with fixed text (` U+25B8 [i] "`), so a client that renders
 *   Markdown shows them literally (no links, emphasis, headings or HTML), and
 *   a line can never start a fence or a heading.
 * - Structural markers use a non-ASCII glyph (`U+25B8`) that escaped agent text
 *   can never contain, and the header states the argument count. Text that
 *   relies on a client's soft line wrapping to look like an extra argument
 *   line has no glyph and breaks the numbering.
 * - Nothing is ever truncated. A request whose prompt would exceed
 *   `MAX_PROMPT_CHARS` is refused before anyone is asked (`request.ts`).
 *
 * The prompt never contains a secret value: only names and references. It
 * says that the command runs in a minimal environment (X7) and names the
 * extra variables the user's `SECRETS_PASS_ENV` passes through.
 */
import { MINIMAL_ENV_TEXT } from "../domain/env.ts"
import { type EnvVarName, refLabel, type SecretRef } from "../domain/names.ts"
import type { LinkReference } from "../domain/reference.ts"

/** The longest prompt we show. Longer requests are refused, never cut. */
export const MAX_PROMPT_CHARS = 8000

/** The form field the user must set to `true` to approve. */
export const APPROVE_FIELD = "approve"

/**
 * A run of this many spaces or more is shown as `\s{N}`. Raw, a long run is
 * invisible padding that pushes the rest of an argument off screen (or far
 * down, where the client wraps); two spaces stay readable as they are.
 */
export const SPACE_RUN_MIN = 3

/**
 * An argument whose quoted form is longer than this is listed above the
 * command with its length, so the user knows to read to its end.
 */
export const LONG_ARGUMENT_CHARS = 100

// --- Quoting agent text -------------------------------------------------------

const ESCAPES: Readonly<Record<string, string>> = {
  '"': '\\"',
  "\\": "\\\\",
  "\n": "\\n",
  "\r": "\\r",
  "\t": "\\t",
}

/**
 * One character as shown: printable ASCII except `"`, `\` and the backtick
 * as is (the backtick could open or close a code span or fence); everything
 * else as a visible escape, so no control, bidi, zero-width or look-alike
 * character reaches the user raw.
 */
const escapeChar = (ch: string): string => {
  const escaped = ESCAPES[ch]
  if (escaped !== undefined) return escaped
  const cp = ch.codePointAt(0) ?? 0
  return cp >= 0x20 && cp <= 0x7e && ch !== "`" ? ch : `\\u{${cp.toString(16).toUpperCase()}}`
}

/** How many spaces start at `chars[i]`. */
const spaceRunAt = (chars: ReadonlyArray<string>, i: number): number => {
  let run = 0
  while (chars[i + run] === " ") run++
  return run
}

/**
 * Quote a string for the prompt: each character through `escapeChar`, and a
 * run of `SPACE_RUN_MIN` or more spaces as `\s{N}` (padding cannot push the
 * rest out of view). Iterates by code point, so an astral character is one
 * `\u{...}` escape.
 */
export const quoteForPrompt = (s: string): string => {
  let out = '"'
  const chars = Array.from(s)
  for (let i = 0; i < chars.length; i++) {
    const ch = chars[i] as string
    if (ch !== " ") {
      out += escapeChar(ch)
      continue
    }
    const run = spaceRunAt(chars, i)
    if (run >= SPACE_RUN_MIN) {
      out += `\\s{${run}}`
      i += run - 1
    } else out += " "
  }
  return `${out}"`
}

// --- Layout -------------------------------------------------------------------

/**
 * Starts every agent-influenced line inside the fence: fixed text with a
 * glyph escaped agent text can never contain, so no line can pose as another
 * item, start a fence or a heading.
 */
export const MARK = " \u25B8 "

/** One agent- or vault-influenced line inside the fence, behind `MARK`. */
export const item = (text: string): string => `${MARK}${text}`

/** A fenced code block: a Markdown client shows the lines literally. */
export const fenced = (lines: ReadonlyArray<string>): ReadonlyArray<string> => [
  "```",
  ...lines,
  "```",
]

export const plural = (n: number, one: string, many: string) => `${n} ${n === 1 ? one : many}`

// --- The run prompt -------------------------------------------------------------

/** One bound secret as the prompt shows it. */
export interface PromptBinding {
  readonly env: EnvVarName
  readonly ref: SecretRef
  /**
   * C3, L3: the reference the bound field links to, as listing found it;
   * `null` or absent for a field that is not a link.
   */
  readonly link?: LinkReference | null | undefined
}

export interface PromptInput {
  readonly command: ReadonlyArray<string>
  readonly cwd: string
  readonly env: ReadonlyArray<PromptBinding>
  readonly timeoutSeconds: number
  /**
   * X7: the extra variables (the user's `SECRETS_PASS_ENV`) that are set and
   * will reach the child. Validated names (`[A-Za-z0-9_]`), from the user's
   * configuration, never from the agent. Default none.
   */
  readonly passEnv?: ReadonlyArray<string> | undefined
  /** Epoch ms when the prompt is rendered (for expiry lines). Not used by the text yet. */
  readonly now?: number | undefined
  /** C3: whether the local store is enabled. Not used by the text yet. */
  readonly localStoreEnabled?: boolean | undefined
}

/** X7: what the child's environment holds, including the pass-through names. */
const environmentSentence = (secretCount: number, passEnv: ReadonlyArray<string>): string => {
  const secrets =
    secretCount === 0
      ? "no secrets"
      : `the ${plural(secretCount, "secret", "secrets")} listed under SECRETS`
  return (
    "The agent asked to run the command below. It runs exactly as listed, without a shell, " +
    `in a minimal environment: it gets ${secrets} and ${MINIMAL_ENV_TEXT}.` +
    (passEnv.length === 0
      ? ""
      : " It also gets these variables, because your SECRETS_PASS_ENV setting passes them " +
        `through: ${passEnv.join(", ")}. They are not secrets of this tool: their values are ` +
        "not masked in the output the agent sees.")
  )
}

/**
 * C3: said before the fence whenever a bound secret is a link (L3), so the
 * user knows what the quoted reference on its line means.
 */
export const LINKED_SECRETS_TEXT =
  'Secrets shown as "linked to" a reference are read from other items in your password ' +
  "manager: the command gets the current value of the field each quoted reference names."

/** `ENV <- SECRET`, plus ` linked to "REFERENCE"` for a link (C3). */
const bindingLine = (b: PromptBinding): string =>
  item(
    `${b.env} <- ${refLabel(b.ref)}` +
      (b.link === null || b.link === undefined ? "" : ` linked to ${quoteForPrompt(b.link)}`),
  )

/** How to read the quoting (`quoteForPrompt`). */
const QUOTING_LEGEND =
  'Each argument is in double quotes; \\" is a quote, \\\\ a backslash, \\n a newline, \\t a tab, ' +
  "\\s{N} N spaces in a row, and \\u{...} any other character outside printable ASCII."

/**
 * Names each argument longer than `LONG_ARGUMENT_CHARS` as shown, with its
 * length, so the user knows to read it to its closing quote (a long argument
 * can hide its tail past the screen edge). Empty when there is none.
 */
const longArgumentNotice = (shown: ReadonlyArray<string>): ReadonlyArray<string> => {
  const long = shown.flatMap((q, i) =>
    q.length > LONG_ARGUMENT_CHARS ? [`[${i}] (${q.length} characters)`] : [],
  )
  return long.length === 0
    ? []
    : [
        "",
        "Some arguments are long and may run past the edge of the screen or wrap far down; " +
          `read each one to its closing quote: ${long.join(", ")}.`,
      ]
}

/** What the command can do with what it gets, then the decision. */
const warning = (secretCount: number, passEnv: ReadonlyArray<string>): string =>
  [
    secretCount === 0
      ? null
      : "The command receives these secret values and could send them anywhere.",
    passEnv.length === 0
      ? null
      : "It can also read and send the values of the variables SECRETS_PASS_ENV passes through.",
    "Approve only if you expect exactly this command.",
  ]
    .filter((t) => t !== null)
    .join(" ")

/** Render the approval prompt. Pure; the caller checks the length. */
export const renderPrompt = (input: PromptInput): string => {
  const passEnv = input.passEnv ?? []
  const shown = input.command.map((arg) => quoteForPrompt(arg))
  const linked = input.env.some((b) => b.link !== null && b.link !== undefined)
  return [
    "Run this command with your secrets?",
    "",
    environmentSentence(input.env.length, passEnv),
    ...(linked ? ["", LINKED_SECRETS_TEXT] : []),
    "",
    QUOTING_LEGEND,
    ...longArgumentNotice(shown),
    "",
    ...fenced([
      `COMMAND (${plural(shown.length, "argument", "arguments")})`,
      ...shown.map((q, i) => item(`[${i}] ${q}`)),
      "WORKING DIRECTORY",
      item(quoteForPrompt(input.cwd)),
      "SECRETS (environment variable <- secret)",
      ...(input.env.length === 0 ? [item("none")] : input.env.map(bindingLine)),
      "TIMEOUT",
      item(plural(input.timeoutSeconds, "second", "seconds")),
    ]),
    "",
    warning(input.env.length, passEnv),
    `To run it, tick "${APPROVE_FIELD}" and accept. Decline or cancel to refuse.`,
  ].join("\n")
}

// --- The overwrite prompt (I6) ------------------------------------------------

export interface OverwritePromptInput {
  /** Validated (P2): `[A-Za-z][A-Za-z0-9_-]*`. */
  readonly name: string
  /** Validated field names (P2): `[a-z][a-z0-9_]*`. */
  readonly fields: ReadonlyArray<string>
  /**
   * I6: the item's other fields as far as its metadata knows them (validated
   * field names, never values): the ones the overwrite removes. The list can
   * be incomplete, which the prompt says.
   */
  readonly removedFields: ReadonlyArray<string>
  /** The configured vault (the user's own setting, quoted anyway). */
  readonly vault: string
}

/**
 * I6: what an overwrite does to fields the form does not ask for. Only this
 * prompt uses it; the intake form states the same fact in its own words.
 */
const OVERWRITE_REPLACES_TEXT =
  "Submitting the form replaces the whole item: afterwards it holds only the fields the form " +
  "asks for. Every other field on the item is removed, both the ones listed as removed and " +
  "any field that list does not know about (it comes from the item's metadata and can be " +
  "incomplete, for example for items made by hand). 1Password keeps the previous version in " +
  "the item's history."

/**
 * I6: the prompt that asks whether `secret_request` may replace an existing
 * secret. Same construction as `renderPrompt`: fixed text, then a code fence
 * whose every line starts with the U+25B8 marker. The name and field names
 * are validated identifiers, so they cannot carry a newline, a backtick or
 * markup. The agent's free-text reason is deliberately not shown here (the
 * form shows it, as inert text); this prompt says only what will change,
 * including that the whole item is replaced and which fields are known to be
 * removed.
 */
export const renderOverwritePrompt = (input: OverwritePromptInput): string =>
  [
    "Replace an existing secret?",
    "",
    "The agent asked you to type new values for a secret that already exists in your " +
      "password manager. This replaces the whole item, not just the fields it asks for.",
    "",
    ...fenced([
      "SECRET",
      item(input.name),
      "VAULT",
      item(quoteForPrompt(input.vault)),
      `FIELDS THE FORM WILL ASK FOR (${input.fields.length})`,
      ...input.fields.map(item),
      `FIELDS THAT WILL BE REMOVED (${input.removedFields.length} known, maybe more)`,
      ...(input.removedFields.length === 0 ? [item("none known")] : input.removedFields.map(item)),
    ]),
    "",
    OVERWRITE_REPLACES_TEXT,
    "If you approve, a form opens next. Nothing changes unless you then type the values and " +
      "submit it.",
    `To allow this, tick "${APPROVE_FIELD}" and accept. Decline or cancel to keep the secret as it is.`,
  ].join("\n")

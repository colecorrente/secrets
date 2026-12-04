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
 *   character, or a backtick in the prompt.
 * - Secret references and env var names are shown as they are: they are
 *   validated (`[A-Za-z0-9_.-]`) before rendering.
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
 * The prompt never contains a secret value: only names and references.
 */
import type { EnvVarName, SecretRef } from "../domain/names.ts"

/** The longest prompt we show. Longer requests are refused, never cut. */
export const MAX_PROMPT_CHARS = 8000

/** The form field the user must set to `true` to approve. */
export const APPROVE_FIELD = "approve"

const ESCAPES: Readonly<Record<string, string>> = {
  '"': '\\"',
  "\\": "\\\\",
  "\n": "\\n",
  "\r": "\\r",
  "\t": "\\t",
}

/**
 * Quote a string for the prompt: printable ASCII except `"`, `\` and the
 * backtick is shown as is; everything else is escaped visibly. Iterates by
 * code point, so an astral character is one `\u{...}` escape.
 */
export const quoteForPrompt = (s: string): string => {
  let out = '"'
  for (const ch of s) {
    const escaped = ESCAPES[ch]
    if (escaped !== undefined) {
      out += escaped
      continue
    }
    const cp = ch.codePointAt(0) ?? 0
    if (cp >= 0x20 && cp <= 0x7e && ch !== "`") out += ch
    else out += `\\u{${cp.toString(16).toUpperCase()}}`
  }
  return `${out}"`
}

/** How a secret reference is shown and labelled in output masks: `NAME` or `NAME.field`. */
export const refLabel = (ref: SecretRef): string =>
  ref.field === "value" ? ref.name : `${ref.name}.${ref.field}`

export interface PromptInput {
  readonly command: ReadonlyArray<string>
  readonly cwd: string
  readonly env: ReadonlyArray<{ readonly env: EnvVarName; readonly ref: SecretRef }>
  readonly timeoutSeconds: number
}

const MARK = " \u25B8 "

/** Render the approval prompt. Pure; the caller checks the length. */
export const renderPrompt = (input: PromptInput): string => {
  const n = input.command.length
  const lines: Array<string> = [
    "Run this command with your secrets?",
    "",
    "The agent asked to run the command below. It runs exactly as listed, without a shell. " +
      'Each argument is in double quotes; \\" is a quote, \\\\ a backslash, \\n a newline, and ' +
      "\\u{...} any other character outside printable ASCII.",
    "",
    "```",
    `COMMAND (${n} ${n === 1 ? "argument" : "arguments"})`,
    ...input.command.map((arg, i) => `${MARK}[${i}] ${quoteForPrompt(arg)}`),
    "WORKING DIRECTORY",
    `${MARK}${quoteForPrompt(input.cwd)}`,
    "SECRETS (environment variable <- secret)",
    ...(input.env.length === 0
      ? [`${MARK}none`]
      : input.env.map((b) => `${MARK}${b.env} <- ${refLabel(b.ref)}`)),
    "TIMEOUT",
    `${MARK}${input.timeoutSeconds} ${input.timeoutSeconds === 1 ? "second" : "seconds"}`,
    "```",
    "",
    input.env.length === 0
      ? "Approve only if you expect exactly this command."
      : "The command receives these secret values and could send them anywhere. " +
        "Approve only if you expect exactly this command.",
    `To run it, tick "${APPROVE_FIELD}" and accept. Decline or cancel to refuse.`,
  ]
  return lines.join("\n")
}

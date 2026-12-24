/**
 * C3: what the approval prompts for a run and for an overwrite say, and how
 * text the agent chose is quoted in every prompt. Where it goes is
 * `layout.ts`.
 *
 * The prompt must show exactly what will run, and hostile text in the
 * request must not be able to make it show anything else. The rules:
 *
 * - Every string the agent chose (each argument, the working directory) is
 *   shown in double quotes, with every character outside printable ASCII
 *   escaped visibly: `\"`, `\\`, `\n`, `\r`, `\t`, and `\u{HEX}` for everything
 *   else (control characters, ESC, DEL, bidi overrides, zero-width and
 *   non-ASCII look-alike characters). The backtick is escaped too, so agent
 *   text can never open or close a code span or a code fence. The agent
 *   therefore cannot produce a newline, a raw non-ASCII character, or a
 *   backtick in the prompt. Two or more spaces in a row are shown as `\s{N}`:
 *   padding cannot push the rest of an argument out of view, and requests
 *   that differ in white space only look different also in a client that
 *   collapses it.
 * - Secret references and env var names are shown as they are: they are
 *   validated (`[A-Za-z0-9_.-]`) before rendering.
 * - A bound secret that is a link (L3) also shows the reference it reads,
 *   quoted like an argument (`linked to "op://..."`). The reference is
 *   hostile display input (anyone who can write the vault can write one), so
 *   it goes through `quoteForPrompt` although the grammar already keeps it to
 *   printable ASCII without a backtick.
 * - The first and the last line of a request carry a sign agent text cannot
 *   contain: the sign is the proof. As a help for a user who reads only the
 *   words, `quoteForPrompt` also escapes the spaces of those lines' words in
 *   agent text (in any letter case, with `.`, `_` or `-` for a space, with 0,
 *   3, 4 or 5 for O, E, A or S), which an argument could otherwise place so
 *   that a client's soft wrapping puts them on a row of their own. Other
 *   spellings ("END/OF/...", "END OF THE REQUEST") are shown as they are,
 *   without the sign.
 * - Nothing is ever truncated. A request whose prompt would exceed
 *   `MAX_PROMPT_CHARS` is refused before anyone is asked (`request.ts`).
 * - Each bound secret's line names the store it is read from (C3): the
 *   store's fixed label (`PROVIDER_LABELS`), 1Password's vault quoted like an
 *   argument, and for a secret that expires, when, formatted here from a
 *   number (`formatExpiry`, `formatTimeLeft`): no text from the store.
 * - While the local store is enabled, a fixed sentence says that the command
 *   can read every secret in it (`LOCAL_STORE_TEXT`), whatever it binds.
 *
 * The prompt never contains a secret value: only names and references. It
 * says that the command runs in a minimal environment (X7) and lists, in the
 * request, the extra variables the user's `SECRETS_PASS_ENV` passes through.
 */
import { MINIMAL_ENV_TEXT } from "../domain/env.ts"
import { type EnvVarName, refLabel, type SecretRef } from "../domain/names.ts"
import type { LinkReference } from "../domain/reference.ts"
import { PROVIDER_LABELS, type ProviderId } from "../domain/storage.ts"
import { OVERWRITE_APPROVAL, RUN_APPROVAL } from "./kinds.ts"
import {
  type ApprovalPrompt,
  code,
  escapesIn,
  layOut,
  type Part,
  plural,
  type Segment,
  wholeCode,
} from "./layout.ts"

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
 * The words of `START_OF_REQUEST` and `END_OF_REQUEST` in quoted text, also
 * as they can be made to look: any letter case, 0, 3, 4 and 5 for O, E, A and
 * S, and `.`, `_` or `-` between the words. No separator here is ever part of
 * an escape, and two spaces in a row are `\s{N}` by now.
 */
const EDGE_PHRASE = /(?:[s5]t[a4]rt|[e3]nd)[ ._-]{1,3}[o0]f[ ._-]{1,3}r[e3]qu[e3][s5]t/gi

/** C3: agent text cannot show the words of the request's first or last line: `END\u{20}OF\u{20}REQUEST`. */
const breakEdgePhrases = (quoted: string): string =>
  quoted.replace(EDGE_PHRASE, (phrase) =>
    phrase.replace(
      /[ ._-]/g,
      (ch) => `\\u{${(ch.codePointAt(0) as number).toString(16).toUpperCase()}}`,
    ),
  )

/**
 * Quote a string for the prompt: each character through `escapeChar`, two or
 * more spaces in a row as `\s{N}` (raw, a client may collapse them, and many
 * push the rest out of view), and the words of the request's first and last
 * line broken up (`breakEdgePhrases`). Iterates by code point, so an astral
 * character is one `\u{...}` escape.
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
    if (run > 1) {
      out += `\\s{${run}}`
      i += run - 1
    } else out += " "
  }
  return `${breakEdgePhrases(out)}"`
}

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
  /** C3: the store the secret is read from; shown by its fixed label. */
  readonly provider: ProviderId
  /** C3: where in the store (1Password's vault, from configuration); quoted. */
  readonly location?: string | undefined
  /** C3, T4: when the secret expires, epoch ms; `null` or absent when it does not. */
  readonly expiresAt?: number | null | undefined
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
  /**
   * Epoch ms when the prompt is rendered: an expiring secret's line also
   * says how long it has left. Without it, only when it expires.
   */
  readonly now?: number | undefined
  /**
   * C3: whether the local store is enabled; while it is, `LOCAL_STORE_TEXT`
   * is shown. Absent counts as enabled (the warning is never lost by
   * omission).
   */
  readonly localStoreEnabled?: boolean | undefined
}

const pad2 = (n: number): string => String(n).padStart(2, "0")

/**
 * C3: an expiry as the prompt shows it: `YYYY-MM-DD HH:MM UTC`, rounded down
 * to the minute (never later than the real time). UTC because the server
 * knows only its own time zone, which need not be the user's; a fixed
 * numeric form with the zone named cannot be misread, and `formatTimeLeft`
 * says the same relative to now. Built from the number alone, never from
 * text a store wrote.
 */
export const formatExpiry = (expiresAt: number): string => {
  const d = new Date(Math.floor(expiresAt / 60_000) * 60_000)
  return (
    `${String(d.getUTCFullYear()).padStart(4, "0")}-${pad2(d.getUTCMonth() + 1)}-` +
    `${pad2(d.getUTCDate())} ${pad2(d.getUTCHours())}:${pad2(d.getUTCMinutes())} UTC`
  )
}

/**
 * C3: the time left, in whole minutes rounded down: `23 h 59 min`,
 * `6 d 0 h 5 min`, `7 min`, or `less than 1 min`.
 */
export const formatTimeLeft = (expiresAt: number, now: number): string => {
  const minutes = Math.floor((expiresAt - now) / 60_000)
  if (minutes < 1) return "less than 1 min"
  const days = Math.floor(minutes / 1440)
  const hours = Math.floor((minutes % 1440) / 60)
  const parts = [
    ...(days > 0 ? [`${days} d`] : []),
    ...(days > 0 || hours > 0 ? [`${hours} h`] : []),
    `${minutes % 60} min`,
  ]
  return parts.join(" ")
}

/** X7: what the child's environment holds besides what the request lists. */
export const ENVIRONMENT_TEXT = {
  short: "No shell, and only basic variables such as PATH and HOME.",
  long: `No shell; minimal environment: ${MINIMAL_ENV_TEXT}.`,
}

/**
 * X7: said when `SECRETS_PASS_ENV` names variables that will reach the
 * command. That their values are not masked is on their line of the request.
 */
export const PASSED_THROUGH_TEXT = {
  short: "It can also read and send your PASSED THROUGH variables.",
  long:
    "Your SECRETS_PASS_ENV setting also gives it the variables at PASSED THROUGH: it can read and " +
    "send their values, which are not masked in the output the agent sees.",
}

/** C3: said when the command gets secrets, and when it gets none. */
export const SECRETS_LEAVE_TEXT = "The command gets these secrets and could send them anywhere."
export const NO_SECRETS_TEXT = "The command gets no secrets."

/**
 * C3: said whenever a bound secret is a link (L3), so the user knows what the
 * quoted reference on its line means.
 */
export const LINKED_SECRETS_TEXT =
  'A "linked to" secret is read from that item when the command runs.'

/**
 * C3: said on every run prompt while the local store is enabled, whatever
 * the command binds: the store is protected by file permissions only, so an
 * approved command can read all of it. Follows a sentence about the command.
 */
export const LOCAL_STORE_TEXT = {
  short: "It can read every secret in the local store, listed or not.",
  long: "Like any program you run, it can read every secret in the local store, listed or not.",
}

/**
 * C3: what to do when a long run request is cut off. Claude Code's transcript
 * (ctrl+o) shows the call as the agent sent it. That is the command, but not
 * what this server adds: links, stores, expiries, passed-through variables, a
 * folder the agent did not name; it does not make an invisible or a
 * look-alike character stand out; and it shows spaces as they are, so many of
 * them push the rest out of sight. So the key is offered only when the request
 * has no link, no passed-through variable, no `\u{...}` and no `PADDING`.
 */
export const READ_COMMAND_TEXT =
  "Cut off? Decline or press ctrl+o for the command only (Claude Code)."
export const ASK_SHORTER_TEXT = "Cut off? Decline, and ask the agent for a shorter request."

/**
 * What the agent is told (`mcp/`): a command of up to about this many
 * characters gets the short form, with one secret in an ordinary folder. A
 * test renders such requests.
 */
export const COMMAND_SHOWN_WHOLE_CHARS = 80

/** More than 16 spaces in a row. Fewer are what a script is indented with. */
const PADDING = / {17}/

/** `formatTimeLeft` for the short form, where every character counts: `23h 59m left`. */
const timeLeftShort = (expiresAt: number, now: number): string =>
  `${formatTimeLeft(expiresAt, now)
    .replace(/ d /, "d ")
    .replace(/ h (\d+) min$/, "h $1m")} left`

/**
 * Where a secret is, as the short form says it: the store's label, the vault
 * in a code span, the time left (without `now`, when it expires).
 */
const whereShort = (
  label: Segment,
  location: string | undefined,
  expiresAt: number | null | undefined,
  now: number | undefined,
): ReadonlyArray<Segment> => [
  label,
  ...(location === undefined ? [] : [code(quoteForPrompt(location))]),
  ...(expiresAt === null || expiresAt === undefined
    ? []
    : [
        now === undefined
          ? `(expires ${formatExpiry(expiresAt)})`
          : `(${timeLeftShort(expiresAt, now)})`,
      ]),
]

/** The same in the long form: `STORE "LOCATION", expires ... (in ...)`. */
const whereLong = (
  label: string,
  location: string | undefined,
  expiresAt: number | null | undefined,
  now: number | undefined,
): string =>
  label +
  (location === undefined ? "" : ` ${quoteForPrompt(location)}`) +
  (expiresAt === null || expiresAt === undefined
    ? ""
    : `, expires ${formatExpiry(expiresAt)}` +
      (now === undefined ? "" : ` (in ${formatTimeLeft(expiresAt, now)})`))

/**
 * C3: `ENV <- SECRET from STORE`, with the vault or the expiry, plus
 * ` linked to "REFERENCE"` for a link.
 */
const bindingItem = (b: PromptBinding, now: number | undefined): string =>
  `${b.env} <- ${refLabel(b.ref)} from ` +
  whereLong(PROVIDER_LABELS[b.provider], b.location, b.expiresAt, now) +
  (b.link === null || b.link === undefined ? "" : ` linked to ${quoteForPrompt(b.link)}`)

const bindingShort = (
  b: PromptBinding,
  now: number | undefined,
  at: number,
): Part["short"][number] => [
  at === 0 ? "SECRETS" : "and",
  wholeCode(`${b.env} <- ${refLabel(b.ref)}`),
  "from",
  ...whereShort(PROVIDER_LABELS[b.provider], b.location, b.expiresAt, now),
  ...(b.link === null || b.link === undefined ? [] : ["linked to", code(quoteForPrompt(b.link))]),
]

/** Render the approval prompt of a run. Pure; the caller checks the length. */
export const renderPrompt = (input: PromptInput): ApprovalPrompt => {
  const passEnv = input.passEnv ?? []
  const shown = input.command.map((arg) => quoteForPrompt(arg))
  const cwd = quoteForPrompt(input.cwd)
  const timeout = plural(input.timeoutSeconds, "second", "seconds")
  const argumentCount = plural(shown.length, "argument", "arguments")
  const links = input.env.flatMap((b, i) =>
    b.link === null || b.link === undefined
      ? []
      : [{ name: `reference of secret ${i + 1}`, text: quoteForPrompt(b.link) }],
  )
  const passed: ReadonlyArray<Part> =
    passEnv.length === 0
      ? []
      : [
          {
            heading: "PASSED THROUGH (your variables, not masked)",
            items: [passEnv.join(", ")],
            short: [["PASSED THROUGH", code(passEnv.join(", ")), "(not masked)"]],
          },
        ]
  const parts: ReadonlyArray<Part> = [
    {
      heading: `COMMAND (${argumentCount})`,
      items: shown.map((q, i) => `[${i}] ${q}`),
      short: [["RUN", code(shown.join(" "))]],
    },
    {
      heading: "SECRETS (environment variable <- secret)",
      items: input.env.length === 0 ? ["none"] : input.env.map((b) => bindingItem(b, input.now)),
      short:
        input.env.length === 0
          ? [["SECRETS none"]]
          : input.env.map((b, i) => bindingShort(b, input.now, i)),
    },
    ...passed,
    {
      heading: "WORKING DIRECTORY",
      items: [cwd],
      short: [["IN", code(cwd), `for up to ${input.timeoutSeconds} s`]],
    },
    { heading: "TIMEOUT", items: [timeout], short: [] },
  ]
  const counts = [
    argumentCount,
    plural(input.env.length, "secret", "secrets") +
      (links.length === 0 ? "" : ` (${links.length} linked)`),
    ...(passEnv.length === 0 ? [] : [`${passEnv.length} passed through`]),
  ]
  const request = parts.flatMap((p) => p.items).join("\n")
  const transcriptIsEnough =
    links.length === 0 &&
    passEnv.length === 0 &&
    !escapesIn(request).has("u") &&
    ![...input.command, input.cwd].some((text) => PADDING.test(text))
  return layOut({
    title: `Run this command? ${counts.join(", ")}.`,
    cutOff: transcriptIsEnough ? READ_COMMAND_TEXT : ASK_SHORTER_TEXT,
    parts,
    quoted: [
      ...shown.map((text, i) => ({ name: `[${i}]`, text })),
      ...links,
      { name: "working directory", text: cwd },
    ],
    explanations: [
      input.env.length === 0 ? NO_SECRETS_TEXT : SECRETS_LEAVE_TEXT,
      ...((input.localStoreEnabled ?? true) ? [LOCAL_STORE_TEXT] : []),
      ...(links.length === 0 ? [] : [LINKED_SECRETS_TEXT]),
      ...(passEnv.length === 0 ? [] : [PASSED_THROUGH_TEXT]),
      ENVIRONMENT_TEXT,
    ],
    decision: `Only if you expect exactly this, tick "${RUN_APPROVAL.title}" and accept.`,
  })
}

// --- The overwrite prompt (I6) ------------------------------------------------

/** I6: the store an overwritten secret is in, as the overwrite prompt names it. */
export interface OverwriteStore {
  /** The store's fixed label (`PROVIDER_LABELS`); anything else is shown quoted. */
  readonly label: string
  /** 1Password's vault (configuration; quoted). */
  readonly location?: string | undefined
  /** T4: when the current entry expires, epoch ms. */
  readonly expiresAt?: number | undefined
  /** Whether the store keeps the previous version (1Password's item history). */
  readonly keepsHistory: boolean
}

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
  readonly store: OverwriteStore
  /** Epoch ms when the prompt is rendered, for the time left. */
  readonly now: number
}

const KNOWN_LABELS: ReadonlySet<string> = new Set(Object.values(PROVIDER_LABELS))

/** I6: the most important fact about an overwrite. The intake form states it in its own words. */
const OVERWRITE_REPLACES_TEXT =
  "Submitting the form replaces the whole item: every other field on it is removed, also any not " +
  "listed here."

/** I6: what becomes of the previous version, per store. */
const historyText = (store: OverwriteStore): string =>
  store.keepsHistory
    ? "1Password keeps the previous version in the item's history."
    : "The previous values are not kept, and the new ones get a new lifetime, which you choose in " +
      "the form."

/**
 * I6: the fields an overwrite is known to remove, in the short form. The
 * list comes from the item's metadata and can be incomplete, which it says.
 */
export const removedShort = (fields: ReadonlyArray<string>): Part["short"][number] =>
  fields.length === 0
    ? ["REMOVES none known, maybe more"]
    : ["REMOVES", code(fields.join(", ")), "and maybe more"]

/**
 * I6: the prompt that asks whether `secret_request` may replace an existing
 * secret. The name and field names are validated identifiers, so they cannot
 * carry a newline, a backtick or markup. The agent's free-text reason is
 * deliberately not shown here (the form shows it, as inert text); this prompt
 * says only what will change, including that the whole item is replaced and
 * which fields are known to be removed.
 */
export const renderOverwritePrompt = (input: OverwritePromptInput): ApprovalPrompt => {
  const { name, fields, removedFields, store, now } = input
  const known = KNOWN_LABELS.has(store.label)
  const label = known ? store.label : quoteForPrompt(store.label)
  const removed = `${removedFields.length} known`
  return layOut({
    title:
      `Replace an existing secret? ${plural(fields.length, "field to type", "fields to type")}, ` +
      `${removed} to be removed.`,
    cutOff: "Cut off? Decline. The new values will replace the whole item.",
    parts: [
      {
        heading: "SECRET",
        items: [name],
        short: [
          [
            "REPLACE",
            code(name),
            "in",
            ...whereShort(known ? label : code(label), store.location, store.expiresAt, now),
          ],
        ],
      },
      {
        heading: "STORE",
        items: [whereLong(label, store.location, store.expiresAt, now)],
        short: [],
      },
      {
        heading: `FIELDS THE FORM WILL ASK FOR (${fields.length})`,
        items: fields,
        short: [["ASKS FOR", code(fields.join(", "))]],
      },
      {
        heading: `FIELDS THAT WILL BE REMOVED (${removed}, maybe more)`,
        items: removedFields.length === 0 ? ["none known"] : removedFields,
        short: [removedShort(removedFields)],
      },
    ],
    quoted: [],
    explanations: [
      OVERWRITE_REPLACES_TEXT,
      historyText(store),
      "The agent wants new values: a form opens next. Nothing changes until you submit it.",
    ],
    decision: `To allow this, tick "${OVERWRITE_APPROVAL.title}" and accept.`,
  })
}

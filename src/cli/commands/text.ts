/**
 * The command line's pure parts (T9): parsing the arguments of `secrets add`
 * and `secrets remove`, checking a typed value, and the text the commands
 * print. Nothing here sees a value except `valueProblem`, which returns fixed
 * text only.
 */
import { Result } from "effect"
import { MAX_FIELDS, MAX_VALUE_LENGTH, MIN_SENSITIVE_LENGTH } from "../../domain/limits.ts"
import {
  DEFAULT_FIELD,
  type FieldName,
  parseFieldName,
  parseSecretName,
  type SecretName,
} from "../../domain/names.ts"
import { type ExpiryPolicy, PROVIDER_LABELS } from "../../domain/storage.ts"
import { codePointLength, hasUnsafeText } from "../../domain/unicode.ts"
import type { ListedSecret } from "../../provider/Registry.ts"

/** Exit codes (sysexits.h, plus 130 for a prompt the user cancelled). */
export const EXIT_FAILURE = 1
export const EXIT_USAGE = 64
export const EXIT_SOFTWARE = 70
export const EXIT_CONFIG = 78
export const EXIT_CANCELLED = 130

/** A refusal: fixed text and the exit code it ends with. */
export interface Refusal {
  readonly text: string
  readonly code: number
}

const usage = (text: string): Refusal => ({ text, code: EXIT_USAGE })

export const NAME_TEXT =
  "NAME must start with a letter and use only letters, digits, - and _ (at most 64 characters)"

/** P2: the secret name argument. The refusal never quotes it. */
export const parseName = (input: string): Result.Result<SecretName, Refusal> =>
  Result.mapError(parseSecretName(input), () => usage(NAME_TEXT))

/**
 * `--field`, repeated: each a valid field name (P2), no repeats, at most
 * `MAX_FIELDS`. None given: the one field `value`.
 */
export const parseFields = (
  inputs: ReadonlyArray<string>,
): Result.Result<ReadonlyArray<FieldName>, Refusal> => {
  if (inputs.length === 0) return Result.succeed([DEFAULT_FIELD as FieldName])
  if (inputs.length > MAX_FIELDS) {
    return Result.fail(usage(`at most ${MAX_FIELDS} --field options are allowed`))
  }
  const out: Array<FieldName> = []
  for (const input of inputs) {
    const parsed = parseFieldName(input)
    if (Result.isFailure(parsed)) {
      return Result.fail(
        usage(
          "--field must start with a lowercase letter and use only lowercase letters, digits and _ (at most 32 characters)",
        ),
      )
    }
    if (out.includes(parsed.success)) return Result.fail(usage("a --field is given twice"))
    out.push(parsed.success)
  }
  return Result.succeed(out)
}

/** The `--ttl` grammar: a whole number of minutes, hours or days. */
export const TTL_PATTERN = /^[1-9][0-9]{0,4}[mhd]$/

const UNIT_SECONDS: Readonly<Record<string, number>> = { m: 60, h: 3600, d: 86_400 }

/**
 * T4: `--ttl` in whole seconds, within `policy`; absent, the configured
 * default (`SECRETS_LOCAL_TTL_SECONDS`). The refusal never quotes the input.
 */
export const parseTtl = (
  input: string | undefined,
  policy: ExpiryPolicy,
): Result.Result<number, Refusal> => {
  if (input === undefined) return Result.succeed(policy.defaultSeconds)
  if (!TTL_PATTERN.test(input)) {
    return Result.fail(
      usage("--ttl must be a whole number followed by m, h or d (for example 30m, 8h or 1d)"),
    )
  }
  const seconds = Number(input.slice(0, -1)) * (UNIT_SECONDS[input.slice(-1)] as number)
  if (seconds < policy.minSeconds || seconds > policy.maxSeconds) {
    return Result.fail(
      usage(
        `--ttl must be between ${formatDuration(policy.minSeconds)} and ${formatDuration(policy.maxSeconds)}`,
      ),
    )
  }
  return Result.succeed(seconds)
}

const AGAIN = "Type it again, or press Ctrl-C to cancel."

/**
 * S5, S9: what is wrong with a typed value, as fixed text, or `undefined`.
 * Shown under the hidden prompt, which then clears the value: never the
 * value, never its length.
 */
export const valueProblem = (value: string, sensitive: boolean): string | undefined => {
  if (value.length === 0) return "Type a value, or press Ctrl-C to cancel."
  if (value.length > MAX_VALUE_LENGTH) {
    return `The value is longer than ${MAX_VALUE_LENGTH} characters. ${AGAIN}`
  }
  if (hasUnsafeText(value)) {
    return `The value contains a NUL character or an invalid Unicode sequence. ${AGAIN}`
  }
  if (sensitive && codePointLength(value) < MIN_SENSITIVE_LENGTH) {
    return `A secret value must be at least ${MIN_SENSITIVE_LENGTH} characters long, or it cannot be masked in command output. ${AGAIN}`
  }
  return undefined
}

const pad2 = (n: number) => String(n).padStart(2, "0")

/** `YYYY-MM-DD HH:MM UTC`, rounded down to the minute (never later than the real time). */
export const formatUtc = (ms: number): string => {
  const d = new Date(ms)
  return (
    `${String(d.getUTCFullYear()).padStart(4, "0")}-${pad2(d.getUTCMonth() + 1)}-` +
    `${pad2(d.getUTCDate())} ${pad2(d.getUTCHours())}:${pad2(d.getUTCMinutes())} UTC`
  )
}

/** A whole number of seconds as `7 days`, `24 hours`, `1 hour 30 min`, `5 min`, `59 s`. */
export const formatDuration = (seconds: number): string => {
  const s = Math.max(0, Math.floor(seconds))
  if (s < 60) return `${s} s`
  const days = Math.floor(s / 86_400)
  const hours = Math.floor((s % 86_400) / 3600)
  const minutes = Math.floor((s % 3600) / 60)
  const parts: Array<string> = []
  if (days > 0) parts.push(days === 1 ? "1 day" : `${days} days`)
  if (hours > 0) parts.push(hours === 1 ? "1 hour" : `${hours} hours`)
  if (minutes > 0) parts.push(`${minutes} min`)
  return parts.join(" ")
}

/** `2026-12-08 14:05 UTC (in 23 hours 59 min)`. */
export const formatExpiry = (expiresAtMs: number, nowMs: number): string =>
  `${formatUtc(expiresAtMs)} (in ${formatDuration((expiresAtMs - nowMs) / 1000)})`

/**
 * T9: what `secrets add` prints once the entry is stored. `runtimeDir`: the
 * store is in a runtime directory (T1), which the system may clear before the
 * lifetime ends. Only "may": with a session still open, with lingering, or in
 * another directory the user chose, it outlives a logout.
 */
export const storedLine = (
  name: SecretName,
  fields: ReadonlyArray<FieldName>,
  expiresAtMs: number,
  nowMs: number,
  runtimeDir: boolean,
): string =>
  `Stored ${describeSecret(name, fields)} in the local store until ` +
  `${formatExpiry(expiresAtMs, nowMs)}` +
  `.${runtimeDir ? " The system may delete it earlier, when you log out or restart." : ""}`

/** `NAME (field value)` / `NAME (fields a, b)`. */
export const describeSecret = (name: SecretName, fields: ReadonlyArray<FieldName>): string =>
  `${name} (${fields.length === 1 ? "field" : "fields"} ${fields.join(", ")})`

/** Printable ASCII only: configuration text shown on the terminal cannot carry escapes. */
const printable = (text: string): string => text.replace(/[^\x20-\x7e]/g, "?")

/** The stores `secrets list` read, for its first line. */
export const describeStores = (
  providers: ReadonlyArray<{ readonly id: keyof typeof PROVIDER_LABELS }>,
  vault: string | undefined,
): string =>
  providers
    .map((p) =>
      p.id === "onepassword" && vault !== undefined
        ? `${PROVIDER_LABELS.onepassword} (vault "${printable(vault)}")`
        : PROVIDER_LABELS[p.id],
    )
    .join(", ")

const fieldsColumn = (secret: ListedSecret): string => {
  if (secret.unusable === true) {
    return secret.provider === "local"
      ? `unusable: remove it with \`secrets remove ${secret.name}\``
      : "unusable"
  }
  if (secret.fields.length === 0) return "-"
  return secret.fields
    .map((f) =>
      f.link !== undefined ? `${f.name} (link)` : f.sensitive ? `${f.name} (secret)` : f.name,
    )
    .join(", ")
}

const expiryColumn = (secret: ListedSecret, nowMs: number): string => {
  if (secret.unusable === true) return "-"
  if (secret.expiresAt === undefined) return "never"
  const ms = Date.parse(secret.expiresAt)
  return Number.isFinite(ms) ? formatExpiry(ms, nowMs) : "-"
}

/**
 * S7, T9: `secrets list` as lines of text: a header, then one row per
 * secret with its name, store, expiry and fields (secret or not, or link).
 * A name that is held more than once is marked (P5). No value, no length.
 */
export const renderList = (
  stores: string,
  secrets: ReadonlyArray<ListedSecret>,
  nowMs: number,
): ReadonlyArray<string> => {
  const head = `Stores: ${stores}`
  if (secrets.length === 0) return [head, "No secrets."]
  const rows = secrets.map((s) => [
    s.name,
    PROVIDER_LABELS[s.provider],
    expiryColumn(s, nowMs),
    fieldsColumn(s) +
      (s.ambiguous ? " [more than one secret has this name: every run binding it is refused]" : ""),
  ])
  const header = ["NAME", "STORE", "EXPIRES", "FIELDS"]
  const widths = header.map((h, i) =>
    Math.max(h.length, ...rows.map((r) => (r[i] as string).length)),
  )
  const line = (cells: ReadonlyArray<string>) =>
    cells.map((c, i) => (i === cells.length - 1 ? c : c.padEnd(widths[i] as number))).join("  ")
  return [head, line(header), ...rows.map(line)]
}

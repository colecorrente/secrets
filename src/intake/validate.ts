/**
 * Submission parsing and validation (I2, S5, S9). Pure functions, shared by
 * the localhost page and the MCP App submit tool.
 *
 * The agent does not decide whether a field is sensitive: a session carries
 * field names only, and each submitted field carries the user's own choice
 * (`sensitive`, ticked by default in the form). S5 is checked against that
 * choice, and the choice is what the sink stores.
 *
 * Values are wrapped in `Redacted` as soon as they are taken out of the parsed
 * body and are only unwrapped here to measure them. Nothing in a result or an
 * error derived from these functions contains a value; field keys are echoed
 * only when they are valid field names (P2).
 */
import { Redacted } from "effect"
import { FIELD_NAME_PATTERN, type FieldName } from "../domain/names.ts"
import type { SinkField } from "./ports.ts"

export const LIMITS = {
  /** Fields per secret. */
  maxFields: 16,
  /** S5: a sensitive value shorter than this (in code points) cannot be masked safely. */
  minSensitiveLength: 8,
  /** Per value, in UTF-16 code units (a 4096-bit PEM key is about 3.3k). */
  maxValueLength: 16_384,
  /** Agent-supplied reason, in UTF-16 code units. */
  maxReasonLength: 1_000,
  /** Request body: maxFields * maxValueLength * 3 (UTF-8 worst case for BMP text) plus slack. */
  maxBodyBytes: 1024 * 1024,
} as const

/**
 * Why a field was refused. Fixed codes; the localhost 400 body and the
 * `secret_submit` result carry them by field name.
 *
 * - `required`: missing, empty, or not `{ value: string, sensitive: boolean }`.
 * - `too_long`: more than `LIMITS.maxValueLength` UTF-16 code units.
 * - `invalid_characters` (S9): contains U+0000 or an unpaired surrogate.
 * - `too_short` (S5): marked sensitive and shorter than 8 code points.
 * - `unexpected`: a valid field name the session did not ask for.
 */
export type FieldProblem =
  | "too_short"
  | "required"
  | "too_long"
  | "invalid_characters"
  | "unexpected"

/** One submitted field: the value and the user's sensitivity choice. */
export interface SubmittedField {
  readonly value: Redacted.Redacted<string>
  /** The user's choice in the form (default: sensitive). */
  readonly sensitive: boolean
}

/**
 * Submitted fields by key. `undefined` means the key was present but its
 * entry was not `{ value: string, sensitive: boolean }`.
 */
export type Submitted = ReadonlyMap<string, SubmittedField | undefined>

export type Validation =
  | { readonly _tag: "valid"; readonly fields: ReadonlyArray<SinkField> }
  | { readonly _tag: "invalid"; readonly fields: Readonly<Record<string, FieldProblem>> }

const isPlainObject = (u: unknown): u is Record<string, unknown> =>
  typeof u === "object" && u !== null && !Array.isArray(u)

const hasExactKeys = (o: Record<string, unknown>, keys: ReadonlyArray<string>): boolean => {
  const own = Object.keys(o)
  return own.length === keys.length && keys.every((k) => Object.hasOwn(o, k))
}

const fatalUtf8 = new TextDecoder("utf-8", { fatal: true, ignoreBOM: false })

/** Parses JSON from UTF-8 bytes; `undefined` on any error (the error is discarded). */
export const parseJsonBytes = (body: Uint8Array): unknown => {
  try {
    // V8 quotes the input in `SyntaxError` messages: never let one escape.
    return JSON.parse(fatalUtf8.decode(body))
  } catch {
    return undefined
  }
}

const parseEntry = (entry: unknown): SubmittedField | undefined => {
  if (!isPlainObject(entry) || !hasExactKeys(entry, ["value", "sensitive"])) return undefined
  const { value, sensitive } = entry
  if (typeof value !== "string" || typeof sensitive !== "boolean") return undefined
  return { value: Redacted.make(value, { label: "intake" }), sensitive }
}

/**
 * Parses the `fields` object of a submission:
 * `{ "<field>": { "value": "<text>", "sensitive": <boolean> }, ... }`.
 * Used for the localhost body and for `secret_submit`'s `fields` argument.
 * Returns `undefined` when `fields` is not an object or has more than twice
 * the field limit of keys; a malformed entry becomes `undefined` in the map
 * (reported as `required` for a known field).
 */
export const parseSubmittedFields = (fields: unknown): Submitted | undefined => {
  if (!isPlainObject(fields)) return undefined
  const entries = Object.entries(fields)
  if (entries.length > LIMITS.maxFields * 2) return undefined
  const out = new Map<string, SubmittedField | undefined>()
  for (const [key, entry] of entries) out.set(key, parseEntry(entry))
  return out
}

/** A challenge chosen by the page: 32 random bytes, unpadded base64url. */
export const CHALLENGE_PATTERN = /^[A-Za-z0-9_-]{43}$/

export interface SubmitBody {
  readonly challenge: string
  readonly fields: Submitted
}

/**
 * Parses a localhost submit body: exactly
 * `{ "challenge": "<43 base64url>", "fields": { ... } }`.
 * Returns `undefined` for anything else (bad UTF-8, bad JSON, wrong shape).
 */
export const parseSubmitBody = (body: Uint8Array): SubmitBody | undefined => {
  const parsed = parseJsonBytes(body)
  if (!isPlainObject(parsed) || !hasExactKeys(parsed, ["challenge", "fields"])) return undefined
  const { challenge } = parsed
  if (typeof challenge !== "string" || !CHALLENGE_PATTERN.test(challenge)) return undefined
  const fields = parseSubmittedFields(parsed.fields)
  return fields === undefined ? undefined : { challenge, fields }
}

/**
 * Parses a localhost hello or cancel body: exactly
 * `{ "challenge": "<43 base64url>" }`. Returns the challenge or `undefined`.
 */
export const parseChallengeBody = (body: Uint8Array): string | undefined => {
  const parsed = parseJsonBytes(body)
  if (!isPlainObject(parsed) || !hasExactKeys(parsed, ["challenge"])) return undefined
  const { challenge } = parsed
  return typeof challenge === "string" && CHALLENGE_PATTERN.test(challenge) ? challenge : undefined
}

const codePointLength = (s: string): number => {
  let n = 0
  for (const _ of s) n++
  return n
}

/**
 * S9: U+0000 truncates an environment variable (the child would see a prefix
 * the masker does not look for), and an unpaired surrogate has no UTF-8
 * encoding (it would be stored as U+FFFD, a different value).
 */
// biome-ignore lint/suspicious/noControlCharactersInRegex: matching U+0000 is the point
const UNSAFE_TEXT = /\u0000|[\uD800-\uDBFF](?![\uDC00-\uDFFF])|(?<![\uD800-\uDBFF])[\uDC00-\uDFFF]/

export const hasUnsafeText = (value: string): boolean => UNSAFE_TEXT.test(value)

const problemFor = (entry: SubmittedField | undefined): FieldProblem | undefined => {
  if (entry === undefined) return "required"
  const value = Redacted.value(entry.value)
  if (value.length === 0) return "required"
  if (value.length > LIMITS.maxValueLength) return "too_long"
  if (hasUnsafeText(value)) return "invalid_characters"
  if (entry.sensitive && codePointLength(value) < LIMITS.minSensitiveLength) return "too_short"
  return undefined
}

/**
 * The submitted key set must equal the session's field set. A field the
 * user marked sensitive needs at least 8 code points (S5); a non-sensitive
 * one may be short but not empty. No value may contain NUL or an unpaired
 * surrogate (S9). Unknown keys are `unexpected`; an unknown key that is not
 * even a valid field name makes the submission invalid without being echoed.
 */
export const validateSubmission = (
  expected: ReadonlyArray<FieldName>,
  submitted: Submitted,
): Validation => {
  const problems: Record<string, FieldProblem> = Object.create(null)
  let invalid = false
  const known = new Set<string>(expected)
  for (const key of submitted.keys()) {
    if (known.has(key)) continue
    invalid = true
    if (FIELD_NAME_PATTERN.test(key)) problems[key] = "unexpected"
  }
  const fields: Array<SinkField> = []
  for (const name of expected) {
    const entry = submitted.get(name)
    const problem = problemFor(entry)
    if (problem !== undefined || entry === undefined) {
      invalid = true
      problems[name] = problem ?? "required"
      continue
    }
    fields.push({ name, sensitive: entry.sensitive, value: entry.value })
  }
  return invalid ? { _tag: "invalid", fields: problems } : { _tag: "valid", fields }
}

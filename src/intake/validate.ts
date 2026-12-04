/**
 * Submission parsing and validation (I2, S5). Pure functions, shared by the
 * localhost page and (later) the MCP App submit tool.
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

export type FieldProblem = "too_short" | "required" | "too_long" | "unexpected"

export interface SessionField {
  readonly name: FieldName
  readonly sensitive: boolean
}

/**
 * Submitted fields by key. `undefined` means the key was present but its value
 * was not a string.
 */
export type Submitted = ReadonlyMap<string, Redacted.Redacted<string> | undefined>

export type Validation =
  | { readonly _tag: "valid"; readonly fields: ReadonlyArray<SinkField> }
  | { readonly _tag: "invalid"; readonly fields: Readonly<Record<string, FieldProblem>> }

const isPlainObject = (u: unknown): u is Record<string, unknown> =>
  typeof u === "object" && u !== null && !Array.isArray(u)

const fatalUtf8 = new TextDecoder("utf-8", { fatal: true, ignoreBOM: false })

/**
 * Parse a submit body: exactly `{ "fields": { "<key>": <value>, ... } }`.
 * Returns `undefined` for anything else (bad UTF-8, bad JSON, wrong shape,
 * too many keys). The JSON parser's error is discarded: V8 quotes the input
 * in `SyntaxError` messages.
 */
export const parseSubmitBody = (body: Uint8Array): Submitted | undefined => {
  let parsed: unknown
  try {
    parsed = JSON.parse(fatalUtf8.decode(body))
  } catch {
    return undefined
  }
  if (!isPlainObject(parsed)) return undefined
  const top = Object.keys(parsed)
  if (top.length !== 1 || top[0] !== "fields") return undefined
  const fields = parsed.fields
  if (!isPlainObject(fields)) return undefined
  const entries = Object.entries(fields)
  if (entries.length > LIMITS.maxFields * 2) return undefined
  const out = new Map<string, Redacted.Redacted<string> | undefined>()
  for (const [key, value] of entries) {
    out.set(key, typeof value === "string" ? Redacted.make(value, { label: "intake" }) : undefined)
  }
  return out
}

const codePointLength = (s: string): number => {
  let n = 0
  for (const _ of s) n++
  return n
}

const problemFor = (field: SessionField, value: string | undefined): FieldProblem | undefined => {
  if (value === undefined || value.length === 0) return "required"
  if (value.length > LIMITS.maxValueLength) return "too_long"
  if (field.sensitive && codePointLength(value) < LIMITS.minSensitiveLength) return "too_short"
  return undefined
}

/**
 * The submitted key set must equal the session's field set. Sensitive values
 * need at least 8 code points (S5); non-sensitive ones may be short but not
 * empty. Unknown keys are `unexpected`; an unknown key that is not even a
 * valid field name makes the submission invalid without being echoed.
 */
export const validateSubmission = (
  expected: ReadonlyArray<SessionField>,
  submitted: Submitted,
): Validation => {
  const problems: Record<string, FieldProblem> = Object.create(null)
  let invalid = false
  const known = new Set<string>(expected.map((f) => f.name))
  for (const key of submitted.keys()) {
    if (known.has(key)) continue
    invalid = true
    if (FIELD_NAME_PATTERN.test(key)) problems[key] = "unexpected"
  }
  const fields: Array<SinkField> = []
  for (const field of expected) {
    const value = submitted.get(field.name)
    const problem = problemFor(field, value === undefined ? undefined : Redacted.value(value))
    if (problem !== undefined || value === undefined) {
      invalid = true
      problems[field.name] = problem ?? "required"
      continue
    }
    fields.push({ name: field.name, sensitive: field.sensitive, value })
  }
  return invalid ? { _tag: "invalid", fields: problems } : { _tag: "valid", fields }
}

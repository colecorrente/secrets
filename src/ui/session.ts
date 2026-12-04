/**
 * The data the intake form is given (`IntakeSession`) and what a submit can
 * come back with (`SubmitOutcome`). Host-neutral: no DOM, no I/O.
 *
 * Both hosts decode what they receive with these Schemas before rendering:
 * the localhost page reads the session from a JSON data block the server
 * wrote, the MCP App from a tool result's `_meta` relayed by the chat host.
 * Neither channel is trusted to be well formed, and `reason` is written by
 * the agent, so it is hostile text (rendered strictly as text, see `view`).
 */
import { Option, Schema } from "effect"
import { FIELD_NAME_PATTERN, SECRET_NAME_PATTERN } from "../domain/names.ts"

/** S5: a sensitive value shorter than this is refused (code points). */
export const MIN_SENSITIVE_LENGTH = 8

/** The most fields one intake may ask for. The server enforces its own cap. */
export const MAX_FIELDS = 16

/** Longer reasons are cut for display (the form says so). */
export const MAX_REASON_DISPLAY = 1000

export const IntakeField = Schema.Struct({
  name: Schema.String.check(Schema.isPattern(FIELD_NAME_PATTERN)),
  sensitive: Schema.Boolean,
})
export type IntakeField = typeof IntakeField.Type

const uniqueNames = (fields: ReadonlyArray<IntakeField>) =>
  new Set(fields.map((field) => field.name)).size === fields.length

/** What the form shows and asks for. The contract with `src/intake`. */
export const IntakeSession = Schema.Struct({
  name: Schema.String.check(Schema.isPattern(SECRET_NAME_PATTERN)),
  fields: Schema.Array(IntakeField).check(
    Schema.makeFilter(
      (fields) => fields.length >= 1 && fields.length <= MAX_FIELDS && uniqueNames(fields),
    ),
  ),
  reason: Schema.String,
  expiresAt: Schema.Finite,
  overwrite: Schema.Boolean,
})
export type IntakeSession = typeof IntakeSession.Type

/**
 * Decodes untrusted session data. Returns `None` on any mismatch and never
 * says why: a SchemaError message could quote the input.
 */
export const decodeSession = (input: unknown): Option.Option<IntakeSession> =>
  Schema.decodeUnknownOption(IntakeSession)(input)

/** Why the server refused a field (the localhost 400 body / submit tool result). */
export const FieldProblem = Schema.Literals(["too_short", "required", "too_long", "unexpected"])
export type FieldProblem = typeof FieldProblem.Type

export const FieldProblems = Schema.Record(Schema.String, FieldProblem)
export type FieldProblems = typeof FieldProblems.Type

/**
 * The result of one submit, as the form understands it.
 *
 * - `Stored`: the values are in the password manager.
 * - `Rejected`: validation failed server-side; nothing was stored.
 * - `Gone`: the session is unknown, used or expired (the server does not say
 *   which, I5).
 * - `Exists`: a secret of that name exists and overwriting was not approved.
 * - `Unavailable`: the password manager could not take it (locked, offline).
 * - `Failed`: no usable answer (network error, malformed reply, host error).
 */
export const SubmitOutcome = Schema.TaggedUnion({
  Stored: {},
  Rejected: { fields: FieldProblems },
  Gone: {},
  Exists: {},
  Unavailable: {},
  Failed: {},
})
export type SubmitOutcome = typeof SubmitOutcome.Type

const StoredBody = Schema.Struct({ status: Schema.Literal("stored") })
const ErrorBody = Schema.Struct({
  error: Schema.Literals(["invalid", "gone", "exists", "unavailable"]),
  fields: Schema.optionalKey(FieldProblems),
})
const ResponseBody = Schema.Union([StoredBody, ErrorBody])

/**
 * Maps a response body (the localhost JSON body, or the submit tool's
 * `structuredContent`) to an outcome. Anything unexpected is `Failed`.
 */
export const outcomeFromBody = (body: unknown): SubmitOutcome => {
  const decoded = Schema.decodeUnknownOption(ResponseBody)(body)
  if (Option.isNone(decoded)) return SubmitOutcome.cases.Failed.make({})
  const value = decoded.value
  if ("status" in value) return SubmitOutcome.cases.Stored.make({})
  switch (value.error) {
    case "invalid":
      return SubmitOutcome.cases.Rejected.make({ fields: value.fields ?? {} })
    case "gone":
      return SubmitOutcome.cases.Gone.make({})
    case "exists":
      return SubmitOutcome.cases.Exists.make({})
    case "unavailable":
      return SubmitOutcome.cases.Unavailable.make({})
  }
}

/**
 * Maps a localhost HTTP response to an outcome. The status must agree with
 * the body, so a proxy error page or a mislabelled reply is `Failed`.
 */
export const outcomeFromHttp = (status: number, body: unknown): SubmitOutcome => {
  const outcome = outcomeFromBody(body)
  const expected: Record<SubmitOutcome["_tag"], number> = {
    Stored: 200,
    Rejected: 400,
    Gone: 404,
    Exists: 409,
    Unavailable: 503,
    Failed: -1,
  }
  return expected[outcome._tag] === status ? outcome : SubmitOutcome.cases.Failed.make({})
}

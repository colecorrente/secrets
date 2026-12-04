/**
 * What the intake form is given (`IntakeFormProps`) and what a submit can
 * come back with (`SubmitOutcome`). Host-neutral (no DOM, no I/O): bundled
 * into both browser documents and imported by the server side.
 *
 * Both hosts decode what they receive with these Schemas before rendering:
 * the localhost page reads the props from a JSON data block the server
 * wrote, the MCP App from a tool result's `_meta` relayed by the chat host.
 * Neither channel is trusted to be well formed, and `reason` is written by
 * the agent, so it is hostile text (rendered strictly as text, I9: see
 * `form/text.ts`).
 *
 * The props carry field names only. Whether a field is secret is the user's
 * choice in the form (default: secret), never the agent's (S5).
 *
 * The name patterns come from `domain/patterns.ts`, not `domain/names.ts`:
 * the latter carries server-only policy (the env-name denylist) that must not
 * end up in a browser bundle.
 */
import { Option, Schema } from "effect"
import { MAX_FIELDS, MAX_REMOVED_FIELDS } from "../domain/limits.ts"
import { FIELD_NAME_PATTERN, SECRET_NAME_PATTERN } from "../domain/patterns.ts"

/** P2 syntax only; the server brands field names itself. */
const FormFieldName = Schema.String.check(Schema.isPattern(FIELD_NAME_PATTERN))

const uniqueNames = (fields: ReadonlyArray<string>) => new Set(fields).size === fields.length

/** What the form shows and asks for. The contract with `src/intake`. */
export const IntakeFormProps = Schema.Struct({
  name: Schema.String.check(Schema.isPattern(SECRET_NAME_PATTERN)),
  fields: Schema.Array(FormFieldName).check(
    Schema.makeFilter(
      (fields) => fields.length >= 1 && fields.length <= MAX_FIELDS && uniqueNames(fields),
    ),
  ),
  reason: Schema.String,
  expiresAt: Schema.Finite,
  overwrite: Schema.Boolean,
  /**
   * I6, overwrite only: the item's other fields as far as its metadata knows
   * them, which the overwrite removes. May be incomplete (the form says so).
   */
  removedFields: Schema.optional(
    Schema.Array(FormFieldName).check(
      Schema.makeFilter((fields) => fields.length <= MAX_REMOVED_FIELDS && uniqueNames(fields)),
    ),
  ),
})
export type IntakeFormProps = typeof IntakeFormProps.Type

/**
 * Decodes untrusted session data into the form's props. Returns `None` on
 * any mismatch and never says why: a SchemaError message could quote the
 * input.
 */
export const decodeSession = (input: unknown): Option.Option<IntakeFormProps> =>
  Schema.decodeUnknownOption(IntakeFormProps)(input)

/** Why the server refused a field (the localhost 400 body / submit tool result). */
export const FieldProblem = Schema.Literals([
  "too_short",
  "required",
  "too_long",
  "invalid_characters",
  "unexpected",
])
export type FieldProblem = typeof FieldProblem.Type

export const FieldProblems = Schema.Record(Schema.String, FieldProblem)
export type FieldProblems = typeof FieldProblems.Type

/**
 * The result of one submit, as the form understands it.
 *
 * - `Stored`: the values are in the password manager.
 * - `Rejected`: validation failed server-side; nothing was stored.
 * - `Gone`: the session is unknown, used or expired (the server does not say
 *   which, I5). Nothing from this page was stored.
 * - `Exists`: a secret of that name exists and overwriting was not approved.
 * - `Unavailable`: the password manager could not take it (locked, offline).
 * - `NotRunning`: the localhost page could not confirm it was talking to
 *   secrets (no answer, or no valid proof), so it sent nothing (I10).
 * - `Unconfirmed`: the values were (or may have been) sent, but no
 *   trustworthy answer came back: they may or may not be stored.
 */
export const SubmitOutcome = Schema.TaggedUnion({
  Stored: {},
  Rejected: { fields: FieldProblems },
  Gone: {},
  Exists: {},
  Unavailable: {},
  NotRunning: {},
  Unconfirmed: {},
})
export type SubmitOutcome = typeof SubmitOutcome.Type

const StoredBody = Schema.Struct({ status: Schema.Literal("stored") })
const ErrorBody = Schema.Struct({
  error: Schema.Literals(["invalid", "gone", "exists", "unavailable"]),
  fields: Schema.optionalKey(FieldProblems),
})
const ResponseBody = Schema.Union([StoredBody, ErrorBody])

/**
 * Maps a `secret_submit` result's `structuredContent` (MCP App) to an
 * outcome. Anything unexpected is `Unconfirmed`: the request reached the
 * host, so the values may have been stored.
 */
export const outcomeFromBody = (body: unknown): SubmitOutcome => {
  const decoded = Schema.decodeUnknownOption(ResponseBody)(body)
  if (Option.isNone(decoded)) return SubmitOutcome.cases.Unconfirmed.make({})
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

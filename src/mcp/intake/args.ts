/**
 * Parsing the intake tools' raw arguments by hand (P2, S5, I5).
 *
 * Neither tool lets Effect decode its arguments: a `SchemaError` could quote
 * them, and `secret_submit`'s carry secret values. Errors are fixed text and
 * never quote the input.
 *
 * `secret_request`'s arguments are checked here for the model's sake (clear
 * messages), and again by `IntakeSessions.create` (`src/intake/sessionRequest.ts`),
 * which guards the port against any caller. Both use the limits in
 * `src/domain/limits.ts`.
 */
import { Result } from "effect"
import { hasExactKeys, isPlainObject } from "../../domain/guards.ts"
import { MAX_FIELDS, MAX_REASON_LENGTH } from "../../domain/limits.ts"
import {
  DEFAULT_FIELD,
  FIELD_NAME_PATTERN,
  type FieldName,
  parseFieldName,
  parseSecretName,
  SECRET_NAME_PATTERN,
  type SecretName,
} from "../../domain/names.ts"
import { type Submitted, parseSubmittedFields } from "../../intake/validate.ts"
import { argumentErrors } from "./messages.ts"

// ---------------------------------------------------------------------------
// secret_request
// ---------------------------------------------------------------------------

export interface RequestArgs {
  readonly name: SecretName
  readonly fields: ReadonlyArray<FieldName>
  readonly reason: string
}

const REQUEST_KEYS = new Set(["name", "fields", "reason"])

/**
 * Parses `secret_request`'s arguments: `name`, `fields` (default
 * `["value"]`) and `reason`. Anything else, including a sensitivity (S5) or
 * a store or lifetime (`provider`, `storage`, `ttl`, `ttlSeconds`, I11), is
 * refused: the user decides those in the form.
 */
export const parseRequestArgs = (input: unknown): Result.Result<RequestArgs, string> => {
  if (!isPlainObject(input)) return Result.fail(argumentErrors.notObject)
  if (Object.keys(input).some((k) => !REQUEST_KEYS.has(k))) {
    return Result.fail(argumentErrors.unknownKey)
  }
  const name = parseSecretName(input.name)
  if (Result.isFailure(name)) return Result.fail(argumentErrors.name(SECRET_NAME_PATTERN))
  const rawFields = input.fields === undefined ? [DEFAULT_FIELD] : input.fields
  if (!Array.isArray(rawFields) || rawFields.length === 0) {
    return Result.fail(argumentErrors.fieldsNotList)
  }
  if (rawFields.length > MAX_FIELDS) return Result.fail(argumentErrors.tooManyFields(MAX_FIELDS))
  const fields: Array<FieldName> = []
  for (const raw of rawFields) {
    const field = parseFieldName(raw)
    if (Result.isFailure(field)) return Result.fail(argumentErrors.fieldName(FIELD_NAME_PATTERN))
    if (fields.includes(field.success)) return Result.fail(argumentErrors.repeatedField)
    fields.push(field.success)
  }
  const reason = input.reason
  if (typeof reason !== "string" || reason.trim() === "") {
    return Result.fail(argumentErrors.noReason)
  }
  if (reason.length > MAX_REASON_LENGTH) {
    return Result.fail(argumentErrors.reasonTooLong(MAX_REASON_LENGTH))
  }
  return Result.succeed({ name: name.success, fields, reason })
}

// ---------------------------------------------------------------------------
// secret_submit
// ---------------------------------------------------------------------------

export type SubmitArgs =
  | { readonly _tag: "cancel"; readonly token: string }
  | {
      readonly _tag: "submit"
      readonly token: string
      readonly submitted: Submitted
      /** I11: the storage choice as sent, unparsed: the session checks it against its offer. */
      readonly storage: unknown
    }

/**
 * Parses `secret_submit`'s arguments: exactly `{ token, cancel: true }` or
 * `{ token, fields, storage }`, with `fields` as `parseSubmittedFields`
 * takes it and `storage` passed on as sent, like `fields` never
 * Schema-decoded (I11: the session checks it against its offer, so a
 * missing or refused choice is `invalid` and keeps the session). `{ token,
 * fields }` parses too, with `storage` undefined, for the same reason.
 * `undefined` for anything else (one fixed answer for every malformed shape,
 * I5). Reads only what it needs; values come out `Redacted`.
 */
export const parseSubmitArgs = (input: unknown): SubmitArgs | undefined => {
  if (!isPlainObject(input) || typeof input.token !== "string") return undefined
  const token = input.token
  if (hasExactKeys(input, ["token", "cancel"]) && input.cancel === true) {
    return { _tag: "cancel", token }
  }
  if (
    !hasExactKeys(input, ["token", "fields", "storage"]) &&
    !hasExactKeys(input, ["token", "fields"])
  ) {
    return undefined
  }
  const submitted = parseSubmittedFields(input.fields)
  if (submitted === undefined) return undefined
  return { _tag: "submit", token, submitted, storage: input.storage }
}

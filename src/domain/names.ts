/**
 * Validated identifiers and their parsers. Everything the agent sends is
 * hostile input, so each of these is checked against a strict pattern
 * (`patterns.ts`) before it reaches a provider or a child process (P2, X4);
 * env var names are also checked against the X4 denylist (`envDenylist.ts`).
 *
 * Validation failures never echo the rejected input: it may be crafted to
 * smuggle control characters or other surprises into logs and transcripts.
 */
import { Result, Schema } from "effect"
import { isDeniedEnvVarName } from "./envDenylist.ts"
import { InvalidInput } from "./errors.ts"
import { ENV_VAR_NAME_PATTERN, FIELD_NAME_PATTERN, SECRET_NAME_PATTERN } from "./patterns.ts"

export { ENV_VAR_NAME_PATTERN, FIELD_NAME_PATTERN, SECRET_NAME_PATTERN } from "./patterns.ts"

/** The field a bare `NAME` reference points at. */
export const DEFAULT_FIELD = "value"

export const SecretName = Schema.String.check(
  Schema.isPattern(SECRET_NAME_PATTERN, {
    message: "secret names must match ^[A-Za-z][A-Za-z0-9_-]{0,63}$",
  }),
).pipe(Schema.brand("SecretName"))
export type SecretName = typeof SecretName.Type

export const FieldName = Schema.String.check(
  Schema.isPattern(FIELD_NAME_PATTERN, {
    message: "field names must match ^[a-z][a-z0-9_]{0,31}$",
  }),
).pipe(Schema.brand("FieldName"))
export type FieldName = typeof FieldName.Type

export const EnvVarName = Schema.String.check(
  Schema.isPattern(ENV_VAR_NAME_PATTERN, {
    message: "environment variable names must match ^[A-Za-z_][A-Za-z0-9_]*$ (max 128)",
  }),
  Schema.makeFilter((name: string) =>
    isDeniedEnvVarName(name)
      ? "this environment variable name is on the loader/interpreter denylist"
      : undefined,
  ),
).pipe(Schema.brand("EnvVarName"))
export type EnvVarName = typeof EnvVarName.Type

/** `NAME` (meaning `NAME.value`) or `NAME.field`. */
export class SecretRef extends Schema.Class<SecretRef>("secrets/domain/SecretRef")({
  name: SecretName,
  field: FieldName,
}) {
  override toString(): string {
    return `${this.name}.${this.field}`
  }
}

/**
 * How a secret reference is shown in the approval prompt and labelled in
 * output masks (`[secret:LABEL]`): `NAME` for the default field, otherwise
 * `NAME.field`.
 */
export const refLabel = (ref: SecretRef): string =>
  ref.field === DEFAULT_FIELD ? ref.name : `${ref.name}.${ref.field}`

const decodeSecretName = Schema.decodeUnknownResult(SecretName)
const decodeFieldName = Schema.decodeUnknownResult(FieldName)
const decodeEnvVarName = Schema.decodeUnknownResult(EnvVarName)

const invalid = (kind: InvalidInput["kind"], reason: string) => new InvalidInput({ kind, reason })

/** Parse an untrusted secret name. The error never contains the input. */
export const parseSecretName = (input: unknown): Result.Result<SecretName, InvalidInput> =>
  Result.mapError(decodeSecretName(input), () =>
    invalid("secretName", "secret names must match ^[A-Za-z][A-Za-z0-9_-]{0,63}$"),
  )

/** Parse an untrusted field name. The error never contains the input. */
export const parseFieldName = (input: unknown): Result.Result<FieldName, InvalidInput> =>
  Result.mapError(decodeFieldName(input), () =>
    invalid("fieldName", "field names must match ^[a-z][a-z0-9_]{0,31}$"),
  )

/** Parse an untrusted env var name (X4). The error never contains the input. */
export const parseEnvVarName = (input: unknown): Result.Result<EnvVarName, InvalidInput> =>
  Result.mapError(decodeEnvVarName(input), () =>
    typeof input === "string" && ENV_VAR_NAME_PATTERN.test(input)
      ? invalid("envVarName", "this environment variable name is on the denylist")
      : invalid("envVarName", "environment variable names must match ^[A-Za-z_][A-Za-z0-9_]*$"),
  )

/** Parse `NAME` or `NAME.field`. Exactly zero or one `.` is allowed. */
export const parseSecretRef = (input: unknown): Result.Result<SecretRef, InvalidInput> => {
  if (typeof input !== "string") {
    return Result.fail(invalid("secretRef", "a secret reference must be a string"))
  }
  const parts = input.split(".")
  if (parts.length > 2) {
    return Result.fail(invalid("secretRef", "a secret reference is NAME or NAME.field"))
  }
  const [rawName, rawField = DEFAULT_FIELD] = parts
  const name = parseSecretName(rawName)
  if (Result.isFailure(name)) return Result.fail(name.failure)
  const field = parseFieldName(rawField)
  if (Result.isFailure(field)) return Result.fail(field.failure)
  return Result.succeed(new SecretRef({ name: name.success, field: field.success }))
}

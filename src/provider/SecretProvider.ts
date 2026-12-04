import { Context, Effect, Redacted, Result } from "effect"
import { InvalidInput, type ProviderError } from "../domain/errors.ts"
import type { SecretMetadata } from "../domain/metadata.ts"
import {
  type FieldName,
  parseFieldName,
  parseSecretName,
  type SecretName,
  SecretRef,
} from "../domain/names.ts"

/**
 * A pattern for an environment variable name. A trailing `*` matches any
 * suffix (`OP_SESSION_*`); anything else is an exact, case-sensitive name.
 */
export type EnvNamePattern = string

/** One field handed to `put`. */
export interface PutField {
  readonly name: FieldName
  /** S5: chosen by the user at intake. Stored as the provider's field type. */
  readonly sensitive: boolean
  readonly value: Redacted.Redacted<string>
}

export interface PutOptions {
  /** I6: replace an existing secret. Only after an explicit user approval that says so. */
  readonly overwrite: boolean
}

/** What `resolve` returns. */
export interface ResolvedField {
  readonly value: Redacted.Redacted<string>
  /** S5: from the provider's field type (1Password: CONCEALED vs anything else). */
  readonly sensitive: boolean
}

export interface SecretProviderService {
  /**
   * Metadata only: names, fields (name + sensitivity, when known), timestamps.
   * Sorted by name. S8: makes no provider call that returns a value.
   */
  readonly list: Effect.Effect<ReadonlyArray<SecretMetadata>, ProviderError>

  /** Whether a secret exists. S8: metadata-only. */
  readonly exists: (name: SecretName) => Effect.Effect<boolean, ProviderError>

  /**
   * The value of one field, and whether it is sensitive. Internal: call only
   * after the user approved the request that needs it (C2). The only
   * operation that reads a value (S8). The value stays `Redacted` until the
   * point of use (S6).
   *
   * Errors: `InvalidInput`, `SecretNotFound`, `FieldNotFound`,
   * `SecretAmbiguous`, `ProviderUnavailable`.
   */
  readonly resolve: (ref: SecretRef) => Effect.Effect<ResolvedField, ProviderError>

  /**
   * Store a secret. Values reach the provider over stdin, never argv (S6).
   * Without `overwrite`, an existing name fails with `SecretAlreadyExists`
   * (I6); with it, the secret's fields are replaced by `fields`.
   *
   * Errors: `InvalidInput` (bad name, no fields, duplicate field names, an
   * empty value), `SecretAlreadyExists`, `SecretAmbiguous`,
   * `ProviderUnavailable`. Does not enforce S5's minimum length: that is
   * intake's and `run`'s job.
   */
  readonly put: (
    name: SecretName,
    fields: ReadonlyArray<PutField>,
    options: PutOptions,
  ) => Effect.Effect<void, ProviderError>

  /**
   * Environment variables that grant access to the provider itself. The runner
   * strips them from every spawned command (X3).
   */
  readonly childEnvDenylist: ReadonlyArray<EnvNamePattern>
}

export class SecretProvider extends Context.Service<SecretProvider, SecretProviderService>()(
  "secrets/provider/SecretProvider",
) {}

/** Whether `name` matches any of the provider's child-env denylist patterns. */
export const matchesEnvNamePattern = (
  patterns: ReadonlyArray<EnvNamePattern>,
  name: string,
): boolean =>
  patterns.some((pattern) =>
    pattern.endsWith("*") ? name.startsWith(pattern.slice(0, -1)) : name === pattern,
  )

// ---------------------------------------------------------------------------
// Input checks every provider runs before touching its backend (P2, P3).
// Branded types can be forged with a cast; these re-validate at the boundary.
// ---------------------------------------------------------------------------

const fromResult = <A>(r: Result.Result<A, InvalidInput>): Effect.Effect<A, InvalidInput> =>
  Result.isSuccess(r) ? Effect.succeed(r.success) : Effect.fail(r.failure)

export const checkName = (name: unknown): Effect.Effect<SecretName, InvalidInput> =>
  fromResult(parseSecretName(name))

export const checkRef = (ref: unknown): Effect.Effect<SecretRef, InvalidInput> =>
  Effect.gen(function* () {
    if (typeof ref !== "object" || ref === null) {
      return yield* new InvalidInput({ kind: "secretRef", reason: "not a secret reference" })
    }
    const r = ref as { readonly name?: unknown; readonly field?: unknown }
    const name = yield* fromResult(parseSecretName(r.name))
    const field = yield* fromResult(parseFieldName(r.field))
    return new SecretRef({ name, field })
  })

export const checkPutFields = (
  fields: ReadonlyArray<PutField>,
): Effect.Effect<ReadonlyArray<PutField>, InvalidInput> =>
  Effect.gen(function* () {
    if (!Array.isArray(fields) || fields.length === 0) {
      return yield* new InvalidInput({ kind: "fields", reason: "at least one field is required" })
    }
    const seen = new Set<string>()
    const out: Array<PutField> = []
    for (const f of fields) {
      const name = yield* fromResult(parseFieldName(f.name))
      if (seen.has(name)) {
        return yield* new InvalidInput({ kind: "fields", reason: "duplicate field names" })
      }
      seen.add(name)
      if (typeof f.sensitive !== "boolean") {
        return yield* new InvalidInput({ kind: "fields", reason: "sensitivity must be a boolean" })
      }
      if (!Redacted.isRedacted(f.value) || typeof Redacted.value(f.value) !== "string") {
        return yield* new InvalidInput({
          kind: "fields",
          reason: "values must be Redacted strings",
        })
      }
      if (Redacted.value(f.value) === "") {
        return yield* new InvalidInput({ kind: "fields", reason: "a field value is empty" })
      }
      out.push({ name, sensitive: f.sensitive, value: f.value })
    }
    return out
  })

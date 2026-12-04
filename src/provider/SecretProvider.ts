import { Context, type Effect, type Redacted } from "effect"
import type { ProviderError } from "../domain/errors.ts"
import type { SecretMetadata } from "../domain/metadata.ts"
import type { FieldName, SecretName, SecretRef } from "../domain/names.ts"

/**
 * A pattern for an environment variable name. A trailing `*` matches any
 * suffix (`OP_SESSION_*`); anything else is an exact, case-sensitive name.
 */
export type EnvNamePattern = string

export interface SecretProviderService {
  /** Metadata only: names, field names, timestamps. Sorted by name. Never reads a value. */
  readonly list: Effect.Effect<ReadonlyArray<SecretMetadata>, ProviderError>

  /** Whether a secret exists, without reading any value. */
  readonly exists: (name: SecretName) => Effect.Effect<boolean, ProviderError>

  /**
   * The value of one field. Internal: call only after the user approved the
   * request that needs it (C2). The value stays `Redacted` until the point of
   * use (S6).
   */
  readonly resolve: (ref: SecretRef) => Effect.Effect<Redacted.Redacted<string>, ProviderError>

  /**
   * Create a secret with the given fields. Fails with `SecretAlreadyExists`
   * rather than overwrite (I6). Values reach the provider over stdin, never
   * argv (S6).
   */
  readonly put: (
    name: SecretName,
    fields: Readonly<Record<FieldName, Redacted.Redacted<string>>>,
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

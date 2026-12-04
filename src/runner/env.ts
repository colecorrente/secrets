/**
 * X3: the child's environment is the parent's minus the provider's denylist,
 * plus the injections. Nothing else is added or kept.
 */
import type { Redacted } from "effect"
import type { EnvVarName } from "../domain/names.ts"

/**
 * Whether `name` matches one of `patterns`: a trailing `*` matches any suffix
 * (`OP_SESSION_*`), anything else is an exact, case-sensitive name.
 *
 * Same semantics as `matchesEnvNamePattern` in `provider/SecretProvider.ts`;
 * duplicated so the runner does not depend on the provider module. Fold the
 * two together once it moves to `domain/`.
 */
export const matchesEnvNamePattern = (patterns: ReadonlyArray<string>, name: string): boolean =>
  patterns.some((pattern) =>
    pattern.endsWith("*") ? name.startsWith(pattern.slice(0, -1)) : name === pattern,
  )

export interface EnvInjection {
  readonly env: EnvVarName
  readonly value: Redacted.Redacted<string>
}

export const buildChildEnv = (
  parent: Readonly<Record<string, string | undefined>>,
  denylist: ReadonlyArray<string>,
  injections: ReadonlyArray<EnvInjection>,
): Record<string, string | Redacted.Redacted<string>> => {
  const env: Record<string, string | Redacted.Redacted<string>> = {}
  for (const [name, value] of Object.entries(parent)) {
    if (value === undefined) continue
    if (matchesEnvNamePattern(denylist, name)) continue
    env[name] = value
  }
  // Values stay Redacted: the spawner unwraps them only for the child (X2).
  for (const injection of injections) env[injection.env] = injection.value
  return env
}

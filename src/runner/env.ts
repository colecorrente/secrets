/**
 * X3: the child's environment is the parent's minus the provider's denylist,
 * plus the injections. Nothing else is added or kept.
 */
import type { Redacted } from "effect"
import { matchesEnvNamePattern } from "../domain/env.ts"
import type { EnvVarName } from "../domain/names.ts"

export { matchesEnvNamePattern } from "../domain/env.ts"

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

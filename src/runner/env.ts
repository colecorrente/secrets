/**
 * X3: the child's environment is the parent's minus the provider's denylist,
 * plus the injections. Nothing else is added or kept.
 *
 * The result has no prototype, so every name is an own entry. (The platform
 * spawner copies it into a plain object, so `__proto__` would still be lost
 * there: X4 refuses that name before it gets this far.)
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
  // A null-prototype object: a name such as `__proto__` is an ordinary own
  // key here, never the prototype setter (X4 refuses it anyway).
  const env: Record<string, string | Redacted.Redacted<string>> = Object.create(null)
  for (const [name, value] of Object.entries(parent)) {
    if (value === undefined) continue
    if (matchesEnvNamePattern(denylist, name)) continue
    env[name] = value
  }
  // Values stay Redacted: the spawner unwraps them only for the child (X2).
  for (const injection of injections) env[injection.env] = injection.value
  return env
}

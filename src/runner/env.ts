/**
 * X3, X7: the child's environment.
 *
 * The child gets a minimal environment, never the server's whole one: an MCP
 * host often starts the server with the user's full shell environment
 * (`AWS_SECRET_ACCESS_KEY`, `GITHUB_TOKEN`, ...), and the approval prompt
 * shows only the secrets this tool injects. The child's environment is
 * exactly:
 *
 * 1. the variables in `DEFAULT_PASS_ENV` that are set in the server's
 *    environment (things a command needs to work that are not credentials),
 * 2. the extra names the user listed in `SECRETS_PASS_ENV` (parsed at
 *    startup by `domain/passEnv.ts`), which the prompt names,
 * 3. minus every name the provider reserves (X3), whatever the lists say,
 * 4. plus the injected secrets, which win over a passed-through variable of
 *    the same name.
 *
 * The result has no prototype, so every name is an own entry. (The platform
 * spawner copies it into a plain object, so `__proto__` would still be lost
 * there: X4 refuses that name before it gets this far.)
 */
import type { Redacted } from "effect"
import { DEFAULT_PASS_ENV, type EnvNamePattern, matchesEnvNamePattern } from "../domain/env.ts"
import type { EnvVarName } from "../domain/names.ts"

/**
 * The extra names (`passEnv`, already parsed by `parsePassEnv`, so their
 * syntax is not checked again) that are set in `parent` and would reach the
 * child: not a default, not reserved by the provider, and not replaced by an
 * injection of the same name. Sorted; what the prompt names.
 * `freezeRunRequest` filters the list again (see there).
 */
export const presentPassEnv = (
  parent: Readonly<Record<string, string | undefined>>,
  passEnv: ReadonlyArray<string>,
  providerDenylist: ReadonlyArray<EnvNamePattern>,
  injected: ReadonlyArray<string> = [],
): ReadonlyArray<string> =>
  [...new Set(passEnv)]
    .filter(
      (name) =>
        typeof parent[name] === "string" &&
        !DEFAULT_PASS_ENV.includes(name) &&
        !matchesEnvNamePattern(providerDenylist, name) &&
        !injected.includes(name),
    )
    .sort()

export interface EnvInjection {
  readonly env: EnvVarName
  readonly value: Redacted.Redacted<string>
}

/** The child's whole environment (the numbered list at the top of this file). */
export const buildChildEnv = (
  parent: Readonly<Record<string, string | undefined>>,
  denylist: ReadonlyArray<EnvNamePattern>,
  injections: ReadonlyArray<EnvInjection>,
  passEnv: ReadonlyArray<string> = [],
): Record<string, string | Redacted.Redacted<string>> => {
  // A null-prototype object: a name such as `__proto__` is an ordinary own
  // key here, never the prototype setter (X4 refuses it anyway).
  const env: Record<string, string | Redacted.Redacted<string>> = Object.create(null)
  for (const name of [...DEFAULT_PASS_ENV, ...passEnv]) {
    const value = parent[name]
    if (typeof value !== "string") continue
    if (matchesEnvNamePattern(denylist, name)) continue
    env[name] = value
  }
  // Values stay Redacted: the spawner unwraps them only for the child (X2).
  for (const injection of injections) env[injection.env] = injection.value
  return env
}

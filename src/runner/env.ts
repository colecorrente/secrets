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
 * 2. the extra names the user listed in `SECRETS_PASS_ENV` (`parsePassEnv`),
 *    which the prompt names,
 * 3. minus every provider credential name (X3), whatever the lists say,
 * 4. plus the injected secrets, which win over a passed-through variable of
 *    the same name.
 *
 * The result has no prototype, so every name is an own entry. (The platform
 * spawner copies it into a plain object, so `__proto__` would still be lost
 * there: X4 refuses that name before it gets this far.)
 */
import { type Redacted, Result, Runtime, Schema } from "effect"
import {
  DEFAULT_PASS_ENV,
  type EnvNamePattern,
  isEnvVarNameSyntax,
  matchesEnvNamePattern,
} from "../domain/env.ts"
import type { EnvVarName } from "../domain/names.ts"

/** Most extra names `SECRETS_PASS_ENV` may list (they are named in every prompt). */
export const MAX_PASS_ENV = 32

/**
 * A syntactically valid name for `SECRETS_PASS_ENV`: X4 syntax only. The X4
 * denylist does not apply: the list is the user's own configuration, and the
 * prompt names every name on it.
 */
export const isPassEnvName: (name: unknown) => name is string = isEnvVarNameSyntax

/**
 * `SECRETS_PASS_ENV` is malformed. The message never quotes an entry: a
 * user could have pasted `NAME=value` by mistake. A provider credential
 * name is quoted, since it is a fixed, valid name.
 */
export class InvalidPassEnv extends Schema.TaggedError<InvalidPassEnv>()("InvalidPassEnv", {
  reason: Schema.Literals(["invalid-name", "provider-credential", "too-many"]),
  /** 1-based position of the offending entry (`invalid-name`). */
  position: Schema.optional(Schema.Number),
  /** The refused name (`provider-credential` only). */
  credential: Schema.optional(Schema.String),
}) {
  /** EX_CONFIG: the server refuses to start. */
  override readonly [Runtime.errorExitCode]: number = 78
  override get message(): string {
    switch (this.reason) {
      case "invalid-name":
        return (
          `SECRETS_PASS_ENV: entry ${this.position ?? "?"} is not an environment variable name ` +
          "(use comma-separated names such as AWS_PROFILE,SSH_AUTH_SOCK; never values)"
        )
      case "provider-credential":
        return `SECRETS_PASS_ENV: ${this.credential ?? "a name"} is a password-manager credential and is never passed to commands`
      default:
        return `SECRETS_PASS_ENV may list at most ${MAX_PASS_ENV} names`
    }
  }
}

/**
 * Parses the user's `SECRETS_PASS_ENV`: comma-separated exact names, spaces
 * around them ignored, empty entries skipped, duplicates and default names
 * dropped. Refuses (rather than skips) anything else, so a typo or a
 * provider credential name is noticed at startup.
 */
export const parsePassEnv = (
  raw: string,
  providerDenylist: ReadonlyArray<EnvNamePattern>,
): Result.Result<ReadonlyArray<string>, InvalidPassEnv> => {
  const out: Array<string> = []
  const entries = raw.split(",")
  for (let i = 0; i < entries.length; i++) {
    const name = (entries[i] as string).trim()
    if (name === "") continue
    if (!isPassEnvName(name)) {
      return Result.fail(new InvalidPassEnv({ reason: "invalid-name", position: i + 1 }))
    }
    if (matchesEnvNamePattern(providerDenylist, name)) {
      return Result.fail(new InvalidPassEnv({ reason: "provider-credential", credential: name }))
    }
    if (DEFAULT_PASS_ENV.includes(name) || out.includes(name)) continue
    out.push(name)
  }
  if (out.length > MAX_PASS_ENV) return Result.fail(new InvalidPassEnv({ reason: "too-many" }))
  return Result.succeed(out)
}

/**
 * The extra names (`passEnv`, already parsed by `parsePassEnv`, so their
 * syntax is not checked again) that are set in `parent` and would reach the
 * child: not a default, not a provider credential, and not replaced by an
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

/**
 * X7: parsing the user's `SECRETS_PASS_ENV`, the extra variables an approved
 * command gets on top of the minimal environment (`DEFAULT_PASS_ENV`).
 *
 * Server configuration, never the agent's: parsed once at startup
 * (`cli/config.ts`), and any problem stops the server from starting (exit 78)
 * rather than being skipped, so a typo or a password-manager variable is
 * noticed at once.
 *
 * Kept apart from `env.ts`, which must stay free of Effect: process hardening
 * imports it (through the provider's variable list) before anything else
 * is loaded.
 */
import { Result, Runtime, Schema } from "effect"
import {
  DEFAULT_PASS_ENV,
  type EnvNamePattern,
  isEnvVarNameSyntax,
  matchesEnvNamePattern,
} from "./env.ts"
import { MAX_PASS_ENV } from "./limits.ts"

/**
 * `SECRETS_PASS_ENV` is malformed. The message never quotes an entry: a
 * user could have pasted `NAME=value` by mistake. A password-manager
 * variable is quoted, since it is a fixed, valid name.
 */
export class InvalidPassEnv extends Schema.TaggedError<InvalidPassEnv>()("InvalidPassEnv", {
  reason: Schema.Literals(["invalid-name", "provider-credential", "provider-variable", "too-many"]),
  /** 1-based position of the offending entry (`invalid-name`). */
  position: Schema.optional(Schema.Number),
  /** The refused name (`provider-credential`, `provider-variable`). */
  variable: Schema.optional(Schema.String),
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
        return `SECRETS_PASS_ENV: ${this.variable ?? "a name"} is a password-manager credential and is never passed to commands`
      case "provider-variable":
        return `SECRETS_PASS_ENV: ${this.variable ?? "a name"} is a password-manager variable and is never passed to commands`
      default:
        return `SECRETS_PASS_ENV may list at most ${MAX_PASS_ENV} names`
    }
  }
}

/**
 * Parses `raw`: comma-separated exact names, spaces around them ignored,
 * empty entries skipped, duplicates and default names dropped. Only the X4
 * syntax applies, not the X4 denylist: the list is the user's own, and the
 * prompt names every name on it.
 *
 * A name matching `reserved` (the provider's variables, X3) is refused;
 * `credentials` (a subset of `reserved`) only chooses the wording.
 */
export const parsePassEnv = (
  raw: string,
  reserved: ReadonlyArray<EnvNamePattern>,
  credentials: ReadonlyArray<EnvNamePattern> = reserved,
): Result.Result<ReadonlyArray<string>, InvalidPassEnv> => {
  const out: Array<string> = []
  const entries = raw.split(",")
  for (let i = 0; i < entries.length; i++) {
    const name = (entries[i] as string).trim()
    if (name === "") continue
    if (!isEnvVarNameSyntax(name)) {
      return Result.fail(new InvalidPassEnv({ reason: "invalid-name", position: i + 1 }))
    }
    if (matchesEnvNamePattern(reserved, name)) {
      const reason = matchesEnvNamePattern(credentials, name)
        ? "provider-credential"
        : "provider-variable"
      return Result.fail(new InvalidPassEnv({ reason, variable: name }))
    }
    if (DEFAULT_PASS_ENV.includes(name) || out.includes(name)) continue
    out.push(name)
  }
  if (out.length > MAX_PASS_ENV) return Result.fail(new InvalidPassEnv({ reason: "too-many" }))
  return Result.succeed(out)
}

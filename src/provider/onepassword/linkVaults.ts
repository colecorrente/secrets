/**
 * L4: parsing the user's `SECRETS_LINK_VAULTS`, the vaults a link may point
 * into. Pure; server-only.
 *
 * Server configuration, never the agent's: parsed once at startup
 * (`cli/config.ts`). Any problem stops the server from starting (exit 78)
 * rather than being skipped, so a typo cannot silently turn linking off for
 * one vault or on for another. The rules are the ones `OnePassword.layer`
 * enforces again: each entry is a vault name a reference can use
 * (`isLinkableVaultName`), no entry repeats another, there are at most
 * `MAX_LINK_VAULTS`, and none is the configured vault (compared ignoring
 * case: no link may point back into it).
 */
import { Result, Runtime, Schema } from "effect"
import { MAX_LINK_VAULTS } from "../../domain/limits.ts"
import { trimAsciiWhitespace } from "../../domain/reference.ts"
import { isLinkableVaultName } from "./reference.ts"

/**
 * `SECRETS_LINK_VAULTS` is malformed. The message names the entry by its
 * position and never quotes it, like `InvalidPassEnv`.
 */
export class InvalidLinkVaults extends Schema.TaggedError<InvalidLinkVaults>()(
  "InvalidLinkVaults",
  {
    reason: Schema.Literals(["invalid-name", "duplicate", "configured-vault", "too-many"]),
    /** 1-based position of the offending entry (all but `too-many`). */
    position: Schema.optional(Schema.Number),
  },
) {
  /** EX_CONFIG: the server refuses to start. */
  override readonly [Runtime.errorExitCode]: number = 78
  override get message(): string {
    const entry = `SECRETS_LINK_VAULTS: entry ${this.position ?? "?"}`
    switch (this.reason) {
      case "invalid-name":
        return (
          `${entry} is not a vault name a link can use (1 to 100 letters, digits, spaces, ` +
          '"_", "." or "-", not starting with "-" or a space, without two spaces in a row; ' +
          "use comma-separated vault names)"
        )
      case "duplicate":
        return `${entry} repeats an earlier entry`
      case "configured-vault":
        return `${entry} is the configured vault (SECRETS_VAULT), which links may never point into`
      default:
        return `SECRETS_LINK_VAULTS may list at most ${MAX_LINK_VAULTS} vaults`
    }
  }
}

/**
 * Parses `raw`: comma-separated vault names, ASCII whitespace around each
 * ignored, empty entries skipped. An empty result turns linking off.
 * Duplicates are refused ignoring case (stricter than the provider, which
 * compares exactly), since whether `op` matches vault names by case is
 * unverified.
 */
export const parseLinkVaults = (
  raw: string,
  configuredVault: string,
): Result.Result<ReadonlyArray<string>, InvalidLinkVaults> => {
  const out: Array<string> = []
  const seen = new Set<string>()
  const entries = raw.split(",")
  for (let i = 0; i < entries.length; i++) {
    const name = trimAsciiWhitespace(entries[i] as string)
    if (name === "") continue
    const position = i + 1
    if (!isLinkableVaultName(name)) {
      return Result.fail(new InvalidLinkVaults({ reason: "invalid-name", position }))
    }
    const folded = name.toLowerCase()
    if (folded === configuredVault.toLowerCase()) {
      return Result.fail(new InvalidLinkVaults({ reason: "configured-vault", position }))
    }
    if (seen.has(folded)) {
      return Result.fail(new InvalidLinkVaults({ reason: "duplicate", position }))
    }
    seen.add(folded)
    out.push(name)
  }
  if (out.length > MAX_LINK_VAULTS) {
    return Result.fail(new InvalidLinkVaults({ reason: "too-many" }))
  }
  return Result.succeed(out)
}

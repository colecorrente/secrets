/**
 * P4, P6: parsing the user's choice of stores: `SECRETS_PROVIDERS` and
 * `SECRETS_DEFAULT_PROVIDER`, checked against the 1Password settings that
 * only make sense with 1Password enabled.
 *
 * Server configuration, never the agent's: parsed once at startup
 * (`cli/config.ts`). Any problem stops the server from starting (exit 78)
 * with fixed text, like `SECRETS_PASS_ENV`: a typo must not silently enable
 * or disable a store. Messages name an entry by its position and never quote
 * it (a user could have pasted a value by mistake).
 *
 * The migration rule: before the local store existed, 1Password was always
 * on. When `SECRETS_PROVIDERS` is unset but a 1Password setting or variable
 * is present (any non-empty `OP_*`, the prefix X3 reserves: an account
 * shorthand like `OP_ACCOUNT` shows 1Password use as clearly as a
 * credential), the user very likely relies on 1Password, so the
 * server refuses to start instead of switching them to the local store,
 * where their secrets would silently vanish from the listing.
 *
 * Pure: the caller says which variables are set (`isSet` below), so this
 * module needs nothing from the providers.
 */
import { Result, Runtime, Schema } from "effect"
import { trimAsciiWhitespace } from "./reference.ts"
import { isProviderId, type ProviderId } from "./storage.ts"

const STORES = "use a comma-separated list of local and onepassword"

/** The fixed text refusing 1Password variables with no store choice (P6). */
export const MIGRATION_TEXT =
  "secrets keeps secrets in a local store by default, and this environment is set up for " +
  "1Password; set SECRETS_PROVIDERS to choose: onepassword, local, or local,onepassword"

/** The fixed text refusing 1Password Connect (P6). */
export const CONNECT_TEXT =
  "1Password Connect is not supported: a Connect server cannot list or store items; unset " +
  "OP_CONNECT_HOST and OP_CONNECT_TOKEN and use a service account or the desktop app"

/** The store choice is invalid; the server refuses to start (exit 78). */
export class InvalidProviders extends Schema.TaggedError<InvalidProviders>()("InvalidProviders", {
  reason: Schema.Literals([
    "unknown",
    "duplicate",
    "empty",
    "default-not-enabled",
    "onepassword-setting-without-onepassword",
    "migration",
    "connect",
  ]),
  /** 1-based position of the offending `SECRETS_PROVIDERS` entry (`unknown`, `duplicate`, `empty`). */
  position: Schema.optional(Schema.Number),
  /** The 1Password setting that is set (`onepassword-setting-without-onepassword`). */
  variable: Schema.optional(Schema.Literals(["SECRETS_VAULT", "SECRETS_LINK_VAULTS"])),
}) {
  /** EX_CONFIG: the server refuses to start. */
  override readonly [Runtime.errorExitCode]: number = 78
  override get message(): string {
    const entry = `SECRETS_PROVIDERS: entry ${this.position ?? "?"}`
    switch (this.reason) {
      case "unknown":
        return `${entry} is not a store (${STORES})`
      case "duplicate":
        return `${entry} repeats an earlier entry`
      case "empty":
        return `${entry} is empty (${STORES})`
      case "default-not-enabled":
        return "SECRETS_DEFAULT_PROVIDER must name one of the stores enabled in SECRETS_PROVIDERS"
      case "onepassword-setting-without-onepassword": {
        const variable = this.variable ?? "a 1Password setting"
        return (
          `${variable} is set but 1Password is not enabled; add onepassword to ` +
          `SECRETS_PROVIDERS or unset ${variable}`
        )
      }
      case "connect":
        return CONNECT_TEXT
      default:
        return MIGRATION_TEXT
    }
  }
}

/** What the parser needs: the two variables as written, and which 1Password settings are set. */
export interface ProviderSettingsInput {
  /** `SECRETS_PROVIDERS`, or `undefined` when unset (or empty). */
  readonly providers: string | undefined
  /** `SECRETS_DEFAULT_PROVIDER`, or `undefined` when unset (or empty). */
  readonly defaultProvider: string | undefined
  /** Whether `SECRETS_VAULT` is set. */
  readonly vaultSet: boolean
  /** Whether `SECRETS_LINK_VAULTS` is set. */
  readonly linkVaultsSet: boolean
  /** Whether a 1Password variable is set (any `OP_*`, X3's `OP_RESERVED_ENV`, non-empty). */
  readonly onePasswordVariableSet: boolean
  /** Whether a variable of a Connect server is set (`OP_CONNECT_HOST`, `OP_CONNECT_TOKEN`, non-empty). */
  readonly connectVariableSet: boolean
}

export interface ProviderSettings {
  /** The enabled stores, in the order written; non-empty, no repeats. */
  readonly providers: ReadonlyArray<ProviderId>
  /** Where the form preselects a new secret; one of `providers`. */
  readonly defaultProvider: ProviderId
}

/**
 * Parses the store choice. `SECRETS_PROVIDERS`: ASCII whitespace around each
 * entry ignored; ids exact (case-sensitive); every entry non-empty; no
 * repeats; unset means `local`, unless a 1Password setting or variable is
 * present (`migration`). `SECRETS_VAULT` and `SECRETS_LINK_VAULTS` are
 * refused unless `onepassword` is enabled, and a Connect server's variables
 * if it is: with them, `op` refuses to list. `SECRETS_DEFAULT_PROVIDER`:
 * defaults to `local` when enabled, else the first (only) store; otherwise it
 * must name an enabled store.
 */
export const parseProviderSettings = (
  input: ProviderSettingsInput,
): Result.Result<ProviderSettings, InvalidProviders> => {
  const providers: Array<ProviderId> = []
  if (input.providers === undefined) {
    if (input.vaultSet || input.linkVaultsSet || input.onePasswordVariableSet) {
      return Result.fail(new InvalidProviders({ reason: "migration" }))
    }
    providers.push("local")
  } else {
    const entries = input.providers.split(",")
    for (let i = 0; i < entries.length; i++) {
      const id = trimAsciiWhitespace(entries[i] as string)
      const position = i + 1
      if (id === "") return Result.fail(new InvalidProviders({ reason: "empty", position }))
      if (!isProviderId(id)) {
        return Result.fail(new InvalidProviders({ reason: "unknown", position }))
      }
      if (providers.includes(id)) {
        return Result.fail(new InvalidProviders({ reason: "duplicate", position }))
      }
      providers.push(id)
    }
  }
  if (!providers.includes("onepassword")) {
    for (const [set, variable] of [
      [input.vaultSet, "SECRETS_VAULT"],
      [input.linkVaultsSet, "SECRETS_LINK_VAULTS"],
    ] as const) {
      if (set) {
        return Result.fail(
          new InvalidProviders({ reason: "onepassword-setting-without-onepassword", variable }),
        )
      }
    }
  } else if (input.connectVariableSet) {
    return Result.fail(new InvalidProviders({ reason: "connect" }))
  }
  let defaultProvider: ProviderId
  if (input.defaultProvider === undefined) {
    defaultProvider = providers.includes("local") ? "local" : (providers[0] as ProviderId)
  } else {
    const id = trimAsciiWhitespace(input.defaultProvider)
    if (!isProviderId(id) || !providers.includes(id)) {
      return Result.fail(new InvalidProviders({ reason: "default-not-enabled" }))
    }
    defaultProvider = id
  }
  return Result.succeed({ providers, defaultProvider })
}

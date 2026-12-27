/**
 * Server configuration: the environment, read once, turned into one
 * resolved `ServerSettings` value.
 *
 * The binary takes configuration only from its environment and arguments
 * (P6). `SECRETS_PROVIDERS` selects the stores, only among the shipped ones
 * (P4): the local store by default, 1Password on request
 * (`domain/providerSettings.ts`, which also holds the migration refusal for
 * existing 1Password users). `op` is found through PATH.
 *
 * Out-of-range durations are clamped to the bounds in `domain/limits.ts`
 * (never refused): each one only changes how long something waits, and the
 * bounds keep it inside what the invariants state. `SECRETS_PASS_ENV` is the
 * exception: an invalid value or a password-manager variable refuses to
 * start (`InvalidPassEnv`, exit 78), since a silently dropped name would
 * change what commands get without the user noticing. `SECRETS_LINK_VAULTS`
 * is refused the same way (`InvalidLinkVaults`, exit 78): it decides which
 * vaults links may read (L4). The store choice is refused the same way
 * (`InvalidProviders`, exit 78). A value of the wrong type for any variable
 * (a duration that is not a whole number) is refused too
 * (`InvalidConfigValue`, exit 78): it cannot be clamped.
 */
import { Config, Duration, Effect, Runtime, Schema } from "effect"
import {
  APPROVAL_TIMEOUT_DEFAULT_SECONDS,
  APPROVAL_TIMEOUT_MAX_SECONDS,
  APPROVAL_TIMEOUT_MIN_SECONDS,
  INTAKE_TTL_DEFAULT_SECONDS,
  INTAKE_TTL_MAX_SECONDS,
  INTAKE_TTL_MIN_SECONDS,
  INTAKE_WAIT_DEFAULT_SECONDS,
  INTAKE_WAIT_MAX_SECONDS,
  INTAKE_WAIT_MIN_SECONDS,
  LOCAL_TTL_DEFAULT_SECONDS,
  LOCAL_TTL_MAX_SECONDS,
  LOCAL_TTL_MIN_SECONDS,
} from "../domain/limits.ts"
import { type InvalidPassEnv, parsePassEnv } from "../domain/passEnv.ts"
import { type InvalidProviders, parseProviderSettings } from "../domain/providerSettings.ts"
import type { ExpiryPolicy, ProviderId } from "../domain/storage.ts"
import {
  isOnePasswordVariable,
  OP_CONNECT_ENV,
  OP_CREDENTIAL_ENV,
  OP_RESERVED_ENV,
} from "../provider/onepassword/env.ts"
import { type InvalidLinkVaults, parseLinkVaults } from "../provider/onepassword/linkVaults.ts"

/** The environment as written (after Config's own type checks). */
export const AppConfig = Config.all({
  /**
   * P4, P6: the enabled stores, a comma list of `local` and `onepassword`.
   * `undefined` when unset (an empty value reads as unset): the local store,
   * unless 1Password settings are present (the migration refusal).
   */
  providers: Config.String("SECRETS_PROVIDERS").pipe(Config.withDefault(undefined)),
  /** Where the form preselects a new secret; `undefined`: `local` if enabled, else the only store. */
  defaultProvider: Config.String("SECRETS_DEFAULT_PROVIDER").pipe(Config.withDefault(undefined)),
  /**
   * T4: the lifetime the form selects by default for the local store, whole
   * seconds. Only changes the preselection; the bounds stay fixed.
   */
  localTtlSeconds: Config.Int("SECRETS_LOCAL_TTL_SECONDS").pipe(
    Config.withDefault(LOCAL_TTL_DEFAULT_SECONDS),
  ),
  /**
   * The single 1Password vault the server may touch (P1); `undefined` when
   * unset (`Agents` then, with 1Password enabled). Set while 1Password is
   * not enabled refuses to start.
   */
  vault: Config.String("SECRETS_VAULT").pipe(Config.withDefault(undefined)),
  /**
   * How long an approval prompt waits for the user before the run is refused
   * (C1). Whole seconds. Only changes how long to wait; an unanswered prompt
   * never approves.
   */
  approvalTimeoutSeconds: Config.Int("SECRETS_APPROVAL_TIMEOUT_SECONDS").pipe(
    Config.withDefault(APPROVAL_TIMEOUT_DEFAULT_SECONDS),
  ),
  /**
   * How long a `secret_request` form stays valid (I1). Whole seconds.
   * Shorter only means the user has less time; it exists for tests.
   */
  intakeTtlSeconds: Config.Int("SECRETS_INTAKE_TTL_SECONDS").pipe(
    Config.withDefault(INTAKE_TTL_DEFAULT_SECONDS),
  ),
  /**
   * URL mode: how long `secret_request` waits for the user to finish the form
   * before it returns `pending`. Whole seconds; the upper bound ends the tool
   * call before common client tool-call timeouts (60 s).
   */
  intakeWaitSeconds: Config.Int("SECRETS_INTAKE_WAIT_SECONDS").pipe(
    Config.withDefault(INTAKE_WAIT_DEFAULT_SECONDS),
  ),
  /**
   * X7: extra environment variables an approved command gets on top of the
   * minimal default (comma-separated exact names). The user's setting, never
   * the agent's.
   */
  passEnv: Config.String("SECRETS_PASS_ENV").pipe(Config.withDefault("")),
  /**
   * L4: the vaults a link may point into (comma-separated vault names).
   * Empty, the default, turns linking off. The user's setting, never the
   * agent's.
   */
  linkVaults: Config.String("SECRETS_LINK_VAULTS").pipe(Config.withDefault("")),
})

export type AppConfig = Config.Success<typeof AppConfig>

/** The fixed text of `InvalidConfigValue`: never the variable's value. */
export const WRONG_TYPE_TEXT =
  "a SECRETS_ variable in the environment has a value of the wrong type"

/**
 * P6: a variable `AppConfig` reads has a value of the wrong type (a
 * duration that is not a whole number, say). Refuses to start (exit 78) with
 * fixed text, like every other invalid setting; the value is never quoted.
 */
export class InvalidConfigValue extends Schema.TaggedError<InvalidConfigValue>()(
  "InvalidConfigValue",
  {},
) {
  /** EX_CONFIG: the server refuses to start. */
  override readonly [Runtime.errorExitCode]: number = 78
  override get message(): string {
    return WRONG_TYPE_TEXT
  }
}

/** `AppConfig` read from the environment; a value of the wrong type is `InvalidConfigValue`. */
export const readConfig: Effect.Effect<AppConfig, InvalidConfigValue> = Effect.mapError(
  Effect.gen(function* () {
    return yield* AppConfig
  }),
  () => new InvalidConfigValue(),
)

/** Everything the server is configured with, resolved and in range. */
export interface ServerSettings {
  /** P4: the enabled stores, in `SECRETS_PROVIDERS` order. */
  readonly providers: ReadonlyArray<ProviderId>
  /** One of `providers`: where the form preselects a new secret. */
  readonly defaultProvider: ProviderId
  /**
   * T4: the local store's policy: `LOCAL_TTL_MIN_SECONDS`..`LOCAL_TTL_MAX_SECONDS`,
   * with `SECRETS_LOCAL_TTL_SECONDS` clamped into it as the default.
   */
  readonly localTtl: ExpiryPolicy
  /** P1: the only vault, when 1Password is enabled; `undefined` otherwise. */
  readonly vault: string | undefined
  /** C1: clamped to `APPROVAL_TIMEOUT_MIN_SECONDS`..`APPROVAL_TIMEOUT_MAX_SECONDS`. */
  readonly approvalTimeout: Duration.Duration
  /** I1: clamped to `INTAKE_TTL_MIN_SECONDS`..`INTAKE_TTL_MAX_SECONDS` (`IntakeSessions` refuses anything else). */
  readonly intakeTtl: Duration.Duration
  /** Clamped to `INTAKE_WAIT_MIN_SECONDS`..`INTAKE_WAIT_MAX_SECONDS`. */
  readonly intakeWait: Duration.Duration
  /** X7: the parsed `SECRETS_PASS_ENV` (no defaults, no duplicates, no 1Password variable). */
  readonly passEnv: ReadonlyArray<string>
  /**
   * L4: the parsed `SECRETS_LINK_VAULTS` (valid, linkable, unique, at most
   * `MAX_LINK_VAULTS`, never the configured vault). Empty: linking is off.
   */
  readonly linkVaults: ReadonlyArray<string>
}

const clampSeconds = (value: number, min: number, max: number): Duration.Duration =>
  Duration.seconds(Math.min(max, Math.max(min, value)))

export { CONNECT_TEXT, InvalidProviders, MIGRATION_TEXT } from "../domain/providerSettings.ts"

/** The 1Password vault when `SECRETS_VAULT` is unset. */
export const DEFAULT_VAULT = "Agents"

/** What `resolveSettings` needs from the environment beyond `AppConfig`. */
export interface EnvironmentFacts {
  /**
   * P6: a 1Password variable is set to a non-empty value: any `OP_*`, the
   * prefix X3 reserves (`OP_RESERVED_ENV`), not only the credentials.
   */
  readonly onePasswordVariableSet: boolean
  /** P6: `OP_CONNECT_HOST` or `OP_CONNECT_TOKEN` is set to a non-empty value. */
  readonly connectVariableSet: boolean
}

/** P6: the facts of `env` (the process environment by default). */
export const environmentFacts = (
  env: Readonly<Record<string, string | undefined>> = process.env,
): EnvironmentFacts => {
  const set = Object.keys(env).filter((name) => env[name] !== undefined && env[name] !== "")
  return {
    onePasswordVariableSet: set.some(isOnePasswordVariable),
    connectVariableSet: set.some((name) => OP_CONNECT_ENV.includes(name)),
  }
}

/**
 * Resolve `config`: clamp the durations, parse `SECRETS_PASS_ENV`,
 * `SECRETS_LINK_VAULTS` and the store choice (all fail closed). The first
 * two are checked first, so their refusals read as they always did.
 */
export const resolveSettings = (
  config: AppConfig,
  env: EnvironmentFacts = environmentFacts(),
): Effect.Effect<ServerSettings, InvalidPassEnv | InvalidLinkVaults | InvalidProviders> =>
  Effect.map(
    Effect.all([
      Effect.fromResult(parsePassEnv(config.passEnv, OP_RESERVED_ENV, OP_CREDENTIAL_ENV)),
      Effect.fromResult(parseLinkVaults(config.linkVaults, config.vault ?? DEFAULT_VAULT)),
      Effect.fromResult(
        parseProviderSettings({
          providers: config.providers,
          defaultProvider: config.defaultProvider,
          vaultSet: config.vault !== undefined,
          linkVaultsSet: config.linkVaults !== "",
          ...env,
        }),
      ),
    ]),
    ([passEnv, linkVaults, stores]): ServerSettings => ({
      providers: stores.providers,
      defaultProvider: stores.defaultProvider,
      localTtl: {
        defaultSeconds: Math.min(
          LOCAL_TTL_MAX_SECONDS,
          Math.max(LOCAL_TTL_MIN_SECONDS, config.localTtlSeconds),
        ),
        minSeconds: LOCAL_TTL_MIN_SECONDS,
        maxSeconds: LOCAL_TTL_MAX_SECONDS,
      },
      vault: stores.providers.includes("onepassword") ? (config.vault ?? DEFAULT_VAULT) : undefined,
      approvalTimeout: clampSeconds(
        config.approvalTimeoutSeconds,
        APPROVAL_TIMEOUT_MIN_SECONDS,
        APPROVAL_TIMEOUT_MAX_SECONDS,
      ),
      intakeTtl: clampSeconds(
        config.intakeTtlSeconds,
        INTAKE_TTL_MIN_SECONDS,
        INTAKE_TTL_MAX_SECONDS,
      ),
      intakeWait: clampSeconds(
        config.intakeWaitSeconds,
        INTAKE_WAIT_MIN_SECONDS,
        INTAKE_WAIT_MAX_SECONDS,
      ),
      passEnv,
      linkVaults,
    }),
  )

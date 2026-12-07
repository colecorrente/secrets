/**
 * Server configuration: the environment, read once, turned into one
 * resolved `ServerSettings` value.
 *
 * The binary takes configuration only from its environment and arguments
 * (P6). There is deliberately no setting that selects the provider: the
 * shipped binary always uses 1Password (P4). `op` is found through PATH.
 *
 * Out-of-range durations are clamped to the bounds in `domain/limits.ts`
 * (never refused): each one only changes how long something waits, and the
 * bounds keep it inside what the invariants state. `SECRETS_PASS_ENV` is the
 * exception: an invalid value or a password-manager variable refuses to
 * start (`InvalidPassEnv`, exit 78), since a silently dropped name would
 * change what commands get without the user noticing. `SECRETS_LINK_VAULTS`
 * is refused the same way (`InvalidLinkVaults`, exit 78): it decides which
 * vaults links may read (L4).
 */
import { Config, Duration, Effect } from "effect"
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
} from "../domain/limits.ts"
import { type InvalidPassEnv, parsePassEnv } from "../domain/passEnv.ts"
import { OP_CREDENTIAL_ENV, OP_RESERVED_ENV } from "../provider/onepassword/env.ts"
import { type InvalidLinkVaults, parseLinkVaults } from "../provider/onepassword/linkVaults.ts"

/** The environment as written (after Config's own type checks). */
export const AppConfig = Config.all({
  /** The single 1Password vault the server may touch (P1). */
  vault: Config.String("SECRETS_VAULT").pipe(Config.withDefault("Agents")),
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

/** Everything the server is configured with, resolved and in range. */
export interface ServerSettings {
  /** P1: the only vault. */
  readonly vault: string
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

/**
 * Resolve `config`: clamp the durations, parse `SECRETS_PASS_ENV` and
 * `SECRETS_LINK_VAULTS` (both fail closed).
 */
export const resolveSettings = (
  config: AppConfig,
): Effect.Effect<ServerSettings, InvalidPassEnv | InvalidLinkVaults> =>
  Effect.map(
    Effect.all([
      Effect.fromResult(parsePassEnv(config.passEnv, OP_RESERVED_ENV, OP_CREDENTIAL_ENV)),
      Effect.fromResult(parseLinkVaults(config.linkVaults, config.vault)),
    ]),
    ([passEnv, linkVaults]): ServerSettings => ({
      vault: config.vault,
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

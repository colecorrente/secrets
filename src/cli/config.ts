import { Config } from "effect"

/**
 * Runtime configuration, from the environment.
 *
 * There is deliberately no setting that selects the provider: the shipped
 * binary always uses 1Password (P4). `op` is found through PATH.
 */
export const AppConfig = Config.all({
  /** The single 1Password vault the server may touch (P1). */
  vault: Config.String("SECRETS_VAULT").pipe(Config.withDefault("Agents")),
  /**
   * How long an approval prompt waits for the user before the run is refused
   * (C1). Whole seconds, 1 to 3600. Only changes how long to wait; an
   * unanswered prompt never approves.
   */
  approvalTimeoutSeconds: Config.Int("SECRETS_APPROVAL_TIMEOUT_SECONDS").pipe(
    Config.withDefault(600),
  ),
  /**
   * How long a `secret_request` form stays valid (I1). Whole seconds, clamped
   * to 1..1800 (`IntakeSessions` refuses anything else). Shorter only means
   * the user has less time; it exists for tests.
   */
  intakeTtlSeconds: Config.Int("SECRETS_INTAKE_TTL_SECONDS").pipe(Config.withDefault(600)),
  /**
   * URL mode: how long `secret_request` waits for the user to finish the form
   * before it returns `pending`. Whole seconds, clamped to 0..50 so the tool
   * call ends before common client tool-call timeouts (60 s).
   */
  intakeWaitSeconds: Config.Int("SECRETS_INTAKE_WAIT_SECONDS").pipe(Config.withDefault(45)),
  /**
   * X7: extra environment variables an approved command gets on top of the
   * minimal default (comma-separated exact names). The user's setting, never
   * the agent's; validated by the run tool (`parsePassEnv`), which refuses
   * to start on an invalid name or a provider credential name.
   */
  passEnv: Config.String("SECRETS_PASS_ENV").pipe(Config.withDefault("")),
})

export const MIN_INTAKE_TTL_SECONDS = 1
export const MAX_INTAKE_TTL_SECONDS = 1800
export const MIN_INTAKE_WAIT_SECONDS = 0
export const MAX_INTAKE_WAIT_SECONDS = 50

export const clamp = (value: number, min: number, max: number): number =>
  Math.min(max, Math.max(min, value))

export const MIN_APPROVAL_TIMEOUT_SECONDS = 1
export const MAX_APPROVAL_TIMEOUT_SECONDS = 3600

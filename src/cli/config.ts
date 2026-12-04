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
})

export const MIN_APPROVAL_TIMEOUT_SECONDS = 1
export const MAX_APPROVAL_TIMEOUT_SECONDS = 3600

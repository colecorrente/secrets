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
})

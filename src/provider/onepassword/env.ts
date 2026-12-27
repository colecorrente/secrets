/**
 * The environment variables that belong to 1Password (X3, X6, X7): the one
 * list, used by the provider (its child-environment denylist), by the
 * configuration (`SECRETS_PASS_ENV` may not name them) and by process
 * hardening at startup (which values to scrub from the original environment
 * block, and which of them make a failed scrub fatal).
 *
 * The whole `OP_` prefix is reserved, not only the variables `op` is known to
 * read today: `op` gains variables between releases, and every one of them
 * either is a credential or changes what `op` does with one.
 *
 * Pure and free of Effect: `cli/startup.ts` imports this module before
 * anything else is loaded (see "Process lifecycle" in docs/design.md).
 */
import { type EnvNamePattern, matchesEnvNamePattern } from "../../domain/env.ts"

/** Every variable whose name starts with this belongs to 1Password. */
export const OP_PREFIX = "OP_"

/**
 * X3: what the provider strips from every child and refuses as an injection
 * target or a pass-through name: the whole prefix.
 */
export const OP_RESERVED_ENV: ReadonlyArray<EnvNamePattern> = [`${OP_PREFIX}*`]

/**
 * The credentials among them: a service-account token, a session token, a
 * Connect server's token and host. Named as credentials in refusals, and
 * their presence makes a failed environment scrub fatal (X6).
 */
export const OP_CREDENTIAL_ENV: ReadonlyArray<EnvNamePattern> = [
  "OP_SERVICE_ACCOUNT_TOKEN",
  "OP_SESSION",
  "OP_SESSION_*",
  "OP_CONNECT_*",
]

/** With either of these, `op` talks to a Connect server, which cannot list or store items (P6). */
export const OP_CONNECT_ENV: ReadonlyArray<string> = ["OP_CONNECT_HOST", "OP_CONNECT_TOKEN"]

/** Whether `name` belongs to 1Password (any `OP_*`). */
export const isOnePasswordVariable = (name: string): boolean =>
  matchesEnvNamePattern(OP_RESERVED_ENV, name)

/** Whether `name` is a 1Password credential. */
export const isOnePasswordCredential = (name: string): boolean =>
  matchesEnvNamePattern(OP_CREDENTIAL_ENV, name)

/**
 * `secrets list` (T9, S7, S8): every secret of every enabled store, with its
 * store, its expiry and its fields (secret or not, or a link); unusable
 * local entries and names held more than once (P5) are marked. Metadata only:
 * never a value, never a length. Plain text; no terminal needed.
 *
 * 1Password is listed too when it is enabled (the same `op item list` as
 * `secrets_list`, under the per-user lock). Works with whichever stores are
 * enabled: 1Password alone too, where `add` and `remove` refuse.
 *
 * P5: a store that cannot be listed hides no other. The first line names the
 * stores that were read, each other one is a line on stderr, and the command
 * then exits 1.
 */
import { Clock, Effect } from "effect"
import { Command } from "effect/cli"
import type { SecretRegistryService } from "../../provider/Registry.ts"
import { CommandIo, loadSettings, providerFailure, runCommand, withRegistry } from "./shared.ts"
import { describeStores, renderList } from "./text.ts"

/** The work of `secrets list` once the registry is in place. */
export const listSecrets = (registry: SecretRegistryService, vault: string | undefined) =>
  Effect.gen(function* () {
    const io = yield* CommandIo
    const listing = yield* Effect.mapError(registry.listAvailable, providerFailure)
    const [stores, secrets, unlisted] =
      listing._tag === "complete"
        ? [registry.providers, listing.secrets, []]
        : [listing.answered, listing.found, listing.unlisted]
    const nowMs = yield* Clock.currentTimeMillis
    if (stores.length > 0) {
      for (const line of renderList(describeStores(stores, vault), secrets, nowMs)) {
        yield* io.out(line)
      }
    }
    const failures = unlisted.map(({ error }) => providerFailure(error))
    for (const failure of failures.slice(0, -1)) yield* io.err(`secrets: ${failure.text}`)
    // `runCommand` prints the last one and ends the command with its code.
    const last = failures.at(-1)
    if (last !== undefined) return yield* last
  })

export const listCommand = Command.make("list", {}, () =>
  runCommand(
    Effect.gen(function* () {
      const settings = yield* loadSettings
      yield* withRegistry(settings, (registry) => listSecrets(registry, settings.vault))
    }),
  ),
).pipe(
  Command.withDescription(
    "List the secrets of every enabled store: names, stores, expiry and fields, never values",
  ),
)

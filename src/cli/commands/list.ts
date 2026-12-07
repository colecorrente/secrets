/**
 * `secrets list` (T9, S7, S8): every secret of every enabled store, with its
 * store, its expiry and its fields (secret or not, or a link); unusable
 * local entries and names two stores hold (P5) are marked. Metadata only:
 * never a value, never a length. Plain text; no terminal needed.
 *
 * 1Password is listed too when it is enabled (the same `op item list` as
 * `secrets_list`, under the per-user lock). Works with whichever stores are
 * enabled: 1Password alone too, where `add` and `remove` refuse.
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
    const listed = yield* Effect.mapError(registry.list, providerFailure)
    const nowMs = yield* Clock.currentTimeMillis
    for (const line of renderList(describeStores(registry.providers, vault), listed, nowMs)) {
      yield* io.out(line)
    }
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

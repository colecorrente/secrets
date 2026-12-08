/**
 * `secrets remove NAME` (T9, T8): delete a secret from the local store, a
 * live entry or an unusable one, after a confirmation whose default is No.
 *
 * Local store only: the registry is built over the local store alone, so
 * this command never calls `op` and cannot reach 1Password (deleting there
 * stays in 1Password). Needs a terminal for the confirmation (exit 64
 * otherwise). Not found: exit 1.
 */
import { Effect, Result } from "effect"
import { Argument, Command, Prompt } from "effect/cli"
import type { SecretName } from "../../domain/names.ts"
import type { SecretRegistryService } from "../../provider/Registry.ts"
import {
  CommandFailed,
  CommandIo,
  fail,
  loadLocalSettings,
  providerFailure,
  requireTerminal,
  runCommand,
  withRegistry,
} from "./shared.ts"
import { EXIT_CANCELLED, EXIT_FAILURE, parseName } from "./text.ts"

export const notFoundText = (name: SecretName) =>
  `${name} is not in the local store (secrets remove works on the local store only). Nothing was removed`

/** The work of `secrets remove` once the (local-only) registry is in place. */
export const removeSecret = (registry: SecretRegistryService, name: SecretName) =>
  Effect.gen(function* () {
    const io = yield* CommandIo
    const listed = yield* Effect.mapError(registry.list, providerFailure)
    const entry = listed.find((s) => s.provider === "local" && s.name === name)
    if (entry === undefined) return yield* fail({ text: notFoundText(name), code: EXIT_FAILURE })
    const confirmed = yield* Prompt.run(
      Prompt.Confirm({
        message: `Remove ${name} from the local store? This cannot be undone.`,
        initial: false,
      }),
    ).pipe(
      Effect.mapError(
        () =>
          new CommandFailed({
            text: "cancelled at the prompt; nothing was removed",
            code: EXIT_CANCELLED,
          }),
      ),
    )
    if (!confirmed) return yield* fail({ text: "nothing was removed", code: EXIT_FAILURE })
    yield* Effect.mapError(registry.remove("local", name), (error) =>
      error._tag === "SecretNotFound"
        ? new CommandFailed({ text: notFoundText(name), code: EXIT_FAILURE })
        : providerFailure(error),
    )
    yield* io.out(`Removed ${name} from the local store.`)
  })

export const removeCommand = Command.make(
  "remove",
  {
    name: Argument.String("name").pipe(Argument.withDescription("The secret's name")),
  },
  (input) =>
    runCommand(
      Effect.gen(function* () {
        const settings = yield* loadLocalSettings
        const name = parseName(input.name)
        if (Result.isFailure(name)) return yield* fail(name.failure)
        yield* requireTerminal
        // The local store alone: no other store is listed or touched.
        const local = {
          ...settings,
          providers: ["local" as const],
          defaultProvider: "local" as const,
        }
        yield* withRegistry(local, (registry) => removeSecret(registry, name.success))
      }),
    ),
).pipe(Command.withDescription("Remove a secret from the local store, after a confirmation"))

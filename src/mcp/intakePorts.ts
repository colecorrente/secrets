/**
 * Adapters from intake's two ports to the rest of the program.
 *
 * - `SecretSink` -> `SecretProvider.put`. The provider given here must be the
 *   exclusive one (`src/cli/exclusive.ts`), so a store never overlaps a
 *   running command or another `op` call (X6). The lock is taken by `put`
 *   itself, i.e. only once the user has submitted: never while waiting for
 *   the user. `SecretAlreadyExists` becomes `AlreadyExists` (I6); every
 *   other provider error becomes `SinkUnavailable`, whose message is fixed
 *   (provider errors carry no value either, but intake does not need them).
 * - `IntakePage` -> `renderLocalPage` from `src/ui`.
 */
import { Effect, Layer } from "effect"
import { AlreadyExists, SinkUnavailable } from "../intake/errors.ts"
import { IntakePage, SecretSink } from "../intake/ports.ts"
import { SecretProvider } from "../provider/SecretProvider.ts"
import { renderLocalPage } from "../ui/index.ts"

export const sinkLayer: Layer.Layer<SecretSink, never, SecretProvider> = Layer.effect(
  SecretSink,
  Effect.gen(function* () {
    const provider = yield* SecretProvider
    return SecretSink.of({
      store: (name, fields, options) =>
        provider
          .put(name, fields, options)
          .pipe(
            Effect.mapError((error) =>
              error._tag === "SecretAlreadyExists"
                ? new AlreadyExists({ secret: name })
                : new SinkUnavailable(),
            ),
          ),
    })
  }),
)

export const pageLayer: Layer.Layer<IntakePage> = Layer.succeed(
  IntakePage,
  IntakePage.of({ render: (input) => renderLocalPage(input) }),
)

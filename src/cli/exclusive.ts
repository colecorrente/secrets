/**
 * One lock around every provider call and every run (X6).
 *
 * Making this process non-dumpable (harden.ts) does not cover its children:
 * the flag is reset on exec. While `op` runs it holds the provider
 * credentials in its environment (service account / session token) and the
 * values it returns in its memory and stdout pipe; while an approved command
 * runs it holds that run's secrets in its environment. A second approved
 * command running at the same time, as the same user, could read either
 * through `/proc/<pid>/environ`, `/proc/<pid>/mem`, `/proc/<pid>/fd` or
 * ptrace. So no `op` call overlaps a run, and no two runs overlap.
 *
 * The lock is held only for the provider call or `Runner.run` itself, never
 * across an approval prompt, so a handler never waits on itself. The cost: a
 * `secrets_list` or a second `run` waits until a running command finishes
 * (at most its timeout plus the kill grace).
 */
import { Context, Effect, Layer, Semaphore } from "effect"
import { SecretProvider } from "../provider/SecretProvider.ts"
import { Runner } from "../runner/Runner.ts"

/** `SecretProvider` and `Runner` whose operations run one at a time. Needs both. */
export const layer: Layer.Layer<SecretProvider | Runner, never, SecretProvider | Runner> =
  Layer.effectContext(
    Effect.gen(function* () {
      const lock = yield* Semaphore.make(1)
      const exclusive = <A, E, R>(effect: Effect.Effect<A, E, R>) => lock.withPermit(effect)
      const provider = yield* SecretProvider
      const runner = yield* Runner
      return Context.make(
        SecretProvider,
        SecretProvider.of({
          ...provider,
          list: exclusive(provider.list),
          exists: (name) => exclusive(provider.exists(name)),
          resolve: (ref) => exclusive(provider.resolve(ref)),
          put: (name, fields, options) => exclusive(provider.put(name, fields, options)),
        }),
      ).pipe(
        Context.add(
          Runner,
          Runner.of({
            run: (request, injections, options) =>
              exclusive(runner.run(request, injections, options)),
          }),
        ),
      )
    }),
  )

/**
 * The platform's process spawner, with the dead of each command's process
 * group reaped (X5, Linux).
 *
 * The spawner ends a command by signalling its process group and waiting
 * until the group is empty. The server is a child subreaper
 * (`process/harden.ts`), so a process the command leaves in the background
 * becomes the server's child, and once killed it stays in the group, dead,
 * until the server reaps it. Without this only the guard's sweep would, which
 * comes after the wait, so the wait always lasted to its end: seconds in
 * which the run's result, the approval gate and the per-user lock are held.
 *
 * It only reaps what is already dead and decides nothing: the spawner still
 * kills the group, and the sweep still says whether anything is left.
 */
import { Deferred, Effect, Layer } from "effect"
import { ChildProcessSpawner } from "effect/process"
import { reapGroup } from "../process/reaper.ts"

/** The spawner's own interval for looking at the group. */
const POLL = "10 millis"

/** `ChildProcessSpawner` over the platform's. */
export const reapingSpawner: Layer.Layer<
  ChildProcessSpawner.ChildProcessSpawner,
  never,
  ChildProcessSpawner.ChildProcessSpawner
> = Layer.effect(
  ChildProcessSpawner.ChildProcessSpawner,
  Effect.map(ChildProcessSpawner.ChildProcessSpawner, (platform) =>
    ChildProcessSpawner.make((command) =>
      Effect.gen(function* () {
        const spawned = yield* Deferred.make<ChildProcessSpawner.ChildProcessHandle>()
        // Forked before the spawn: a scope closes in reverse order, so this
        // still runs while the spawner's finalizer waits for the group.
        yield* Effect.forkScoped(
          Effect.gen(function* () {
            const handle = yield* Deferred.await(spawned)
            yield* Effect.exit(handle.exitStatus)
            for (;;) {
              // The command itself is Bun's to reap, with its exit status.
              // `exitStatus` can fail before that, when its input fails.
              const running = yield* Effect.orElseSucceed(handle.isRunning, () => true)
              if (!running) reapGroup(handle.pid)
              yield* Effect.sleep(POLL)
            }
          }),
        )
        const handle = yield* platform.spawn(command)
        yield* Deferred.succeed(spawned, handle)
        return handle
      }),
    ),
  ),
)

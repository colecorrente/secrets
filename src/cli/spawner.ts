/**
 * The platform's process spawner, with the dead of each command's process
 * group reaped (X5, Linux), and each group stopped at once when the server
 * itself ends (X5, `process/shutdown.ts`).
 *
 * The spawner ends a command by signalling its process group and waiting
 * until the group is empty. The server is a child subreaper
 * (`process/harden.ts`), so a process the command leaves in the background
 * becomes the server's child, and once killed it stays in the group, dead,
 * until the server reaps it. Without this only the guard's sweep would, which
 * comes after the wait, so the wait always lasted to its end: seconds in
 * which the run's result, the approval gate and the per-user lock are held.
 *
 * The spawner still kills the group at the end of every command, and the
 * sweep still says whether anything is left.
 */
import { Deferred, Effect, Layer } from "effect"
import { ChildProcessSpawner } from "effect/process"
import { reapGroup } from "../process/reaper.ts"
import { type HeldGroup, holdGroup, isEnding } from "../process/shutdown.ts"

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
        if (isEnding()) return yield* Effect.interrupt
        const spawned = yield* Deferred.make<ChildProcessSpawner.ChildProcessHandle>()
        let group: HeldGroup | undefined
        // A scope closes in reverse order: this comes after the spawner's own
        // finalizer, which has then ended the group.
        yield* Effect.addFinalizer(() => Effect.sync(() => group?.release()))
        // Forked before the spawn, so it still runs while that finalizer waits
        // for the group.
        yield* Effect.forkScoped(
          Effect.gen(function* () {
            const handle = yield* Deferred.await(spawned)
            yield* Effect.exit(handle.exitStatus)
            for (;;) {
              // The command itself is Bun's to reap, with its exit status.
              // `exitStatus` can fail before that, when its input fails.
              const running = yield* Effect.orElseSucceed(handle.isRunning, () => true)
              if (!running) {
                reapGroup(handle.pid)
                // Empty, it stays so, and its number can become another's.
                if (group?.isGone() === true) return group.release()
              }
              yield* Effect.sleep(POLL)
            }
          }),
        )
        // Uninterruptible as a whole: there must be no moment at which the
        // process is there and nothing holds its group or reaps its dead.
        return yield* Effect.uninterruptible(
          Effect.gen(function* () {
            const began = performance.now()
            const handle = yield* platform.spawn(command)
            const held = holdGroup(handle.pid, began)
            group = held
            // Before the spawner's finalizer, which sends SIGTERM. When the
            // server ends, the group has had it: a second one could cut the
            // command's own clean-up short.
            yield* Effect.addFinalizer(() =>
              Effect.gen(function* () {
                while (held.isStopping() && !held.isGone()) yield* Effect.sleep(POLL)
              }),
            )
            yield* Deferred.succeed(spawned, handle)
            return handle
          }),
        )
      }),
    ),
  ),
)

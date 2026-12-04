/**
 * One lock around every provider call and every run, per user across
 * processes, with the server's leftover processes cleared on both sides
 * (X6, X5).
 *
 * Making this process non-dumpable (harden.ts) does not cover its children:
 * the flag is reset on exec. While `op` runs it holds the provider
 * credentials in its environment (service account / session token) and the
 * values it returns in its memory and stdout pipe; while an approved command
 * runs it holds that run's secrets in its environment. Any other approved
 * command alive at the same time, as the same user, could read either
 * through `/proc/<pid>/environ`, `/proc/<pid>/mem`, `/proc/<pid>/fd` or
 * ptrace, whichever `secrets mcp` started it. So:
 *
 * 1. In-process semaphore, then the per-user `flock` (lock.ts), so no `op`
 *    call or run of any `secrets` server of this user overlaps another.
 * 2. Before the operation: every descendant of this server is killed and
 *    reaped (reaper.ts, Linux). If one cannot be cleared, nothing is started.
 * 3. After the operation (also when it failed or was interrupted): the same
 *    sweep, so nothing a run or `op` left behind is alive when the lock is
 *    released. If it fails, the per-user lock is kept (other servers report
 *    "busy" rather than run `op` next to a leftover) and this server refuses
 *    every operation until a later sweep succeeds.
 *
 * The lock is held only for the provider call or `Runner.run` itself, never
 * across an approval prompt or while the user types (intake takes it only
 * for the store). Waiting for it is bounded (`LOCK_WAIT_MS`); then the call
 * fails with fixed text that says another server is busy.
 */
import { Context, Duration, Effect, Layer, Option, Semaphore } from "effect"
import { ProviderUnavailable } from "../domain/errors.ts"
import { SecretProvider } from "../provider/SecretProvider.ts"
import { SpawnFailed } from "../runner/errors.ts"
import { Runner } from "../runner/Runner.ts"
import { type UserLock, userLock } from "./lock.ts"
import { type ClearResult, clearDescendants } from "./reaper.ts"

/** How long an operation waits for another server (or fiber) before giving up. */
export const LOCK_WAIT_MS = 60_000
const POLL_MS = 50

export const BUSY_TEXT =
  "Another secrets server of this user (another chat or agent session) has been using " +
  "1Password or running a command for over 60 seconds, so this request was not started. " +
  "Try again when it has finished; if it seems stuck, restart that session's secrets server"

export const STUCK_TEXT =
  "Processes left behind by an earlier command could not be stopped, so this request was " +
  "not started. Restart the secrets server"

/** A provider call refused by the lock or the sweep (fixed text; no period: callers append). */
export class ProviderGuardRefused extends ProviderUnavailable {
  override get message(): string {
    return this.detail
  }
}

/** A run refused by the lock or the sweep (fixed text). */
export class RunGuardRefused extends SpawnFailed {
  readonly text: string
  constructor(text: string) {
    super({})
    this.text = text
  }
  override get message(): string {
    return `${this.text}. Nothing was run.`
  }
}

type Refusal = "busy" | "stuck"

export interface GuardOptions {
  /** The cross-process lock; `undefined` means in-process only (tests, Node). */
  readonly lock: UserLock | undefined
  readonly clear: () => Promise<ClearResult>
  readonly lockWaitMs: number
}

/**
 * The guard as a plain function: `guard(effect, refuse)` runs `effect` under
 * both locks with the sweep around it, or fails with `refuse(kind)`.
 */
export const makeGuard = Effect.fnUntraced(function* (options: GuardOptions) {
  const sem = yield* Semaphore.make(1)
  let tainted = false
  let flockHeld = false

  const sweep = Effect.promise(() => options.clear()).pipe(
    Effect.map((r) => r.ok),
    Effect.catchCause(() => Effect.succeed(false)),
  )

  /** Poll the cross-process lock until `deadline`; true once held. */
  const takeFlock = (deadline: number): Effect.Effect<boolean> =>
    Effect.suspend(() => {
      const lock = options.lock
      if (lock === undefined || flockHeld) {
        flockHeld = lock !== undefined
        return Effect.succeed(true)
      }
      const r = lock.tryLock()
      if (r === "acquired") {
        flockHeld = true
        return Effect.succeed(true)
      }
      if (r === "error" || Date.now() >= deadline) return Effect.succeed(false)
      return Effect.sleep(Duration.millis(POLL_MS)).pipe(Effect.andThen(takeFlock(deadline)))
    })

  const releaseFlock = Effect.sync(() => {
    // Kept while tainted: leftovers may still be alive.
    if (tainted || !flockHeld) return
    options.lock?.unlock()
    flockHeld = false
  })

  return <A, E, R, E2>(
    effect: Effect.Effect<A, E, R>,
    refuse: (kind: Refusal) => E2,
  ): Effect.Effect<A, E | E2, R> =>
    Effect.scoped(
      Effect.gen(function* () {
        const deadline = Date.now() + options.lockWaitMs
        const permit = yield* Semaphore.takeScoped(sem, 1).pipe(
          Effect.timeoutOption(Duration.millis(options.lockWaitMs)),
        )
        if (Option.isNone(permit)) return yield* Effect.fail(refuse("busy"))
        const held = yield* Effect.acquireRelease(takeFlock(deadline), () => releaseFlock)
        if (!held) return yield* Effect.fail(refuse("busy"))
        if (!(yield* sweep)) {
          tainted = true
          return yield* Effect.fail(refuse("stuck"))
        }
        tainted = false
        return yield* effect.pipe(
          Effect.ensuring(
            Effect.uninterruptible(
              sweep.pipe(
                Effect.tap((ok) =>
                  Effect.sync(() => {
                    tainted = !ok
                  }),
                ),
              ),
            ),
          ),
        )
      }),
    )
})

const textFor = (kind: Refusal) => (kind === "busy" ? BUSY_TEXT : STUCK_TEXT)

/** `SecretProvider` and `Runner` whose operations go through the guard. Needs both. */
export const layerWith = (
  options: GuardOptions,
): Layer.Layer<SecretProvider | Runner, never, SecretProvider | Runner> =>
  Layer.effectContext(
    Effect.gen(function* () {
      const guard = yield* makeGuard(options)
      const provider = yield* SecretProvider
      const runner = yield* Runner
      const p = <A, E, R>(effect: Effect.Effect<A, E, R>) =>
        guard(
          effect,
          (kind) => new ProviderGuardRefused({ reason: "failed", detail: textFor(kind) }),
        )
      return Context.make(
        SecretProvider,
        SecretProvider.of({
          ...provider,
          list: p(provider.list),
          exists: (name) => p(provider.exists(name)),
          resolve: (ref) => p(provider.resolve(ref)),
          put: (name, fields, putOptions) => p(provider.put(name, fields, putOptions)),
        }),
      ).pipe(
        Context.add(
          Runner,
          Runner.of({
            run: (request, injections, runOptions) =>
              guard(
                runner.run(request, injections, runOptions),
                (kind) => new RunGuardRefused(textFor(kind)),
              ),
          }),
        ),
      )
    }),
  )

/**
 * The shipped guard: the per-user lock opened at startup (lock.ts) and the
 * Linux descendant sweep (reaper.ts).
 */
export const layer: Layer.Layer<SecretProvider | Runner, never, SecretProvider | Runner> =
  Layer.unwrap(
    Effect.sync(() =>
      layerWith({ lock: userLock(), clear: () => clearDescendants(), lockWaitMs: LOCK_WAIT_MS }),
    ),
  )

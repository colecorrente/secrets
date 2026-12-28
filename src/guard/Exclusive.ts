/**
 * One lock around every provider call and every run, per user across
 * processes, with the server's leftover processes cleared on both sides
 * (X6, X5).
 *
 * Making this process non-dumpable (`process/harden.ts`) does not cover its
 * children:
 * the flag is reset on exec. While `op` runs it holds the provider
 * credentials in its environment (service account / session token) and the
 * values it returns in its memory and stdout pipe; while an approved command
 * runs it holds that run's secrets in its environment. Any other approved
 * command alive at the same time, as the same user, could read either
 * through `/proc/<pid>/environ`, `/proc/<pid>/mem`, `/proc/<pid>/fd` or
 * ptrace, whichever `secrets mcp` started it. So:
 *
 * 1. In-process semaphore, then the per-user `flock` (`process/userLock.ts`),
 *    so no `op` call or run of any `secrets` server of this user overlaps
 *    another.
 * 2. Before the operation: every descendant of this server is killed and
 *    reaped (`process/reaper.ts`, Linux). If one cannot be cleared, nothing
 *    is started.
 * 3. While the operation runs, the lock is asked every `POLL_MS` whether it
 *    still is the one that counts: the directory it is on can be replaced
 *    (`process/userLock.ts`). If another process has the new one, the
 *    operation is stopped and the request fails.
 * 4. After the operation (also when it failed or was interrupted): the same
 *    sweep, so nothing a run or `op` left behind is alive when the lock is
 *    released. If it fails, the per-user lock is kept (other servers report
 *    "busy" rather than run `op` next to a leftover) and this server refuses
 *    every operation until a later sweep succeeds.
 *
 * The lock is held only for the provider call or `Runner.run` itself, never
 * across an approval prompt or while the user types (intake takes it only
 * for the store). Waiting for it can be interrupted and is bounded
 * (`USER_LOCK_WAIT_SECONDS`, whatever happens to the system's clock, and the
 * budget of the tool call it is for, `domain/callBudget.ts`); then
 * the call fails with fixed text that says who is busy: this server (it held
 * both, for another call) or another process of the user (the `flock` was not
 * free). That no approval prompt is open while a command runs is not this
 * lock's doing but the approval gate's (C6, `approval/Approval.ts`), which is
 * always taken before it.
 *
 * A decorator over providers and the runner, not CLI code: it needs nothing
 * but `SecretProviderService`, `Runner` and the two OS primitives, which the
 * CLI passes in (`cli/layers.ts`), so this module imports nothing from
 * `process/`. One guard instance (`makeGuards`) decorates every enabled
 * provider and the runner, so all of them share the one lock.
 */
import { Clock, Context, Duration, Effect, Layer, Option, Semaphore } from "effect"
import { withinBudget } from "../domain/callBudget.ts"
import { ProviderUnavailable } from "../domain/errors.ts"
import { USER_LOCK_WAIT_SECONDS } from "../domain/limits.ts"
import { SecretProvider, type SecretProviderService } from "../provider/SecretProvider.ts"
import { SpawnFailed } from "../runner/errors.ts"
import { Runner } from "../runner/Runner.ts"

/** How often the cross-process lock is retried, and looked at while it is held. */
const POLL_MS = 50

/** The holder is this server: another of its calls runs a command or uses a store. */
export const BUSY_HERE_TEXT =
  "This secrets server is still running a command or using a store. This request waited for it " +
  `(${USER_LOCK_WAIT_SECONDS} seconds at most) and was not started. Try again when that has finished`

/** The holder is another process: another server, or `secrets add`, `list` or `remove`. */
export const BUSY_ELSEWHERE_TEXT =
  "Another secrets process of this user (another chat or agent session, or a secrets command " +
  "in a terminal) is still running a command or using a store. This request waited for it " +
  `(${USER_LOCK_WAIT_SECONDS} seconds at most) and was not started. Try again when it has ` +
  "finished; if it seems stuck, restart that session's secrets server"

export const STUCK_TEXT =
  "Processes left behind by an earlier command could not be stopped, so this request was " +
  "not started. Restart the secrets server"

/** The lock cannot be taken at all; not that somebody has it. */
export const NO_LOCK_TEXT =
  "The private directory in which the secrets processes of this user take turns is gone or cannot " +
  "be used (the system removes it when the user logs out; too many open files can be the reason " +
  "too), so this request was not started. Log in again, or restart the secrets server"

const LOST_REASON =
  "the directory in which the secrets processes of this user take turns was replaced meanwhile " +
  "(the system does that when the user logs out and in again), and another one has started work"

/** The operation was stopped: another process has the lock that counts now. */
export const RUN_LOST_TEXT = `The command was stopped before its end: ${LOST_REASON}. What it did until then stays done. Ask the user before you run it again.`
export const STORE_LOST_TEXT = `The call to the store was stopped before its end: ${LOST_REASON}`

// The two refusals subclass errors the decorated services already declare, so
// the decorated `SecretProvider` and `Runner` keep their exact error unions
// and tags (`ProviderUnavailable`, `SpawnFailed`): every caller already maps
// those, and no signature changes because of the guard. Only the message is
// the guard's own fixed text.

/** A provider call refused by the lock or the sweep (fixed text; no period: callers append). */
export class ProviderGuardRefused extends ProviderUnavailable {
  override get message(): string {
    return this.detail
  }
}

/** A run refused, or stopped (`lost`), by the lock or the sweep (fixed text). */
export class RunGuardRefused extends SpawnFailed {
  readonly text: string
  constructor(kind: Refusal) {
    super({})
    this.text = kind === "lost" ? RUN_LOST_TEXT : `${TEXTS[kind]}. Nothing was run.`
  }
  override get message(): string {
    return this.text
  }
}

/**
 * Why nothing was started: `busy-here`, another call of this server did not
 * end in time; `busy-elsewhere`, the per-user lock was not free; `no-lock`, there is
 * nothing to lock; `stuck`, leftover processes could not be cleared. Or why
 * what had been started was stopped: `lost`, the per-user lock is another
 * process's now.
 */
export type Refusal = "busy-here" | "busy-elsewhere" | "no-lock" | "stuck" | "lost"

const TEXTS: Readonly<Record<Exclude<Refusal, "lost">, string>> = {
  "busy-here": BUSY_HERE_TEXT,
  "busy-elsewhere": BUSY_ELSEWHERE_TEXT,
  "no-lock": NO_LOCK_TEXT,
  stuck: STUCK_TEXT,
}

/** The per-user lock, as the guard uses it (`process/userLock.ts` provides it). */
export interface CrossProcessLock {
  /** One non-blocking attempt; with the lock held, whether it still counts. */
  readonly tryLock: () => "acquired" | "busy" | "error"
  readonly unlock: () => void
}

export interface GuardOptions {
  /** The cross-process lock; `undefined` means in-process only (tests, Node). */
  readonly lock: CrossProcessLock | undefined
  /** Kill and reap every descendant; `ok` once there is none (`process/reaper.ts`). */
  readonly clear: () => Promise<{ readonly ok: boolean }>
  /** Stop what runs without the usual grace: the lock is another process's now. */
  readonly stop?: () => void
  /** Both waits together (semaphore, then lock); default `USER_LOCK_WAIT_SECONDS`. */
  readonly lockWaitMs?: number
}

/**
 * The guard as a plain function: `guard(effect, refuse)` runs `effect` under
 * both locks with the sweep around it, or fails with `refuse(kind)`.
 */
export const makeGuard = Effect.fnUntraced(function* (options: GuardOptions) {
  const lockWaitMs = options.lockWaitMs ?? USER_LOCK_WAIT_SECONDS * 1000
  const sem = yield* Semaphore.make(1)
  let tainted = false
  let flockHeld = false

  // Never interrupted (it is bounded): a sweep that ran on after the lock was
  // released would kill what the next holder starts, and one that failed must
  // leave its mark.
  const sweep = Effect.promise(() => options.clear()).pipe(
    Effect.map((r) => r.ok),
    Effect.catchCause(() => Effect.succeed(false)),
    Effect.tap((ok) =>
      Effect.sync(() => {
        tainted = !ok
      }),
    ),
    Effect.uninterruptible,
  )

  // Not the calendar's time, which can be set back while something waits.
  const nowMs = Effect.map(Clock.monotonicTimeNanos, (ns) => Number(ns / 1_000_000n))

  /** Poll the cross-process lock until `deadline` (`nowMs`); why not, unless it is held then. */
  const takeFlock = (
    lock: CrossProcessLock,
    deadline: number,
  ): Effect.Effect<"busy-elsewhere" | "no-lock" | undefined> =>
    Effect.flatMap(nowMs, (now) => {
      // Asked also when it is held already (`tainted`): it must still count.
      const r = lock.tryLock()
      if (r === "acquired") {
        flockHeld = true
        return Effect.undefined
      }
      if (r === "error") return Effect.succeed("no-lock")
      if (now >= deadline) return Effect.succeed("busy-elsewhere")
      return Effect.sleep(Duration.millis(POLL_MS)).pipe(Effect.andThen(takeFlock(lock, deadline)))
    })

  /** Ends once the lock held is no longer the one that counts. */
  const lost = (lock: CrossProcessLock): Effect.Effect<void> =>
    Effect.sleep(Duration.millis(POLL_MS)).pipe(
      Effect.andThen(
        Effect.suspend(() => (lock.tryLock() === "acquired" ? lost(lock) : Effect.void)),
      ),
    )

  const releaseFlock = Effect.sync(() => {
    // Kept while tainted: leftovers may still be alive.
    if (tainted || !flockHeld) return
    options.lock?.unlock()
    flockHeld = false
  })

  const guard = <A, E, R, E2>(
    effect: Effect.Effect<A, E, R>,
    refuse: (kind: Refusal) => E2,
  ): Effect.Effect<A, E | E2, R> =>
    Effect.scoped(
      Effect.gen(function* () {
        const patienceMs = yield* withinBudget(lockWaitMs)
        const deadline = (yield* nowMs) + patienceMs
        const permit = yield* Semaphore.takeScoped(sem, 1).pipe(
          Effect.timeoutOption(Duration.millis(patienceMs)),
        )
        if (Option.isNone(permit)) {
          // The call before this one may itself wait for the other lock.
          const here = options.lock === undefined || flockHeld
          return yield* Effect.fail(refuse(here ? "busy-here" : "busy-elsewhere"))
        }
        // Not `acquireRelease`: the wait must stay interruptible. The release
        // does nothing when the lock was not taken.
        yield* Effect.addFinalizer(() => releaseFlock)
        const lock = options.lock
        const refused = lock === undefined ? undefined : yield* takeFlock(lock, deadline)
        if (refused !== undefined) return yield* Effect.fail(refuse(refused))
        if (!(yield* sweep)) return yield* Effect.fail(refuse("stuck"))
        const watched =
          lock === undefined
            ? effect
            : Effect.raceFirst(
                effect,
                Effect.flatMap(lost(lock), () =>
                  Effect.suspend(() => {
                    options.stop?.()
                    return Effect.fail(refuse("lost"))
                  }),
                ),
              )
        return yield* watched.pipe(Effect.ensuring(sweep))
      }),
    )

  /**
   * C6: whether everything earlier operations started is gone. True at once
   * unless the last sweep failed; then it sweeps again, under both locks
   * (this server still holds the per-user one), and says whether that worked.
   */
  const cleared = Effect.suspend(() =>
    tainted
      ? guard(Effect.succeed(true), () => false).pipe(Effect.catch(() => Effect.succeed(false)))
      : Effect.succeed(true),
  )

  return Object.assign(guard, { cleared })
})

/** One guard instance (`makeGuard`): one semaphore, one hold on the per-user lock. */
export type Guard = Effect.Success<ReturnType<typeof makeGuard>>

/**
 * A provider whose every backend call goes through `guard`: `list`,
 * `exists`, `resolve`, `put`, and `remove` and `sweep` when the provider has
 * them (X6: a delete or sweep never overlaps another call or a run). `info`,
 * `references` and `childEnvDenylist` pass through as they are: no provider
 * call. A refusal is `ProviderGuardRefused` (a `ProviderUnavailable`), so
 * the provider's error union is unchanged.
 */
export const guardProvider = (
  guard: Guard,
  provider: SecretProviderService,
): SecretProviderService => {
  const g = <A, E, R>(effect: Effect.Effect<A, E, R>) =>
    guard(effect, (kind) =>
      kind === "lost"
        ? // What was being stored may be stored.
          new ProviderGuardRefused({ reason: "unconfirmed", detail: STORE_LOST_TEXT })
        : new ProviderGuardRefused({ reason: "failed", detail: TEXTS[kind] }),
    )
  const remove = provider.remove
  const sweep = provider.sweep
  return {
    ...provider,
    list: g(provider.list),
    exists: (name) => g(provider.exists(name)),
    resolve: (requests) => g(provider.resolve(requests)),
    put: (name, fields, putOptions) => g(provider.put(name, fields, putOptions)),
    remove: remove === undefined ? undefined : (name) => g(remove(name)),
    sweep: sweep === undefined ? undefined : g(sweep),
  }
}

/** A runner whose `run` goes through `guard`; a refusal is `RunGuardRefused` (a `SpawnFailed`). */
export const guardRunner = (guard: Guard, runner: Runner["Service"]): Runner["Service"] =>
  Runner.of({
    run: (request, injections, runOptions) =>
      guard(runner.run(request, injections, runOptions), (kind) => new RunGuardRefused(kind)),
  })

/** What `makeGuards` returns: decorators that all share one guard instance. */
export interface Guards {
  readonly provider: (provider: SecretProviderService) => SecretProviderService
  readonly runner: (runner: Runner["Service"]) => Runner["Service"]
  /** C6: whether nothing an earlier command started can still be alive (`makeGuard`). */
  readonly cleared: Effect.Effect<boolean>
}

/**
 * One guard instance (X6: one semaphore, one `flock`, one descendant sweep)
 * and the decorators over it. Every provider passed to `provider` and every
 * runner passed to `runner` serialise on the same lock, so no call of one
 * store overlaps a call of another store or a run.
 */
export const makeGuards = Effect.fnUntraced(function* (options: GuardOptions) {
  const guard = yield* makeGuard(options)
  const guards: Guards = {
    provider: (provider) => guardProvider(guard, provider),
    runner: (runner) => guardRunner(guard, runner),
    cleared: guard.cleared,
  }
  return guards
})

/**
 * `SecretProvider` and `Runner` whose operations go through one guard
 * (`makeGuards`). Needs both. The shipped wiring (`cli/layers.ts`) uses
 * `makeGuards` directly, under the secret registry.
 */
export const layer = (
  options: GuardOptions,
): Layer.Layer<SecretProvider | Runner, never, SecretProvider | Runner> =>
  Layer.effectContext(
    Effect.gen(function* () {
      const guards = yield* makeGuards(options)
      const provider = yield* SecretProvider
      const runner = yield* Runner
      return Context.make(SecretProvider, SecretProvider.of(guards.provider(provider))).pipe(
        Context.add(Runner, guards.runner(runner)),
      )
    }),
  )

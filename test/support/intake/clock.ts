/**
 * A clock that a test can move past a timer without waking it, which is what a
 * machine that slept looks like: the time is over, and the timer that should
 * have said so has not fired yet. `TestClock.adjust` always does both.
 */
import { Clock, Duration, Effect } from "effect"

/** Runs `body` on the test's clock; `skip` moves its time and fires no timer. */
export const withLateTimers = <A, E, R>(
  body: (skip: (time: Duration.Input) => void) => Effect.Effect<A, E, R>,
): Effect.Effect<A, E, R> =>
  Effect.gen(function* () {
    const clock = yield* Clock.Clock
    let skipped = 0
    const currentTimeMillisUnsafe = () => clock.currentTimeMillisUnsafe() + skipped
    return yield* body((time) => {
      skipped += Duration.toMillis(time)
    }).pipe(
      Effect.provideService(Clock.Clock, {
        ...clock,
        currentTimeMillisUnsafe,
        currentTimeMillis: Effect.sync(currentTimeMillisUnsafe),
      }),
    )
  })

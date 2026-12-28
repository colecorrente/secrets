/**
 * The localhost intake server's lifecycle (I3, I7).
 *
 * It is started by the first `urlFor` and stays bound until the latest expiry
 * of every URL it handed out, answering `gone` for sessions that have ended.
 * It deliberately does not stop when the last session ends: a page left open
 * would otherwise talk to whatever process binds the freed port next. (The
 * page also authenticates the server before sending anything, I10; keeping
 * the port is the first line, so a late click reaches our `gone` page rather
 * than a look-alike.) A later `urlFor` after it stopped starts it again, on a
 * new ephemeral port. While it runs it serves any pending session's token,
 * since the token is the capability.
 *
 * After binding, the reported address is checked to be `127.0.0.1` with a
 * real port; anything else closes the server and fails (fail closed).
 */
import { Clock, Context, Duration, Effect, Exit, Layer, Redacted, Scope, Semaphore } from "effect"
import { NetAddress } from "effect/net"
import { CallBudget, NO_BUDGET } from "../domain/callBudget.ts"
import { IntakeServerUnavailable } from "./errors.ts"
import { makeHandler } from "./http.ts"
import { IntakeListener } from "./IntakeListener.ts"
import { type IntakeSession, IntakeSessions } from "./IntakeSessions.ts"
import { IntakePage } from "./ports.ts"

export type IntakeServerStatus =
  | { readonly running: false }
  | {
      readonly running: true
      readonly port: number
      /** Unix epoch milliseconds: the latest expiry of a URL handed out; it stops then. */
      readonly until: number
    }

export interface IntakeServerService {
  /**
   * Start the server if needed and return the page URL for a pending session:
   * `http://127.0.0.1:<port>/s/<token>`. Redacted because it contains the
   * token: give it to the user (URL-mode elicitation), never to the model.
   * Extends the server's lifetime to at least the session's expiry.
   */
  readonly urlFor: (
    session: IntakeSession,
  ) => Effect.Effect<Redacted.Redacted<string>, IntakeServerUnavailable>
  readonly status: Effect.Effect<IntakeServerStatus>
}

export class IntakeServer extends Context.Service<IntakeServer, IntakeServerService>()(
  "secrets/intake/IntakeServer",
) {}

interface Running {
  readonly scope: Scope.Closeable
  readonly port: number
  until: number
}

export const make = Effect.gen(function* () {
  const sessions = yield* IntakeSessions
  const page = yield* IntakePage
  const listener = yield* IntakeListener
  const layerScope = yield* Effect.scope
  const lock = yield* Semaphore.make(1)
  let running: Running | undefined

  const stop = Effect.suspend(() => {
    const current = running
    running = undefined
    if (current === undefined) return Effect.void
    return Scope.close(current.scope, Exit.void).pipe(
      Effect.andThen(Effect.logDebug("intake: server stopped")),
    )
  })

  yield* Scope.addFinalizer(layerScope, stop)

  /** Sleeps until `current.until` (which only grows), then stops the server. */
  const stopAtExpiry = (current: Running): Effect.Effect<void> =>
    Effect.gen(function* () {
      for (;;) {
        const now = yield* Clock.currentTimeMillis
        if (now < current.until) {
          yield* Effect.sleep(Duration.millis(current.until - now))
          continue
        }
        const done = yield* lock.withPermit(
          Effect.gen(function* () {
            if (running !== current) return true
            if ((yield* Clock.currentTimeMillis) < current.until) return false
            yield* stop
            return true
          }),
        )
        if (done) return
      }
    })

  const start = (until: number) =>
    Effect.gen(function* () {
      const scope = yield* Scope.make()
      const port = yield* Effect.gen(function* () {
        const server = yield* listener.listen.pipe(
          Scope.provide(scope),
          Effect.mapError(() => new IntakeServerUnavailable({ reason: "listen-failed" })),
        )
        const address = server.address
        if (
          address._tag !== "InetAddressV4" ||
          NetAddress.formatIp(address.address) !== "127.0.0.1" ||
          !Number.isInteger(address.port) ||
          address.port <= 0
        ) {
          return yield* new IntakeServerUnavailable({ reason: "not-loopback" })
        }
        yield* server.serve(makeHandler({ sessions, page, port: address.port })).pipe(
          // The page's requests outlive the tool call that starts the server:
          // its budget is not theirs.
          Effect.provideService(CallBudget, NO_BUDGET),
          Scope.provide(scope),
        )
        return address.port
      }).pipe(Effect.onError((cause) => Scope.close(scope, Exit.failCause(cause))))
      const current: Running = { scope, port, until }
      yield* stopAtExpiry(current).pipe(Effect.forkIn(layerScope))
      yield* Effect.logDebug("intake: server started")
      return current
    })

  const urlFor = (session: IntakeSession) =>
    lock.withPermit(
      Effect.gen(function* () {
        if (!(yield* session.isPending)) {
          return yield* new IntakeServerUnavailable({ reason: "session-closed" })
        }
        if (running === undefined) running = yield* start(session.expiresAt)
        const current = running
        current.until = Math.max(current.until, session.expiresAt)
        return Redacted.make(
          `http://127.0.0.1:${current.port}/s/${Redacted.value(session.token)}`,
          { label: "intake-url" },
        )
      }),
    )

  const status = Effect.sync((): IntakeServerStatus =>
    running === undefined
      ? { running: false }
      : { running: true, port: running.port, until: running.until },
  )

  return IntakeServer.of({ urlFor, status })
})

export const layer: Layer.Layer<IntakeServer, never, IntakeSessions | IntakePage | IntakeListener> =
  Layer.effect(IntakeServer, make)

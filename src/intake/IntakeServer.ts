/**
 * The localhost intake server's lifecycle (I3, I7).
 *
 * It is started by the first `urlFor` and stopped as soon as no session it
 * handed a URL out for is pending (stored, expired, cancelled or exists). A
 * later `urlFor` starts it again, on a new ephemeral port. While it runs it
 * serves any pending session's token, since the token is the capability.
 *
 * After binding, the reported address is checked to be `127.0.0.1` with a
 * real port; anything else closes the server and fails (fail closed).
 */
import { Context, Effect, Exit, Layer, Redacted, Scope, Semaphore } from "effect"
import { NetAddress } from "effect/net"
import { IntakeServerUnavailable } from "./errors.ts"
import { makeHandler } from "./http.ts"
import { IntakeListener } from "./IntakeListener.ts"
import { type IntakeSession, IntakeSessions } from "./IntakeSessions.ts"
import { IntakePage } from "./ports.ts"

export type IntakeServerStatus =
  | { readonly running: false }
  | { readonly running: true; readonly port: number; readonly sessions: number }

export interface IntakeServerService {
  /**
   * Start the server if needed and return the page URL for a pending session:
   * `http://127.0.0.1:<port>/s/<token>`. Redacted because it contains the
   * token: give it to the user (URL-mode elicitation), never to the model.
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
  readonly served: Set<number>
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

  const start = Effect.gen(function* () {
    const scope = yield* Scope.make()
    const started = yield* Effect.gen(function* () {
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
      const port = address.port
      yield* server.serve(makeHandler({ sessions, page, port })).pipe(Scope.provide(scope))
      return port
    }).pipe(Effect.onError((cause) => Scope.close(scope, Exit.failCause(cause))))
    yield* Effect.logDebug("intake: server started")
    return { scope, port: started, served: new Set<number>() } satisfies Running
  })

  const release = (id: number) =>
    lock.withPermit(
      Effect.gen(function* () {
        if (running === undefined) return
        running.served.delete(id)
        if (running.served.size === 0) yield* stop
      }),
    )

  const urlFor = (session: IntakeSession) =>
    lock.withPermit(
      Effect.gen(function* () {
        if (!(yield* session.isPending)) {
          return yield* new IntakeServerUnavailable({ reason: "session-closed" })
        }
        if (running === undefined) running = yield* start
        const current = running
        if (!current.served.has(session.id)) {
          current.served.add(session.id)
          yield* session.outcome.pipe(
            Effect.andThen(release(session.id)),
            Effect.forkIn(layerScope),
          )
        }
        return Redacted.make(
          `http://127.0.0.1:${current.port}/s/${Redacted.value(session.token)}`,
          { label: "intake-url" },
        )
      }),
    )

  const status = Effect.sync(
    (): IntakeServerStatus =>
      running === undefined
        ? { running: false }
        : { running: true, port: running.port, sessions: running.served.size },
  )

  return IntakeServer.of({ urlFor, status })
})

export const layer: Layer.Layer<IntakeServer, never, IntakeSessions | IntakePage | IntakeListener> =
  Layer.effect(IntakeServer, make)

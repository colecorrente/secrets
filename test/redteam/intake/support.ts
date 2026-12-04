/**
 * Red-team support: the real intake services (sessions, server, handler)
 * with the REAL page renderer (`renderLocalPage`, not the test page the
 * launcher uses), hosted in-process on Node's listener, with a fake sink.
 */
import { createServer, type Server } from "node:http"
import type { AddressInfo } from "node:net"
import { Effect, Layer, ManagedRuntime, Redacted } from "effect"
import type { FieldName, SecretName } from "../../../src/domain/names.ts"
import * as IntakeServer from "../../../src/intake/IntakeServer.ts"
import * as IntakeSessions from "../../../src/intake/IntakeSessions.ts"
import { IntakePage } from "../../../src/intake/ports.ts"
import { renderLocalPage } from "../../../src/ui/index.ts"
import { makeFakeSink } from "../../support/intake/fakes.ts"
import { layerNode } from "../../support/intake/node-listener.ts"

export const realPageLayer = Layer.succeed(
  IntakePage,
  IntakePage.of({ render: (input) => renderLocalPage(input) }),
)

export interface RealIntake {
  readonly create: (spec: {
    name: string
    /**
     * Contract change: the agent names fields only. `sensitive` is what an
     * agent would have asked for under the old contract; it is not sent.
     */
    fields: ReadonlyArray<{ name: string; sensitive?: boolean }>
    reason?: string
    overwrite?: boolean
    ttlMs?: number
  }) => Promise<{ url: string; token: string; session: IntakeSessions.IntakeSession }>
  readonly stored: () => ReturnType<ReturnType<typeof makeFakeSink>["storedDigests"]>
  readonly calls: () => number
  readonly dispose: () => Promise<void>
}

export const startRealIntake = (): RealIntake => {
  const sink = makeFakeSink()
  const sessionsLayer = IntakeSessions.layer.pipe(Layer.provide(sink.layer))
  const app = Layer.provideMerge(
    IntakeServer.layer.pipe(Layer.provide([realPageLayer, layerNode])),
    sessionsLayer,
  )
  const runtime = ManagedRuntime.make(app)
  let disposed: Promise<void> | undefined
  return {
    create: (spec) =>
      runtime.runPromise(
        Effect.gen(function* () {
          const intake = yield* IntakeSessions.IntakeSessions
          const server = yield* IntakeServer.IntakeServer
          const session = yield* intake.create({
            name: spec.name as SecretName,
            fields: spec.fields.map((f) => f.name as FieldName),
            reason: spec.reason ?? "red team",
            overwrite: spec.overwrite === true,
            ttl: spec.ttlMs,
          })
          const url = yield* server.urlFor(session)
          return { url: Redacted.value(url), token: Redacted.value(session.token), session }
        }),
      ),
    stored: () => sink.storedDigests(),
    calls: () => sink.calls(),
    // Idempotent: a test may stop the server early (the process "exits").
    dispose: () => {
      disposed ??= runtime.dispose()
      return disposed
    },
  }
}

/** A plain HTTP server on 127.0.0.1 serving one attacker page (another port: same-site, cross-origin). */
export const startAttackerSite = async (
  html: string,
): Promise<{ readonly url: string; readonly close: () => Promise<void> }> => {
  const server: Server = createServer((request, response) => {
    if (request.url === "/") {
      response.writeHead(200, { "Content-Type": "text/html; charset=utf-8" })
      response.end(html)
    } else {
      response.writeHead(204)
      response.end()
    }
  })
  await new Promise<void>((resolve) => server.listen(0, "127.0.0.1", resolve))
  const { port } = server.address() as AddressInfo
  return {
    url: `http://127.0.0.1:${port}/`,
    close: () =>
      new Promise((resolve) => {
        server.closeAllConnections()
        server.close(() => resolve())
      }),
  }
}

import { describe, expect, it } from "@effect/vitest"
import { Effect, Layer, Redacted, Result } from "effect"
import { HttpServer, HttpServerError } from "effect/http"
import { NetAddress } from "effect/net"
import { TestClock } from "effect/testing"
import { makeFakeSink, testPageLayer } from "../../test/support/intake/fakes.ts"
import { layerNode } from "../../test/support/intake/node-listener.ts"
import { isListening, rawRequest } from "../../test/support/intake/raw-http.ts"
import { CallBudget } from "../domain/callBudget.ts"
import type { FieldName, SecretName } from "../domain/names.ts"
import { IntakeListener } from "./IntakeListener.ts"
import * as IntakeServer from "./IntakeServer.ts"
import * as IntakeSessions from "./IntakeSessions.ts"

const request = {
  name: "API_KEY" as SecretName,
  fields: ["value" as FieldName],
  reason: "",
}

/** A listener that does not touch the network: counts starts and stops. */
const fakeListener = (ip: string, options: { fail?: boolean } = {}) => {
  const counts = { started: 0, stopped: 0, ports: [] as Array<number> }
  /** The time that what serves the page's requests has, in milliseconds. */
  const budgets: Array<number> = []
  let nextPort = 40_000
  const layer = Layer.succeed(
    IntakeListener,
    IntakeListener.of({
      listen: Effect.gen(function* () {
        if (options.fail) {
          return yield* new HttpServerError.ServeError({ cause: new Error("bind failed") })
        }
        const port = nextPort++
        counts.started++
        counts.ports.push(port)
        yield* Effect.addFinalizer(() => Effect.sync(() => counts.stopped++))
        const address = Result.getOrThrow(NetAddress.inetAddressFromIpString(ip, port))
        return HttpServer.make({
          address,
          serve: () =>
            Effect.gen(function* () {
              budgets.push(yield* (yield* CallBudget).left)
            }),
        })
      }),
    }),
  )
  return { counts, budgets, layer }
}

const build = (listener: Layer.Layer<IntakeListener>) => {
  const sink = makeFakeSink()
  const sessions = IntakeSessions.layer.pipe(Layer.provide(sink.layer))
  return Layer.provideMerge(
    IntakeServer.layer.pipe(Layer.provide([testPageLayer, listener])),
    sessions,
  )
}

describe("IntakeServer", () => {
  it.effect(
    "I7: not running until a URL is needed; stays bound until the latest expiry of every URL handed out",
    () => {
      const listener = fakeListener("127.0.0.1")
      return Effect.gen(function* () {
        const intake = yield* IntakeSessions.IntakeSessions
        const server = yield* IntakeServer.IntakeServer
        expect(yield* server.status).toEqual({ running: false })
        const a = yield* intake.create(request)
        expect(yield* server.status).toEqual({ running: false })
        const urlA = yield* server.urlFor(a)
        expect(Redacted.value(urlA)).toBe(`http://127.0.0.1:40000/s/${Redacted.value(a.token)}`)
        expect(String(urlA)).not.toContain(Redacted.value(a.token))
        const b = yield* intake.create({ ...request, ttl: "2 minutes" })
        yield* server.urlFor(b)
        yield* server.urlFor(b) // idempotent
        expect(yield* server.status).toEqual({ running: true, port: 40000, until: a.expiresAt })
        // Every session ending does not stop it: a page may still be open.
        yield* a.cancel
        yield* TestClock.adjust("2 minutes") // b expires
        yield* Effect.yieldNow
        expect(yield* intake.pendingCount).toBe(0)
        expect(yield* server.status).toMatchObject({ running: true, port: 40000 })
        yield* TestClock.adjust("8 minutes") // a's URL would have expired now
        yield* Effect.yieldNow
        expect(yield* server.status).toEqual({ running: false })
        expect(listener.counts).toMatchObject({ started: 1, stopped: 1 })
      }).pipe(Effect.provide(build(listener.layer)))
    },
  )

  it.effect("I7: a later URL with a later expiry extends the lifetime", () => {
    const listener = fakeListener("127.0.0.1")
    return Effect.gen(function* () {
      const intake = yield* IntakeSessions.IntakeSessions
      const server = yield* IntakeServer.IntakeServer
      const a = yield* intake.create({ ...request, ttl: "1 minute" })
      yield* server.urlFor(a)
      yield* TestClock.adjust("30 seconds")
      const b = yield* intake.create({ ...request, ttl: "5 minutes" })
      yield* server.urlFor(b)
      yield* TestClock.adjust("1 minute")
      yield* Effect.yieldNow
      expect(yield* server.status).toMatchObject({ running: true, until: b.expiresAt })
      yield* TestClock.adjust("4 minutes")
      yield* Effect.yieldNow
      expect(yield* server.status).toEqual({ running: false })
      expect(listener.counts).toMatchObject({ started: 1, stopped: 1 })
    }).pipe(Effect.provide(build(listener.layer)))
  })

  it.effect("I7: restarts on a new port for a later session", () => {
    const listener = fakeListener("127.0.0.1")
    return Effect.gen(function* () {
      const intake = yield* IntakeSessions.IntakeSessions
      const server = yield* IntakeServer.IntakeServer
      const a = yield* intake.create({ ...request, ttl: "1 minute" })
      yield* server.urlFor(a)
      yield* a.cancel
      yield* TestClock.adjust("1 minute")
      yield* Effect.yieldNow
      expect(yield* server.status).toEqual({ running: false })
      const b = yield* intake.create(request)
      const url = Redacted.value(yield* server.urlFor(b))
      expect(url.startsWith("http://127.0.0.1:40001/s/")).toBe(true)
      expect(listener.counts).toMatchObject({ started: 2, stopped: 1 })
    }).pipe(Effect.provide(build(listener.layer)))
  })

  it.effect(
    "X6: the page's requests do not share the time of the tool call that started the server",
    () => {
      const listener = fakeListener("127.0.0.1")
      return Effect.gen(function* () {
        const intake = yield* IntakeSessions.IntakeSessions
        const server = yield* IntakeServer.IntakeServer
        const spent = { left: Effect.succeed(0), restart: Effect.void }
        yield* server
          .urlFor(yield* intake.create(request))
          .pipe(Effect.provideService(CallBudget, spent))
        expect(listener.budgets).toEqual([Number.POSITIVE_INFINITY])
      }).pipe(Effect.provide(build(listener.layer)))
    },
  )

  it.effect("I7: a session that already ended does not start the server", () => {
    const listener = fakeListener("127.0.0.1")
    return Effect.gen(function* () {
      const intake = yield* IntakeSessions.IntakeSessions
      const server = yield* IntakeServer.IntakeServer
      const a = yield* intake.create(request)
      yield* a.cancel
      const error = yield* Effect.flip(server.urlFor(a))
      expect(error.reason).toBe("session-closed")
      expect(listener.counts.started).toBe(0)
    }).pipe(Effect.provide(build(listener.layer)))
  })

  it.effect.each(["0.0.0.0", "192.168.1.10", "::1"])(
    "I3: refuses to serve when the listener did not bind 127.0.0.1 (%s)",
    (ip) => {
      const listener = fakeListener(ip)
      return Effect.gen(function* () {
        const intake = yield* IntakeSessions.IntakeSessions
        const server = yield* IntakeServer.IntakeServer
        const a = yield* intake.create(request)
        const error = yield* Effect.flip(server.urlFor(a))
        expect(error.reason).toBe("not-loopback")
        expect(listener.counts).toMatchObject({ started: 1, stopped: 1 })
        expect(yield* server.status).toEqual({ running: false })
      }).pipe(Effect.provide(build(listener.layer)))
    },
  )

  it.effect("I3: a listen failure is a typed error without detail", () => {
    const listener = fakeListener("127.0.0.1", { fail: true })
    return Effect.gen(function* () {
      const intake = yield* IntakeSessions.IntakeSessions
      const server = yield* IntakeServer.IntakeServer
      const error = yield* Effect.flip(server.urlFor(yield* intake.create(request)))
      expect(error._tag).toBe("IntakeServerUnavailable")
      expect(error.message).toBe("The local intake page is unavailable (listen-failed)")
    }).pipe(Effect.provide(build(listener.layer)))
  })

  it.live(
    "I7: with a real Node server the port answers gone after the session ends, then closes at expiry",
    () =>
      Effect.gen(function* () {
        const intake = yield* IntakeSessions.IntakeSessions
        const server = yield* IntakeServer.IntakeServer
        const a = yield* intake.create({ ...request, ttl: "1 second" })
        const url = new URL(Redacted.value(yield* server.urlFor(a)))
        const port = Number(url.port)
        expect(yield* Effect.promise(() => isListening(port))).toBe(true)
        yield* a.cancel
        yield* Effect.sleep("50 millis")
        expect(yield* Effect.promise(() => isListening(port))).toBe(true)
        const r = yield* Effect.promise(() =>
          rawRequest(port, { target: url.pathname, headers: [["Host", url.host]] }),
        )
        expect(r.status).toBe(404)
        yield* Effect.sleep("1200 millis")
        expect(yield* server.status).toEqual({ running: false })
        expect(yield* Effect.promise(() => isListening(port))).toBe(false)
      }).pipe(Effect.provide(build(layerNode))),
  )

  it.live("I7: closing the layer stops a running server", () =>
    Effect.gen(function* () {
      const port = yield* Effect.scoped(
        Effect.gen(function* () {
          const intake = yield* IntakeSessions.IntakeSessions
          const server = yield* IntakeServer.IntakeServer
          const a = yield* intake.create(request)
          return Number(new URL(Redacted.value(yield* server.urlFor(a))).port)
        }).pipe(Effect.provide(build(layerNode))),
      )
      expect(yield* Effect.promise(() => isListening(port))).toBe(false)
    }),
  )
})

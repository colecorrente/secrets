/**
 * Test-only launcher: hosts the real intake services (sessions, server,
 * handler) with a fake sink and the test page (or, with
 * `INTAKE_LAUNCHER_PAGE=real`, the real page from `src/ui`), under whichever
 * runtime runs this file. `bun test/support/intake/launcher.ts` serves with
 * `BunHttpServer` (the shipped code path); `node test/support/intake/launcher.ts`
 * serves with `NodeHttpServer`. The black-box suite drives both the same way.
 *
 * Protocol: one JSON object per line on stdin, `{ "id": n, "op": ..., ... }`;
 * one JSON reply per line on stdout, `{ "id": n, "ok": true, ... }` or
 * `{ "id": n, "ok": false, "error": "<tag>" }`. Logs (debug level) go to
 * stderr, which the suite scans for canaries. Replies never contain a
 * submitted value: stored values are reported as SHA-256 digests.
 *
 * Ops:
 * - create { name, fields: [name], reason, overwrite?, ttlMs? }
 *     -> { session, url, token, pageKey }   (starts the server; I7). `pageKey`
 *     (base64url) is what the real page would embed; tests use it to verify
 *     proofs (I10). Test-only: the shipped code never returns it.
 * - outcome { session } -> { outcome }   (waits)
 * - cancel { session } -> {}
 * - status -> { running, port?, until? }
 * - pending -> { count }
 * - sink { mode?, existing? } -> {}
 * - stored -> { stored: StoredDigest[], calls }
 * - exit -> closes the runtime, then the process exits 0
 */
import { createInterface } from "node:readline"
import { Effect, Exit, Layer, Logger, ManagedRuntime, Option, Redacted, References } from "effect"
import type { FieldName, SecretName } from "../../../src/domain/names.ts"
import type { IntakeListener } from "../../../src/intake/IntakeListener.ts"
import * as IntakeServer from "../../../src/intake/IntakeServer.ts"
import * as IntakeSessions from "../../../src/intake/IntakeSessions.ts"
import { IntakePage } from "../../../src/intake/ports.ts"
import { makeFakeSink, type SinkMode, testPageLayer } from "./fakes.ts"

const isBun = typeof (globalThis as { Bun?: unknown }).Bun !== "undefined"

const listenerLayer: Layer.Layer<IntakeListener> = isBun
  ? (await import("../../../src/cli/layers.ts")).intakeListenerBun
  : (await import("./node-listener.ts")).layerNode

const sink = makeFakeSink()

const pageLayer: Layer.Layer<IntakePage> =
  process.env.INTAKE_LAUNCHER_PAGE === "real"
    ? Layer.succeed(
        IntakePage,
        IntakePage.of({
          render: (await import("../../../src/ui/index.ts")).renderLocalPage,
        }),
      )
    : testPageLayer

const sessionsLayer = IntakeSessions.layer.pipe(Layer.provide(sink.layer))
const appLayer = Layer.provideMerge(
  IntakeServer.layer.pipe(Layer.provide([pageLayer, listenerLayer])),
  sessionsLayer,
)

const runtime = ManagedRuntime.make(
  appLayer.pipe(
    Layer.provideMerge(
      Layer.mergeAll(
        Logger.layer([Logger.consolePretty({ colors: false })]),
        Layer.succeed(References.LogToStderr, true),
        Layer.succeed(References.MinimumLogLevel, "Debug"),
      ),
    ),
  ),
)

const sessions = new Map<number, IntakeSessions.IntakeSession>()

/** U+2028 and U+2029 are escaped: JSON allows them raw, but readline ends a line at them. */
const reply = (value: object) => {
  const line = JSON.stringify(value).replaceAll("\u2028", "\\u2028").replaceAll("\u2029", "\\u2029")
  process.stdout.write(`${line}\n`)
}

type Command = { id: number; op: string } & Record<string, unknown>

const handle = (cmd: Command) =>
  Effect.gen(function* () {
    const intake = yield* IntakeSessions.IntakeSessions
    const server = yield* IntakeServer.IntakeServer
    switch (cmd.op) {
      case "create": {
        const session = yield* intake.create({
          name: cmd.name as SecretName,
          fields: cmd.fields as ReadonlyArray<FieldName>,
          reason: cmd.reason as string,
          overwrite: cmd.overwrite === true,
          ttl: typeof cmd.ttlMs === "number" ? cmd.ttlMs : undefined,
        })
        sessions.set(session.id, session)
        const url = yield* server.urlFor(session)
        const view = yield* intake.view(Redacted.value(session.token))
        return {
          session: session.id,
          url: Redacted.value(url),
          token: Redacted.value(session.token),
          pageKey: Option.match(view, {
            onNone: () => "",
            onSome: (v) => Buffer.from(Redacted.value(v.pageKey)).toString("base64url"),
          }),
        }
      }
      case "outcome": {
        const session = sessions.get(cmd.session as number)
        if (session === undefined) return yield* Effect.fail({ _tag: "NoSuchSession" })
        return { outcome: (yield* session.outcome)._tag }
      }
      case "cancel": {
        const session = sessions.get(cmd.session as number)
        if (session === undefined) return yield* Effect.fail({ _tag: "NoSuchSession" })
        yield* session.cancel
        return {}
      }
      case "status":
        return yield* server.status
      case "pending":
        return { count: yield* intake.pendingCount }
      case "sink":
        if (typeof cmd.mode === "string") sink.setMode(cmd.mode as SinkMode)
        if (Array.isArray(cmd.existing)) sink.seedExisting(cmd.existing as Array<string>)
        return {}
      case "stored":
        return { stored: sink.storedDigests(), calls: sink.calls() }
      default:
        return yield* Effect.fail({ _tag: "UnknownOp" })
    }
  })

const lines = createInterface({ input: process.stdin })
lines.on("line", (line) => {
  let cmd: Command
  try {
    cmd = JSON.parse(line) as Command
  } catch {
    return
  }
  if (cmd.op === "exit") {
    void runtime.dispose().then(() => {
      reply({ id: cmd.id, ok: true })
      process.exit(0)
    })
    return
  }
  void runtime.runPromiseExit(handle(cmd)).then((exit) => {
    if (Exit.isSuccess(exit)) reply({ id: cmd.id, ok: true, ...exit.value })
    else {
      const failure = exit.cause.reasons.find((r) => r._tag === "Fail")
      const tag = (failure as { error?: { _tag?: string } } | undefined)?.error?._tag
      reply({ id: cmd.id, ok: false, error: tag ?? "defect" })
    }
  })
})
lines.on("close", () => {
  void runtime.dispose().then(() => process.exit(0))
})

reply({ id: 0, ok: true, ready: true, runtime: isBun ? "bun" : "node" })

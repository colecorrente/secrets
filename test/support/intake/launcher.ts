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
 * - create { name, fields: [name], reason, overwrite?, provider?, ttlMs?, link? }
 *     -> { session, url, token, pageKey, storage }   (starts the server; I7).
 *     `provider` pins an overwrite to the store holding the secret (I6);
 *     `storage` is the session's offer (I11), so tests can send a choice. `pageKey`
 *     (base64url) is what the real page would embed; tests use it to verify
 *     proofs (I10). Test-only: the shipped code never returns it.
 *     `link: true` says the client can show the link approval (L1); the
 *     session then offers linking if the sink does (`sink { linking: true }`).
 * - outcome { session } -> { outcome }   (waits)
 * - settle { session, approved } -> { outcome }   (L1: the session must be
 *     confirming; claims its link approval and settles it, as the MCP side
 *     does once the user answers). Fails `NotConfirming` otherwise.
 * - cancel { session } -> {}
 * - status -> { running, port?, until? }
 * - pending -> { count }
 * - sink { mode?, existing?, linking?, stores?, defaultProvider? } -> {}
 * - stored -> { stored: StoredDigest[], calls }
 * - exit -> closes the runtime, then the process exits 0
 */
import { createInterface } from "node:readline"
import { Effect, Exit, Layer, Logger, ManagedRuntime, Option, Redacted, References } from "effect"
import type { FieldName, SecretName } from "../../../src/domain/names.ts"
import type { ProviderId } from "../../../src/domain/storage.ts"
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
          provider: typeof cmd.provider === "string" ? (cmd.provider as ProviderId) : undefined,
          ttl: typeof cmd.ttlMs === "number" ? cmd.ttlMs : undefined,
          linkApproval: cmd.link === true,
        })
        sessions.set(session.id, session)
        const url = yield* server.urlFor(session)
        const view = yield* intake.view(Redacted.value(session.token))
        return {
          session: session.id,
          url: Redacted.value(url),
          token: Redacted.value(session.token),
          storage: session.storage,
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
      case "settle": {
        const session = sessions.get(cmd.session as number)
        if (session === undefined) return yield* Effect.fail({ _tag: "NoSuchSession" })
        const next = yield* session.next.pipe(Effect.timeoutOption("1 second"))
        if (Option.isNone(next) || next.value._tag !== "confirming") {
          return yield* Effect.fail({ _tag: "NotConfirming" })
        }
        const claimed = yield* next.value.link.claim
        if (Option.isNone(claimed)) return yield* Effect.fail({ _tag: "NotConfirming" })
        return { outcome: (yield* claimed.value.settle(cmd.approved === true))._tag }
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
        if (typeof cmd.linking === "boolean") sink.setLinking(cmd.linking)
        if (Array.isArray(cmd.stores)) {
          sink.setStores(
            cmd.stores as Array<ProviderId>,
            typeof cmd.defaultProvider === "string"
              ? (cmd.defaultProvider as ProviderId)
              : undefined,
          )
        }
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

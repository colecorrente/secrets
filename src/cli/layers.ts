/**
 * The layer graph of `secrets mcp`: the one place the services are chosen
 * and wired. Everything below takes its dependencies as services or plain
 * configuration; only this module knows that the provider is 1Password, the
 * platform is Bun, and the guard uses the per-user lock and the descendant
 * sweep opened by `startup.ts`.
 *
 * ```
 * McpServer (stdio)  tools: secrets_list, run, secret_request, secret_submit
 *   <- Approval (form elicitation, C1)
 *   <- IntakeServer + IntakeSessions (I1-I7)
 *        <- SecretSink -> the guarded SecretProvider.put   (sinkLayer)
 *        <- IntakePage -> ui's renderLocalPage             (pageLayer)
 *        <- IntakeListener -> Bun's HTTP server            (intakeListenerBun)
 *   <- Exclusive (X5, X6): the guarded SecretProvider and Runner
 *        <- OnePassword (op) and Runner
 * ```
 *
 * One guarded provider serves the tools and intake's sink alike, so a store
 * takes the same lock as `op` calls and runs (X6).
 */
import { BunHttpServer } from "@effect/platform-bun"
import { Effect, Layer, type Stdio } from "effect"
import * as Approval from "../approval/Approval.ts"
import * as Exclusive from "../guard/Exclusive.ts"
import { AlreadyExists, LinkTargetFailed, SinkUnavailable } from "../intake/errors.ts"
import { IntakeListener, LISTEN } from "../intake/IntakeListener.ts"
import * as IntakeServer from "../intake/IntakeServer.ts"
import * as IntakeSessions from "../intake/IntakeSessions.ts"
import { IntakePage, SecretSink } from "../intake/ports.ts"
import * as McpServerLive from "../mcp/server.ts"
import { clearDescendants } from "../process/reaper.ts"
import { userLock } from "../process/userLock.ts"
import * as OnePassword from "../provider/onepassword/OnePassword.ts"
import { SecretProvider } from "../provider/SecretProvider.ts"
import * as Runner from "../runner/Runner.ts"
import { renderLocalPage } from "../ui/index.ts"
import type { ServerSettings } from "./config.ts"

/**
 * `SecretSink` -> `SecretProvider.put`. The provider must be the guarded one,
 * so a store never overlaps a running command or another `op` call (X6). The
 * lock is taken by `put` itself, i.e. only once the user has submitted: never
 * while waiting for the user. `SecretAlreadyExists` becomes `AlreadyExists`
 * (I6); `LinkFailed` (a link's target could not be checked, L4) becomes
 * `LinkTargetFailed`; every other provider error becomes `SinkUnavailable`.
 * Their messages are fixed: provider errors carry no value either, but a
 * `LinkFailed` names the field, and intake reports none of it.
 *
 * `references` is the provider's own syntax (L3): intake parses every
 * submitted reference with it and offers linking only when it is set.
 * Links are passed to `put` only when there are any (L1).
 */
export const sinkLayer: Layer.Layer<SecretSink, never, SecretProvider> = Layer.effect(
  SecretSink,
  Effect.gen(function* () {
    const provider = yield* SecretProvider
    return SecretSink.of({
      references: provider.references,
      store: (name, fields, options) =>
        provider
          .put(name, fields, {
            overwrite: options.overwrite,
            ...(options.links === undefined || options.links.length === 0
              ? {}
              : { links: options.links }),
          })
          .pipe(
            Effect.mapError((error) =>
              error._tag === "SecretAlreadyExists"
                ? new AlreadyExists({ secret: name })
                : error._tag === "LinkFailed"
                  ? new LinkTargetFailed()
                  : new SinkUnavailable(),
            ),
          ),
    })
  }),
)

/** `IntakePage` -> the localhost form from `src/ui`. */
export const pageLayer: Layer.Layer<IntakePage> = Layer.succeed(
  IntakePage,
  IntakePage.of({ render: (input) => renderLocalPage(input) }),
)

/**
 * `IntakeListener` on Bun's HTTP server (I3, I7). `src/intake` stays
 * platform-neutral; tests running under Node provide their own listener
 * (`test/support/intake/node-listener.ts`).
 */
export const intakeListenerBun: Layer.Layer<IntakeListener> = Layer.succeed(
  IntakeListener,
  IntakeListener.of({
    listen: BunHttpServer.make({
      hostname: LISTEN.hostname,
      port: LISTEN.port,
      // Bun's own defaults are 0 (no idle timeout, via Effect) and 128 MiB.
      idleTimeout: LISTEN.idleTimeoutSeconds,
      maxRequestBodySize: LISTEN.maxRequestBodyBytes,
      // The server stops only after the latest expiry of every URL it handed
      // out (or when the process exits); a request still in flight then has
      // nothing left to do. LISTEN.maxHeaderBytes cannot be passed here: see
      // its comment (Bun's process-wide default is the same 16 KiB).
      gracefulShutdownTimeout: "1 second",
    }),
  }),
)

/**
 * The guarded provider and runner (X5, X6): the per-user lock opened at
 * startup and the Linux descendant sweep around every `op` call and run.
 */
const guarded = (settings: ServerSettings) =>
  Layer.unwrap(
    Effect.sync(() => Exclusive.layer({ lock: userLock(), clear: () => clearDescendants() })),
  ).pipe(
    Layer.provide(
      Layer.mergeAll(
        OnePassword.layer({ vault: settings.vault, linkVaults: settings.linkVaults }),
        Runner.layer(),
      ),
    ),
  )

/**
 * Sessions and the localhost server. Their finalizers end pending sessions
 * (cancelled) and close the listener when the server stops (stdin closed,
 * SIGINT/SIGTERM/SIGHUP, fatal error).
 */
const intake = IntakeServer.layer.pipe(
  Layer.provideMerge(IntakeSessions.layer),
  Layer.provide(Layer.mergeAll(sinkLayer, pageLayer, intakeListenerBun)),
)

/**
 * The whole server over the given `Stdio` (the protocol's, from `main.ts`).
 * Needs the platform services (`BunServices`).
 */
export const serverLayer = (
  settings: ServerSettings,
  stdio: Layer.Layer<Stdio.Stdio, never, Stdio.Stdio>,
) => {
  const services = Layer.mergeAll(
    intake,
    Approval.layer({ timeout: settings.approvalTimeout }),
  ).pipe(Layer.provideMerge(guarded(settings)))
  return McpServerLive.layerStdio({
    vault: settings.vault,
    ttl: settings.intakeTtl,
    wait: settings.intakeWait,
    passEnv: settings.passEnv,
    defaultCwd: () => process.cwd(),
    parentEnv: () => process.env,
  }).pipe(Layer.provide(services), Layer.provide(stdio))
}

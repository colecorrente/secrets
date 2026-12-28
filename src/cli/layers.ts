import { join } from "node:path"
/**
 * The layer graph of `secrets mcp`: the one place the services are chosen
 * and wired. Everything below takes its dependencies as services or plain
 * configuration; only this module knows which providers exist (the enabled
 * ones of the local store and 1Password), the platform is Bun, and the guard uses the per-user lock and the descendant
 * sweep opened by `startup.ts`.
 *
 * ```
 * McpServer (stdio)  tools: secrets_list, run, secret_request, secret_submit
 *   <- Approval (form elicitation, C1; the gate, C6; asks the guard whether leftovers are gone)
 *   <- IntakeServer + IntakeSessions (I1-I7)
 *        <- SecretSink -> SecretRegistry.put               (sinkLayer)
 *        <- IntakePage -> ui's renderLocalPage             (pageLayer)
 *        <- IntakeListener -> Bun's HTTP server            (intakeListenerBun)
 *   <- sweep fiber: SecretRegistry.sweep at start and every 10 minutes (T4)
 *   <- SecretRegistry over the guarded providers, and the guarded Runner
 *        <- Exclusive (X5, X6): one guard instance for all of them
 *             <- the enabled providers (LocalStore, OnePassword (op)) and Runner
 * ```
 *
 * One registry over the guarded providers serves the tools and intake's sink
 * alike, so a store takes the same lock as `op` calls and runs (X6).
 */
import { BunHttpServer } from "@effect/platform-bun"
import { Duration, Effect, Layer, Schedule, type Stdio } from "effect"
import * as Approval from "../approval/Approval.ts"
import { LOCAL_SWEEP_INTERVAL_SECONDS } from "../domain/limits.ts"
import * as Exclusive from "../guard/Exclusive.ts"
import {
  AlreadyExists,
  LinkTargetFailed,
  SinkUnavailable,
  SinkUnconfirmed,
} from "../intake/errors.ts"
import { IntakeListener, LISTEN } from "../intake/IntakeListener.ts"
import * as IntakeServer from "../intake/IntakeServer.ts"
import * as IntakeSessions from "../intake/IntakeSessions.ts"
import { IntakePage, SecretSink } from "../intake/ports.ts"
import * as McpServerLive from "../mcp/server.ts"
import { clearDescendants, isLeftRunning } from "../process/reaper.ts"
import { stopRunning } from "../process/shutdown.ts"
import { userLock } from "../process/userLock.ts"
import * as LocalStore from "../provider/local/LocalStore.ts"
import { OP_RESERVED_ENV } from "../provider/onepassword/env.ts"
import * as OnePassword from "../provider/onepassword/OnePassword.ts"
import * as Registry from "../provider/Registry.ts"
import * as Runner from "../runner/Runner.ts"
import { renderLocalPage } from "../ui/index.ts"
import { DEFAULT_VAULT, type ServerSettings } from "./config.ts"

/**
 * `SecretSink` -> `SecretRegistry.put`. The registry's providers must be the
 * guarded ones, so a store never overlaps a running command or another `op`
 * call (X6). The lock is taken by `put` itself, i.e. only once the user has
 * submitted: never while waiting for the user. The secret goes to the store
 * the user chose (`options.storage`, checked by intake against the session's
 * offer, I11), with the lifetime chosen for a store that expires; the
 * registry refuses a store that is not enabled and a name another store
 * holds (P5). `SecretAlreadyExists` becomes `AlreadyExists`
 * (I6); `LinkFailed` (a link's target could not be checked, L4) becomes
 * `LinkTargetFailed`; a store that may have happened (`unconfirmed`) becomes
 * `SinkUnconfirmed`; every other provider error becomes `SinkUnavailable`.
 * Their messages are fixed: provider errors carry no value either, but a
 * `LinkFailed` names the field, and intake reports none of it.
 *
 * `referencesFor` is each store's own syntax (L3): intake parses every
 * submitted reference with it and offers linking only when it is set.
 * Links are passed to `put` only when there are any (L1).
 *
 * `providers` and `defaultProvider` are the registry's enabled stores, from
 * which every intake session fixes its storage offer (I11): the user, never
 * the agent, picks among them in the form.
 */
export const sinkLayer: Layer.Layer<SecretSink, never, Registry.SecretRegistry> = Layer.effect(
  SecretSink,
  Effect.gen(function* () {
    const secrets = yield* Registry.SecretRegistry
    return SecretSink.of({
      referencesFor: (id) => secrets.referencesFor(id),
      providers: secrets.providers.map((p) => ({
        id: p.id,
        label: p.label,
        location: p.location,
        expiry: p.expiry,
      })),
      defaultProvider: secrets.defaultProvider,
      store: (name, fields, options) =>
        secrets
          .put(options.storage.provider, name, fields, {
            overwrite: options.overwrite,
            ...(options.links === undefined || options.links.length === 0
              ? {}
              : { links: options.links }),
            ...(options.storage.ttlSeconds === undefined
              ? {}
              : { ttlSeconds: options.storage.ttlSeconds }),
          })
          .pipe(
            Effect.mapError((error) =>
              error._tag === "SecretAlreadyExists"
                ? new AlreadyExists({ secret: name })
                : error._tag === "LinkFailed"
                  ? new LinkTargetFailed()
                  : error._tag === "ProviderUnavailable" && error.reason === "unconfirmed"
                    ? new SinkUnconfirmed()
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
 * T1, section 5 of the store design: the local store is `store` inside the
 * per-user lock directory, so servers that share a store share the lock
 * (X6). In a runtime directory (shared with other programs) it goes one
 * level deeper, under `secrets/`. Not configurable (P6).
 */
export const localStoreDir = (lock: { readonly path: string; readonly runtimeDir: boolean }) =>
  lock.runtimeDir ? join(lock.path, "secrets", "store") : join(lock.path, "store")

/**
 * The enabled providers, unguarded, in `SECRETS_PROVIDERS` order. Only these
 * are constructed: with 1Password off, `OnePassword.make` never runs and
 * `op` is never started. The local store needs the per-user lock opened at
 * startup (its directory is inside it); without it, it fails closed.
 */
const enabledProviders = (settings: ServerSettings) =>
  Effect.forEach(settings.providers, (id) => {
    if (id === "onepassword") {
      return OnePassword.make({
        vault: settings.vault ?? DEFAULT_VAULT,
        linkVaults: settings.linkVaults,
      })
    }
    const lock = userLock()
    const uid = process.getuid?.()
    return lock === undefined || uid === undefined
      ? Effect.fail(LocalStore.storeUnavailable())
      : LocalStore.make({ dir: localStoreDir(lock), uid, ttl: settings.localTtl })
  })

/**
 * The secret registry over the guarded providers, the guarded runner (X5,
 * X6), and the approval service, whose prompts the guard's leftover check
 * precedes (C6): one guard instance (the per-user lock opened at startup and
 * the Linux descendant sweep) around every provider call and run. Only the
 * registry is exposed, never a provider itself. X3: the registry always
 * reserves 1Password's variables, whether or not 1Password is enabled.
 * `lock`: that lock as the guard takes it; the store commands pass one that
 * also says when it is waited for (`commands/waiting.ts`).
 */
export const guarded = (
  settings: ServerSettings,
  lock: Exclusive.CrossProcessLock | undefined = userLock(),
) =>
  Layer.unwrap(
    Effect.gen(function* () {
      const guards = yield* Exclusive.makeGuards({
        lock,
        clear: () => clearDescendants(),
        stop: stopRunning,
      })
      const providers = (yield* enabledProviders(settings)).map(guards.provider)
      const registry = yield* Registry.make(providers, {
        defaultProvider: settings.defaultProvider,
        reservedEnv: OP_RESERVED_ENV,
        stopsEveryCall: (error) => error instanceof Exclusive.ProviderGuardRefused,
      })
      const runner = guards.runner(yield* Runner.Runner)
      return Layer.mergeAll(
        Layer.succeed(Registry.SecretRegistry, Registry.SecretRegistry.of(registry)),
        Layer.succeed(Runner.Runner, runner),
        Approval.layer({ timeout: settings.approvalTimeout, cleared: guards.cleared }),
      )
    }),
  ).pipe(Layer.provide(Runner.layer({ isLeftRunning: (pgid) => isLeftRunning(pgid) })))

/**
 * T4: every provider's sweep (expired entries, a crash's temporary files),
 * through the registry and so under the per-user lock (X6): once at start,
 * then every `LOCAL_SWEEP_INTERVAL_SECONDS`, in a fiber that lives as long
 * as the server. A failed sweep is logged by the registry and retried at the
 * next interval.
 */
export const sweepLayer: Layer.Layer<never, never, Registry.SecretRegistry> = Layer.effectDiscard(
  Effect.gen(function* () {
    const secrets = yield* Registry.SecretRegistry
    yield* Effect.forkScoped(
      Effect.repeat(secrets.sweep, Schedule.spaced(Duration.seconds(LOCAL_SWEEP_INTERVAL_SECONDS))),
    )
  }),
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
  const services = Layer.mergeAll(intake, sweepLayer).pipe(Layer.provideMerge(guarded(settings)))
  return McpServerLive.layerStdio({
    // The stores (labels, 1Password's vault, expiry) come from the registry.
    ttl: settings.intakeTtl,
    wait: settings.intakeWait,
    passEnv: settings.passEnv,
    defaultCwd: () => process.cwd(),
    parentEnv: () => process.env,
  }).pipe(Layer.provide(services), Layer.provide(stdio))
}

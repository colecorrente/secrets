/**
 * The `secrets` command: `secrets mcp` serves MCP over stdio; `secrets add`,
 * `list` and `remove` manage the local store from the user's terminal
 * (`commands/`, T9).
 *
 * Loaded after `startup.ts` (see `bin.ts`), which has already refused unsafe
 * runtime variables, installed the fatal-error handlers, taken stdout over,
 * hardened the process (X6) and opened the per-user lock. This module reads
 * top to bottom as: parse the command line, resolve the settings
 * (`config.ts`), build the layers (`layers.ts`), run until stdin closes or a
 * shutdown is requested.
 *
 * stdout carries MCP frames and nothing else: every other writer already
 * lands on stderr, and the transport writes through the private handle from
 * `protocolOutput()`. Logs go to stderr and never include values (S1).
 */
import { BunRuntime, BunServices } from "@effect/platform-bun"
import { Effect, Layer, Logger, PlatformError, References, Sink, Stdio, Stream } from "effect"
import { Command } from "effect/cli"
import { beginShutdown } from "../process/shutdown.ts"
import { type ProtocolOutput, protocolOutput } from "../process/stdoutGuard.ts"
import { VERSION } from "../version.ts"
import { addCommand } from "./commands/add.ts"
import { listCommand } from "./commands/list.ts"
import { removeCommand } from "./commands/remove.ts"
import { commandIoLive } from "./commands/shared.ts"
import { cliConfigLayer, presenterLayer, usageExitCode } from "./commands/usage.ts"
import { readConfig, resolveSettings, type ServerSettings } from "./config.ts"
import { serverLayer } from "./layers.ts"
import { reportEnd, Shutdown, StdoutNotGuarded } from "./serverEnd.ts"
import { reapingSpawner } from "./spawner.ts"
import { onFatal } from "./startup.ts"

/**
 * `Stdio` whose stdout is the protocol's private handle. stdin and stderr
 * are the platform's.
 */
const layerProtocolStdio = (out: ProtocolOutput): Layer.Layer<Stdio.Stdio, never, Stdio.Stdio> =>
  Layer.effect(
    Stdio.Stdio,
    Effect.gen(function* () {
      const base = yield* Stdio.Stdio
      const writeChunk = (chunk: string | Uint8Array) =>
        Effect.tryPromise({
          try: () => out.write(chunk),
          catch: () =>
            PlatformError.systemError({ _tag: "Unknown", module: "Stdio", method: "stdout" }),
        })
      return Stdio.make({
        args: base.args,
        // At the end of stdin at once, not when the last output is flushed (X5).
        // A read error is the end as well: a client whose socket was both
        // stdin and stdout leaves one when it goes with output unread.
        stdin: base.stdin.pipe(
          Stream.catchCause(() => Stream.empty),
          Stream.onEnd(Effect.sync(beginShutdown)),
        ),
        stdinIsTerminal: base.stdinIsTerminal,
        stdoutIsTerminal: Effect.succeed(false),
        stderrIsTerminal: base.stderrIsTerminal,
        stdout: () => Sink.forEach(writeChunk),
        stderr: (options) => base.stderr(options),
      })
    }),
  )

/**
 * Completes with a `Shutdown` failure on SIGHUP (the terminal or client went
 * away; Bun's default would exit without running finalizers, leaving a
 * running command's process group alive) or on an uncaught error reported by
 * `startup.ts`. SIGINT and SIGTERM are handled by `runMain` (interrupt, exit
 * 130). Either way the server's scope closes: running commands are killed.
 *
 * X5: each of these also stops them at once (`process/shutdown.ts`), before
 * any finalizer runs. The handlers are never taken off: clients send several
 * signals, and one that came while the finalizers run would then end the
 * process by its default action.
 */
const shutdownRequested = Effect.callback<never, Shutdown>((resume) => {
  process.on("SIGINT", beginShutdown)
  process.on("SIGTERM", beginShutdown)
  process.on("SIGHUP", () => {
    beginShutdown()
    resume(Effect.fail(new Shutdown({ reason: "SIGHUP", code: 129 })))
  })
  // Fatal errors and the other terminating signals (startup.ts).
  onFatal((reason, code) => resume(Effect.fail(new Shutdown({ reason, code }))))
})

/**
 * What the start-up log says about the resolved settings: the enabled
 * stores, the default store, and the vault only when 1Password is enabled.
 * Names only, nothing secret.
 */
const startupFacts = (settings: ServerSettings) => ({
  providers: settings.providers.join(","),
  defaultProvider: settings.defaultProvider,
  ...(settings.vault === undefined ? {} : { vault: settings.vault }),
})

const mcp = Command.make("mcp", {}, () =>
  Effect.gen(function* () {
    const out = protocolOutput()
    if (out === undefined) return yield* new StdoutNotGuarded()
    const config = yield* readConfig
    const settings = yield* resolveSettings(config)
    const server = serverLayer(settings, layerProtocolStdio(out))
    // Logged once the server is built, so a refusal to start is the only line.
    const serve = Effect.scoped(
      Effect.gen(function* () {
        yield* Layer.build(server)
        // Whatever else ends the server: before its other finalizers.
        yield* Effect.addFinalizer(() => Effect.sync(beginShutdown))
        yield* Effect.logInfo("starting MCP server on stdio", startupFacts(settings))
        return yield* Effect.never
      }),
    )
    return yield* Effect.raceFirst(serve, shutdownRequested)
  }).pipe(reportEnd),
).pipe(Command.withDescription("Serve the secrets MCP server over stdio"))

const secrets = Command.make("secrets").pipe(
  Command.withDescription(
    "Let AI agents use your credentials without seeing them, from a local store or 1Password",
  ),
  Command.withSubcommands([mcp, addCommand, listCommand, removeCommand]),
)

secrets.pipe(
  Command.run({ version: VERSION }),
  usageExitCode,
  Effect.provide(presenterLayer),
  Effect.provide(cliConfigLayer),
  Effect.provideService(References.LogToStderr, true),
  Effect.provide(Logger.layer([Logger.consolePretty({ colors: false })])),
  Effect.provide(commandIoLive),
  Effect.provide(reapingSpawner.pipe(Layer.provideMerge(BunServices.layer))),
  BunRuntime.runMain,
)

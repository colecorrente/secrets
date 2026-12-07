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
import {
  Effect,
  Layer,
  Logger,
  PlatformError,
  References,
  Runtime,
  Schema,
  Sink,
  Stdio,
} from "effect"
import { Command } from "effect/cli"
import { type ProtocolOutput, protocolOutput } from "../process/stdoutGuard.ts"
import { VERSION } from "../version.ts"
import { addCommand } from "./commands/add.ts"
import { listCommand } from "./commands/list.ts"
import { removeCommand } from "./commands/remove.ts"
import { commandIoLive } from "./commands/shared.ts"
import { presenterLayer, usageExitCode } from "./commands/usage.ts"
import { readConfig, resolveSettings, type ServerSettings } from "./config.ts"
import { serverLayer } from "./layers.ts"
import { EXIT_UNSAFE, onFatal } from "./startup.ts"

/** The server stopped because of a signal or an internal error. Fixed text only. */
class Shutdown extends Schema.TaggedError<Shutdown>()("Shutdown", {
  reason: Schema.String,
  code: Schema.Number,
}) {
  override readonly [Runtime.errorExitCode]: number = this.code
  override get message(): string {
    return `shutting down: ${this.reason}`
  }
}

/** The stdout guard is not in place: refuse to serve (fail closed). */
class StdoutNotGuarded extends Schema.TaggedError<StdoutNotGuarded>()("StdoutNotGuarded", {}) {
  override readonly [Runtime.errorExitCode]: number = EXIT_UNSAFE
  override get message(): string {
    return "refusing to start: stdout is not reserved for the protocol"
  }
}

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
        stdin: base.stdin,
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
 */
const shutdownRequested = Effect.callback<never, Shutdown>((resume) => {
  const onHup = () => resume(Effect.fail(new Shutdown({ reason: "SIGHUP", code: 129 })))
  process.on("SIGHUP", onHup)
  // Fatal errors and the other terminating signals (startup.ts).
  const unregister = onFatal((reason, code) => resume(Effect.fail(new Shutdown({ reason, code }))))
  return Effect.sync(() => {
    process.off("SIGHUP", onHup)
    unregister()
  })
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
    yield* Effect.logInfo("starting MCP server on stdio", startupFacts(settings))
    const server = serverLayer(settings, layerProtocolStdio(out))
    return yield* Effect.raceFirst(Layer.launch(server), shutdownRequested)
  }),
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
  Effect.provideService(References.LogToStderr, true),
  Effect.provide(Logger.layer([Logger.consolePretty({ colors: false })])),
  Effect.provide(commandIoLive),
  Effect.provide(BunServices.layer),
  BunRuntime.runMain,
)

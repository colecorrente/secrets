/**
 * CLI entrypoint: `secrets mcp` serves MCP over stdio.
 *
 * stdout carries MCP frames and nothing else: startup.ts has already moved
 * every other writer to stderr, and the transport writes through the private
 * handle from `protocolOutput()`. Logs go to stderr and never include values
 * (S1). The process was hardened in startup.ts before this module loaded (X6).
 */
import { BunRuntime, BunServices } from "@effect/platform-bun"
import {
  Duration,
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
import * as Approval from "../approval/Approval.ts"
import * as McpServerLive from "../mcp/server.ts"
import * as OnePassword from "../provider/onepassword/OnePassword.ts"
import * as Runner from "../runner/Runner.ts"
import { VERSION } from "../version.ts"
import { AppConfig, MAX_APPROVAL_TIMEOUT_SECONDS, MIN_APPROVAL_TIMEOUT_SECONDS } from "./config.ts"
import * as Exclusive from "./exclusive.ts"
import { EXIT_SOFTWARE, EXIT_UNSAFE, onFatal } from "./startup.ts"
import { type ProtocolOutput, protocolOutput } from "./stdout-guard.ts"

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
 * startup.ts. SIGINT and SIGTERM are handled by `runMain` (interrupt, exit
 * 130). Either way the server's scope closes: running commands are killed.
 */
const shutdownRequested = Effect.callback<never, Shutdown>((resume) => {
  const onHup = () => resume(Effect.fail(new Shutdown({ reason: "SIGHUP", code: 129 })))
  process.on("SIGHUP", onHup)
  const unregister = onFatal((reason) =>
    resume(Effect.fail(new Shutdown({ reason, code: EXIT_SOFTWARE }))),
  )
  return Effect.sync(() => {
    process.off("SIGHUP", onHup)
    unregister()
  })
})

const mcp = Command.make("mcp", {}, () =>
  Effect.gen(function* () {
    const out = protocolOutput()
    if (out === undefined) return yield* new StdoutNotGuarded()
    const config = yield* AppConfig
    const approvalTimeout = Math.min(
      MAX_APPROVAL_TIMEOUT_SECONDS,
      Math.max(MIN_APPROVAL_TIMEOUT_SECONDS, config.approvalTimeoutSeconds),
    )
    yield* Effect.logInfo("starting MCP server on stdio", { vault: config.vault })
    const services = Layer.mergeAll(
      Exclusive.layer.pipe(
        Layer.provide(Layer.mergeAll(OnePassword.layer({ vault: config.vault }), Runner.layer)),
      ),
      Approval.layer({ timeout: Duration.seconds(approvalTimeout) }),
    )
    const server = McpServerLive.layerStdio.pipe(
      Layer.provide(services),
      Layer.provide(layerProtocolStdio(out)),
    )
    return yield* Effect.raceFirst(Layer.launch(server), shutdownRequested)
  }),
).pipe(Command.withDescription("Serve the secrets MCP server over stdio"))

const secrets = Command.make("secrets").pipe(
  Command.withDescription("Let AI agents use password-manager credentials without seeing them"),
  Command.withSubcommands([mcp]),
)

secrets.pipe(
  Command.run({ version: VERSION }),
  Effect.provideService(References.LogToStderr, true),
  Effect.provide(Logger.layer([Logger.consolePretty({ colors: false })])),
  Effect.provide(BunServices.layer),
  BunRuntime.runMain,
)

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
import { layerBun as intakeListenerBun } from "../intake/bun.ts"
import * as IntakeServer from "../intake/IntakeServer.ts"
import * as IntakeSessions from "../intake/IntakeSessions.ts"
import { pageLayer, sinkLayer } from "../mcp/intakePorts.ts"
import * as McpServerLive from "../mcp/server.ts"
import * as OnePassword from "../provider/onepassword/OnePassword.ts"
import * as Runner from "../runner/Runner.ts"
import { VERSION } from "../version.ts"
import {
  AppConfig,
  clamp,
  MAX_APPROVAL_TIMEOUT_SECONDS,
  MAX_INTAKE_TTL_SECONDS,
  MAX_INTAKE_WAIT_SECONDS,
  MIN_APPROVAL_TIMEOUT_SECONDS,
  MIN_INTAKE_TTL_SECONDS,
  MIN_INTAKE_WAIT_SECONDS,
} from "./config.ts"
import * as Exclusive from "./exclusive.ts"
import { EXIT_UNSAFE, onFatal } from "./startup.ts"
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
  // Fatal errors and the other terminating signals (startup.ts).
  const unregister = onFatal((reason, code) => resume(Effect.fail(new Shutdown({ reason, code }))))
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
    const approvalTimeout = clamp(
      config.approvalTimeoutSeconds,
      MIN_APPROVAL_TIMEOUT_SECONDS,
      MAX_APPROVAL_TIMEOUT_SECONDS,
    )
    const intakeTtl = clamp(config.intakeTtlSeconds, MIN_INTAKE_TTL_SECONDS, MAX_INTAKE_TTL_SECONDS)
    const intakeWait = clamp(
      config.intakeWaitSeconds,
      MIN_INTAKE_WAIT_SECONDS,
      MAX_INTAKE_WAIT_SECONDS,
    )
    yield* Effect.logInfo("starting MCP server on stdio", { vault: config.vault })
    // One exclusive provider for the tools and for intake's sink (X6): a
    // store takes the same lock as `op` calls and runs.
    const exclusive = Exclusive.layer.pipe(
      Layer.provide(Layer.mergeAll(OnePassword.layer({ vault: config.vault }), Runner.layer)),
    )
    // Sessions and the localhost server. Their finalizers end pending
    // sessions (cancelled) and close the listener when the server stops
    // (stdin closed, SIGINT/SIGTERM/SIGHUP, fatal error).
    const intake = IntakeServer.layer.pipe(
      Layer.provideMerge(IntakeSessions.layer),
      Layer.provide(Layer.mergeAll(sinkLayer, pageLayer, intakeListenerBun)),
    )
    const services = Layer.mergeAll(
      intake,
      Approval.layer({ timeout: Duration.seconds(approvalTimeout) }),
    ).pipe(Layer.provideMerge(exclusive))
    const server = McpServerLive.layerStdio({
      vault: config.vault,
      ttl: Duration.seconds(intakeTtl),
      wait: Duration.seconds(intakeWait),
      passEnv: config.passEnv,
    }).pipe(Layer.provide(services), Layer.provide(layerProtocolStdio(out)))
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

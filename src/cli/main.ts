/**
 * CLI entrypoint: `secrets mcp` serves MCP over stdio.
 *
 * stdout carries MCP frames and nothing else. Logs go to stderr and never
 * include values (S1).
 */
import { BunRuntime, BunServices } from "@effect/platform-bun"
import { Duration, Effect, Layer, Logger, References } from "effect"
import { Command } from "effect/cli"
import * as Approval from "../approval/Approval.ts"
import * as McpServerLive from "../mcp/server.ts"
import * as OnePassword from "../provider/onepassword/OnePassword.ts"
import * as Runner from "../runner/Runner.ts"
import { VERSION } from "../version.ts"
import { AppConfig, MAX_APPROVAL_TIMEOUT_SECONDS, MIN_APPROVAL_TIMEOUT_SECONDS } from "./config.ts"
import { guardStdout } from "./stdout-guard.ts"

const mcp = Command.make("mcp", {}, () =>
  Effect.gen(function* () {
    guardStdout()
    const config = yield* AppConfig
    const approvalTimeout = Math.min(
      MAX_APPROVAL_TIMEOUT_SECONDS,
      Math.max(MIN_APPROVAL_TIMEOUT_SECONDS, config.approvalTimeoutSeconds),
    )
    yield* Effect.logInfo("starting MCP server on stdio", { vault: config.vault })
    const services = Layer.mergeAll(
      OnePassword.layer({ vault: config.vault }),
      Approval.layer({ timeout: Duration.seconds(approvalTimeout) }),
      Runner.layer,
    )
    return yield* Layer.launch(McpServerLive.layerStdio.pipe(Layer.provide(services)))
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

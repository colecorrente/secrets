/**
 * CLI entrypoint: `secrets mcp` serves MCP over stdio.
 *
 * stdout carries MCP frames and nothing else. Logs go to stderr and never
 * include values (S1).
 */
import { BunRuntime, BunServices } from "@effect/platform-bun"
import { Effect, Layer, Logger, References } from "effect"
import { Command } from "effect/cli"
import * as McpServerLive from "../mcp/server.ts"
import * as OnePassword from "../provider/onepassword/OnePassword.ts"
import { VERSION } from "../version.ts"
import { AppConfig } from "./config.ts"
import { guardStdout } from "./stdout-guard.ts"

const mcp = Command.make("mcp", {}, () =>
  Effect.gen(function* () {
    guardStdout()
    const config = yield* AppConfig
    yield* Effect.logInfo("starting MCP server on stdio", { vault: config.vault })
    const provider = OnePassword.layer({ vault: config.vault })
    return yield* Layer.launch(McpServerLive.layerStdio.pipe(Layer.provide(provider)))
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

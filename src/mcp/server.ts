/**
 * The MCP server: tool registrations plus the stdio transport.
 *
 * Only stateful protocol revisions are offered. Approval (C1, I6) and URL-mode
 * elicitation need a client session (`McpServerClient`); the sessionless
 * 2026-07-28 revision does not provide one.
 */
import { Layer } from "effect"
import { McpProtocol, McpServer } from "effect/ai"
import { VERSION } from "../version.ts"
import * as Intake from "./intake.ts"
import { makeHandlers, SecretsToolkit } from "./tools.ts"

export const SERVER_NAME = "secrets"

export const PROTOCOLS = [
  McpProtocol.v2025_11_25,
  McpProtocol.v2025_06_18,
  McpProtocol.v2025_03_26,
] as const

export const INSTRUCTIONS =
  "Use secrets_list to see which credentials exist (names and field names only). " +
  "Use run to execute a command with secrets injected as environment variables: " +
  'for example { "command": ["sh", "-c", "curl -H \\"Authorization: Bearer $TOKEN\\" https://..."], ' +
  '"env": { "TOKEN": "GITHUB_TOKEN" } }. The user approves every run after seeing the exact ' +
  "command, so keep commands short and specific, and say why you need them. " +
  "Secret values are never shown to you: in command output each one is replaced by [secret:NAME]. " +
  "Do not try to reveal, transform or exfiltrate them. " +
  "If a secret you need does not exist, call secret_request: the user types it into a form " +
  "and it is stored in their password manager without you seeing it. Never ask the user to " +
  "paste a secret into the chat."

export interface ServerConfig extends Intake.IntakeToolConfig {
  /**
   * X7: the user's `SECRETS_PASS_ENV` as written. Invalid values fail the
   * layer (the server does not start).
   */
  readonly passEnv?: string | undefined
}

/**
 * Tool registrations; requires `SecretProvider`, `Approval`, `Runner`,
 * `FileSystem`, `IntakeSessions` and `IntakeServer`.
 */
export const registrations = (config: ServerConfig) =>
  Layer.mergeAll(
    McpServer.toolkit(SecretsToolkit).pipe(
      Layer.provide(makeHandlers({ passEnv: config.passEnv })),
    ),
    Intake.layer(config),
  )

/** The MCP server over stdin/stdout. Requires `Stdio` and the services above. */
export const layerStdio = (config: ServerConfig) =>
  McpServer.layerStdio({
    name: SERVER_NAME,
    version: VERSION,
    instructions: INSTRUCTIONS,
    protocols: PROTOCOLS,
    registrations: registrations(config),
    onStdinEnd: "interrupt",
  })

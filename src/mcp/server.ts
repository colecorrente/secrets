/**
 * The MCP server: tool registrations plus the stdio transport.
 *
 * Only stateful protocol revisions are offered. Approval (C1) will use
 * `McpServer.elicit`, which needs a client session (`McpServerClient`); the
 * sessionless 2026-07-28 revision does not provide one.
 */
import { Layer } from "effect"
import { McpProtocol, McpServer } from "effect/ai"
import { VERSION } from "../version.ts"
import { SecretsToolkit, SecretsToolkitHandlers } from "./tools.ts"

export const SERVER_NAME = "secrets"

export const PROTOCOLS = [
  McpProtocol.v2025_11_25,
  McpProtocol.v2025_06_18,
  McpProtocol.v2025_03_26,
] as const

export const INSTRUCTIONS =
  "Use secrets_list to see which credentials exist (names and field names only). " +
  "Secret values are never shown to you."

/** Tool registrations; requires `SecretProvider`. */
export const registrations = McpServer.toolkit(SecretsToolkit).pipe(
  Layer.provide(SecretsToolkitHandlers),
)

/** The MCP server over stdin/stdout. Requires `Stdio` and `SecretProvider`. */
export const layerStdio = McpServer.layerStdio({
  name: SERVER_NAME,
  version: VERSION,
  instructions: INSTRUCTIONS,
  protocols: PROTOCOLS,
  registrations,
  onStdinEnd: "interrupt",
})

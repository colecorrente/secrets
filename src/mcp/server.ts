/**
 * The MCP server: tool registrations plus the stdio transport.
 *
 * Two registration styles, on purpose:
 *
 * - `secrets_list` and `run` go through a `Toolkit` (`tools.ts`): their
 *   failures are a `SecretsToolError`, which suits tools whose arguments carry
 *   no value. `run` gets its arguments as they were sent and checks them by
 *   hand (C3, `checkRunRequest`).
 * - `secret_request` and `secret_submit` come from a raw tool source
 *   (`McpServer.addToolSource`, `intake/index.ts`). `secret_submit` takes what
 *   the user entered only sealed (I12), but a caller may send it values in the
 *   clear, and a `SchemaError` can quote its input, so both handlers parse
 *   their raw arguments by hand. `secret_request`'s result also needs `_meta`
 *   (I5), which a Toolkit result cannot carry, and what is listed of them
 *   depends on the client.
 *
 * The server speaks MCP 2026-07-28 and the three revisions before it, on one
 * connection if the client mixes them. They differ in how a question reaches
 * the user (C1, I6, L1, the localhost form's link), and only there: in the
 * older ones the server sends the client a request, in 2026-07-28 the call
 * ends with the question and a second call brings the answer. `bridge.ts`
 * gives every tool the right way to ask.
 */
import { Effect, Layer } from "effect"
import { McpProtocol, McpServer } from "effect/ai"
import { COMMAND_SHOWN_WHOLE_CHARS } from "../approval/prompt.ts"
import { VERSION } from "../version.ts"
import { type Bridge, makeBridge } from "./bridge.ts"
import * as Intake from "./intake/index.ts"
import { unpredictableIds } from "./requestIds.ts"
import type { RunToolConfig } from "./run.ts"
import { makeHandlers, SecretsToolkit } from "./tools.ts"

export const SERVER_NAME = "secrets"

/**
 * The newest first. The older ones send requests of their own, each with an
 * unpredictable id (C6, `requestIds.ts`).
 */
const protocols = (bridge: Bridge) =>
  [
    bridge.protocol,
    unpredictableIds(McpProtocol.v2025_11_25),
    unpredictableIds(McpProtocol.v2025_06_18),
    unpredictableIds(McpProtocol.v2025_03_26),
  ] as const

/** The example `run` in the instructions: the value goes to curl's stdin, never into arguments. */
const EXAMPLE_RUN = {
  command: [
    "sh",
    "-c",
    `printf 'Authorization: Bearer %s' "$TOKEN" | curl -H @- https://api.github.com/user`,
  ],
  env: { TOKEN: "GITHUB_TOKEN" },
}

export const INSTRUCTIONS =
  "Use secrets_list to see which credentials exist (names and field names only). " +
  "Use run to execute a command with secrets injected as environment variables: " +
  `for example ${JSON.stringify(EXAMPLE_RUN)}. Never put a secret variable in a program's ` +
  "arguments, which other programs can read while it runs: pass it on standard input, as here " +
  "(printf is built into sh), or let the program read the variable itself. The user approves " +
  "every run after seeing the exact command, so keep commands short and specific, and say why " +
  `you need them. A command of up to about ${COMMAND_SHOWN_WHOLE_CHARS} characters is shown to ` +
  "the user whole; a longer one may be hard for them to check. " +
  "Secret values are never shown to you: in command output each one is replaced by [secret:NAME]. " +
  "Do not try to reveal, transform or exfiltrate them. " +
  "If a secret you need does not exist, call secret_request: the user types it into a form " +
  "and chooses where it is kept and for how long, without you seeing it. Never ask the user " +
  "to paste a secret into the chat."

/** Everything the tools are configured with (resolved by `cli/config.ts`). */
export interface ServerConfig extends Intake.IntakeToolConfig, RunToolConfig {}

/**
 * Tool registrations; requires `SecretRegistry`, `Approval`, `Runner`,
 * `FileSystem`, `IntakeSessions` and `IntakeServer`.
 */
export const registrations = (config: ServerConfig) =>
  Layer.mergeAll(
    McpServer.toolkit(SecretsToolkit).pipe(Layer.provide(makeHandlers(config))),
    Intake.layer(config),
  )

/**
 * The MCP server over stdin/stdout. Requires `Stdio` and the services above.
 * The bridge is made first, so its scope closes after the server has stopped:
 * no call can start new work then, and what still waits for an answer is
 * stopped before the services it uses.
 */
export const layerStdio = (config: ServerConfig) =>
  Layer.unwrap(
    Effect.map(makeBridge, (bridge) => {
      const registry = Layer.effect(
        McpServer.McpServer,
        Effect.map(McpServer.McpServer, bridge.registry),
      )
      return McpServer.layerStdio({
        name: SERVER_NAME,
        version: VERSION,
        instructions: INSTRUCTIONS,
        protocols: protocols(bridge),
        registrations: registrations(config).pipe(Layer.provide(registry)),
        onStdinEnd: "interrupt",
      })
    }),
  )

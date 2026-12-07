/**
 * Secret intake over MCP: registers `secret_request` (model-visible,
 * `request.ts`), `secret_submit` (app-only, `submit.ts`) and the MCP App
 * resource `ui://secrets/intake` (`descriptors.ts`).
 *
 * The user types a new secret into a form; the value goes from the form to
 * the password manager and never through the model (I2, I8).
 *
 * Both tools are added with `McpServer.addTool`, not a `Toolkit` (why: see
 * `../server.ts`); both handlers take the raw arguments and parse them by
 * hand (`args.ts`).
 */
import { Context, Duration, Effect, Layer } from "effect"
import { type McpSchema, McpServer } from "effect/ai"
import { Approval } from "../../approval/Approval.ts"
import { INTAKE_TTL_DEFAULT_SECONDS, INTAKE_WAIT_DEFAULT_SECONDS } from "../../domain/limits.ts"
import { IntakeServer } from "../../intake/IntakeServer.ts"
import { IntakeSessions } from "../../intake/IntakeSessions.ts"
import { SecretRegistry } from "../../provider/Registry.ts"
import { intakeAppResourceContents } from "../../ui/index.ts"
import { appResource, requestTool, submitTool } from "./descriptors.ts"
import { makeRequestHandler } from "./request.ts"
import { handleSubmitSafely } from "./submit.ts"

export interface IntakeToolConfig {
  /** The configured vault, for the overwrite prompt and the no-capability guidance. */
  readonly vault: string
  /** Session lifetime (default 10 minutes; `IntakeSessions` refuses outside 1 s..30 min). */
  readonly ttl?: Duration.Input
  /** URL mode: how long the tool call waits for the user before returning `pending`. */
  readonly wait?: Duration.Input
}

const DEFAULT_WAIT = Duration.seconds(INTAKE_WAIT_DEFAULT_SECONDS)

const DEFAULT_TTL = Duration.seconds(INTAKE_TTL_DEFAULT_SECONDS)

/** Registers the two tools and the App resource. */
export const register = (config: IntakeToolConfig) =>
  Effect.gen(function* () {
    const registry = yield* McpServer.McpServer
    const secrets = yield* SecretRegistry
    const sessions = yield* IntakeSessions
    const server = yield* IntakeServer
    const approval = yield* Approval
    const layerScope = yield* Effect.scope
    /** L1: the link prompt's legend names the default store's syntax. */
    const label = secrets.referencesFor(secrets.defaultProvider)?.label ?? "secret reference"
    const handleRequest = makeRequestHandler({
      registry,
      secrets,
      sessions,
      server,
      approval,
      layerScope,
      vault: config.vault,
      label,
      ttl: Duration.fromInputUnsafe(config.ttl ?? DEFAULT_TTL),
      wait: Duration.fromInputUnsafe(config.wait ?? DEFAULT_WAIT),
    })

    yield* registry.addTool({
      tool: requestTool,
      annotations: Context.empty(),
      handle: handleRequest,
    })
    yield* registry.addTool({
      tool: submitTool,
      annotations: Context.empty(),
      handle: (input: unknown) =>
        handleSubmitSafely({ sessions, approval, vault: config.vault, label }, input),
    })
    yield* registry.addResource({
      resource: appResource,
      annotations: Context.empty(),
      handle: Effect.succeed(intakeAppResourceContents as unknown as McpSchema.ReadResourceResult),
    })
  })

/**
 * The registrations. Requires `McpServer`, `SecretRegistry` (over the
 * guarded providers), `IntakeSessions`, `IntakeServer` and `Approval`.
 */
export const layer = (config: IntakeToolConfig) => Layer.effectDiscard(register(config))

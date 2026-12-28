/**
 * Secret intake over MCP: registers `secret_request` (model-visible,
 * `request.ts`), `secret_submit` (app-only, `submit.ts`) and the MCP App
 * resource `ui://secrets/intake` (`descriptors.ts`).
 *
 * A client sees of the App only what it can use: `secret_submit`, the App's
 * place in `secret_request`'s description and the resource are listed only for
 * one that supports MCP Apps. What the client supports comes with every
 * request in MCP 2026-07-28 and with the session before, so the lists are made
 * per request; they go out as private and stale at once, Effect's default, and
 * must stay so. Nothing is protected by this (I5: the token is): a call and a
 * read work as ever.
 *
 * The user types a new secret into a form and chooses there where it is
 * kept (I11); the value goes from the form to that store and never through
 * the model (I2, I8).
 *
 * Both tools come from one tool source, since a registered tool has the same
 * description for everyone, and not from a `Toolkit` (why: see `../server.ts`);
 * both handlers take the raw arguments and parse them by hand (`args.ts`).
 */
import { Context, Duration, Effect, Layer } from "effect"
import { McpSchema, McpServer } from "effect/ai"
import { Approval } from "../../approval/Approval.ts"
import { INTAKE_TTL_DEFAULT_SECONDS, INTAKE_WAIT_DEFAULT_SECONDS } from "../../domain/limits.ts"
import { IntakeServer } from "../../intake/IntakeServer.ts"
import { IntakeSessions } from "../../intake/IntakeSessions.ts"
import { SecretRegistry } from "../../provider/Registry.ts"
import { intakeAppResourceContents, SUBMIT_TOOL_NAME } from "../../ui/index.ts"
import { supportsMcpApps } from "./capabilities.ts"
import { appResource, intakeTools, REQUEST_TOOL_NAME } from "./descriptors.ts"
import { makeRequestHandler } from "./request.ts"
import { handleSubmitSafely } from "./submit.ts"

export interface IntakeToolConfig {
  /** Session lifetime (default 10 minutes; `IntakeSessions` refuses outside 1 s..30 min). */
  readonly ttl?: Duration.Input
  /** URL mode: how long the tool call waits for the user before returning `pending`. */
  readonly wait?: Duration.Input
}

const DEFAULT_WAIT = Duration.seconds(INTAKE_WAIT_DEFAULT_SECONDS)

const DEFAULT_TTL = Duration.seconds(INTAKE_TTL_DEFAULT_SECONDS)

/** Registers the two tools. */
const registerTools = (config: IntakeToolConfig) =>
  Effect.gen(function* () {
    const registry = yield* McpServer.McpServer
    const secrets = yield* SecretRegistry
    const sessions = yield* IntakeSessions
    const server = yield* IntakeServer
    const approval = yield* Approval
    const layerScope = yield* Effect.scope
    const handleRequest = makeRequestHandler({
      secrets,
      sessions,
      server,
      approval,
      layerScope,
      ttl: Duration.fromInputUnsafe(config.ttl ?? DEFAULT_TTL),
      wait: Duration.fromInputUnsafe(config.wait ?? DEFAULT_WAIT),
    })

    yield* registry.addToolSource({
      owns: (name) => name === REQUEST_TOOL_NAME || name === SUBMIT_TOOL_NAME,
      list: Effect.map(McpSchema.McpRequestContext, ({ clientCapabilities }) =>
        intakeTools(clientCapabilities),
      ),
      call: (name, input) =>
        name === SUBMIT_TOOL_NAME
          ? handleSubmitSafely({ sessions, approval, secrets }, input)
          : handleRequest(input),
    })
  })

/** Leaves what it is provided to out of `resources/list` for a client without MCP Apps. */
const listedForApps = McpServer.visibility(({ method, requestContext }) =>
  Effect.succeed(method !== "resources/list" || supportsMcpApps(requestContext.clientCapabilities)),
)

/** Registers the App resource. */
const registerApp = Effect.gen(function* () {
  const registry = yield* McpServer.McpServer
  yield* registry.addResource({
    resource: appResource,
    annotations: Context.empty(),
    services: yield* Effect.context<never>(),
    handle: Effect.succeed(intakeAppResourceContents as unknown as McpSchema.ReadResourceResult),
  })
})

/**
 * The registrations. Requires `McpServer`, `SecretRegistry` (over the
 * guarded providers), `IntakeSessions`, `IntakeServer` and `Approval`.
 */
export const layer = (config: IntakeToolConfig) =>
  Layer.merge(
    Layer.effectDiscard(registerTools(config)),
    Layer.effectDiscard(registerApp).pipe(Layer.provide(listedForApps.layer)),
  )

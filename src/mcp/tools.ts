/**
 * MCP tool definitions and handlers.
 *
 * Tool results and errors are what the model sees, so neither may carry a
 * secret value (S1, S7). Handlers map provider errors to `SecretsToolError`,
 * whose message is built only from fixed text and validated names.
 */
import { Effect, Schema } from "effect"
import { Tool, Toolkit } from "effect/ai"
import { SecretProvider } from "../provider/SecretProvider.ts"
import { SecretsToolError, toToolError } from "./errors.ts"
import { makeRunHandler, Run, type RunToolConfig } from "./run.ts"

export { SecretsToolError, toToolError } from "./errors.ts"

export const FieldSummary = Schema.Struct({
  name: Schema.String,
  sensitive: Schema.Boolean,
})

export const SecretSummary = Schema.Struct({
  name: Schema.String,
  /** Best-effort hint from metadata (S8); may be empty. `run` is authoritative. */
  fields: Schema.Array(FieldSummary),
  updatedAt: Schema.optional(Schema.String),
})

export const SecretsList = Tool.make("secrets_list", {
  description:
    "List the secrets available to `run`: names, known fields (name and whether the value is " +
    "sensitive) and last-updated times. Never returns values. Field lists are a hint and may be " +
    "empty for items created outside this tool. Reference a secret as NAME (its `value` field, " +
    "or the item's primary secret) or NAME.field.",
  success: Schema.Struct({ secrets: Schema.Array(SecretSummary) }),
  failure: SecretsToolError,
})
  .annotate(Tool.Readonly, true)
  .annotate(Tool.Destructive, false)
  .annotate(Tool.Idempotent, true)
  .annotate(Tool.OpenWorld, false)

export const SecretsToolkit = Toolkit.make(SecretsList, Run)

/** Handlers; require `SecretProvider`, `Approval`, `Runner` and `FileSystem`. */
export const makeHandlers = (config: RunToolConfig = {}) =>
  SecretsToolkit.toLayer(
    Effect.gen(function* () {
      const provider = yield* SecretProvider
      const run = yield* makeRunHandler(config)
      return SecretsToolkit.of({
        secrets_list: () =>
          provider.list.pipe(
            Effect.map((secrets) => ({
              secrets: secrets.map((s) => ({
                name: s.name,
                fields: s.fields.map((f) => ({ name: f.name, sensitive: f.sensitive })),
                ...(s.updatedAt === undefined ? {} : { updatedAt: s.updatedAt }),
              })),
            })),
            Effect.mapError(toToolError),
          ),
        run: (params) => run(params),
      })
    }),
  )

export const SecretsToolkitHandlers = makeHandlers()

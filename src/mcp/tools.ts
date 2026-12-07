/**
 * The Toolkit tools: `secrets_list` and `run` (`run.ts`), with their handlers.
 *
 * Tool results and errors are what the model sees, so neither may carry a
 * secret value (S1, S7). Handlers map provider errors to `SecretsToolError`,
 * whose message is built only from fixed text and validated names. Why the
 * intake tools are not in this Toolkit: see `server.ts`.
 */
import { Effect, Schema } from "effect"
import { Tool, Toolkit } from "effect/ai"
import type { FieldMetadata } from "../domain/metadata.ts"
import { SecretProvider } from "../provider/SecretProvider.ts"
import { SecretsToolError, toToolError } from "./errors.ts"
import { makeRunHandler, Run, type RunToolConfig } from "./run.ts"

/**
 * One field as `secrets_list` shows it. A link (L3, L4) says only that it is
 * one (`linked`), never what it points to (S7): the reference could disclose
 * other vaults' item names and was possibly written by anyone who can write
 * the vault, so it is never put into the model's context. A link whose stored
 * reference cannot be read back or is not allowed also carries
 * `invalidLink`: every run that binds it is refused before the prompt.
 */
export const FieldSummary = Schema.Struct({
  name: Schema.String,
  sensitive: Schema.Boolean,
  linked: Schema.optional(Schema.Literal(true)),
  invalidLink: Schema.optional(Schema.Literal(true)),
})
export type FieldSummary = typeof FieldSummary.Type

/** S7: what a listed field may say; the reference of a link is dropped here. */
export const fieldSummary = (f: FieldMetadata): FieldSummary => ({
  name: f.name,
  sensitive: f.sensitive,
  ...(f.link === undefined ? {} : { linked: true as const }),
  ...(f.link === undefined || "reference" in f.link ? {} : { invalidLink: true as const }),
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
    "or the item's primary secret) or NAME.field. A field with `linked: true` reads an item the " +
    "user linked it to; the user sees which one when approving a run. A field with " +
    "`invalidLink: true` cannot be used: ask the user to fix it.",
  success: Schema.Struct({ secrets: Schema.Array(SecretSummary) }),
  failure: SecretsToolError,
})
  .annotate(Tool.Readonly, true)
  .annotate(Tool.Destructive, false)
  .annotate(Tool.Idempotent, true)
  .annotate(Tool.OpenWorld, false)

export const SecretsToolkit = Toolkit.make(SecretsList, Run)

/** Handlers; require `SecretProvider`, `Approval`, `Runner` and `FileSystem`. */
export const makeHandlers = (config: RunToolConfig) =>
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
                fields: s.fields.map(fieldSummary),
                ...(s.updatedAt === undefined ? {} : { updatedAt: s.updatedAt }),
              })),
            })),
            Effect.mapError((e) => toToolError(e)),
          ),
        run: (params) => run(params),
      })
    }),
  )

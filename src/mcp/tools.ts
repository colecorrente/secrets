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
import { PROVIDER_IDS } from "../domain/storage.ts"
import {
  type ListedSecret,
  SecretRegistry,
  type SecretRegistryService,
} from "../provider/Registry.ts"
import { SecretsToolError, toolError, toToolError } from "./errors.ts"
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

/**
 * One secret as `secrets_list` shows it (S7): its name, the store that holds
 * it, its fields, and when it changed and, for a store that expires entries,
 * when it expires. `ambiguous` (P5) and `unusable` (T2, T7) say that every
 * run binding it is refused, not why. Never the revision: it is for C4, not
 * the agent.
 */
export const SecretSummary = Schema.Struct({
  name: Schema.String,
  provider: Schema.Literals(PROVIDER_IDS),
  /** Best-effort hint from metadata (S8); may be empty. `run` is authoritative. */
  fields: Schema.Array(FieldSummary),
  updatedAt: Schema.optional(Schema.String),
  /** T4: ISO-8601 (UTC), for a store that expires entries. */
  expiresAt: Schema.optional(Schema.String),
  ambiguous: Schema.optional(Schema.Literal(true)),
  unusable: Schema.optional(Schema.Literal(true)),
})
export type SecretSummary = typeof SecretSummary.Type

/** S7: what a listed secret may say; built key by key, so nothing else is passed on. */
export const secretSummary = (s: ListedSecret): SecretSummary => ({
  name: s.name,
  provider: s.provider,
  fields: s.fields.map(fieldSummary),
  ...(s.updatedAt === undefined ? {} : { updatedAt: s.updatedAt }),
  ...(s.expiresAt === undefined ? {} : { expiresAt: s.expiresAt }),
  ...(s.ambiguous ? { ambiguous: true as const } : {}),
  ...(s.unusable === true ? { unusable: true as const } : {}),
})

/**
 * P5: a store `secrets_list` could not read. `message` is the store's own
 * fixed text (S6).
 */
export const UnavailableStore = Schema.Struct({
  provider: Schema.Literals(PROVIDER_IDS),
  message: Schema.String,
})

export const SecretsList = Tool.make("secrets_list", {
  description:
    "List the secrets available to `run`: names, the store that holds each (`provider`: " +
    "`local` for the local store on this computer, `onepassword` for 1Password), known fields " +
    "(name and whether the value is sensitive), last-updated times and, for a secret that " +
    "expires, when (`expiresAt`, UTC). Never returns values. Expired secrets are not listed. " +
    "Field lists are a hint and may be empty for items created outside this tool. Reference a " +
    "secret as NAME (its `value` field, or the item's primary secret) or NAME.field. A field " +
    "with `linked: true` reads an item the user linked it to; the user sees which one when " +
    "approving a run. A field with `invalidLink: true` cannot be used: ask the user to fix it. " +
    "A name with `ambiguous: true` is held more than once, by both stores (letter case ignored) " +
    "or within one. One with `unusable: true` failed the store's checks. Neither can be " +
    "used until the user removes a copy. `unavailable` is there only when a store could not be read: it " +
    "names the store and says why, and `secrets` then holds only what the other store has. Tell " +
    "the user. Until that store can be read, a secret you miss may be in it, `run` refuses every " +
    "command that uses a secret, and no new secret can be stored.",
  // `unavailable` comes first: a client may cut off a long result.
  success: Schema.Struct({
    unavailable: Schema.optional(Schema.Array(UnavailableStore)),
    secrets: Schema.Array(SecretSummary),
  }),
  failure: SecretsToolError,
})
  .annotate(Tool.Readonly, true)
  .annotate(Tool.Destructive, false)
  .annotate(Tool.Idempotent, true)
  .annotate(Tool.OpenWorld, false)

export const SecretsToolkit = Toolkit.make(SecretsList, Run)

/**
 * `secrets_list` (P5): what the stores that answered hold, and each other
 * store with its error; an error only when none answered.
 */
export const listSecrets = (registry: Pick<SecretRegistryService, "listAvailable">) =>
  Effect.gen(function* () {
    const listing = yield* Effect.mapError(registry.listAvailable, (e) => toToolError(e))
    if (listing._tag === "complete") return { secrets: listing.secrets.map(secretSummary) }
    const unavailable = listing.unlisted.map(({ provider, error }) => ({
      provider,
      message: error.message,
    }))
    if (listing.answered.length === 0) {
      return yield* toolError(unavailable.map((u) => u.message).join(". "))
    }
    return { unavailable, secrets: listing.found.map(secretSummary) }
  })

/** Handlers; require `SecretRegistry`, `Approval`, `Runner` and `FileSystem`. */
export const makeHandlers = (config: RunToolConfig) =>
  SecretsToolkit.toLayer(
    Effect.gen(function* () {
      const registry = yield* SecretRegistry
      const run = yield* makeRunHandler(config)
      return SecretsToolkit.of({
        secrets_list: () => listSecrets(registry),
        run: (params) => run(params),
      })
    }),
  )

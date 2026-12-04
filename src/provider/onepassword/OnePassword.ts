/**
 * 1Password provider, backed by the `op` CLI.
 *
 * A secret is an item titled NAME in the one configured vault. See
 * ./mapping.ts and AGENTS.md "1Password mapping" for categories, fields and
 * tags.
 *
 * P1: every `op item` call goes through `itemCommand`, which always appends
 * `--vault <configured vault>`. Nothing the agent sends can name a vault.
 * P3: positional arguments are item IDs from `op`'s own output (checked
 * against OP_ITEM_ID_PATTERN) or `-`, always after `--`. Agent-derived
 * strings (validated field names) only appear as flag values.
 * S8: `list` and `exists` run `op item list` only, which carries no fields.
 * `resolve` is the only call that reads a value: `op item get --fields`.
 * S6: `put` sends values in a JSON template on stdin and discards stdout.
 */
import { Effect, Layer, Redacted, Result, Schema } from "effect"
import type { ChildProcessSpawner } from "effect/process"
import {
  FieldNotFound,
  ProviderUnavailable,
  SecretAlreadyExists,
  SecretAmbiguous,
  SecretNotFound,
} from "../../domain/errors.ts"
import { SecretMetadata } from "../../domain/metadata.ts"
import { parseSecretName, type SecretName, type SecretRef } from "../../domain/names.ts"
import {
  checkName,
  checkPutFields,
  checkRef,
  type PutField,
  type PutOptions,
  type ResolvedField,
  SecretProvider,
} from "../SecretProvider.ts"
import {
  categoryForShape,
  fieldHints,
  isSensitiveType,
  itemTemplate,
  labelsToTry,
  tagsFor,
} from "./mapping.ts"
import { makeOpCli, OpFailure } from "./OpCli.ts"
import {
  OP_ITEM_ID_PATTERN,
  OpFieldsOutput,
  type OpFieldValue,
  OpItemList,
  type OpItemSummary,
} from "./schema.ts"

export interface OnePasswordConfig {
  /** The only vault this provider touches (P1). */
  readonly vault: string
  /** The `op` executable, resolved through PATH. */
  readonly command?: string
  /** Per-call timeout in milliseconds. */
  readonly timeout?: number
}

/**
 * Provider credentials `op` reads from the environment (X3). The runner strips
 * these from every spawned command.
 */
export const OP_CHILD_ENV_DENYLIST: ReadonlyArray<string> = [
  "OP_SERVICE_ACCOUNT_TOKEN",
  "OP_SESSION",
  "OP_SESSION_*",
  "OP_CONNECT_*",
  "OP_ACCOUNT",
  "OP_BIOMETRIC_UNLOCK_ENABLED",
  "OP_CONFIG_DIR",
  "OP_CACHE",
  "OP_DEVICE",
]

/**
 * Vault names come from the user's configuration, not the agent, but are
 * still checked: they end up in argv.
 */
export const VAULT_NAME_PATTERN = /^[^\s\-/\\\p{Cc}][^/\\\p{Cc}]{0,99}$/u

const unavailable = (failure: OpFailure): ProviderUnavailable => {
  switch (failure.kind) {
    case "not-installed":
      return new ProviderUnavailable({
        reason: "not-installed",
        detail: "the 1Password CLI (op) was not found on PATH",
      })
    case "not-signed-in":
      return new ProviderUnavailable({
        reason: "not-signed-in",
        detail: "the 1Password CLI is not signed in; run `op signin` or set a service account",
      })
    case "vault-not-found":
      return new ProviderUnavailable({
        reason: "vault-not-found",
        detail: "the configured vault (SECRETS_VAULT) does not exist or is not accessible",
      })
    default:
      return new ProviderUnavailable({
        reason: "failed",
        detail: `the 1Password CLI failed (${failure.kind})`,
      })
  }
}

const unexpectedOutput = () =>
  new ProviderUnavailable({ reason: "failed", detail: "unexpected output from the 1Password CLI" })

/** Parse JSON and decode it with `schema`. Errors carry no input text (S6). */
const decodeJson = <S extends Schema.ConstraintDecoder<unknown>>(schema: S, text: string) => {
  const decode = Schema.decodeUnknownResult(schema)
  let parsed: unknown
  try {
    parsed = JSON.parse(text)
  } catch {
    return Effect.fail(unexpectedOutput())
  }
  const result = decode(parsed)
  return Result.isSuccess(result)
    ? Effect.succeed(result.success as S["Type"])
    : Effect.fail(unexpectedOutput())
}

const byTitle = <A>([a]: readonly [SecretName, A], [b]: readonly [SecretName, A]) =>
  a < b ? -1 : a > b ? 1 : 0

export const make = (config: OnePasswordConfig) =>
  Effect.gen(function* () {
    if (!VAULT_NAME_PATTERN.test(config.vault)) {
      return yield* new ProviderUnavailable({
        reason: "vault-not-found",
        detail: "SECRETS_VAULT is not a valid vault name",
      })
    }
    const op = yield* makeOpCli({
      command: config.command ?? "op",
      timeout: config.timeout ?? 30_000,
    })

    /**
     * P1/P3: the single place `op item` argv is built. `--vault` is always
     * the configured vault; positionals (op item IDs or `-`) follow `--`.
     */
    const itemCommand = (
      subcommand: "list" | "get" | "create" | "edit",
      positionals: ReadonlyArray<string>,
      flags: ReadonlyArray<string>,
      options: {
        readonly stdin?: Redacted.Redacted<string>
        readonly discardStdout?: boolean
      } = {},
    ) => {
      for (const p of positionals) {
        if (p !== "-" && !OP_ITEM_ID_PATTERN.test(p)) {
          return Effect.fail(new OpFailure("failed"))
        }
      }
      const args = ["item", subcommand, "--vault", config.vault, ...flags]
      return op.run(positionals.length === 0 ? args : [...args, "--", ...positionals], options)
    }

    /** S8: metadata only. Items are grouped by valid title; others are invisible. */
    const index = Effect.gen(function* () {
      const out = yield* itemCommand("list", [], ["--format", "json"]).pipe(
        Effect.mapError(unavailable),
      )
      const items = yield* decodeJson(OpItemList, out)
      const byName = new Map<SecretName, Array<OpItemSummary>>()
      for (const item of items) {
        const name = parseSecretName(item.title)
        if (Result.isFailure(name) || !OP_ITEM_ID_PATTERN.test(item.id)) continue
        // Defence in depth: `--vault` already confines the listing (P1).
        if (item.vault.name !== config.vault && item.vault.id !== config.vault) continue
        const group = byName.get(name.success) ?? []
        group.push(item)
        byName.set(name.success, group)
      }
      return byName
    })

    /** The one item titled `name`, failing on none or several. */
    const findOne = (name: SecretName) =>
      Effect.gen(function* () {
        const matches = (yield* index).get(name) ?? []
        if (matches.length === 0) return yield* new SecretNotFound({ secret: name })
        if (matches.length > 1) return yield* new SecretAmbiguous({ secret: name })
        return matches[0] as OpItemSummary
      })

    const list = Effect.gen(function* () {
      const byName = yield* index
      const entries = [...byName.entries()].sort(byTitle)
      const out: Array<SecretMetadata> = []
      for (const [name, items] of entries) {
        if (items.length > 1) {
          yield* Effect.logWarning("two items share a title; listing the first", { secret: name })
        }
        const item = items[0] as OpItemSummary
        out.push(
          new SecretMetadata({
            name,
            fields: fieldHints(item),
            ...(item.updated_at === undefined ? {} : { updatedAt: item.updated_at }),
          }),
        )
      }
      return out
    }).pipe(Effect.withSpan("OnePassword.list"))

    const exists = (input: SecretName) =>
      Effect.gen(function* () {
        const name = yield* checkName(input)
        const byName = yield* index
        return (byName.get(name)?.length ?? 0) > 0
      }).pipe(Effect.withSpan("OnePassword.exists"))

    /**
     * The value-returning call (S8): one field of one item, by label. Returns
     * the non-empty matches; a missing label is an empty list.
     */
    const readField = (secret: SecretName, id: string, label: string) =>
      Effect.gen(function* () {
        const out = yield* itemCommand(
          "get",
          [id],
          ["--format", "json", "--reveal", "--fields", `label=${label}`],
        ).pipe(
          Effect.catchIf(
            (e) => e.kind === "field-not-found",
            () => Effect.succeed(""),
          ),
          // Deleted between listing and reading.
          Effect.mapError((e) =>
            e.kind === "item-not-found" ? new SecretNotFound({ secret }) : unavailable(e),
          ),
        )
        // Older `op` versions print nothing for a missing field.
        if (out.trim() === "") return []
        const decoded = yield* decodeJson(OpFieldsOutput, out)
        const fields: ReadonlyArray<OpFieldValue> = Array.isArray(decoded)
          ? decoded
          : [decoded as OpFieldValue]
        return fields.filter((f) => f.label === label && f.value !== undefined && f.value !== "")
      })

    const resolve = (input: SecretRef) =>
      Effect.gen(function* () {
        const ref = yield* checkRef(input)
        const item = yield* findOne(ref.name)
        for (const label of labelsToTry(ref.field, item.category)) {
          const matches = yield* readField(ref.name, item.id, label)
          if (matches.length > 1) return yield* new SecretAmbiguous({ secret: ref.name })
          const field = matches[0]
          if (field?.value !== undefined) {
            const resolved: ResolvedField = {
              value: Redacted.make(field.value, { label: `${ref.name}.${ref.field}` }),
              sensitive: isSensitiveType(field.type),
            }
            return resolved
          }
        }
        return yield* new FieldNotFound({ secret: ref.name, field: ref.field })
      }).pipe(Effect.withSpan("OnePassword.resolve"))

    const put = (input: SecretName, inputFields: ReadonlyArray<PutField>, options: PutOptions) =>
      Effect.gen(function* () {
        const name = yield* checkName(input)
        const fields = yield* checkPutFields(inputFields)
        const existing = (yield* index).get(name) ?? []
        if (existing.length > 1) return yield* new SecretAmbiguous({ secret: name })
        const current = existing[0]
        if (current === undefined) {
          const category = categoryForShape(fields)
          yield* itemCommand("create", ["-"], [`--tags=${tagsFor(fields)}`], {
            stdin: itemTemplate(name, category, fields),
            discardStdout: true,
          }).pipe(Effect.mapError(unavailable))
          return
        }
        if (options.overwrite !== true) return yield* new SecretAlreadyExists({ secret: name })
        // I6: an approved overwrite edits the item in place, so 1Password
        // keeps the previous version in its item history.
        const category = current.category ?? categoryForShape(fields)
        yield* itemCommand("edit", [current.id], [`--tags=${tagsFor(fields, current.tags)}`], {
          stdin: itemTemplate(name, category, fields),
          discardStdout: true,
        }).pipe(Effect.mapError(unavailable))
      }).pipe(Effect.withSpan("OnePassword.put"))

    return SecretProvider.of({
      list,
      exists,
      resolve,
      put,
      childEnvDenylist: OP_CHILD_ENV_DENYLIST,
    })
  })

export const layer = (
  config: OnePasswordConfig,
): Layer.Layer<SecretProvider, ProviderUnavailable, ChildProcessSpawner.ChildProcessSpawner> =>
  Layer.effect(SecretProvider, make(config))

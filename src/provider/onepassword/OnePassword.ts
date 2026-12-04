/**
 * 1Password provider, backed by the `op` CLI.
 *
 * A secret is an item titled NAME in the one configured vault; its fields are
 * the item's fields, by label.
 *
 * P1: every `op item` call goes through `itemCommand`, which always appends
 * `--vault <configured vault>`. Nothing the agent sends can name a vault.
 * P3: positional arguments are validated identifiers (secret names, item IDs
 * from `op`'s own output) and are passed after `--`.
 *
 * Status: only `list` is implemented. `exists`, `resolve` and `put` fail
 * closed with `NotImplemented`.
 */
import { Effect, Layer, Result, Schema } from "effect"
import type { ChildProcessSpawner } from "effect/process"
import { NotImplemented, ProviderUnavailable } from "../../domain/errors.ts"
import { SecretMetadata } from "../../domain/metadata.ts"
import {
  type FieldName,
  parseFieldName,
  parseSecretName,
  type SecretName,
} from "../../domain/names.ts"
import { SecretProvider } from "../SecretProvider.ts"
import { makeOpCli, type OpFailure } from "./OpCli.ts"
import { OP_ITEM_ID_PATTERN, OpItemLabels, OpItemList, type OpItemSummary } from "./schema.ts"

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
 * still checked: they end up in argv and in `op://` references.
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

    /** P1: the single place `op item` argv is built. */
    const itemCommand = (
      subcommand: "list" | "get",
      positionals: ReadonlyArray<string>,
      flags: ReadonlyArray<string> = [],
    ) => {
      const args = ["item", subcommand, "--vault", config.vault, "--format", "json", ...flags]
      return op.run(positionals.length === 0 ? args : [...args, "--", ...positionals])
    }

    const fieldNamesOf = (item: OpItemSummary) =>
      itemCommand("get", [item.id]).pipe(
        Effect.flatMap((out) => decodeJson(OpItemLabels, out)),
        Effect.map((detail) => {
          const names = new Set<FieldName>()
          for (const f of detail.fields ?? []) {
            const parsed = parseFieldName(f.label)
            if (Result.isSuccess(parsed)) names.add(parsed.success)
          }
          return [...names].sort()
        }),
      )

    const list = Effect.gen(function* () {
      const out = yield* itemCommand("list", []).pipe(Effect.mapError(unavailable))
      const items = yield* decodeJson(OpItemList, out)
      // Only items whose title is a valid secret name and whose ID looks like
      // an op ID are exposed; anything else in the vault is invisible.
      const byName = new Map<SecretName, OpItemSummary>()
      for (const item of items) {
        const name = parseSecretName(item.title)
        if (Result.isFailure(name) || !OP_ITEM_ID_PATTERN.test(item.id)) continue
        if (byName.has(name.success)) {
          yield* Effect.logWarning("two items share a title; listing the first", {
            secret: name.success,
          })
          continue
        }
        byName.set(name.success, item)
      }
      const entries = [...byName.entries()].sort(([a], [b]) => (a < b ? -1 : a > b ? 1 : 0))
      const listed = yield* Effect.forEach(
        entries,
        ([name, item]) =>
          fieldNamesOf(item).pipe(
            Effect.map(
              (fields): SecretMetadata | undefined =>
                new SecretMetadata({
                  name,
                  fields,
                  ...(item.updated_at === undefined ? {} : { updatedAt: item.updated_at }),
                }),
            ),
            // Deleted between `list` and `get`: leave it out.
            Effect.catchIf(
              (e) => e._tag === "OpFailure" && e.kind === "item-not-found",
              () => Effect.succeed(undefined),
            ),
            Effect.mapError((e) => (e._tag === "OpFailure" ? unavailable(e) : e)),
          ),
        { concurrency: 4 },
      )
      return listed.filter((m): m is SecretMetadata => m !== undefined)
    }).pipe(Effect.withSpan("OnePassword.list"))

    const notImplemented = (operation: string) => Effect.fail(new NotImplemented({ operation }))

    return SecretProvider.of({
      list,
      exists: () => notImplemented("1Password exists"),
      resolve: () => notImplemented("1Password resolve"),
      put: () => notImplemented("1Password put"),
      childEnvDenylist: OP_CHILD_ENV_DENYLIST,
    })
  })

export const layer = (
  config: OnePasswordConfig,
): Layer.Layer<SecretProvider, ProviderUnavailable, ChildProcessSpawner.ChildProcessSpawner> =>
  Layer.effect(SecretProvider, make(config))

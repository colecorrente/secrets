/**
 * 1Password provider, backed by the `op` CLI.
 *
 * A secret is an item titled NAME in the one configured vault. See
 * ./mapping.ts and docs/design.md, "How 1Password maps onto it", for
 * categories, fields and tags.
 *
 * P1: every `op item` call goes through `itemCommand`, which always appends
 * `--vault` with a vault the server chose: the configured vault, or a link
 * vault (`LinkVault`, which only the reference parser constructs, after the
 * `SECRETS_LINK_VAULTS` allowlist check, L4). Nothing the agent sends can
 * name a vault.
 * P3: positional arguments are item IDs from `op`'s own output (checked
 * against OP_ITEM_ID_PATTERN) or `-`, always after `--`. Agent-derived
 * strings (validated field names) and a link's field only appear as flag
 * values; a link's item is matched against the listing, its section never
 * reaches argv.
 * S8: `list` and `exists` run `op item list` only, which carries no fields;
 * links are read from its tags. Storing a link checks the target with
 * `op item list` on the link vault. `resolve` is the only call that reads a
 * value: `op item get --fields`, never `op read`.
 * S6: `put` sends values in a JSON template on stdin and discards stdout.
 * T4/S7: items never expire: `info.expiry` is undefined, `put` refuses
 * `ttlSeconds`, and there are no revisions.
 */
import { Effect, Layer, Redacted, Result, Schema } from "effect"
import type { ChildProcessSpawner } from "effect/process"
import {
  FieldNotFound,
  LinkFailed,
  type LinkFailureReason,
  ProviderUnavailable,
  SecretAlreadyExists,
  SecretAmbiguous,
  SecretChanged,
  SecretNotFound,
} from "../../domain/errors.ts"
import { MAX_LINK_VAULTS } from "../../domain/limits.ts"
import { byName, SecretMetadata } from "../../domain/metadata.ts"
import {
  type FieldName,
  parseSecretName,
  type SecretName,
  type SecretRef,
} from "../../domain/names.ts"
import { PROVIDER_LABELS } from "../../domain/storage.ts"
import {
  checkExpectation,
  checkName,
  checkPutContent,
  checkRef,
  checkTtlSeconds,
  type ProviderInfo,
  type PutField,
  type PutOptions,
  type ResolveExpectation,
  type ResolvedField,
  revisionMatches,
  SecretProvider,
} from "../SecretProvider.ts"
import { OP_RESERVED_ENV } from "./env.ts"
import {
  categoryForShape,
  fieldHints,
  hasLinkTag,
  isSensitiveType,
  itemTemplate,
  labelsToTry,
  linksFromTags,
  tagsFor,
} from "./mapping.ts"
import { makeOpCli, OpFailure } from "./OpCli.ts"
import {
  isLinkableVaultName,
  type LinkVault,
  type OpLinkPolicy,
  opReferenceSyntax,
  type ParsedOpReference,
  parseOpReference,
  VAULT_NAME_PATTERN,
} from "./reference.ts"
import {
  fieldSection,
  OP_ITEM_ID_PATTERN,
  OpFieldsOutput,
  type OpFieldValue,
  OpItemList,
  type OpItemSummary,
} from "./schema.ts"

export { VAULT_NAME_PATTERN } from "./reference.ts"

export interface OnePasswordConfig {
  /** The only vault this provider touches (P1). */
  readonly vault: string
  /** The `op` executable, resolved through PATH. */
  readonly command?: string
  /** Per-call timeout in milliseconds (default `OP_CALL_TIMEOUT_MS`). */
  readonly timeout?: number
  /**
   * `SECRETS_LINK_VAULTS`: the vaults links may point into (L4). Default
   * none, which turns linking off. Never the configured vault.
   */
  readonly linkVaults?: ReadonlyArray<string>
}

/** How long one `op` call may run before it is killed and fails with `timed-out`. */
export const OP_CALL_TIMEOUT_MS = 30_000

/** Where an `op item` call goes (P1): the configured vault, or an allowed link vault. */
export type ItemVault = { readonly kind: "configured" } | LinkVault

const CONFIGURED: ItemVault = { kind: "configured" }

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

/**
 * A failure of a call on a link's vault. Never the `SECRETS_VAULT` text: a
 * vault that is missing or out of reach is `unreachable`.
 */
const linkUnavailable =
  (secret: string, field: string) =>
  (failure: OpFailure): ProviderUnavailable | LinkFailed =>
    failure.kind === "not-installed" || failure.kind === "not-signed-in"
      ? unavailable(failure)
      : new LinkFailed({ secret, field, reason: "unreachable" })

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
    const linkVaults = config.linkVaults ?? []
    if (
      !Array.isArray(linkVaults) ||
      linkVaults.length > MAX_LINK_VAULTS ||
      new Set(linkVaults).size !== linkVaults.length ||
      !linkVaults.every((v) => typeof v === "string" && isLinkableVaultName(v)) ||
      linkVaults.some((v) => v.toLowerCase() === config.vault.toLowerCase())
    ) {
      return yield* new ProviderUnavailable({
        reason: "vault-not-found",
        detail: "SECRETS_LINK_VAULTS is not a valid list of link vaults",
      })
    }
    const info: ProviderInfo = {
      id: "onepassword",
      label: PROVIDER_LABELS.onepassword,
      location: config.vault,
      expiry: undefined,
      removable: false,
    }
    const policy: OpLinkPolicy = { configuredVault: config.vault, linkVaults: [...linkVaults] }
    const parseLink = (text: string) => parseOpReference(text, policy)
    const references = opReferenceSyntax(policy)

    const op = yield* makeOpCli({
      command: config.command ?? "op",
      timeout: config.timeout ?? OP_CALL_TIMEOUT_MS,
    })

    /**
     * P1/P3: the single place `op item` argv is built. `--vault` is the
     * configured vault or a `LinkVault` from the parser (L4); positionals
     * (op item IDs or `-`) follow `--`.
     */
    const itemCommand = (
      vault: ItemVault,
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
      const target = vaultName(vault)
      if (target === undefined) return Effect.fail(new OpFailure("failed"))
      // A link vault never writes (L1 stores in the configured vault only).
      if (vault.kind !== "configured" && subcommand !== "list" && subcommand !== "get") {
        return Effect.fail(new OpFailure("failed"))
      }
      const args = ["item", subcommand, "--vault", target, ...flags]
      return op.run(positionals.length === 0 ? args : [...args, "--", ...positionals], options)
    }

    /** The vault name for argv, re-checked against the policy (defence in depth). */
    const vaultName = (vault: ItemVault): string | undefined => {
      if (vault.kind === "configured") return config.vault
      return policy.linkVaults.includes(vault.name) ? vault.name : undefined
    }

    /** S8: metadata only. Items are grouped by valid title; others are invisible. */
    const index = Effect.gen(function* () {
      const out = yield* itemCommand(CONFIGURED, "list", [], ["--format", "json"]).pipe(
        Effect.mapError(unavailable),
      )
      const items = yield* decodeJson(OpItemList, out)
      const byTitle = new Map<SecretName, Array<OpItemSummary>>()
      for (const item of items) {
        const name = parseSecretName(item.title)
        if (Result.isFailure(name) || !OP_ITEM_ID_PATTERN.test(item.id)) continue
        // Defence in depth: `--vault` already confines the listing (P1).
        if (item.vault.name !== config.vault && item.vault.id !== config.vault) continue
        const group = byTitle.get(name.success) ?? []
        group.push(item)
        byTitle.set(name.success, group)
      }
      return byTitle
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
      const titled = [...(yield* index).entries()].map(([name, items]) => ({ name, items }))
      const out: Array<SecretMetadata> = []
      for (const { name, items } of titled.sort(byName)) {
        if (items.length > 1) {
          yield* Effect.logWarning("two items share a title; listing the first", { secret: name })
        }
        const item = items[0] as OpItemSummary
        out.push(
          new SecretMetadata({
            name,
            fields: fieldHints(item, parseLink),
            ...(item.updated_at === undefined ? {} : { updatedAt: item.updated_at }),
          }),
        )
      }
      return out
    }).pipe(Effect.withSpan("OnePassword.list"))

    const exists = Effect.fn("OnePassword.exists")(function* (input: SecretName) {
      const name = yield* checkName(input)
      return ((yield* index).get(name)?.length ?? 0) > 0
    })

    /**
     * The value-returning call (S8): one field of one item, by label. Returns
     * the non-empty matches; a missing label is an empty list.
     */
    const readField = (
      vault: ItemVault,
      id: string,
      label: string,
      onError: (e: OpFailure) => ProviderUnavailable | SecretNotFound | LinkFailed,
    ) =>
      Effect.gen(function* () {
        const out = yield* itemCommand(
          vault,
          "get",
          [id],
          ["--format", "json", "--reveal", "--fields", `label=${label}`],
        ).pipe(
          Effect.catchIf(
            (e) => e.kind === "field-not-found",
            () => Effect.succeed(""),
          ),
          Effect.mapError(onError),
        )
        // Older `op` versions print nothing for a missing field.
        if (out.trim() === "") return []
        const decoded = yield* decodeJson(OpFieldsOutput, out)
        const fields: ReadonlyArray<OpFieldValue> = Array.isArray(decoded)
          ? decoded
          : [decoded as OpFieldValue]
        return fields.filter((f) => f.label === label && f.value !== undefined && f.value !== "")
      })

    /**
     * L4, P1: whether a vault (as an item's listing reports it) is the
     * configured vault, under any name: its ID or name equals the
     * `SECRETS_VAULT` setting (compared ignoring case), or its ID is
     * the configured vault's ID when known.
     */
    const isConfiguredVault = (
      vault: { readonly id: string; readonly name: string },
      configuredVaultId: string | undefined,
    ) =>
      vault.id.toLowerCase() === config.vault.toLowerCase() ||
      vault.name.toLowerCase() === config.vault.toLowerCase() ||
      (configuredVaultId !== undefined && vault.id === configuredVaultId)

    /** The one item of a link vault the reference names (by ID or exact title), metadata only. */
    const findTarget = (
      secret: SecretName,
      field: FieldName,
      link: ParsedOpReference,
      configuredVaultId: string | undefined,
    ) =>
      Effect.gen(function* () {
        const fail = (reason: LinkFailureReason) => new LinkFailed({ secret, field, reason })
        const out = yield* itemCommand(link.vault, "list", [], ["--format", "json"]).pipe(
          Effect.mapError(linkUnavailable(secret, field)),
        )
        const items = yield* decodeJson(OpItemList, out)
        // L4, P1: the configured vault under another of its names. Judged by
        // each item's own vault, so it holds even when the configured vault
        // lists nothing and its ID is not known yet.
        if (items.some((i) => isConfiguredVault(i.vault, configuredVaultId))) {
          return yield* fail("not-allowed")
        }
        const inVault = items.filter(
          (i) => i.vault.name === link.vault.name || i.vault.id === link.vault.name,
        )
        const matches = inVault.filter(
          (i) => OP_ITEM_ID_PATTERN.test(i.id) && (i.id === link.item || i.title === link.item),
        )
        if (matches.length === 0) return yield* fail("item-not-found")
        if (matches.length > 1) return yield* fail("item-ambiguous")
        const target = matches[0] as OpItemSummary
        // L4: one hop. A target that is itself a link is never followed.
        if (hasLinkTag(target.tags)) return yield* fail("chain")
        return target
      })

    /** L4/C2: read exactly one field of the one item a link names. Always sensitive (S5). */
    const resolveLink = (ref: SecretRef, link: ParsedOpReference, configuredVaultId: string) =>
      Effect.gen(function* () {
        const fail = (reason: LinkFailureReason) =>
          new LinkFailed({ secret: ref.name, field: ref.field, reason })
        const target = yield* findTarget(ref.name, ref.field, link, configuredVaultId)
        const fields = yield* readField(link.vault, target.id, link.field, (e) =>
          e.kind === "item-not-found"
            ? fail("item-not-found")
            : linkUnavailable(ref.name, ref.field)(e),
        )
        // A field whose section information is missing or unusable never
        // matches a reference that names a section (fail closed).
        const matches = fields.filter((f) => {
          if (link.section === undefined) return true
          const section = fieldSection(f)
          return (
            section !== undefined && (section.label === link.section || section.id === link.section)
          )
        })
        if (matches.length === 0) return yield* fail("field-not-found")
        if (matches.length > 1) return yield* fail("field-ambiguous")
        const field = matches[0] as OpFieldValue
        if (field.type === "OTP") return yield* fail("unsupported-field")
        const resolved: ResolvedField = {
          value: Redacted.make(field.value ?? "", { label: `${ref.name}.${ref.field}` }),
          sensitive: true,
        }
        return resolved
      })

    const resolve = Effect.fn("OnePassword.resolve")(function* (
      input: SecretRef,
      inputExpect: ResolveExpectation,
    ) {
      const ref = yield* checkRef(input)
      const expect = yield* checkExpectation(inputExpect)
      const item = yield* findOne(ref.name)
      const link = linksFromTags(item.tags, parseLink).get(ref.field)
      if (link?._tag === "invalid") {
        return yield* new LinkFailed({ secret: ref.name, field: ref.field, reason: link.reason })
      }
      // C4: the link state must be what the prompt showed, and no revision
      // (1Password reports none); nothing is read otherwise.
      const actual = link === undefined ? null : link.parsed.reference
      if (actual !== expect.link || !revisionMatches(expect.revision, undefined)) {
        return yield* new SecretChanged({ secret: ref.name })
      }
      if (link !== undefined) return yield* resolveLink(ref, link.parsed, item.vault.id)
      for (const label of labelsToTry(ref.field, item.category)) {
        const matches = yield* readField(CONFIGURED, item.id, label, (e) =>
          // Deleted between listing and reading.
          e.kind === "item-not-found" ? new SecretNotFound({ secret: ref.name }) : unavailable(e),
        )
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
    })

    const put = Effect.fn("OnePassword.put")(function* (
      input: SecretName,
      inputFields: ReadonlyArray<PutField>,
      options: PutOptions,
    ) {
      const name = yield* checkName(input)
      const { fields, links } = yield* checkPutContent(inputFields, options.links ?? [], references)
      // T4: 1Password items do not expire; a lifetime is refused, never faked.
      yield* checkTtlSeconds(info.expiry, options.ttlSeconds)
      const byTitle = yield* index
      const existing = byTitle.get(name) ?? []
      if (existing.length > 1) return yield* new SecretAmbiguous({ secret: name })
      const current = existing[0]
      if (current !== undefined && options.overwrite !== true) {
        return yield* new SecretAlreadyExists({ secret: name })
      }
      // S8/L4: each link target is checked with metadata-only calls before anything is written.
      for (const l of links) {
        const parsed = parseLink(l.reference)
        if (Result.isFailure(parsed)) {
          return yield* new LinkFailed({ secret: name, field: l.name, reason: "not-allowed" })
        }
        const configuredVaultId = [...byTitle.values()][0]?.[0]?.vault.id
        yield* findTarget(name, l.name, parsed.success, configuredVaultId)
      }
      if (current === undefined) {
        const category = categoryForShape(fields)
        yield* itemCommand(CONFIGURED, "create", ["-"], [`--tags=${tagsFor(fields, links)}`], {
          stdin: itemTemplate(name, category, fields),
          discardStdout: true,
        }).pipe(Effect.mapError(unavailable))
        return
      }
      // I6: an approved overwrite edits the item in place, so 1Password
      // keeps the previous version in its item history. Old hint and link
      // tags are replaced (no stale link survives).
      const category = current.category ?? categoryForShape(fields)
      yield* itemCommand(
        CONFIGURED,
        "edit",
        [current.id],
        [`--tags=${tagsFor(fields, links, current.tags)}`],
        { stdin: itemTemplate(name, category, fields), discardStdout: true },
      ).pipe(Effect.mapError(unavailable))
    })

    return SecretProvider.of({
      info,
      list,
      exists,
      resolve,
      put,
      remove: undefined,
      sweep: undefined,
      references,
      childEnvDenylist: OP_RESERVED_ENV,
    })
  })

export const layer = (
  config: OnePasswordConfig,
): Layer.Layer<SecretProvider, ProviderUnavailable, ChildProcessSpawner.ChildProcessSpawner> =>
  Layer.effect(SecretProvider, make(config))

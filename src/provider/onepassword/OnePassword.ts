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
 * against OP_ITEM_ID_PATTERN) or `-`, always after `--`. Of what the agent
 * sends, only validated field names reach argv, in the value of `--tags`. Of
 * a link, only its vault does: its item is matched against the listing, its
 * section and field against the item.
 * S8: `list` and `exists` run `op item list` only, which carries no fields;
 * links are read from its tags. Storing a link checks the target with
 * `op item list` on the link vault. `resolve` is the only call that reads a
 * value: one `op item get` per item, never `op read`.
 * S6: `put` sends values in a JSON template on stdin and discards stdout.
 * C4: an approval is bound to an item and its version (`revisionOf`), which
 * `resolve` holds against the item it reads.
 * T4/S7: items never expire: `info.expiry` is undefined and `put` refuses
 * `ttlSeconds`.
 */
import { Effect, Layer, Redacted, Result, Schema } from "effect"
import type { ChildProcessSpawner } from "effect/process"
import { withinBudget } from "../../domain/callBudget.ts"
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
import { parseSecretName, type SecretName, SecretRef } from "../../domain/names.ts"
import type { LinkReference } from "../../domain/reference.ts"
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
  type ResolveRequest,
  type ResolvedField,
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
import { isSupportedVersion, makeOpCli, OpFailure, type OpFailureKind } from "./OpCli.ts"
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
  fieldsLabelled,
  type FoundField,
  isRevision,
  itemIdOf,
  OP_ITEM_ID_PATTERN,
  OpItem,
  OpItemList,
  type OpItemSummary,
  revisionOf,
  sectionNames,
} from "./schema.ts"
import { unavailable } from "./unavailable.ts"

export { VAULT_NAME_PATTERN } from "./reference.ts"

export interface OnePasswordConfig {
  /** The only vault this provider touches (P1). */
  readonly vault: string
  /** The `op` executable, resolved through PATH. */
  readonly command?: string
  /** What one operation may take, in milliseconds (default `OP_DEADLINE_MS`). */
  readonly timeout?: number
  /**
   * `SECRETS_LINK_VAULTS`: the vaults links may point into (L4). Default
   * none, which turns linking off. Never the configured vault.
   */
  readonly linkVaults?: ReadonlyArray<string>
}

/**
 * How long one operation may take, all its `op` calls together, before `op` is
 * killed: time enough to unlock 1Password or to reach a fingerprint reader,
 * and less than the 60 seconds that some MCP clients give a request. One that
 * only reads may have less: what its tool call has left (`domain/callBudget.ts`).
 */
export const OP_DEADLINE_MS = 45_000

/** Where an `op item` call goes (P1): the configured vault, or an allowed link vault. */
export type ItemVault = { readonly kind: "configured" } | LinkVault

const CONFIGURED: ItemVault = { kind: "configured" }

/**
 * A failure of a call on a link's vault. Never the `SECRETS_VAULT` text: a
 * vault that is missing or out of reach is `unreachable`.
 */
const linkUnavailable =
  (secret: string, field: string) =>
  (failure: OpFailure): ProviderUnavailable | LinkFailed =>
    failure.kind === "vault-not-found" || failure.kind === "failed"
      ? new LinkFailed({ secret, field, reason: "unreachable" })
      : unavailable(failure)

/** Parse JSON and decode it with `schema`. A failure carries no input text (S6). */
const decodeJson = <S extends Schema.ConstraintDecoder<unknown>>(schema: S, text: string) => {
  let parsed: unknown
  try {
    parsed = JSON.parse(text)
  } catch {
    return Effect.fail(new OpFailure("unexpected-output"))
  }
  const result = Schema.decodeUnknownResult(schema)(parsed)
  return Result.isSuccess(result)
    ? Effect.succeed(result.success as S["Type"])
    : Effect.fail(new OpFailure("unexpected-output"))
}

/** Whether `vault`, as `op` reports it, is the one a setting names by its ID or, ignoring case, its name. */
const isVault = (vault: OpItemSummary["vault"], setting: string): boolean =>
  [vault.id, vault.name].some((v) => v?.toLowerCase() === setting.toLowerCase())

/**
 * P1: a listing, refused when any of its items is in another vault than the
 * one `setting` names. Leaving such items out would show a vault that is not
 * the user's as an empty one, and a store would then put a second item of the
 * same name into it.
 */
const confined = (items: ReadonlyArray<OpItemSummary>, setting: string) =>
  items.every((i) => isVault(i.vault, setting))
    ? Effect.succeed(items)
    : Effect.fail(new OpFailure("other-vault"))

/** Asks once per key and remembers: one operation never asks `op` the same thing twice. */
const remembering = <A>() => {
  const answers = new Map<string, A>()
  return <E>(key: string, ask: Effect.Effect<A, E>): Effect.Effect<A, E> =>
    Effect.suspend(() => {
      const known = answers.get(key)
      return known === undefined
        ? Effect.tap(ask, (answer) => Effect.sync(() => answers.set(key, answer)))
        : Effect.succeed(known)
    })
}

/** A request `resolve` has checked: `id` is the item its revision names (C4). */
interface ShownRequest {
  readonly ref: SecretRef
  readonly link: LinkReference | null
  readonly revision: string
  readonly id: string
}

/** Where a link leads: checked against the listing of its vault, not read yet. */
interface LinkTarget {
  readonly link: ParsedOpReference
  readonly item: OpItemSummary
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

    const op = yield* makeOpCli(config.command ?? "op")
    const deadline = config.timeout ?? OP_DEADLINE_MS
    /** `kind`: what it means that the time is up, asked then. */
    const within = (duration: number, kind: () => OpFailureKind) =>
      Effect.timeoutOrElse({
        duration,
        orElse: () => Effect.fail(unavailable(new OpFailure(kind()))),
      })
    /** An operation that only reads also ends with the budget of the call it is for. */
    const reading = <A, E>(operation: Effect.Effect<A, E>) =>
      Effect.flatMap(withinBudget(deadline), (duration) =>
        operation.pipe(within(duration, () => "timed-out")),
      )

    /** I6, L1: `op --version`, asked until it has once been new enough. */
    let supported = false
    const requireSupported = Effect.suspend(() =>
      supported
        ? Effect.void
        : op.run(["--version"]).pipe(
            Effect.mapError((e) => (e.kind === "not-installed" ? e : new OpFailure("too-old"))),
            Effect.filterOrFail(isSupportedVersion, () => new OpFailure("too-old")),
            Effect.andThen(
              Effect.sync(() => {
                supported = true
              }),
            ),
          ),
    )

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
      return Effect.andThen(
        requireSupported,
        op.run(positionals.length === 0 ? args : [...args, "--", ...positionals], options),
      )
    }

    /** The vault name for argv, re-checked against the policy (defence in depth). */
    const vaultName = (vault: ItemVault): string | undefined => {
      if (vault.kind === "configured") return config.vault
      return policy.linkVaults.includes(vault.name) ? vault.name : undefined
    }

    /** S8: metadata only: every item of one vault. Nothing or `null` is an empty one. */
    const listVault = (vault: ItemVault) =>
      Effect.flatMap(itemCommand(vault, "list", [], ["--format", "json"]), (out) =>
        out.trim() === ""
          ? Effect.succeed([])
          : Effect.map(decodeJson(OpItemList, out), (items) => items ?? []),
      )

    /** The configured vault's ID, once a listing gave it. */
    let configuredId: string | undefined
    const listConfigured = listVault(CONFIGURED).pipe(
      Effect.flatMap((items) => confined(items, config.vault)),
      Effect.tap((items) =>
        Effect.sync(() => {
          configuredId = items[0]?.vault.id ?? configuredId
        }),
      ),
      Effect.mapError(unavailable),
    )

    /** P1: whether an item is in the configured vault; without the vault's name, by its ID. */
    const isConfigured = (vault: OpItemSummary["vault"]): boolean =>
      isVault(vault, config.vault) || (!vault.name && vault.id === configuredId)

    /** The configured vault's items by name; those whose title is not a name are invisible. */
    const index = Effect.gen(function* () {
      const items = yield* listConfigured
      const byTitle = new Map<SecretName, Array<OpItemSummary>>()
      for (const item of items) {
        const name = parseSecretName(item.title)
        if (Result.isFailure(name) || !OP_ITEM_ID_PATTERN.test(item.id)) continue
        const group = byTitle.get(name.success) ?? []
        group.push(item)
        byTitle.set(name.success, group)
      }
      return byTitle
    })

    const list = Effect.gen(function* () {
      const titled = [...(yield* index).entries()].map(([name, items]) => ({ name, items }))
      const out: Array<SecretMetadata> = []
      for (const { name, items } of titled.sort(byName)) {
        const item = items[0] as OpItemSummary
        out.push(
          new SecretMetadata({
            name,
            fields: fieldHints(item, parseLink),
            ...(item.updated_at === undefined ? {} : { updatedAt: item.updated_at }),
            // P5: with two items of one name, neither can be used.
            ...(items.length > 1 ? { duplicate: true } : { revision: revisionOf(item) }),
          }),
        )
      }
      return out
    }).pipe(Effect.withSpan("OnePassword.list"))

    const exists = Effect.fn("OnePassword.exists")(function* (input: SecretName) {
      const name = yield* checkName(input)
      return (yield* index).has(name)
    })

    /** The value-returning call (S8): one whole item, by its ID, every value `Redacted`. */
    const readItem = (vault: ItemVault, id: string) =>
      Effect.flatMap(itemCommand(vault, "get", [id], ["--format", "json", "--reveal"]), (out) =>
        decodeJson(OpItem, out),
      )

    /** The one item of a link vault the reference names (by ID or exact title), metadata only. */
    const findTarget = (
      listed: ReturnType<typeof remembering<ReadonlyArray<OpItemSummary>>>,
      { name: secret, field }: SecretRef,
      link: ParsedOpReference,
    ) =>
      Effect.gen(function* () {
        const fail = (reason: LinkFailureReason) => new LinkFailed({ secret, field, reason })
        const items = yield* listed(link.vault.name, listVault(link.vault)).pipe(
          Effect.mapError(linkUnavailable(secret, field)),
        )
        // L4, P1: the configured vault under another of its names. Judged by
        // each item's own vault, so it holds even when the configured vault
        // lists nothing and its ID is not known yet.
        if (items.some((i) => i.vault.id === configuredId || isVault(i.vault, config.vault))) {
          return yield* fail("not-allowed")
        }
        const inVault = yield* Effect.mapError(confined(items, link.vault.name), unavailable)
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

    /**
     * C4: that `item`, as `op` reports it now, is what the prompt was built
     * from: the same item at the same version, its name, its vault, and what
     * the field links to, which is returned.
     */
    const checkShown = (request: ShownRequest, item: OpItemSummary) =>
      Effect.gen(function* () {
        const { ref, revision } = request
        const { name: secret, field } = ref
        if (!isRevision(item, revision) || item.title !== secret || !isConfigured(item.vault)) {
          return yield* new SecretChanged({ secret })
        }
        const link = linksFromTags(item.tags, parseLink).get(field)
        if (link?._tag === "invalid") {
          return yield* new LinkFailed({ secret, field, reason: link.reason })
        }
        if ((link?.parsed.reference ?? null) !== request.link) {
          return yield* new SecretChanged({ secret })
        }
        return link?.parsed
      })

    const resolved = (ref: SecretRef, field: FoundField, sensitive: boolean): ResolvedField => ({
      value: Redacted.make(Redacted.value(field.value), { label: `${ref.name}.${ref.field}` }),
      sensitive,
    })

    /** The item a request was shown for. */
    const readShown = ({ ref, id }: ShownRequest) =>
      Effect.mapError(readItem(CONFIGURED, id), (e) =>
        // Deleted since the listing.
        e.kind === "item-not-found" ? new SecretNotFound({ secret: ref.name }) : unavailable(e),
      )

    /** The item a link was found to lead to, unless it changed since it was checked. */
    const readTarget = ({ name: secret, field }: SecretRef, { link, item }: LinkTarget) =>
      Effect.gen(function* () {
        const target = yield* Effect.mapError(readItem(link.vault, item.id), (e) =>
          e.kind === "item-not-found"
            ? new LinkFailed({ secret, field, reason: "item-not-found" })
            : linkUnavailable(secret, field)(e),
        )
        if (
          !isRevision(target, revisionOf(item)) ||
          target.vault.id !== item.vault.id ||
          hasLinkTag(target.tags)
        ) {
          return yield* new SecretChanged({ secret })
        }
        return target
      })

    /** The field a request names in the item it was shown for. */
    const pickField = (request: ShownRequest, item: OpItem) =>
      Effect.gen(function* () {
        const { ref } = request
        yield* checkShown(request, item)
        for (const label of labelsToTry(ref.field, item.category)) {
          const matches = fieldsLabelled(item, label)
          if (matches.length > 1) return yield* new SecretAmbiguous({ secret: ref.name })
          const field = matches[0]
          if (field !== undefined) return resolved(ref, field, isSensitiveType(field.type))
        }
        return yield* new FieldNotFound({ secret: ref.name, field: ref.field })
      })

    /** L4: the field a link names in the item it links to. Always sensitive (S5). */
    const pickLinked = (ref: SecretRef, link: ParsedOpReference, item: OpItem) =>
      Effect.gen(function* () {
        const fail = (reason: LinkFailureReason) =>
          new LinkFailed({ secret: ref.name, field: ref.field, reason })
        const matches = fieldsLabelled(item, link.field).filter(
          (f) => link.section === undefined || sectionNames(item, f).includes(link.section),
        )
        if (matches.length === 0) return yield* fail("field-not-found")
        if (matches.length > 1) return yield* fail("field-ambiguous")
        const field = matches[0] as FoundField
        if (field.type === "OTP") return yield* fail("unsupported-field")
        return resolved(ref, field, true)
      })

    /**
     * One `op item get` per item, however many of its fields are asked for,
     * and only of the fields asked for does anything leave (C2). An item's
     * own output says whether it is still what the prompt showed (C4). A link
     * is checked first, from listings only: nothing is read from an item
     * whose link was changed, or from a target that may not be read (L4).
     */
    const resolve = Effect.fn("OnePassword.resolve")(function* (
      inputs: ReadonlyArray<ResolveRequest>,
    ) {
      const requests: Array<ShownRequest> = []
      for (const input of inputs) {
        const ref = yield* checkRef(input.ref)
        const { link, revision } = yield* checkExpectation(input)
        const id = revision === null ? undefined : itemIdOf(revision)
        if (revision === null || id === undefined) {
          return yield* new SecretChanged({ secret: ref.name })
        }
        requests.push({ ref, link, revision, id })
      }

      const targets = new Map<ShownRequest, LinkTarget>()
      const linked = requests.filter((r) => r.link !== null)
      if (linked.length > 0) {
        const items = yield* listConfigured
        const listed = remembering<ReadonlyArray<OpItemSummary>>()
        for (const request of linked) {
          const { ref, id } = request
          const item = items.find((i) => i.id === id)
          if (item === undefined) return yield* new SecretNotFound({ secret: ref.name })
          const link = yield* checkShown(request, item)
          if (link === undefined) return yield* new SecretChanged({ secret: ref.name })
          targets.set(request, { link, item: yield* findTarget(listed, ref, link) })
        }
      }

      const read = remembering<OpItem>()
      return yield* Effect.forEach(requests, (request) => {
        const target = targets.get(request)
        return target === undefined
          ? Effect.flatMap(read(request.id, readShown(request)), (item) => pickField(request, item))
          : Effect.flatMap(
              read(`${target.link.vault.name}/${target.item.id}`, readTarget(request.ref, target)),
              (item) => pickLinked(request.ref, target.link, item),
            )
      })
    })

    /** `writing` comes just before `op` is given something to store, and may refuse. */
    const put = Effect.fn("OnePassword.put")(function* (
      input: SecretName,
      inputFields: ReadonlyArray<PutField>,
      options: PutOptions,
      writing: Effect.Effect<void, ProviderUnavailable>,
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
      const listed = remembering<ReadonlyArray<OpItemSummary>>()
      for (const l of links) {
        const parsed = parseLink(l.reference)
        if (Result.isFailure(parsed)) {
          return yield* new LinkFailed({ secret: name, field: l.name, reason: "not-allowed" })
        }
        const ref = new SecretRef({ name, field: l.name })
        yield* findTarget(listed, ref, parsed.success)
      }
      yield* writing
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
      list: reading(list),
      exists: (name) => reading(exists(name)),
      resolve: (requests) => reading(resolve(requests)),
      put: (name, fields, options) =>
        Effect.suspend(() => {
          let phase: "reading" | "writing" | "given-up" = "reading"
          const tooLate = unavailable(new OpFailure("timed-out"))
          // C6: what comes before the write ends with the call's budget. The
          // write does not: cut off, nobody could say what was stored.
          const budgetEnds = Effect.flatMap(withinBudget(deadline), (left) =>
            Effect.sleep(left).pipe(
              Effect.andThen(
                Effect.suspend(() => {
                  if (phase === "writing") return Effect.never
                  phase = "given-up"
                  return Effect.fail(tooLate)
                }),
              ),
            ),
          )
          const writing = Effect.suspend(() => {
            if (phase === "given-up") return Effect.fail(tooLate)
            phase = "writing"
            return Effect.void
          })
          return Effect.raceFirst(put(name, fields, options, writing), budgetEnds).pipe(
            within(deadline, () => (phase === "writing" ? "unconfirmed" : "timed-out")),
          )
        }),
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

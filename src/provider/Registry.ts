/**
 * The secret registry: the one service the server uses to reach secrets,
 * over every enabled provider (`SecretProviderService`).
 *
 * - Every listed secret says which provider holds it (`provider`).
 * - P5: a name held by two providers, compared ignoring ASCII case, is listed
 *   in both with `ambiguous: true`, and `find` reports it as ambiguous. So is a
 *   name one provider holds twice (`duplicate`), which it lists once.
 * - P5: `list`, `find` and `put` need every provider's listing and fail
 *   without it. Only `listAvailable`, which is for showing, answers with what
 *   the others hold, as a `Listing` that says so.
 * - C4: `resolve` goes to the provider frozen into the approved request and
 *   never consults another one.
 * - `put` refuses a name another provider holds (any case) and never moves a
 *   secret.
 *
 * The rules that span providers live here and nowhere else; with one
 * provider they cannot apply, so the registry then behaves exactly like that
 * provider (`layerFromProvider`).
 */
import { Context, Effect, Layer, Result } from "effect"
import type { EnvNamePattern } from "../domain/env.ts"
import {
  InvalidInput,
  type ProviderError,
  SecretAlreadyExists,
  StoreUnread,
} from "../domain/errors.ts"
import { byName, type SecretMetadata } from "../domain/metadata.ts"
import type { SecretName } from "../domain/names.ts"
import type { ReferenceSyntax } from "../domain/reference.ts"
import { isProviderId, type ProviderId } from "../domain/storage.ts"
import {
  checkName,
  type ProviderInfo,
  type PutField,
  type PutOptions,
  type ResolvedField,
  type ResolveRequest,
  SecretProvider,
  type SecretProviderService,
} from "./SecretProvider.ts"

/** A listed secret and the provider that holds it. */
export interface ListedSecret extends Omit<SecretMetadata, "duplicate"> {
  readonly provider: ProviderId
  /**
   * P5: another provider holds the same name, ignoring ASCII case, or this one
   * holds it more than once. Every run binding it is refused.
   */
  readonly ambiguous: boolean
}

/**
 * What the providers that could be listed hold (`listAvailable`), for showing
 * only. The secrets of a partial listing have a name of their own, so no
 * caller can take them for all there are: a name that is not among them may
 * exist, and one that is may be held twice without being `ambiguous` (P5).
 */
export type Listing =
  | { readonly _tag: "complete"; readonly secrets: ReadonlyArray<ListedSecret> }
  | {
      readonly _tag: "partial"
      /** The providers that answered, possibly none, and what they hold. */
      readonly answered: ReadonlyArray<ProviderInfo>
      readonly found: ReadonlyArray<ListedSecret>
      /** The others, at least one, each with its own error. */
      readonly unlisted: ReadonlyArray<{
        readonly provider: ProviderId
        readonly error: ProviderError
      }>
    }

/** A provider's own error, or (P5) that one of several could not be read. */
export type RegistryError = ProviderError | StoreUnread

/** One field an approved request reads, from the store its prompt named (C4). */
export interface StoreRequest extends ResolveRequest {
  readonly provider: ProviderId
}

/** What `find` learned about a name across every provider (metadata only, S8). */
export type Found =
  | { readonly _tag: "none" }
  | { readonly _tag: "one"; readonly secret: ListedSecret }
  /** P5: two providers, or one that holds the name more than once. */
  | { readonly _tag: "ambiguous"; readonly providers: ReadonlyArray<ProviderId> }

export interface SecretRegistryService {
  /** The enabled providers, in `SECRETS_PROVIDERS` order. */
  readonly providers: ReadonlyArray<ProviderInfo>
  /** Where the form preselects a new secret (`SECRETS_DEFAULT_PROVIDER`). */
  readonly defaultProvider: ProviderId
  /** L3: the reference syntax of one provider, or `undefined` (linking off, or not enabled). */
  readonly referencesFor: (id: ProviderId) => ReferenceSyntax | undefined
  /**
   * S8: every provider's listing, sorted by name; P5 ambiguity marked ignoring
   * ASCII case. All of them or an error: what a run or a save is decided on.
   */
  readonly list: Effect.Effect<ReadonlyArray<ListedSecret>, RegistryError>
  /** S8: the same as far as the providers answered, to show to the agent or the user. */
  readonly listAvailable: Effect.Effect<Listing, ProviderError>
  /** S8: metadata only, every provider. */
  readonly find: (name: SecretName) => Effect.Effect<Found, RegistryError>
  /**
   * C2, C4: reads each request from its own `provider` only, and only after
   * approval. In the order of `requests`; one call per provider.
   */
  readonly resolve: (
    requests: ReadonlyArray<StoreRequest>,
  ) => Effect.Effect<ReadonlyArray<ResolvedField>, ProviderError>
  /** I6, P5: `SecretAlreadyExists` if another provider has the name (any case). */
  readonly put: (
    provider: ProviderId,
    name: SecretName,
    fields: ReadonlyArray<PutField>,
    options: PutOptions,
  ) => Effect.Effect<void, RegistryError>
  /** Only on a provider whose `info.removable`; otherwise `InvalidInput` (`storage`). */
  readonly remove: (provider: ProviderId, name: SecretName) => Effect.Effect<void, ProviderError>
  /** T4: each provider's sweep; a failure is logged with fixed text and never fails the caller. */
  readonly sweep: Effect.Effect<void>
  /** X3: every provider's list plus the reserved names given to `make` (always `OP_*` when built by cli). */
  readonly childEnvDenylist: ReadonlyArray<EnvNamePattern>
}

export class SecretRegistry extends Context.Service<SecretRegistry, SecretRegistryService>()(
  "secrets/provider/SecretRegistry",
) {}

export interface RegistryOptions {
  readonly defaultProvider: ProviderId
  /** X3: names stripped from every child whatever is enabled (cli passes `OP_RESERVED_ENV`). */
  readonly reservedEnv: ReadonlyArray<EnvNamePattern>
  /**
   * Whether an error is not the provider's own but stops every call of this
   * process alike (cli: the guard's refusals, X6). Such an error ends any
   * listing at once, as it is.
   */
  readonly stopsEveryCall?: (error: ProviderError) => boolean
}

const badStorage = (reason: string) => new InvalidInput({ kind: "storage", reason })

const notEnabled = () => badStorage("that store is not enabled")

/** The union of denylists, first occurrence kept, in order. */
const unionOf = (lists: ReadonlyArray<ReadonlyArray<EnvNamePattern>>) => [...new Set(lists.flat())]

/**
 * P5: the key names are compared by across providers. ASCII only, like X4's
 * environment-name rule: `toLowerCase` would also fold non-ASCII letters
 * (U+212A KELVIN SIGN to "k"), and names are ASCII anyway.
 */
const foldAscii = (name: string): string =>
  name.replace(/[A-Z]/g, (c) => String.fromCharCode(c.charCodeAt(0) + 32))

/** Listings in provider order, then by name; ties keep provider order. */
const byNameThenOrder = (order: ReadonlyArray<ProviderId>) => (a: ListedSecret, b: ListedSecret) =>
  byName(a, b) || order.indexOf(a.provider) - order.indexOf(b.provider)

/**
 * The registry over the enabled providers (already checked by `make`).
 *
 * - `list` asks every provider; one that cannot be listed fails the whole
 *   listing (fail closed: without it, nothing can say a name is not held
 *   twice), with `StoreUnread` when there are others. A name another provider
 *   also holds, ignoring ASCII case, is returned from both, each marked
 *   `ambiguous` (P5): never hidden, never merged. An entry its provider marks
 *   `duplicate` is `ambiguous` too.
 * - `listAvailable` asks every provider too, and reports each on its own.
 * - `find` is `list` narrowed to one name: `ambiguous` when two providers
 *   hold it ignoring case or one holds it twice, otherwise the exact name or
 *   `none`.
 * - `resolve`, `put` and `remove` go to the named provider only (C4); one that
 *   is not enabled is `InvalidInput` (`storage`), and no provider is called.
 * - `put` first lists every other provider and refuses (`SecretAlreadyExists`)
 *   a name one of them holds, ignoring case, whatever `overwrite` says: a
 *   secret is never moved or shadowed. If another provider cannot be listed,
 *   it fails with `StoreUnread` and nothing is written (fail closed). Each call
 *   takes the lock on its own, so another server can create the clash between
 *   the check and the write; the listing then marks it ambiguous, which
 *   refuses every run (documented in docs/security.md, P5).
 */
const build = (
  providers: ReadonlyArray<SecretProviderService>,
  options: RegistryOptions,
): SecretRegistryService => {
  const order = providers.map((p) => p.info.id)
  const byId = new Map(providers.map((p) => [p.info.id, p] as const))
  const route = <A, E>(
    id: ProviderId,
    use: (p: SecretProviderService) => Effect.Effect<A, E>,
  ): Effect.Effect<A, E | InvalidInput> => {
    const p = byId.get(id)
    return p === undefined ? Effect.fail(notEnabled()) : use(p)
  }

  const stopsEveryCall = options.stopsEveryCall ?? (() => false)

  const listOf = (p: SecretProviderService) =>
    Effect.map(p.list, (all) =>
      all.map(({ duplicate, ...m }): ListedSecret => ({
        ...m,
        provider: p.info.id,
        ambiguous: duplicate === true,
      })),
    )

  /** P5: `listOf` where every listing is needed; with one provider, its own error. */
  const listNeeded = (p: SecretProviderService) =>
    Effect.mapError(listOf(p), (error): RegistryError =>
      providers.length === 1 || stopsEveryCall(error)
        ? error
        : new StoreUnread({
            store: p.info.id,
            detail: error._tag === "ProviderUnavailable" ? error.detail : error.message,
          }),
    )

  /** One listing of `entries`: P5 ambiguity marked, sorted. */
  const merged = (entries: ReadonlyArray<ListedSecret>): ReadonlyArray<ListedSecret> => {
    const holders = new Map<string, Set<ProviderId>>()
    for (const entry of entries) {
      const key = foldAscii(entry.name)
      const set = holders.get(key) ?? new Set<ProviderId>()
      set.add(entry.provider)
      holders.set(key, set)
    }
    return entries
      .map((entry) =>
        (holders.get(foldAscii(entry.name))?.size ?? 0) > 1 ? { ...entry, ambiguous: true } : entry,
      )
      .sort(byNameThenOrder(order))
  }

  const list = Effect.map(Effect.forEach(providers, listNeeded), (all) => merged(all.flat()))

  const listAvailable = Effect.gen(function* () {
    const answered: Array<ProviderInfo> = []
    const found: Array<ReadonlyArray<ListedSecret>> = []
    const unlisted: Array<{ readonly provider: ProviderId; readonly error: ProviderError }> = []
    for (const p of providers) {
      const listed = yield* Effect.result(listOf(p))
      if (Result.isSuccess(listed)) {
        answered.push(p.info)
        found.push(listed.success)
      } else if (stopsEveryCall(listed.failure)) {
        return yield* Effect.fail(listed.failure)
      } else {
        unlisted.push({ provider: p.info.id, error: listed.failure })
      }
    }
    return unlisted.length === 0
      ? { _tag: "complete" as const, secrets: merged(found.flat()) }
      : { _tag: "partial" as const, answered, found: merged(found.flat()), unlisted }
  })

  /** P5: whether a provider other than `id` holds `name`, ignoring ASCII case. */
  const heldElsewhere = (id: ProviderId, name: SecretName) =>
    Effect.map(
      Effect.forEach(
        providers.filter((p) => p.info.id !== id),
        listNeeded,
      ),
      (lists) => lists.flat().some((m) => foldAscii(m.name) === foldAscii(name)),
    )

  return {
    providers: providers.map((p) => p.info),
    defaultProvider: options.defaultProvider,
    referencesFor: (id) => byId.get(id)?.references,
    list,
    listAvailable,
    find: (input) =>
      Effect.gen(function* () {
        const name = yield* checkName(input)
        const key = foldAscii(name)
        const matches = (yield* list).filter((m) => foldAscii(m.name) === key)
        const holders = [...new Set(matches.map((m) => m.provider))]
        const secret = matches.find((m) => m.name === name)
        if (holders.length > 1 || secret?.ambiguous === true) {
          return { _tag: "ambiguous" as const, providers: holders }
        }
        return secret === undefined ? { _tag: "none" as const } : { _tag: "one" as const, secret }
      }),
    resolve: (requests) =>
      Effect.gen(function* () {
        const ids = [...new Set(requests.map((r) => r.provider))]
        // Before anything is read from the others.
        if (!ids.every((id) => byId.has(id))) return yield* notEnabled()
        const resolved = new Map<StoreRequest, ResolvedField>()
        for (const id of ids) {
          const own = requests.filter((r) => r.provider === id)
          const fields = yield* route(id, (p) =>
            p.resolve(own.map(({ ref, link, revision }) => ({ ref, link, revision }))),
          )
          own.forEach((r, i) => resolved.set(r, fields[i] as ResolvedField))
        }
        return requests.map((r) => resolved.get(r) as ResolvedField)
      }),
    put: (id, input, fields, putOptions) =>
      route(id, (p) =>
        Effect.gen(function* () {
          const name = yield* checkName(input)
          if (yield* heldElsewhere(id, name)) {
            return yield* new SecretAlreadyExists({ secret: name })
          }
          return yield* p.put(name, fields, putOptions)
        }),
      ),
    remove: (id, name) =>
      route(id, (p) =>
        p.remove === undefined
          ? Effect.fail(badStorage("that store does not remove secrets"))
          : p.remove(name),
      ),
    sweep: Effect.forEach(
      providers,
      (p) =>
        p.sweep === undefined
          ? Effect.void
          : p.sweep.pipe(
              Effect.catch(() =>
                Effect.logWarning("sweeping expired secrets failed", { store: p.info.id }),
              ),
            ),
      { discard: true },
    ),
    childEnvDenylist: unionOf([...providers.map((p) => p.childEnvDenylist), options.reservedEnv]),
  }
}

/**
 * Build the registry over the enabled providers, in `SECRETS_PROVIDERS`
 * order. Fails with `InvalidInput` (`storage`) when the list is empty, an id
 * is not a shipped one (P4) or repeats, or `defaultProvider` is not enabled.
 */
export const make = (
  providers: ReadonlyArray<SecretProviderService>,
  options: RegistryOptions,
): Effect.Effect<SecretRegistryService, InvalidInput> => {
  const ids = providers.map((p) => p.info.id)
  if (ids.length === 0) return Effect.fail(badStorage("no store is enabled"))
  if (!ids.every(isProviderId)) return Effect.fail(badStorage("unknown store"))
  if (new Set(ids).size !== ids.length) return Effect.fail(badStorage("a store is listed twice"))
  if (!ids.includes(options.defaultProvider)) {
    return Effect.fail(badStorage("the default store is not enabled"))
  }
  return Effect.succeed(build(providers, options))
}

/**
 * The registry over the one `SecretProvider` in context, adding no reserved
 * names: its behaviour is exactly the provider's (tests, and consumers
 * moving to the registry).
 */
export const layerFromProvider: Layer.Layer<SecretRegistry, never, SecretProvider> = Layer.effect(
  SecretRegistry,
  Effect.gen(function* () {
    const provider = yield* SecretProvider
    return SecretRegistry.of(
      build([provider], { defaultProvider: provider.info.id, reservedEnv: [] }),
    )
  }),
)

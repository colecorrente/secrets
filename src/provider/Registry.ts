/**
 * The secret registry: the one service the server uses to reach secrets,
 * over every enabled provider (`SecretProviderService`).
 *
 * - Every listed secret says which provider holds it (`provider`).
 * - P5: a name held by two providers, compared ignoring ASCII case, is listed
 *   in both with `ambiguous: true`, and `find` reports it as ambiguous.
 * - C4: `resolve` goes to the provider frozen into the approved request and
 *   never consults another one.
 * - `put` refuses a name another provider holds (any case) and never moves a
 *   secret.
 *
 * This module currently implements the registry over exactly one provider
 * (`single`, used by `layerFromProvider` and by `make` with one provider),
 * where none of the cross-provider rules can apply. The multi-provider
 * registry is the seam `multi` below: until it is implemented, `make` with
 * more than one provider fails closed.
 */
import { Context, Effect, Layer } from "effect"
import type { EnvNamePattern } from "../domain/env.ts"
import { InvalidInput, type ProviderError } from "../domain/errors.ts"
import type { SecretMetadata } from "../domain/metadata.ts"
import type { SecretName, SecretRef } from "../domain/names.ts"
import type { ReferenceSyntax } from "../domain/reference.ts"
import { isProviderId, type ProviderId } from "../domain/storage.ts"
import {
  checkName,
  type ProviderInfo,
  type PutField,
  type PutOptions,
  type ResolvedField,
  type ResolveExpectation,
  SecretProvider,
  type SecretProviderService,
} from "./SecretProvider.ts"

/** A listed secret and the provider that holds it. */
export interface ListedSecret extends SecretMetadata {
  readonly provider: ProviderId
  /** P5: another provider holds the same name, ignoring ASCII case. Every run binding it is refused. */
  readonly ambiguous: boolean
}

/** What `find` learned about a name across every provider (metadata only, S8). */
export type Found =
  | { readonly _tag: "none" }
  | { readonly _tag: "one"; readonly secret: ListedSecret }
  | { readonly _tag: "ambiguous"; readonly providers: ReadonlyArray<ProviderId> }

export interface SecretRegistryService {
  /** The enabled providers, in `SECRETS_PROVIDERS` order. */
  readonly providers: ReadonlyArray<ProviderInfo>
  /** Where the form preselects a new secret (`SECRETS_DEFAULT_PROVIDER`). */
  readonly defaultProvider: ProviderId
  /** L3: the reference syntax of one provider, or `undefined` (linking off, or not enabled). */
  readonly referencesFor: (id: ProviderId) => ReferenceSyntax | undefined
  /** S8: every provider's listing, sorted by name; P5 ambiguity marked ignoring ASCII case. */
  readonly list: Effect.Effect<ReadonlyArray<ListedSecret>, ProviderError>
  /** S8: metadata only, every provider. */
  readonly find: (name: SecretName) => Effect.Effect<Found, ProviderError>
  /** C2, C4: reads from `expect.provider` only, and only after approval. */
  readonly resolve: (
    ref: SecretRef,
    expect: ResolveExpectation & { readonly provider: ProviderId },
  ) => Effect.Effect<ResolvedField, ProviderError>
  /** I6, P5: `SecretAlreadyExists` if another provider has the name (any case). */
  readonly put: (
    provider: ProviderId,
    name: SecretName,
    fields: ReadonlyArray<PutField>,
    options: PutOptions,
  ) => Effect.Effect<void, ProviderError>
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
}

const badStorage = (reason: string) => new InvalidInput({ kind: "storage", reason })

const notEnabled = () => badStorage("that store is not enabled")

/** The union of denylists, first occurrence kept, in order. */
const unionOf = (lists: ReadonlyArray<ReadonlyArray<EnvNamePattern>>) => [...new Set(lists.flat())]

/**
 * The registry over exactly one provider. With one provider there is no
 * cross-provider clash, so nothing is ever `ambiguous`, and `find` matches
 * the exact name as the provider lists it.
 */
const single = (
  p: SecretProviderService,
  reservedEnv: ReadonlyArray<EnvNamePattern>,
): SecretRegistryService => {
  const id = p.info.id
  const listed = (m: SecretMetadata): ListedSecret => ({ ...m, provider: id, ambiguous: false })
  const list = Effect.map(p.list, (all) => all.map(listed))
  return {
    providers: [p.info],
    defaultProvider: id,
    referencesFor: (which) => (which === id ? p.references : undefined),
    list,
    find: (input) =>
      Effect.gen(function* () {
        const name = yield* checkName(input)
        const secret = (yield* list).find((m) => m.name === name)
        return secret === undefined ? { _tag: "none" as const } : { _tag: "one" as const, secret }
      }),
    resolve: (ref, expect) =>
      expect.provider === id
        ? p.resolve(ref, { link: expect.link, revision: expect.revision })
        : Effect.fail(notEnabled()),
    put: (which, name, fields, options) =>
      which === id ? p.put(name, fields, options) : Effect.fail(notEnabled()),
    remove: (which, name) =>
      which !== id
        ? Effect.fail(notEnabled())
        : p.remove === undefined
          ? Effect.fail(badStorage("that store does not remove secrets"))
          : p.remove(name),
    sweep:
      p.sweep === undefined
        ? Effect.void
        : p.sweep.pipe(
            Effect.catch(() => Effect.logWarning("sweeping expired secrets failed", { store: id })),
          ),
    childEnvDenylist: unionOf([p.childEnvDenylist, reservedEnv]),
  }
}

/**
 * The seam for the multi-provider registry (P5 across stores, routing by
 * the frozen provider, the put clash check, every provider's sweep). Not
 * implemented yet: fails closed so nothing can run with two stores enabled
 * and none of those rules in force.
 */
const multi = (
  _providers: ReadonlyArray<SecretProviderService>,
  _options: RegistryOptions,
): Effect.Effect<SecretRegistryService, InvalidInput> =>
  Effect.fail(badStorage("more than one store is not supported yet"))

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
  return providers.length === 1
    ? Effect.succeed(single(providers[0] as SecretProviderService, options.reservedEnv))
    : multi(providers, options)
}

/**
 * The registry over the one `SecretProvider` in context, adding no reserved
 * names: its behaviour is exactly the provider's (tests, and consumers
 * moving to the registry).
 */
export const layerFromProvider: Layer.Layer<SecretRegistry, never, SecretProvider> = Layer.effect(
  SecretRegistry,
  Effect.gen(function* () {
    return SecretRegistry.of(single(yield* SecretProvider, []))
  }),
)

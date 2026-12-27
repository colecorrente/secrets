/**
 * `resolve` for tests: one field at a time, and with what a prompt would have
 * been built from.
 */
import { Effect, Result } from "effect"
import type { ProviderError } from "../../src/domain/errors.ts"
import { parseFieldName, parseSecretName, type SecretRef } from "../../src/domain/names.ts"
import type {
  ResolvedField,
  ResolveRequest,
  SecretProviderService,
} from "../../src/provider/SecretProvider.ts"

/** `ref` from a provider or the registry, with exactly `expect` as what the prompt showed. */
export const resolveOne = <R extends ResolveRequest>(
  store: {
    readonly resolve: (
      requests: ReadonlyArray<R>,
    ) => Effect.Effect<ReadonlyArray<ResolvedField>, ProviderError>
  },
  ref: SecretRef,
  expect: Omit<R, "ref">,
): Effect.Effect<ResolvedField, ProviderError> =>
  Effect.map(store.resolve([{ ...expect, ref } as R]), (fields) => fields[0] as ResolvedField)

/** A provider's `resolve`, given what a prompt would show now: the listed revisions (C4). */
export const resolveListed =
  (provider: Pick<SecretProviderService, "list" | "resolve">): SecretProviderService["resolve"] =>
  (requests) => {
    // Hostile input goes through untouched: it must fail before any backend call.
    const listed = requests.filter(
      ({ ref, revision }) =>
        revision === undefined &&
        Result.isSuccess(parseSecretName(ref.name)) &&
        Result.isSuccess(parseFieldName(ref.field)),
    )
    if (listed.length === 0) return provider.resolve(requests)
    return Effect.flatMap(
      Effect.orElseSucceed(provider.list, () => []),
      (all) =>
        provider.resolve(
          requests.map((r) =>
            listed.includes(r)
              ? { ...r, revision: all.find((m) => m.name === r.ref.name)?.revision ?? null }
              : r,
          ),
        ),
    )
  }

/** `resolveOne` as a run does it: the listing first, then the field. */
export const resolveShown = (
  provider: Pick<SecretProviderService, "list" | "resolve">,
  ref: SecretRef,
  expect: Omit<ResolveRequest, "ref">,
): Effect.Effect<ResolvedField, ProviderError> =>
  resolveOne({ resolve: resolveListed(provider) }, ref, expect)

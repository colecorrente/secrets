/**
 * One field at a time, for tests: `resolve` takes everything an approved
 * request reads from a store at once.
 */
import { Effect } from "effect"
import type { ProviderError } from "../../src/domain/errors.ts"
import type { SecretRef } from "../../src/domain/names.ts"
import type { ResolvedField, ResolveRequest } from "../../src/provider/SecretProvider.ts"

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

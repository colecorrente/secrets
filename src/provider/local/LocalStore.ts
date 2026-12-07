/**
 * The local store: owner-only entry files in one private directory, every
 * entry expiring (T1-T8; format in `./format.ts`).
 *
 * STUB. This module fixes the interface only: `make` returns a provider
 * whose every operation fails with the fixed `store-unavailable` error, so
 * nothing is read or written. The implementation replaces it.
 */
import { Effect, Layer } from "effect"
import { ProviderUnavailable } from "../../domain/errors.ts"
import { type ExpiryPolicy, PROVIDER_LABELS } from "../../domain/storage.ts"
import { type ProviderInfo, SecretProvider, type SecretProviderService } from "../SecretProvider.ts"

export interface LocalStoreConfig {
  /** Absolute; chosen by cli from the per-user lock directory (T1). */
  readonly dir: string
  /** The owner every file must have (T1, T2). */
  readonly uid: number
  /** T4: the lifetime bounds and default. */
  readonly ttl: ExpiryPolicy
  /** T6: tests only; default `LOCAL_MAX_ENTRIES`. */
  readonly maxEntries?: number
}

/** T1: the fixed error when the store cannot be used. Names no path. */
export const storeUnavailable = (): ProviderUnavailable =>
  new ProviderUnavailable({
    reason: "store-unavailable",
    detail: "the local store's directory is missing or not private to you",
  })

/**
 * The local store as a provider. Creates `dir` 0700 if absent; fails with
 * `store-unavailable` if it is not private (T1).
 */
export const make = (
  config: LocalStoreConfig,
): Effect.Effect<SecretProviderService, ProviderUnavailable> =>
  Effect.sync(() => {
    const info: ProviderInfo = {
      id: "local",
      label: PROVIDER_LABELS.local,
      location: undefined,
      expiry: config.ttl,
      removable: true,
    }
    const unavailable = Effect.fail(storeUnavailable())
    return SecretProvider.of({
      info,
      list: unavailable,
      exists: () => unavailable,
      resolve: () => unavailable,
      put: () => unavailable,
      remove: () => unavailable,
      sweep: unavailable,
      childEnvDenylist: [],
      references: undefined,
    })
  })

export const layer = (config: LocalStoreConfig): Layer.Layer<SecretProvider, ProviderUnavailable> =>
  Layer.effect(SecretProvider, make(config))

/**
 * The form's store and lifetime choice (I11). Browser code; pure.
 *
 * The session's `storage` offer lists the stores the form may offer (one or
 * two) and the one preselected; each says whether it expires (its policy)
 * and whether it takes links. Everything here is derived from that offer, so
 * the form can only produce a choice the offer allows:
 *
 * - the store is one of the offered ids;
 * - the lifetime, only for a store that expires, is one of `lifetimeChoices`
 *   (the presets within the policy, plus the policy's default);
 * - without an offer there is no choice and the submit carries no `storage`.
 *
 * L2: linking is offered only while the selected store takes links
 * (`linkOfferFor`); without a `storage` offer, as before, whenever the
 * session carries a `link` offer.
 */
import { LOCAL_TTL_PRESETS_SECONDS } from "../../domain/limits.ts"
import type { ExpiryPolicy, ProviderId } from "../../domain/storage.ts"
import type { IntakeFormProps, LinkOffer, StorageOfferEntry, SubmitStorage } from "../session.ts"

/** What `storage` needs from the Model. */
export interface StorageState {
  /** The selected store; `null` exactly when the session has no `storage` offer. */
  readonly provider: ProviderId | null
  /** The selected lifetime per expiring store, in seconds. */
  readonly lifetimes: Readonly<Record<string, number>>
}

/**
 * The lifetimes the form offers for `policy`, shortest first: each preset
 * (1 hour, 24 hours, 7 days) within the policy's bounds, plus the default.
 */
export const lifetimeChoices = (policy: ExpiryPolicy): ReadonlyArray<number> =>
  [
    ...new Set([
      ...LOCAL_TTL_PRESETS_SECONDS.filter((s) => s >= policy.minSeconds && s <= policy.maxSeconds),
      policy.defaultSeconds,
    ]),
  ].sort((a, b) => a - b)

/** The offered entry for `provider`, if the session offers it. */
export const offeredStore = (
  props: IntakeFormProps,
  provider: string | null,
): StorageOfferEntry | undefined =>
  provider === null ? undefined : props.storage?.providers.find((p) => p.id === provider)

/** The Model's initial storage state: the offer's default store and each default lifetime. */
export const initialStorage = (props: IntakeFormProps): StorageState => ({
  provider: props.storage?.defaultProvider ?? null,
  lifetimes: Object.fromEntries(
    (props.storage?.providers ?? []).flatMap((p) =>
      p.expiry === undefined ? [] : [[p.id, p.expiry.defaultSeconds]],
    ),
  ),
})

/** The selected store's entry, when there is an offer. */
export const selectedStore = (
  props: IntakeFormProps,
  state: StorageState,
): StorageOfferEntry | undefined => offeredStore(props, state.provider)

/** The selected lifetime of the selected store, when it expires. */
export const selectedLifetime = (
  props: IntakeFormProps,
  state: StorageState,
): number | undefined => {
  const store = selectedStore(props, state)
  if (store?.expiry === undefined) return undefined
  return state.lifetimes[store.id] ?? store.expiry.defaultSeconds
}

/** Whether `provider` may be chosen: an offered store. */
export const canChooseStore = (props: IntakeFormProps, provider: string): boolean =>
  offeredStore(props, provider) !== undefined

/** Whether `seconds` may be chosen for the selected store: one of its listed lifetimes. */
export const canChooseLifetime = (
  props: IntakeFormProps,
  state: StorageState,
  seconds: number,
): boolean => {
  const expiry = selectedStore(props, state)?.expiry
  return expiry !== undefined && lifetimeChoices(expiry).includes(seconds)
}

/**
 * L2: the link offer that applies now. Without a `storage` offer, the
 * session's `link`; with one, the session's `link` only while the selected
 * store takes links.
 */
export const linkOfferFor = (
  props: IntakeFormProps,
  state: StorageState,
): LinkOffer | undefined => {
  if (props.storage === undefined) return props.link
  return selectedStore(props, state)?.links === true ? props.link : undefined
}

/**
 * I11: the storage choice the submit carries, or `undefined` without an
 * offer. Exactly `{ provider }` or `{ provider, ttlSeconds }`.
 */
export const submitStorage = (
  props: IntakeFormProps,
  state: StorageState,
): SubmitStorage | undefined => {
  const store = selectedStore(props, state)
  if (store === undefined) return undefined
  const ttlSeconds = selectedLifetime(props, state)
  return ttlSeconds === undefined ? { provider: store.id } : { provider: store.id, ttlSeconds }
}

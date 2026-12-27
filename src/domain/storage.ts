/**
 * Where a secret is kept: the provider ids a user may enable, their fixed
 * labels, and the expiry policy of a provider whose entries expire.
 *
 * Pure (no Effect import), so the browser bundles can use it: the intake
 * form offers the enabled stores by these ids and labels (I11).
 *
 * P4: only the ids below can be selected. The in-memory test provider has
 * no id of its own: it borrows one of these in tests, and nothing a user can
 * set maps to it.
 */
import {
  LOCAL_TTL_DEFAULT_SECONDS,
  LOCAL_TTL_MAX_SECONDS,
  LOCAL_TTL_MIN_SECONDS,
} from "./limits.ts"

/** The providers a user can enable (`SECRETS_PROVIDERS`), in their documented order. */
export const PROVIDER_IDS = ["local", "onepassword"] as const

export type ProviderId = (typeof PROVIDER_IDS)[number]

/** Whether `u` is exactly one of `PROVIDER_IDS` (case-sensitive, no trimming). */
export const isProviderId = (u: unknown): u is ProviderId =>
  typeof u === "string" && (PROVIDER_IDS as ReadonlyArray<string>).includes(u)

/** C3: how prompts and the form name each store. Fixed text. */
export const PROVIDER_LABELS: Readonly<Record<ProviderId, string>> = {
  local: "local store",
  onepassword: "1Password",
}

/** T4: how long entries of an expiring store may live, in whole seconds. */
export interface ExpiryPolicy {
  readonly defaultSeconds: number
  readonly minSeconds: number
  readonly maxSeconds: number
}

/** T4: the local store's policy when nothing is configured (24 hours, 60 s to 7 days). */
export const LOCAL_EXPIRY_POLICY: ExpiryPolicy = {
  defaultSeconds: LOCAL_TTL_DEFAULT_SECONDS,
  minSeconds: LOCAL_TTL_MIN_SECONDS,
  maxSeconds: LOCAL_TTL_MAX_SECONDS,
}

/**
 * T4: whether `p` is a usable policy: whole seconds with
 * `LOCAL_TTL_MIN_SECONDS <= min <= default <= max <= LOCAL_TTL_MAX_SECONDS`.
 */
export const isExpiryPolicy = (p: unknown): p is ExpiryPolicy => {
  if (typeof p !== "object" || p === null) return false
  const { defaultSeconds, minSeconds, maxSeconds } = p as Partial<
    Record<keyof ExpiryPolicy, unknown>
  >
  return (
    Number.isSafeInteger(defaultSeconds) &&
    Number.isSafeInteger(minSeconds) &&
    Number.isSafeInteger(maxSeconds) &&
    LOCAL_TTL_MIN_SECONDS <= (minSeconds as number) &&
    (minSeconds as number) <= (defaultSeconds as number) &&
    (defaultSeconds as number) <= (maxSeconds as number) &&
    (maxSeconds as number) <= LOCAL_TTL_MAX_SECONDS
  )
}

/** T4: whether `seconds` is a whole number of seconds within `policy`. */
export const isWithinExpiry = (policy: ExpiryPolicy, seconds: unknown): seconds is number =>
  Number.isSafeInteger(seconds) &&
  (seconds as number) >= policy.minSeconds &&
  (seconds as number) <= policy.maxSeconds

/**
 * C4: an entry revision as stores report it: 128 bits in lowercase hex (the
 * local store), or a 1Password item's ID, with its version if there is one.
 */
export const REVISION_PATTERN = /^(?:[0-9a-f]{32}|[a-z0-9]{26}(?:\.[0-9]{1,10})?)$/

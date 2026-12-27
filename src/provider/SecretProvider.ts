/**
 * The password-manager port: what every provider implements, and the input
 * checks every provider runs at its boundary (P2, P3).
 *
 * Metadata calls (`list`, `exists`) never read a value (S8); `resolve` is the
 * only call that does, and only after approval (C2); `put` takes values over
 * stdin, never argv (S6). Every provider re-validates its inputs, since a
 * brand can be forged with a cast.
 *
 * Links (L1-L4): a field may be a link to a field of an item elsewhere,
 * named by the provider's own reference syntax (`references`). Listing
 * reports links from metadata; `resolve` follows one for exactly one hop and
 * only when it is what the approval prompt showed (C4).
 *
 * Storage (T4, C4): `info` says which provider this is and whether its
 * entries expire. A provider with an expiry policy requires `ttlSeconds` on
 * every `put`, lists `expiresAt` and `revision`, hides expired entries, and
 * checks the revision the prompt showed at `resolve`. Every other provider
 * refuses `ttlSeconds` and has no revisions.
 */
import { Context, Effect, Redacted, Result } from "effect"
import type { EnvNamePattern } from "../domain/env.ts"
import { InvalidInput, type ProviderError } from "../domain/errors.ts"
import type { SecretMetadata } from "../domain/metadata.ts"
import {
  type FieldName,
  parseFieldName,
  parseSecretName,
  type SecretName,
  SecretRef,
} from "../domain/names.ts"
import {
  isLinkReferenceText,
  type LinkReference,
  type ReferenceSyntax,
} from "../domain/reference.ts"
import {
  type ExpiryPolicy,
  isWithinExpiry,
  type ProviderId,
  REVISION_PATTERN,
} from "../domain/storage.ts"

/** What a provider is, for the registry, prompts and the form. No call is made to learn it. */
export interface ProviderInfo {
  readonly id: ProviderId
  /** C3: `PROVIDER_LABELS[id]`. */
  readonly label: string
  /** Where it keeps secrets, as prompts name it: 1Password's vault; `undefined` for the local store. */
  readonly location: string | undefined
  /** T4: present iff every entry expires; then `put` requires `ttlSeconds` within it. */
  readonly expiry: ExpiryPolicy | undefined
  /** Whether `remove` exists. */
  readonly removable: boolean
}

/** One field handed to `put`. */
export interface PutField {
  readonly name: FieldName
  /** S5: chosen by the user at intake. Stored as the provider's field type. */
  readonly sensitive: boolean
  readonly value: Redacted.Redacted<string>
}

/** One field handed to `put` as a link (L1): it reads `reference` at `resolve`. */
export interface PutLink {
  readonly name: FieldName
  readonly reference: LinkReference
}

export interface PutOptions {
  /** I6: replace an existing secret. Only after an explicit user approval that says so. */
  readonly overwrite: boolean
  /** L1: fields stored as links. Only after the user's link approval. */
  readonly links?: ReadonlyArray<PutLink>
  /**
   * T4, I11: the entry's life in whole seconds, chosen by the user. Required,
   * within `info.expiry`, iff `info.expiry` is set; otherwise it must be
   * absent. Anything else is `InvalidInput` (`storage`) before any backend call.
   */
  readonly ttlSeconds?: number | undefined
}

/**
 * C4: what the approval prompt showed for the field being resolved: the
 * reference it links to, or `null` for a field that is not a link, and the
 * entry's revision. Any difference fails with `SecretChanged` before a value
 * is read.
 */
export interface ResolveExpectation {
  readonly link: LinkReference | null
  /**
   * C4: the revision the prompt showed. A provider that reports revisions
   * (one with `info.expiry`) requires it to equal the current one; any other
   * provider requires it to be absent or `null`. Otherwise `SecretChanged`.
   */
  readonly revision?: string | null | undefined
}

/** One field an approved request reads, and what its prompt showed for it (C4). */
export interface ResolveRequest extends ResolveExpectation {
  readonly ref: SecretRef
}

/** What `resolve` returns for each request. */
export interface ResolvedField {
  readonly value: Redacted.Redacted<string>
  /** S5: from the provider's field type (1Password: CONCEALED vs anything else). */
  readonly sensitive: boolean
}

export interface SecretProviderService {
  /** Which provider this is and what it supports. Constant; no backend call. */
  readonly info: ProviderInfo

  /**
   * Metadata only: names, fields (name + sensitivity, when known), timestamps.
   * Sorted by name. S8: makes no provider call that returns a value.
   * T4: with `info.expiry`, every entry carries `expiresAt` and `revision`
   * (an `unusable` one carries neither), and expired entries are not listed.
   */
  readonly list: Effect.Effect<ReadonlyArray<SecretMetadata>, ProviderError>

  /** Whether a secret exists. S8: metadata-only. T4: an expired secret does not exist. */
  readonly exists: (name: SecretName) => Effect.Effect<boolean, ProviderError>

  /**
   * The value of each requested field, and whether it is sensitive, in the
   * order of `requests`: everything one approved request reads from this
   * provider, at once, so that a backend with calls of its own needs as few
   * as possible. All of them or an error. Internal: call only after the user
   * approved the request that needs them (C2). The only operation that reads
   * a value (S8). Values stay `Redacted` until the point of use (S6).
   *
   * A linked field reads exactly one field of the one item it links to, is
   * never followed further, and is always sensitive (L4, S5).
   *
   * Errors: `InvalidInput`, `SecretNotFound`, `FieldNotFound`,
   * `SecretAmbiguous`, `ProviderUnavailable`, `LinkFailed`, `SecretChanged`,
   * and for a provider with expiry `SecretExpired` and `SecretUnusable`.
   */
  readonly resolve: (
    requests: ReadonlyArray<ResolveRequest>,
  ) => Effect.Effect<ReadonlyArray<ResolvedField>, ProviderError>

  /**
   * Store a secret. Values reach the provider over stdin, never argv (S6).
   * Without `overwrite`, an existing name fails with `SecretAlreadyExists`
   * (I6); with it, the secret's fields are replaced by `fields`.
   *
   * `options.links` stores links (L1); each target is checked with
   * metadata-only calls before anything is written (S8).
   *
   * `options.ttlSeconds` (T4): see `PutOptions`. An overwrite sets a new
   * expiry and a new revision.
   *
   * Errors: `InvalidInput` (bad name, no fields, duplicate field names, an
   * empty value, a reference that does not parse or is not allowed, a
   * missing, present or out-of-range `ttlSeconds`),
   * `SecretAlreadyExists`, `SecretAmbiguous`, `ProviderUnavailable`,
   * `LinkFailed`. Does not enforce S5's minimum length: that is intake's and
   * `run`'s job.
   */
  readonly put: (
    name: SecretName,
    fields: ReadonlyArray<PutField>,
    options: PutOptions,
  ) => Effect.Effect<void, ProviderError>

  /**
   * Delete a secret (`secrets remove`), or `undefined` when this provider
   * does not delete (1Password: deleting stays in 1Password). Present iff
   * `info.removable`. Errors: `InvalidInput`, `SecretNotFound`,
   * `ProviderUnavailable`.
   */
  readonly remove: ((name: SecretName) => Effect.Effect<void, ProviderError>) | undefined

  /**
   * T4: delete expired entries (and, for the local store, temporary files a
   * crash left), or `undefined` when nothing expires. Never reads a value.
   */
  readonly sweep: Effect.Effect<void, ProviderError> | undefined

  /**
   * Environment variables that belong to the provider itself (names or
   * `PREFIX_*` patterns). The runner strips them from every spawned command,
   * and neither an injection nor `SECRETS_PASS_ENV` may name them (X3, X7).
   */
  readonly childEnvDenylist: ReadonlyArray<EnvNamePattern>

  /**
   * The provider's reference syntax for links, or `undefined` when linking
   * is off (for 1Password: an empty `SECRETS_LINK_VAULTS`).
   */
  readonly references: ReferenceSyntax | undefined
}

export class SecretProvider extends Context.Service<SecretProvider, SecretProviderService>()(
  "secrets/provider/SecretProvider",
) {}

// ---------------------------------------------------------------------------
// Input checks every provider runs before touching its backend (P2, P3).
// Branded types can be forged with a cast; these re-validate at the boundary.
// ---------------------------------------------------------------------------

export const checkName = (name: unknown): Effect.Effect<SecretName, InvalidInput> =>
  Effect.fromResult(parseSecretName(name))

export const checkRef = (ref: unknown): Effect.Effect<SecretRef, InvalidInput> =>
  Effect.gen(function* () {
    if (typeof ref !== "object" || ref === null) {
      return yield* new InvalidInput({ kind: "secretRef", reason: "not a secret reference" })
    }
    const r = ref as { readonly name?: unknown; readonly field?: unknown }
    const name = yield* Effect.fromResult(parseSecretName(r.name))
    const field = yield* Effect.fromResult(parseFieldName(r.field))
    return new SecretRef({ name, field })
  })

/**
 * C4: re-validate what the prompt showed (a brand can be forged with a cast):
 * the link state, and a revision that is absent, `null` or 32 lowercase hex.
 * The result always has `revision`, `null` when absent.
 */
export const checkExpectation = (
  expect: unknown,
): Effect.Effect<
  { readonly link: LinkReference | null; readonly revision: string | null },
  InvalidInput
> => {
  if (typeof expect === "object" && expect !== null) {
    const e = expect as { readonly link?: unknown; readonly revision?: unknown }
    const revision = e.revision ?? null
    const revisionOk =
      revision === null || (typeof revision === "string" && REVISION_PATTERN.test(revision))
    if (revisionOk && e.link === null) return Effect.succeed({ link: null, revision })
    if (revisionOk && isLinkReferenceText(e.link)) return Effect.succeed({ link: e.link, revision })
  }
  return Effect.fail(new InvalidInput({ kind: "reference", reason: "not a valid expectation" }))
}

/**
 * C4: whether the revision the prompt showed (from `checkExpectation`) is the
 * entry's current one. `current` is `undefined` for a provider without
 * revisions, which then requires that none was shown.
 */
export const revisionMatches = (expected: string | null, current: string | undefined): boolean =>
  current === undefined ? expected === null : expected === current

/**
 * T4, I11: `ttlSeconds` against the provider's expiry policy: required and a
 * whole number of seconds within it when the provider expires entries,
 * absent otherwise. Errors never quote the input.
 */
export const checkTtlSeconds = (
  expiry: ExpiryPolicy | undefined,
  ttlSeconds: unknown,
): Effect.Effect<number | undefined, InvalidInput> => {
  if (expiry === undefined) {
    return ttlSeconds === undefined
      ? Effect.succeed(undefined)
      : Effect.fail(new InvalidInput({ kind: "storage", reason: "this store does not expire" }))
  }
  if (ttlSeconds === undefined) {
    return Effect.fail(new InvalidInput({ kind: "storage", reason: "a lifetime is required" }))
  }
  return isWithinExpiry(expiry, ttlSeconds)
    ? Effect.succeed(ttlSeconds)
    : Effect.fail(new InvalidInput({ kind: "storage", reason: "the lifetime is out of range" }))
}

const badFields = (reason: string) => new InvalidInput({ kind: "fields", reason })
const badReference = (reason: string) => new InvalidInput({ kind: "reference", reason })

/**
 * Everything `put` stores, re-validated: at least one entry across both
 * lists, names unique across both, values non-empty `Redacted` strings, and
 * each reference re-parsed with `syntax` (L3, L4) and already in its
 * canonical form. Links with no syntax (linking off) are refused. Errors
 * never quote the input.
 */
export const checkPutContent = (
  fields: ReadonlyArray<PutField>,
  links: ReadonlyArray<PutLink>,
  syntax: ReferenceSyntax | undefined,
): Effect.Effect<
  { readonly fields: ReadonlyArray<PutField>; readonly links: ReadonlyArray<PutLink> },
  InvalidInput
> =>
  Effect.gen(function* () {
    if (!Array.isArray(fields) || !Array.isArray(links)) {
      return yield* badFields("fields must be a list")
    }
    if (fields.length + links.length === 0) {
      return yield* badFields("at least one field is required")
    }
    const seen = new Set<string>()
    const outFields: Array<PutField> = []
    for (const f of fields as ReadonlyArray<PutField>) {
      const name = yield* Effect.fromResult(parseFieldName(f.name))
      if (seen.has(name)) return yield* badFields("duplicate field names")
      seen.add(name)
      if (typeof f.sensitive !== "boolean") {
        return yield* badFields("sensitivity must be a boolean")
      }
      if (!Redacted.isRedacted(f.value) || typeof Redacted.value(f.value) !== "string") {
        return yield* badFields("values must be Redacted strings")
      }
      if (Redacted.value(f.value) === "") return yield* badFields("a field value is empty")
      outFields.push({ name, sensitive: f.sensitive, value: f.value })
    }
    const outLinks: Array<PutLink> = []
    for (const l of links as ReadonlyArray<PutLink>) {
      const name = yield* Effect.fromResult(parseFieldName(l.name))
      if (seen.has(name)) return yield* badFields("duplicate field names")
      seen.add(name)
      if (syntax === undefined) return yield* badReference("linking is not enabled")
      if (typeof l.reference !== "string") return yield* badReference("not a valid reference")
      const parsed = syntax.parse(l.reference)
      if (Result.isFailure(parsed)) {
        return yield* badReference(
          parsed.failure === "link_not_allowed"
            ? "the reference points outside the allowed vaults"
            : "not a valid reference",
        )
      }
      // Canonical only: the stored reference is exactly what the user approved.
      if (parsed.success !== l.reference) return yield* badReference("not a valid reference")
      outLinks.push({ name, reference: parsed.success })
    }
    return { fields: outFields, links: outLinks }
  })

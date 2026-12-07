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
}

/**
 * C4: what the approval prompt showed for the field being resolved: the
 * reference it links to, or `null` for a field that is not a link. Any
 * difference fails with `SecretChanged` before a value is read.
 */
export interface ResolveExpectation {
  readonly link: LinkReference | null
}

/** What `resolve` returns. */
export interface ResolvedField {
  readonly value: Redacted.Redacted<string>
  /** S5: from the provider's field type (1Password: CONCEALED vs anything else). */
  readonly sensitive: boolean
}

export interface SecretProviderService {
  /**
   * Metadata only: names, fields (name + sensitivity, when known), timestamps.
   * Sorted by name. S8: makes no provider call that returns a value.
   */
  readonly list: Effect.Effect<ReadonlyArray<SecretMetadata>, ProviderError>

  /** Whether a secret exists. S8: metadata-only. */
  readonly exists: (name: SecretName) => Effect.Effect<boolean, ProviderError>

  /**
   * The value of one field, and whether it is sensitive. Internal: call only
   * after the user approved the request that needs it (C2). The only
   * operation that reads a value (S8). The value stays `Redacted` until the
   * point of use (S6).
   *
   * A linked field reads exactly one field of the one item it links to, is
   * never followed further, and is always sensitive (L4, S5). `expect` is
   * what the prompt showed (C4).
   *
   * Errors: `InvalidInput`, `SecretNotFound`, `FieldNotFound`,
   * `SecretAmbiguous`, `ProviderUnavailable`, `LinkFailed`, `SecretChanged`.
   */
  readonly resolve: (
    ref: SecretRef,
    expect: ResolveExpectation,
  ) => Effect.Effect<ResolvedField, ProviderError>

  /**
   * Store a secret. Values reach the provider over stdin, never argv (S6).
   * Without `overwrite`, an existing name fails with `SecretAlreadyExists`
   * (I6); with it, the secret's fields are replaced by `fields`.
   *
   * `options.links` stores links (L1); each target is checked with
   * metadata-only calls before anything is written (S8).
   *
   * Errors: `InvalidInput` (bad name, no fields, duplicate field names, an
   * empty value, a reference that does not parse or is not allowed),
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

/** C4: re-validate what the prompt showed (a brand can be forged with a cast). */
export const checkExpectation = (
  expect: unknown,
): Effect.Effect<ResolveExpectation, InvalidInput> => {
  if (typeof expect === "object" && expect !== null) {
    const link = (expect as { readonly link?: unknown }).link
    if (link === null) return Effect.succeed({ link: null })
    if (isLinkReferenceText(link)) return Effect.succeed({ link })
  }
  return Effect.fail(new InvalidInput({ kind: "reference", reason: "not a valid expectation" }))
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

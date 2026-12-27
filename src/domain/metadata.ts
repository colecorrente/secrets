import { Schema } from "effect"
import { FieldName, SecretName } from "./names.ts"
import { LinkReference } from "./reference.ts"
import { REVISION_PATTERN } from "./storage.ts"

/**
 * What a linked field reads (L1-L4), as listing found it: the reference, or
 * `invalid` when the stored link could not be read back (L3) or is not
 * allowed (L4). An invalid link refuses every run that binds it. Never
 * returned to the agent (S7): `secrets_list` says only that a field is a link.
 */
export const FieldLink = Schema.Union([
  Schema.Struct({ reference: LinkReference }),
  Schema.Struct({ invalid: Schema.Literal(true) }),
])
export type FieldLink = typeof FieldLink.Type

/**
 * A field as listing describes it: its name and whether it is sensitive (S5).
 * For providers that cannot learn this without reading values, it is a hint;
 * `resolve` is authoritative.
 */
export class FieldMetadata extends Schema.Class<FieldMetadata>("secrets/domain/FieldMetadata")({
  name: FieldName,
  sensitive: Schema.Boolean,
  /** Present when the field is a link (L4); then `sensitive` is true (S5). */
  link: Schema.optional(FieldLink),
}) {}

/**
 * What may be said about a secret without reading it (S7, S8): its name, its
 * fields (when known; may be empty), when it last changed, its revision and,
 * for a store whose entries expire, when it expires. Never a value, never a
 * length.
 */
export class SecretMetadata extends Schema.Class<SecretMetadata>("secrets/domain/SecretMetadata")({
  name: SecretName,
  /** Sorted by name. Empty when the provider cannot tell without reading values. */
  fields: Schema.Array(FieldMetadata),
  /** ISO-8601 timestamp of the last change, when the provider reports one. */
  updatedAt: Schema.optional(Schema.String),
  /** T4: ISO-8601 time the secret expires. Providers with expiry only; never for an expired one. */
  expiresAt: Schema.optional(Schema.String),
  /**
   * C4: opaque revision of the stored entry, for `resolve` only: never shown
   * to the agent or the user. Missing for an entry no run can use.
   */
  revision: Schema.optional(Schema.String.check(Schema.isPattern(REVISION_PATTERN))),
  /** P5: this store holds the name more than once; refuses every run. */
  duplicate: Schema.optional(Schema.Literal(true)),
  /** T2/T7: listed so the user can see and remove it; no fields; refuses every run. */
  unusable: Schema.optional(Schema.Literal(true)),
}) {}

/**
 * The order listings use ("sorted by name"): by name, code unit by code unit,
 * independent of locale, so every provider lists in the same order.
 */
export const byName = <A extends { readonly name: string }>(a: A, b: A): number =>
  a.name < b.name ? -1 : a.name > b.name ? 1 : 0

import { Schema } from "effect"
import { FieldName, SecretName } from "./names.ts"

/**
 * A field as listing describes it: its name and whether it is sensitive (S5).
 * For providers that cannot learn this without reading values, it is a hint;
 * `resolve` is authoritative.
 */
export class FieldMetadata extends Schema.Class<FieldMetadata>("secrets/domain/FieldMetadata")({
  name: FieldName,
  sensitive: Schema.Boolean,
}) {}

/**
 * What may be said about a secret without reading it (S7, S8): its name, its
 * fields (when known; may be empty) and when it last changed. Never a value,
 * never a length.
 */
export class SecretMetadata extends Schema.Class<SecretMetadata>("secrets/domain/SecretMetadata")({
  name: SecretName,
  /** Sorted by name. Empty when the provider cannot tell without reading values. */
  fields: Schema.Array(FieldMetadata),
  /** ISO-8601 timestamp of the last change, when the provider reports one. */
  updatedAt: Schema.optional(Schema.String),
}) {}

/**
 * The order listings use ("sorted by name"): by name, code unit by code unit,
 * independent of locale, so every provider lists in the same order.
 */
export const byName = <A extends { readonly name: string }>(a: A, b: A): number =>
  a.name < b.name ? -1 : a.name > b.name ? 1 : 0

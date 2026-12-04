import { Schema } from "effect"
import { FieldName, SecretName } from "./names.ts"

/**
 * What may be said about a secret without reading it (S7): its name, the
 * names of its fields and when it last changed. Never a value, never a length.
 */
export class SecretMetadata extends Schema.Class<SecretMetadata>("secrets/domain/SecretMetadata")({
  name: SecretName,
  fields: Schema.Array(FieldName),
  /** ISO-8601 timestamp of the last change, when the provider reports one. */
  updatedAt: Schema.optional(Schema.String),
}) {}

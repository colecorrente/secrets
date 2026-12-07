/**
 * The parts of `op` JSON output this provider reads.
 *
 * Listing schemas decode metadata only: `op item list` carries no fields at
 * all (S8). The one value-carrying schema, `OpFieldValue`, is used only by
 * `resolve`, and its `value` is wrapped in `Redacted` right after decoding.
 * Decoding errors must not be surfaced as-is: a SchemaError message can quote
 * the input, which may contain values (S6).
 */
import { Schema } from "effect"

/** `op item list --format json` entry (op-js `Item`, minus fields: list never has them). */
export const OpItemSummary = Schema.Struct({
  id: Schema.String,
  title: Schema.String,
  category: Schema.optional(Schema.String),
  tags: Schema.optional(Schema.Array(Schema.String)),
  updated_at: Schema.optional(Schema.String),
  vault: Schema.Struct({ id: Schema.String, name: Schema.String }),
})
export type OpItemSummary = typeof OpItemSummary.Type

export const OpItemList = Schema.Array(OpItemSummary)

/**
 * One field from `op item get --fields label=X --format json` (op-js
 * `ValueField`). A single match is an object, several are an array.
 */
export const OpFieldValue = Schema.Struct({
  id: Schema.String,
  type: Schema.String,
  label: Schema.optional(Schema.String),
  value: Schema.optional(Schema.String),
  /**
   * The field's section, when it has one: matched by a link with a section
   * (L4). Decoded loosely on purpose: this schema serves every field read,
   * and a section shape we do not expect must not break plain resolves.
   * `fieldSection` reads what it can; anything else is "no usable section".
   */
  section: Schema.optional(Schema.Unknown),
})
export type OpFieldValue = typeof OpFieldValue.Type

/** A field's section as far as it can be used: its string `id` and `label`, if any. */
export interface OpSection {
  readonly id: string | undefined
  readonly label: string | undefined
}

/**
 * The usable part of a field's `section`, or `undefined` when there is none
 * or it is not an object with a string `id` or `label` (fail closed: a link
 * that names a section then matches nothing, L4).
 */
export const fieldSection = (field: OpFieldValue): OpSection | undefined => {
  const s: unknown = field.section
  if (typeof s !== "object" || s === null || Array.isArray(s)) return undefined
  const { id, label } = s as { readonly id?: unknown; readonly label?: unknown }
  const out: OpSection = {
    id: typeof id === "string" && id !== "" ? id : undefined,
    label: typeof label === "string" && label !== "" ? label : undefined,
  }
  return out.id === undefined && out.label === undefined ? undefined : out
}

export const OpFieldsOutput = Schema.Union([OpFieldValue, Schema.Array(OpFieldValue)])

/** 1Password item IDs: 26 lowercase alphanumerics. Checked before an ID goes into argv (P3). */
export const OP_ITEM_ID_PATTERN = /^[a-z0-9]{26}$/

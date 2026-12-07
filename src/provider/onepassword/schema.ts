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
  /** The field's section, when it has one: matched by a link with a section (L4). */
  section: Schema.optional(
    Schema.Struct({ id: Schema.String, label: Schema.optional(Schema.String) }),
  ),
})
export type OpFieldValue = typeof OpFieldValue.Type

export const OpFieldsOutput = Schema.Union([OpFieldValue, Schema.Array(OpFieldValue)])

/** 1Password item IDs: 26 lowercase alphanumerics. Checked before an ID goes into argv (P3). */
export const OP_ITEM_ID_PATTERN = /^[a-z0-9]{26}$/

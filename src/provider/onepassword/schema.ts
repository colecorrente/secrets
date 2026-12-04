/**
 * The parts of `op` JSON output this provider reads.
 *
 * Only metadata is decoded. Field `value`s are deliberately absent from these
 * schemas so they are dropped during decoding and never reach a typed value.
 * Decoding errors must not be surfaced as-is: a SchemaError message can quote
 * the input, which may contain values (S6).
 */
import { Schema } from "effect"

/** `op item list --format json` entry. */
export const OpItemSummary = Schema.Struct({
  id: Schema.String,
  title: Schema.String,
  updated_at: Schema.optional(Schema.String),
  vault: Schema.Struct({ id: Schema.String, name: Schema.String }),
})
export type OpItemSummary = typeof OpItemSummary.Type

export const OpItemList = Schema.Array(OpItemSummary)

/** `op item get --format json`, labels only. */
export const OpItemLabels = Schema.Struct({
  id: Schema.String,
  title: Schema.String,
  vault: Schema.Struct({ id: Schema.String, name: Schema.String }),
  fields: Schema.optional(
    Schema.Array(
      Schema.Struct({
        id: Schema.String,
        label: Schema.optional(Schema.String),
        type: Schema.optional(Schema.String),
      }),
    ),
  ),
})
export type OpItemLabels = typeof OpItemLabels.Type

/** 1Password item IDs: 26 lowercase alphanumerics. Checked before an ID goes into argv (P3). */
export const OP_ITEM_ID_PATTERN = /^[a-z0-9]{26}$/

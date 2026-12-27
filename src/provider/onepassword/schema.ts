/**
 * The parts of `op` JSON output this provider reads.
 *
 * The listing schema decodes metadata only: `op item list` carries no fields
 * at all (S8). `OpItem`, a whole item, is used only by `resolve`: decoding
 * wraps every value in it in `Redacted`. Decoding errors must not be surfaced
 * as-is: a SchemaError message can quote the input, which may contain values
 * (S6).
 */
import { Redacted, Schema } from "effect"

const metadata = {
  id: Schema.String,
  title: Schema.String,
  /** Counts the item's changes: with the ID, what an approval is bound to (C4). */
  version: Schema.optional(Schema.Number.check(Schema.isUint32())),
  category: Schema.optional(Schema.String),
  tags: Schema.optional(Schema.Array(Schema.String)),
  updated_at: Schema.optional(Schema.String),
  /** `op item get` may leave the name empty (seen through a Connect server). */
  vault: Schema.Struct({ id: Schema.String, name: Schema.optional(Schema.String) }),
}

/** `op item list --format json` entry (op-js `Item`, minus fields: list never has them). */
export const OpItemSummary = Schema.Struct(metadata)
export type OpItemSummary = typeof OpItemSummary.Type

/** `null` is how a Go program such as `op` may print an empty list. */
export const OpItemList = Schema.NullOr(Schema.Array(OpItemSummary))

/**
 * `op item get --format json --reveal`: the whole item. Its sections and
 * fields are decoded loosely on purpose: a shape we do not expect must not
 * break the reading of another field. `fieldsLabelled` and `sectionNames`
 * read what they can; anything else is no such field or section.
 */
export const OpItem = Schema.Struct({
  ...metadata,
  sections: Schema.optional(Schema.Unknown),
  fields: Schema.optional(
    Schema.Array(
      Schema.Struct({
        label: Schema.optional(Schema.Unknown),
        type: Schema.optional(Schema.Unknown),
        value: Schema.optional(Schema.RedactedFromValue(Schema.Unknown)),
        section: Schema.optional(Schema.Unknown),
      }),
    ),
  ),
})
export type OpItem = typeof OpItem.Type

/** A field that holds a value. */
export interface FoundField {
  /** `""`, a type nobody knows and so a sensitive one (S5), if `op` gave no text. */
  readonly type: string
  readonly value: Redacted.Redacted<string>
  readonly section: unknown
}

/** Every field of `item` labelled exactly `label` whose value is a non-empty string. */
export const fieldsLabelled = (item: OpItem, label: string): ReadonlyArray<FoundField> =>
  (item.fields ?? []).flatMap((f) => {
    const value: unknown = f.value === undefined ? undefined : Redacted.value(f.value)
    return f.label === label && typeof value === "string" && value !== ""
      ? [
          {
            type: typeof f.type === "string" ? f.type : "",
            value: Redacted.make(value),
            section: f.section,
          },
        ]
      : []
  })

/** A non-empty string property of anything, or `undefined`. */
const textOf = (u: unknown, key: "id" | "label"): string | undefined => {
  const text: unknown =
    typeof u === "object" && u !== null ? (u as Record<string, unknown>)[key] : undefined
  return typeof text === "string" && text !== "" ? text : undefined
}

/**
 * What a link may call the section `field` is in: its ID or its label, which
 * `op` gives in the item's `sections`. Empty when there is none it can be
 * called by, so that a link that names a section then matches nothing (L4).
 */
export const sectionNames = (item: OpItem, field: FoundField): ReadonlyArray<string> => {
  const id = textOf(field.section, "id")
  const sections: ReadonlyArray<unknown> = Array.isArray(item.sections) ? item.sections : []
  return [
    id,
    textOf(field.section, "label"),
    ...sections
      .filter((s) => id !== undefined && textOf(s, "id") === id)
      .map((s) => textOf(s, "label")),
  ].filter((name) => name !== undefined)
}

/** 1Password item IDs: 26 lowercase alphanumerics. Checked before an ID goes into argv (P3). */
export const OP_ITEM_ID_PATTERN = /^[a-z0-9]{26}$/

/** C4: what an approval is bound to: the item, and its version if `op` gives one. */
export const revisionOf = (item: OpItemSummary): string =>
  item.version === undefined ? item.id : `${item.id}.${item.version}`

/** C4: whether `item` is the one `revision` names, at the version it names, if it does. */
export const isRevision = (item: OpItemSummary, revision: string): boolean =>
  revision === item.id || revision === revisionOf(item)

/** The item a `revisionOf` names, or `undefined` for a revision of another store. */
export const itemIdOf = (revision: string): string | undefined =>
  /^([a-z0-9]{26})(?:\.|$)/.exec(revision)?.[1]

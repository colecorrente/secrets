/**
 * How secrets map onto 1Password items. Pure functions, no `op` calls.
 *
 * See AGENTS.md "1Password mapping" for the prose version. In short:
 *
 * - Listing (S8) never reads fields. Field hints come from tags that `put`
 *   writes (`secrets/field/<name>/<concealed|text>`), or, for items without
 *   such tags (made by hand in 1Password), from the item category.
 * - `resolve` looks a field up by exact label. `value` on an API Credential or
 *   Password item without a field labelled `value` falls back to the
 *   category's primary secret (`credential` / `password`).
 * - `put` picks a category from the shape: a login (`username` text +
 *   `password` concealed) is a Login; a single concealed `value` is an API
 *   Credential using its built-in `credential` field; anything else is a
 *   Secure Note with custom fields (its only built-in field, `notesPlain`, is
 *   not a valid field name, so labels cannot collide).
 */
import { Redacted, Result } from "effect"
import { FieldMetadata } from "../../domain/metadata.ts"
import { DEFAULT_FIELD, type FieldName, parseFieldName } from "../../domain/names.ts"
import type { PutField } from "../SecretProvider.ts"

// ---------------------------------------------------------------------------
// Sensitivity
// ---------------------------------------------------------------------------

/**
 * Field types whose values are not secret (op-js `ResponseFieldType`). Every
 * other type, including unknown ones, counts as sensitive (fail closed: a
 * sensitive value is always masked and must be long enough to mask, S5).
 */
const NON_SENSITIVE_TYPES: ReadonlySet<string> = new Set([
  "STRING",
  "EMAIL",
  "URL",
  "PHONE",
  "DATE",
  "MONTH_YEAR",
  "MENU",
  "ADDRESS",
  "REFERENCE",
])

export const isSensitiveType = (type: string): boolean => !NON_SENSITIVE_TYPES.has(type)

const typeFor = (sensitive: boolean) => (sensitive ? "CONCEALED" : "STRING")

// ---------------------------------------------------------------------------
// Hint tags
// ---------------------------------------------------------------------------

export const HINT_TAG_PREFIX = "secrets/field/"
const HINT_TAG_PATTERN = /^secrets\/field\/([a-z][a-z0-9_]{0,31})\/(concealed|text)$/

export const hintTag = (field: FieldName, sensitive: boolean): string =>
  `${HINT_TAG_PREFIX}${field}/${sensitive ? "concealed" : "text"}`

const isHintTag = (tag: string) => tag.startsWith(HINT_TAG_PREFIX)

/** Fields named by hint tags, or undefined if the item has none. */
const hintsFromTags = (tags: ReadonlyArray<string>): Array<FieldMetadata> | undefined => {
  const byName = new Map<FieldName, boolean>()
  for (const tag of tags) {
    const m = HINT_TAG_PATTERN.exec(tag)
    if (m === null) continue
    const name = parseFieldName(m[1])
    if (Result.isFailure(name)) continue
    // Conflicting tags for one field: assume sensitive.
    byName.set(name.success, (byName.get(name.success) ?? false) || m[2] === "concealed")
  }
  if (byName.size === 0) return undefined
  return [...byName.entries()].map(([name, sensitive]) => new FieldMetadata({ name, sensitive }))
}

// ---------------------------------------------------------------------------
// Categories
// ---------------------------------------------------------------------------

/** A built-in field of a 1Password category that a secret field can map to. */
interface BuiltIn {
  /** Our field names that use this built-in, exact name first. */
  readonly names: ReadonlyArray<string>
  readonly id: string
  readonly label: string
  readonly purpose?: "USERNAME" | "PASSWORD"
  /** Its native type: we only use a built-in when the sensitivity matches. */
  readonly sensitive: boolean
}

const BUILT_INS: Readonly<Record<string, ReadonlyArray<BuiltIn>>> = {
  LOGIN: [
    {
      names: ["username"],
      id: "username",
      label: "username",
      purpose: "USERNAME",
      sensitive: false,
    },
    {
      names: ["password"],
      id: "password",
      label: "password",
      purpose: "PASSWORD",
      sensitive: true,
    },
  ],
  API_CREDENTIAL: [
    { names: ["credential", "value"], id: "credential", label: "credential", sensitive: true },
    { names: ["username"], id: "username", label: "username", sensitive: false },
  ],
  PASSWORD: [
    {
      names: ["password", "value"],
      id: "password",
      label: "password",
      purpose: "PASSWORD",
      sensitive: true,
    },
  ],
  DATABASE: [
    { names: ["username"], id: "username", label: "username", sensitive: false },
    { names: ["password"], id: "password", label: "password", sensitive: true },
  ],
}

/** What listing reports for an item with no hint tags, by category. */
const CATEGORY_HINTS: Readonly<Record<string, ReadonlyArray<readonly [string, boolean]>>> = {
  LOGIN: [
    ["password", true],
    ["username", false],
  ],
  DATABASE: [
    ["password", true],
    ["username", false],
  ],
  API_CREDENTIAL: [["value", true]],
  PASSWORD: [["value", true]],
}

/**
 * The label `NAME.value` falls back to when an item has no field labelled
 * `value`: the category's primary secret.
 */
export const PRIMARY_LABEL: Readonly<Record<string, string>> = {
  API_CREDENTIAL: "credential",
  PASSWORD: "password",
}

/** Labels to try, in order, when resolving `field` on an item of `category`. */
export const labelsToTry = (
  field: FieldName,
  category: string | undefined,
): ReadonlyArray<string> => {
  const primary = category === undefined ? undefined : PRIMARY_LABEL[category]
  return field === DEFAULT_FIELD && primary !== undefined ? [field, primary] : [field]
}

const byName = (a: FieldMetadata, b: FieldMetadata) =>
  a.name < b.name ? -1 : a.name > b.name ? 1 : 0

/** Field hints for listing, from metadata only (S8). Sorted by name; may be empty. */
export const fieldHints = (item: {
  readonly category?: string | undefined
  readonly tags?: ReadonlyArray<string> | undefined
}): ReadonlyArray<FieldMetadata> => {
  const fromTags = hintsFromTags(item.tags ?? [])
  if (fromTags !== undefined) return fromTags.sort(byName)
  const fromCategory = item.category === undefined ? undefined : CATEGORY_HINTS[item.category]
  return (fromCategory ?? [])
    .map(([name, sensitive]) => new FieldMetadata({ name: name as FieldName, sensitive }))
    .sort(byName)
}

// ---------------------------------------------------------------------------
// Templates for `op item create -` / `op item edit` (stdin)
// ---------------------------------------------------------------------------

/** The category `put` uses for a new secret of this shape. */
export const categoryForShape = (fields: ReadonlyArray<PutField>): string => {
  const shape = new Map(fields.map((f) => [f.name as string, f.sensitive]))
  if (shape.size === 2 && shape.get("username") === false && shape.get("password") === true) {
    return "LOGIN"
  }
  if (shape.size === 1 && shape.get(DEFAULT_FIELD) === true) return "API_CREDENTIAL"
  return "SECURE_NOTE"
}

interface TemplateField {
  readonly id?: string
  readonly type: "CONCEALED" | "STRING"
  readonly purpose?: "USERNAME" | "PASSWORD"
  readonly label: string
  readonly value: string
}

/**
 * Map fields onto `category`: a field uses a built-in when one exists for its
 * name with the same sensitivity and is still free (exact names before
 * aliases such as `value` -> `credential`); otherwise it becomes a custom
 * field labelled with its name and no id (1Password assigns one).
 */
const templateFields = (
  category: string,
  fields: ReadonlyArray<PutField>,
): ReadonlyArray<TemplateField> => {
  const builtIns = BUILT_INS[category] ?? []
  const used = new Set<string>()
  const chosen = new Map<string, BuiltIn>()
  for (const pass of [0, 1] as const) {
    for (const f of fields) {
      if (chosen.has(f.name)) continue
      const b = builtIns.find(
        (candidate) =>
          !used.has(candidate.id) &&
          candidate.sensitive === f.sensitive &&
          (pass === 0 ? candidate.names[0] === f.name : candidate.names.includes(f.name)),
      )
      if (b !== undefined) {
        used.add(b.id)
        chosen.set(f.name, b)
      }
    }
  }
  return fields.map((f): TemplateField => {
    const b = chosen.get(f.name)
    const value = Redacted.value(f.value)
    return b === undefined
      ? { type: typeFor(f.sensitive), label: f.name, value }
      : {
          id: b.id,
          type: typeFor(f.sensitive),
          ...(b.purpose === undefined ? {} : { purpose: b.purpose }),
          label: b.label,
          value,
        }
  })
}

/**
 * The JSON item template for stdin, as a `Redacted` (it holds values; S6).
 * Tags are not part of the documented template, so they go in `--tags`.
 */
export const itemTemplate = (
  title: string,
  category: string,
  fields: ReadonlyArray<PutField>,
): Redacted.Redacted<string> =>
  Redacted.make(JSON.stringify({ title, category, fields: templateFields(category, fields) }), {
    label: `op item template for ${title}`,
  })

/**
 * The `--tags` value: the hint tags for `fields`, plus the item's existing
 * non-hint tags (kept on overwrite). Tags containing a comma cannot be passed
 * through `--tags` and are dropped.
 */
export const tagsFor = (
  fields: ReadonlyArray<PutField>,
  existing: ReadonlyArray<string> = [],
): string =>
  [
    ...existing.filter((t) => !isHintTag(t) && !t.includes(",") && t.trim() !== ""),
    ...fields.map((f) => hintTag(f.name, f.sensitive)),
  ].join(",")

/**
 * How secrets map onto 1Password items. Pure functions, no `op` calls.
 *
 * See docs/design.md, "How 1Password maps onto it", for the prose version.
 * In short:
 *
 * - Listing (S8) never reads fields. Field hints come from tags that `put`
 *   writes (`secrets/field/<name>/<concealed|text>`), or, for items without
 *   any `secrets/` tag (made by hand in 1Password), from the item category.
 * - A link (L4) is a tag `secrets/link/<field>/<N>x<hex>`: `<hex>` is the
 *   lowercase hex of the UTF-8 reference and `<N>` its length in decimal, so
 *   a tag cut short anywhere is never a shorter valid link. Read back, it is
 *   hostile input: checked against its length, decoded and re-parsed with
 *   the full grammar and allowlist; anything wrong makes the link invalid.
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
import { MAX_REFERENCE_LENGTH } from "../../domain/limits.ts"
import { byName, FieldMetadata } from "../../domain/metadata.ts"
import { DEFAULT_FIELD, type FieldName, parseFieldName } from "../../domain/names.ts"
import type { LinkRefusal } from "../../domain/reference.ts"
import type { PutField, PutLink } from "../SecretProvider.ts"
import type { ParsedOpReference } from "./reference.ts"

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

export const LINK_TAG_PREFIX = "secrets/link/"
const LINK_TAG_PATTERN = /^secrets\/link\/([a-z][a-z0-9_]{0,31})\/([\s\S]*)$/
/** A link tag's payload: the hex's length (decimal, no leading zero), `x`, the hex. */
const LINK_PAYLOAD_PATTERN = /^([1-9][0-9]{0,3})x((?:[0-9a-f]{2})+)$/

/** Tags `put` manages: dropped and rewritten on every overwrite. */
const isManagedTag = (tag: string) =>
  tag.startsWith(HINT_TAG_PREFIX) || tag.startsWith(LINK_TAG_PREFIX)

/** Whether an item carries any link tag (a link target that does is a chain, L4). */
export const hasLinkTag = (tags: ReadonlyArray<string> | undefined): boolean =>
  (tags ?? []).some((t) => t.startsWith(LINK_TAG_PREFIX))

const toHex = (text: string): string =>
  [...new TextEncoder().encode(text)].map((b) => b.toString(16).padStart(2, "0")).join("")

/**
 * The reference a link tag's payload carries, or `undefined` when the payload
 * is malformed, its length does not match (a truncated tag), it is too long,
 * or it is not UTF-8.
 */
const fromPayload = (payload: string): string | undefined => {
  const m = LINK_PAYLOAD_PATTERN.exec(payload)
  if (m === null) return undefined
  const hex = m[2] as string
  if (Number(m[1]) !== hex.length || hex.length > 2 * MAX_REFERENCE_LENGTH) return undefined
  const bytes = new Uint8Array(hex.length / 2)
  for (let i = 0; i < bytes.length; i++) bytes[i] = Number.parseInt(hex.slice(2 * i, 2 * i + 2), 16)
  try {
    return new TextDecoder("utf-8", { fatal: true, ignoreBOM: true }).decode(bytes)
  } catch {
    return undefined
  }
}

export const linkTag = (link: PutLink): string => {
  const hex = toHex(link.reference)
  return `${LINK_TAG_PREFIX}${link.name}/${hex.length}x${hex}`
}

/** A field's link as read back from tags: followable, or refused and why. */
export type TagLink =
  | { readonly _tag: "link"; readonly parsed: ParsedOpReference }
  | { readonly _tag: "invalid"; readonly reason: "invalid" | "not-allowed" }

/**
 * The links an item's tags declare, by field (L3). Each tag is decoded and
 * re-parsed with `parse` (the full grammar and the allowlist); the decoded
 * text must already be canonical. A length that does not match the hex (a
 * truncated tag), bad hex, too long, invalid UTF-8, a parse
 * failure, two link tags for one field, or a link tag and a hint tag for one
 * field: the link is invalid. A tag whose field part is not a field name
 * cannot be bound by any run and is ignored.
 */
export const linksFromTags = (
  tags: ReadonlyArray<string> | undefined,
  parse: (text: string) => Result.Result<ParsedOpReference, LinkRefusal>,
): ReadonlyMap<FieldName, TagLink> => {
  const out = new Map<FieldName, TagLink>()
  const count = new Map<FieldName, number>()
  const hinted = new Set<string>()
  for (const tag of tags ?? []) {
    const hint = HINT_TAG_PATTERN.exec(tag)
    if (hint !== null) hinted.add(hint[1] as string)
  }
  for (const tag of tags ?? []) {
    const m = LINK_TAG_PATTERN.exec(tag)
    if (m === null) continue
    const name = parseFieldName(m[1])
    if (Result.isFailure(name)) continue
    const field = name.success
    count.set(field, (count.get(field) ?? 0) + 1)
    const text = fromPayload(m[2] as string)
    const parsed = text === undefined ? undefined : parse(text)
    out.set(
      field,
      parsed === undefined || Result.isFailure(parsed)
        ? {
            _tag: "invalid",
            reason:
              parsed !== undefined && parsed.failure === "link_not_allowed"
                ? "not-allowed"
                : "invalid",
          }
        : parsed.success.reference !== text
          ? { _tag: "invalid", reason: "invalid" }
          : { _tag: "link", parsed: parsed.success },
    )
  }
  for (const [field, n] of count) {
    if (n > 1 || hinted.has(field)) out.set(field, { _tag: "invalid", reason: "invalid" })
  }
  return out
}

/** Fields named by hint tags, or undefined if the item has none. */
const hintsFromTags = (tags: ReadonlyArray<string>): Array<FieldMetadata> | undefined => {
  const sensitiveByName = new Map<FieldName, boolean>()
  for (const tag of tags) {
    const m = HINT_TAG_PATTERN.exec(tag)
    if (m === null) continue
    const name = parseFieldName(m[1])
    if (Result.isFailure(name)) continue
    // Conflicting tags for one field: assume sensitive.
    sensitiveByName.set(
      name.success,
      (sensitiveByName.get(name.success) ?? false) || m[2] === "concealed",
    )
  }
  if (sensitiveByName.size === 0) return undefined
  return [...sensitiveByName.entries()].map(
    ([name, sensitive]) => new FieldMetadata({ name, sensitive }),
  )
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

/**
 * Field hints for listing, from metadata only (S8). Sorted by name; may be
 * empty. Linked fields are always sensitive (S5) and carry their reference,
 * or `invalid`; a link wins over a hint for the same field. Any `secrets/`
 * tag turns off the category fallback.
 */
export const fieldHints = (
  item: {
    readonly category?: string | undefined
    readonly tags?: ReadonlyArray<string> | undefined
  },
  parse: (text: string) => Result.Result<ParsedOpReference, LinkRefusal>,
): ReadonlyArray<FieldMetadata> => {
  const tags = item.tags ?? []
  const links = linksFromTags(tags, parse)
  const fromTags = (hintsFromTags(tags) ?? []).filter((f) => !links.has(f.name))
  for (const [name, link] of links) {
    fromTags.push(
      new FieldMetadata({
        name,
        sensitive: true,
        link: link._tag === "link" ? { reference: link.parsed.reference } : { invalid: true },
      }),
    )
  }
  if (fromTags.length > 0 || tags.some((t) => t.startsWith("secrets/"))) {
    return fromTags.sort(byName)
  }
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
 * The `--tags` value: the hint tags for `fields`, a link tag per link, plus
 * the item's existing unmanaged tags (kept on overwrite). Old hint and link
 * tags are always dropped, so an overwrite never keeps a stale link. Tags
 * containing a comma cannot be passed through `--tags` and are dropped.
 */
export const tagsFor = (
  fields: ReadonlyArray<PutField>,
  links: ReadonlyArray<PutLink> = [],
  existing: ReadonlyArray<string> = [],
): string =>
  [
    ...existing.filter((t) => !isManagedTag(t) && !t.includes(",") && t.trim() !== ""),
    ...fields.map((f) => hintTag(f.name, f.sensitive)),
    ...links.map(linkTag),
  ].join(",")

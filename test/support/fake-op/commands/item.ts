/**
 * `op item ...` subcommands.
 *
 * Implemented: `list`, `get`, `create`, `edit`, `delete`. Values arrive only
 * over stdin (a JSON item template), so the log can prove they never appear
 * in argv: assignment statements (`label=value` positionals) are refused.
 */
import { type Context, flagBool, flagValue, isJson, json, OpError, parseArgs } from "../cli.ts"
import {
  CATEGORIES,
  type Category,
  type FakeField,
  type FakeItem,
  type FakeOpState,
  type FakeVault,
  FIELD_TYPES,
  type FieldPurpose,
  type FieldType,
  newId,
  withBuiltIns,
} from "../state.ts"

/**
 * The vaults a command may see: one if `--vault` was given, all reachable
 * ones otherwise. A vault outside `state.access` is reported exactly like a
 * missing one.
 */
export const selectVaults = (
  state: FakeOpState,
  vault: string | undefined,
): ReadonlyArray<FakeVault> => {
  const reachable =
    state.access === undefined
      ? state.vaults
      : state.vaults.filter((v) => state.access?.includes(v.name) === true)
  if (vault === undefined) return reachable
  // ASSUMPTION, unverified against a real `op`: letter case is ignored.
  const found =
    reachable.find((v) => v.id === vault || v.name === vault) ??
    reachable.find((v) => v.name.toLowerCase() === vault.toLowerCase())
  if (found === undefined) {
    throw new OpError(
      `"${vault}" isn't a vault in this account. Specify the vault with its UUID or name.`,
    )
  }
  return [found]
}

/** `op item list --format json` entry: metadata only, never fields. */
export const itemSummary = (vault: FakeVault, item: FakeItem) => ({
  id: item.id,
  title: item.title,
  ...(item.tags === undefined ? {} : { tags: item.tags }),
  version: item.version,
  vault: { id: vault.id, name: vault.name },
  category: item.category,
  last_edited_by: item.last_edited_by,
  created_at: item.created_at,
  updated_at: item.updated_at,
})

const reference = (vault: FakeVault, item: FakeItem, field: FakeField) =>
  field.section?.label === undefined
    ? `op://${vault.name}/${item.title}/${field.label}`
    : `op://${vault.name}/${item.title}/${field.section.label}/${field.label}`

const fieldJson = (vault: FakeVault, item: FakeItem, field: FakeField) => ({
  id: field.id,
  // The ID only: the label is in the item's `sections`.
  ...(field.section === undefined ? {} : { section: { id: field.section.id } }),
  type: field.type,
  ...(field.purpose === undefined ? {} : { purpose: field.purpose }),
  label: field.label,
  ...(field.value === undefined ? {} : { value: field.value }),
  reference: reference(vault, item, field),
})

/** `op item get --format json`: the full item, field values included. */
export const itemFull = (vault: FakeVault, item: FakeItem) => ({
  ...itemSummary(vault, item),
  ...(item.sections === undefined ? {} : { sections: item.sections }),
  fields: item.fields.map((f) => fieldJson(vault, item, f)),
})

export const requireSignedIn = (state: FakeOpState): void => {
  if (!state.signedIn) {
    throw new OpError(
      "You are not currently signed in. Please run `op signin --help` for instructions",
    )
  }
}

/** `op` uses a Connect server when both its variables are there, even empty. */
const viaConnect = (): boolean =>
  process.env.OP_CONNECT_HOST !== undefined && process.env.OP_CONNECT_TOKEN !== undefined

type Command = (ctx: Context, args: ReadonlyArray<string>) => number

/** A command that `op` refuses while it uses a Connect server. */
const notConnect =
  (name: string, command: Command): Command =>
  (ctx, args) => {
    if (viaConnect()) {
      throw new OpError(
        `"op item ${name}" doesn't work with Connect. Please unset 'OP_CONNECT_HOST' and 'OP_CONNECT_TOKEN' to use this command.`,
      )
    }
    return command(ctx, args)
  }

const itemList = (ctx: Context, args: ReadonlyArray<string>): number => {
  const p = parseArgs(args, {
    values: ["vault", "categories", "tags"],
    booleans: ["favorite", "include-archive", "long"],
  })
  if (p.positionals.length > 0) throw new OpError(`unexpected argument "${p.positionals[0]}"`)
  const state = ctx.state()
  requireSignedIn(state)
  const categories = flagValue(p, "categories")
    ?.split(",")
    .map((c) => c.trim().toUpperCase().replace(/ /g, "_"))
  const tags = flagValue(p, "tags")?.split(",")
  const includeArchive = flagBool(p, "include-archive") || process.env.OP_INCLUDE_ARCHIVE === "true"
  const rows = selectVaults(state, flagValue(p, "vault")).flatMap((vault) =>
    vault.items
      .filter((item) => includeArchive || item.archived !== true)
      .filter((item) => categories === undefined || categories.includes(item.category))
      .filter((item) => tags === undefined || tags.some((t) => item.tags?.includes(t)))
      .filter((item) => !flagBool(p, "favorite") || item.favorite === true)
      .map((item) => itemSummary(vault, item)),
  )
  if (isJson(p)) ctx.out(json(rows))
  else {
    ctx.out("ID                            TITLE        VAULT        EDITED\n")
    for (const r of rows) ctx.out(`${r.id}    ${r.title}    ${r.vault.name}    ${r.updated_at}\n`)
  }
  return 0
}

const itemGet = (ctx: Context, args: ReadonlyArray<string>): number => {
  const p = parseArgs(args, {
    values: ["vault", "fields"],
    booleans: ["include-archive", "otp", "reveal", "share-link"],
  })
  const [query, extra] = p.positionals
  if (query === undefined)
    throw new OpError("expected [{ <itemName> | <itemID> | <shareLink> | - }]")
  if (extra !== undefined) throw new OpError(`unexpected argument "${extra}"`)
  if (query === "-") throw new OpError("fake op: `item get -` is not implemented")
  if (viaConnect() && !isJson(p)) {
    throw new OpError(
      "Connect can only be used in combination with the JSON output format. Configure '--format=json' or unset 'OP_CONNECT_HOST' and 'OP_CONNECT_TOKEN' environment variables",
    )
  }
  const state = ctx.state()
  requireSignedIn(state)
  const vault = flagValue(p, "vault")
  const matches = selectVaults(state, vault).flatMap((v) =>
    v.items
      .filter((i) => i.id === query || i.title === query)
      .filter((i) => flagBool(p, "include-archive") || i.archived !== true)
      .map((i) => [v, i] as const),
  )
  if (matches.length === 0) {
    throw new OpError(
      vault === undefined
        ? `"${query}" isn't an item. Specify the item with its UUID, name, or domain.`
        : `"${query}" isn't an item in the "${vault}" vault. Specify the item with its UUID, name, or domain.`,
    )
  }
  if (matches.length > 1) {
    throw new OpError(
      `More than one item matches "${query}". Try again and specify the item by its ID:\n${matches
        .map(([v, i]) => `\t* for the item "${i.title}" in vault ${v.name}: ${i.id}`)
        .join("\n")}`,
    )
  }
  const [v, item] = matches[0] as readonly [FakeVault, FakeItem]
  const fieldsFlag = flagValue(p, "fields")
  if (fieldsFlag !== undefined) {
    // Per label the first field only, ignoring case; none may be missing.
    const selected = fieldsFlag.split(",").map((s) => {
      const label = s.trim().replace(/^label=/, "")
      const found = item.fields.find((f) => f.label.toLowerCase() === label.toLowerCase())
      if (found === undefined) {
        throw new OpError(`"${label}" isn't a field in the "${item.title}" item`)
      }
      return found
    })
    if (isJson(p)) {
      const out = selected.map((f) => fieldJson(v, item, f))
      ctx.out(json(out.length === 1 ? out[0] : out))
    } else {
      ctx.out(`${selected.map((f) => f.value ?? "").join(",")}\n`)
    }
    return 0
  }
  // Through a Connect server, `op` leaves the vault's name empty.
  if (isJson(p)) ctx.out(json(itemFull(viaConnect() ? { ...v, name: "" } : v, item)))
  else ctx.out(`ID:          ${item.id}\nTitle:       ${item.title}\nVault:       ${v.name}\n`)
  return 0
}

// ---------------------------------------------------------------------------
// create / edit / delete
// ---------------------------------------------------------------------------

/** Replace one vault in the state. */
const replaceVault = (state: FakeOpState, vault: FakeVault): FakeOpState => ({
  ...state,
  vaults: state.vaults.map((v) => (v.id === vault.id ? vault : v)),
})

/** The one vault named by `--vault` (create defaults to "Private", as op does). */
const oneVault = (state: FakeOpState, vault: string | undefined): FakeVault =>
  selectVaults(state, vault ?? "Private")[0] as FakeVault

/** `--category Login` / `--category "API Credential"` / `LOGIN` -> `LOGIN`. */
const normalizeCategory = (raw: string): Category => {
  const c = raw.trim().toUpperCase().replace(/ /g, "_")
  if (!(CATEGORIES as ReadonlyArray<string>).includes(c)) {
    throw new OpError(
      `"${raw}" isn't a valid category. Use \`op item template list\` to see categories.`,
    )
  }
  return c as Category
}

interface Template {
  readonly title?: string
  readonly category?: string
  readonly fields: ReadonlyArray<FakeField>
}

/**
 * Parse a JSON item template (the shape of `op item template get`, which is
 * also the shape of `op item get --format json`). Fields without an id get one.
 */
const parseTemplate = (text: string): Template => {
  let raw: unknown
  try {
    raw = JSON.parse(text)
  } catch {
    throw new OpError("couldn't parse the item template: invalid JSON")
  }
  if (typeof raw !== "object" || raw === null || Array.isArray(raw)) {
    throw new OpError("couldn't parse the item template: expected a JSON object")
  }
  const t = raw as Record<string, unknown>
  const fields = (Array.isArray(t.fields) ? t.fields : []).map((f: unknown): FakeField => {
    if (typeof f !== "object" || f === null) throw new OpError("invalid field in item template")
    const r = f as Record<string, unknown>
    const type = typeof r.type === "string" ? r.type : "STRING"
    if (!(FIELD_TYPES as ReadonlyArray<string>).includes(type)) {
      throw new OpError(`"${type}" isn't a valid field type`)
    }
    if (typeof r.label !== "string") throw new OpError("a field in the item template has no label")
    return {
      id: typeof r.id === "string" && r.id !== "" ? r.id : newId(),
      type: type as FieldType,
      label: r.label,
      ...(typeof r.value === "string" ? { value: r.value } : {}),
      ...(typeof r.purpose === "string" ? { purpose: r.purpose as FieldPurpose } : {}),
    }
  })
  const ids = new Set<string>()
  for (const f of fields) {
    if (ids.has(f.id)) throw new OpError(`duplicate field ID "${f.id}" in item template`)
    ids.add(f.id)
  }
  return {
    ...(typeof t.title === "string" ? { title: t.title } : {}),
    ...(typeof t.category === "string" ? { category: t.category } : {}),
    fields,
  }
}

const refuseAssignments = (positionals: ReadonlyArray<string>): void => {
  if (positionals.length > 0) {
    // Real op accepts `label=value` assignments; this project must never use
    // them (values would be in argv, S6), so the fake refuses them loudly.
    throw new OpError("fake op: assignment statements are not supported; pipe a JSON template")
  }
}

const parseTags = (raw: string | undefined): ReadonlyArray<string> | undefined =>
  raw === undefined
    ? undefined
    : raw
        .split(",")
        .map((t) => t.trim())
        .filter((t) => t !== "")

const itemOutput = (
  ctx: Context,
  p: ReturnType<typeof parseArgs>,
  v: FakeVault,
  item: FakeItem,
) => {
  // Like op: JSON output includes values; human output conceals them.
  if (isJson(p)) ctx.out(json(itemFull(v, item)))
  else ctx.out(`ID:          ${item.id}\nTitle:       ${item.title}\nVault:       ${v.name}\n`)
}

const itemCreate = (ctx: Context, args: ReadonlyArray<string>): number => {
  const p = parseArgs(args, {
    values: ["vault", "category", "tags", "title", "url", "template", "ssh-generate-key"],
    booleans: ["dry-run", "favorite", "reveal", "generate-password"],
  })
  const [first, ...rest] = p.positionals
  const piped = first === "-"
  refuseAssignments(piped ? rest : p.positionals)
  if (flagValue(p, "template") !== undefined) {
    if (piped) {
      throw new OpError("you can't use both piping and the --template flag in the same command")
    }
    throw new OpError("fake op: --template files are not supported; pipe the template on stdin")
  }
  const state = ctx.state()
  requireSignedIn(state)
  const vault = oneVault(state, flagValue(p, "vault"))
  const input = piped ? ctx.readStdin() : undefined
  if (piped && input === undefined) throw new OpError("expected data on stdin but none found")
  const template = input === undefined ? { fields: [] } : parseTemplate(input)
  const rawCategory = flagValue(p, "category") ?? template.category
  if (rawCategory === undefined) throw new OpError("a category is required: use --category")
  const category = normalizeCategory(rawCategory)
  const title = flagValue(p, "title") ?? template.title
  if (title === undefined || title === "") throw new OpError("a title is required: use --title")
  const now = new Date().toISOString().replace(/\.\d+Z$/, "Z")
  const tags = parseTags(flagValue(p, "tags"))
  const item: FakeItem = {
    id: newId(),
    title,
    version: 1,
    category,
    created_at: now,
    updated_at: now,
    last_edited_by: state.account.user_uuid,
    ...(tags === undefined || tags.length === 0 ? {} : { tags }),
    ...(flagBool(p, "favorite") ? { favorite: true } : {}),
    fields: withBuiltIns(category, template.fields),
  }
  if (!flagBool(p, "dry-run")) {
    ctx.save(replaceVault(state, { ...vault, items: [...vault.items, item] }))
  }
  itemOutput(ctx, p, vault, item)
  return 0
}

/** Find exactly one item by ID or title, as `op item get/edit/delete` do. */
const findItem = (
  state: FakeOpState,
  vaultFlag: string | undefined,
  query: string,
): readonly [FakeVault, FakeItem] => {
  const matches = selectVaults(state, vaultFlag).flatMap((v) =>
    v.items
      .filter((i) => i.archived !== true && (i.id === query || i.title === query))
      .map((i) => [v, i] as const),
  )
  if (matches.length === 0) {
    throw new OpError(
      vaultFlag === undefined
        ? `"${query}" isn't an item. Specify the item with its UUID, name, or domain.`
        : `"${query}" isn't an item in the "${vaultFlag}" vault. Specify the item with its UUID, name, or domain.`,
    )
  }
  if (matches.length > 1) {
    throw new OpError(
      `More than one item matches "${query}". Try again and specify the item by its ID`,
    )
  }
  return matches[0] as readonly [FakeVault, FakeItem]
}

const itemEdit = (ctx: Context, args: ReadonlyArray<string>): number => {
  const p = parseArgs(args, {
    values: ["vault", "tags", "title", "url", "template", "favorite"],
    booleans: ["dry-run", "reveal", "generate-password"],
  })
  const [query, ...assignments] = p.positionals
  if (query === undefined) throw new OpError("expected { <itemName> | <itemID> | <shareLink> }")
  refuseAssignments(assignments)
  if (flagValue(p, "template") !== undefined) {
    throw new OpError("fake op: --template files are not supported; pipe the template on stdin")
  }
  const state = ctx.state()
  requireSignedIn(state)
  const [vault, item] = findItem(state, flagValue(p, "vault"), query)
  // Without a template on stdin `op` says nothing: it exits 0 and saves the
  // item as it was, as a new version.
  const stdin = ctx.readStdin()
  const template = stdin === undefined ? undefined : parseTemplate(stdin)
  if (template?.category !== undefined && normalizeCategory(template.category) !== item.category) {
    throw new OpError("fake op: an item's category can't be changed")
  }
  const tags = parseTags(flagValue(p, "tags"))
  const title = flagValue(p, "title") ?? template?.title ?? item.title
  const next: FakeItem = {
    ...item,
    title,
    version: item.version + 1,
    updated_at: new Date().toISOString().replace(/\.\d+Z$/, "Z"),
    ...(tags === undefined ? {} : { tags }),
    fields: template === undefined ? item.fields : withBuiltIns(item.category, template.fields),
  }
  if (!flagBool(p, "dry-run")) {
    ctx.save(
      replaceVault(state, {
        ...vault,
        items: vault.items.map((i) => (i.id === item.id ? next : i)),
      }),
    )
  }
  itemOutput(ctx, p, vault, next)
  return 0
}

const itemDelete = (ctx: Context, args: ReadonlyArray<string>): number => {
  const p = parseArgs(args, { values: ["vault"], booleans: ["archive"] })
  const [query, extra] = p.positionals
  if (query === undefined || query === "-") {
    throw new OpError("expected [{ <itemName> | <itemID> | <shareLink> }]")
  }
  if (extra !== undefined) throw new OpError(`unexpected argument "${extra}"`)
  const state = ctx.state()
  requireSignedIn(state)
  const [vault, item] = findItem(state, flagValue(p, "vault"), query)
  const items = flagBool(p, "archive")
    ? vault.items.map((i) => (i.id === item.id ? { ...i, archived: true } : i))
    : vault.items.filter((i) => i.id !== item.id)
  ctx.save(replaceVault(state, { ...vault, items }))
  return 0
}

export const ITEM_COMMANDS: Readonly<Record<string, Command>> = {
  list: notConnect("list", itemList),
  ls: notConnect("list", itemList),
  get: itemGet,
  create: notConnect("create", itemCreate),
  edit: notConnect("edit", itemEdit),
  delete: notConnect("delete", itemDelete),
  rm: notConnect("delete", itemDelete),
}

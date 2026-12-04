/**
 * `op item ...` subcommands.
 *
 * Implemented: `list`, `get`. To add `create` / `edit`, write a handler with
 * the same signature and register it in `ITEM_COMMANDS`. Values must arrive
 * over stdin (`op item create -` with a JSON template), so the log can prove
 * they never appear in argv.
 */
import { type Context, flagBool, flagValue, isJson, json, OpError, parseArgs } from "../cli.ts"
import type { FakeField, FakeItem, FakeOpState, FakeVault } from "../state.ts"

/** The vaults a command may see: one if `--vault` was given, all otherwise. */
export const selectVaults = (
  state: FakeOpState,
  vault: string | undefined,
): ReadonlyArray<FakeVault> => {
  if (vault === undefined) return state.vaults
  const found = state.vaults.find((v) => v.id === vault || v.name === vault)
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
  ...(field.section === undefined ? {} : { section: field.section }),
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
    const labels = fieldsFlag.split(",").map((s) => s.trim().replace(/^label=/, ""))
    const selected = item.fields.filter((f) => labels.includes(f.label))
    if (selected.length === 0)
      throw new OpError(`"${fieldsFlag}" isn't a field in the "${item.title}" item`)
    if (isJson(p)) {
      const out = selected.map((f) => fieldJson(v, item, f))
      ctx.out(json(out.length === 1 ? out[0] : out))
    } else {
      ctx.out(`${selected.map((f) => f.value ?? "").join(",")}\n`)
    }
    return 0
  }
  if (isJson(p)) ctx.out(json(itemFull(v, item)))
  else ctx.out(`ID:          ${item.id}\nTitle:       ${item.title}\nVault:       ${v.name}\n`)
  return 0
}

export const ITEM_COMMANDS: Readonly<
  Record<string, (ctx: Context, args: ReadonlyArray<string>) => number>
> = {
  list: itemList,
  ls: itemList,
  get: itemGet,
}

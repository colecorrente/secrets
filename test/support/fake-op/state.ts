/**
 * Fake `op` state: the JSON document at `FAKE_OP_STATE`.
 *
 * Shapes mirror the 1Password CLI's JSON output (`op item get --format json`,
 * `op whoami --format json`). The fake stores values in plain text in a temp
 * file; that is fine because tests only ever store canaries.
 *
 * This module is plain TypeScript with only `node:` imports so the fake can
 * run under `node` type stripping without a build step or dependencies.
 */
import { randomBytes } from "node:crypto"
import { readFileSync, writeFileSync } from "node:fs"

export const FIELD_TYPES = [
  "STRING",
  "CONCEALED",
  "EMAIL",
  "URL",
  "OTP",
  "DATE",
  "MONTH_YEAR",
  "PHONE",
  "MENU",
] as const
export type FieldType = (typeof FIELD_TYPES)[number]
export type FieldPurpose = "USERNAME" | "PASSWORD" | "NOTES"
export const CATEGORIES = [
  "API_CREDENTIAL",
  "LOGIN",
  "PASSWORD",
  "SECURE_NOTE",
  "DATABASE",
  "SERVER",
  "SSH_KEY",
] as const
export type Category = (typeof CATEGORIES)[number]

export interface FakeSection {
  readonly id: string
  readonly label?: string
}

export interface FakeField {
  readonly id: string
  readonly type: FieldType
  readonly label: string
  readonly value?: string
  readonly purpose?: FieldPurpose
  readonly section?: FakeSection
}

export interface FakeItem {
  readonly id: string
  readonly title: string
  readonly version: number
  readonly category: Category
  readonly created_at: string
  readonly updated_at: string
  readonly last_edited_by: string
  readonly tags?: ReadonlyArray<string>
  readonly favorite?: boolean
  readonly archived?: boolean
  readonly sections?: ReadonlyArray<FakeSection>
  readonly fields: ReadonlyArray<FakeField>
}

export interface FakeVault {
  readonly id: string
  readonly name: string
  readonly items: ReadonlyArray<FakeItem>
}

export interface FakeAccount {
  readonly url: string
  readonly email: string
  readonly user_uuid: string
  readonly account_uuid: string
  readonly user_type: "HUMAN" | "SERVICE_ACCOUNT"
}

export interface FakeOpState {
  /** What `op --version` prints. */
  readonly version: string
  readonly signedIn: boolean
  readonly account: FakeAccount
  readonly vaults: ReadonlyArray<FakeVault>
  /**
   * The vaults (by name) the principal can reach; all when absent. Any other
   * vault behaves as if it did not exist, like a service account scoped to
   * some vaults.
   */
  readonly access?: ReadonlyArray<string>
}

/** 1Password item and vault IDs are 26 lowercase alphanumerics. */
export const newId = (): string => {
  const alphabet = "abcdefghijklmnopqrstuvwxyz0123456789"
  let out = ""
  for (const b of randomBytes(26)) out += alphabet[b % alphabet.length]
  return out
}

export const readState = (path: string): FakeOpState =>
  JSON.parse(readFileSync(path, "utf8")) as FakeOpState

export const writeState = (path: string, state: FakeOpState): void =>
  writeFileSync(path, `${JSON.stringify(state, null, 2)}\n`, { mode: 0o600 })

/**
 * Built-in fields of each category (ids and labels as `op item template get`
 * shows them). ASSUMPTION, unverified against a real `op`: an item created or
 * edited from a template that omits a built-in field gets that field back,
 * empty. The fake does this so the provider is tested against the less
 * convenient behaviour (empty built-ins next to custom fields).
 */
const BUILT_IN_FIELDS: Readonly<
  Record<string, ReadonlyArray<Pick<FakeField, "id" | "type" | "label" | "purpose">>>
> = {
  LOGIN: [
    { id: "username", type: "STRING", label: "username", purpose: "USERNAME" },
    { id: "password", type: "CONCEALED", label: "password", purpose: "PASSWORD" },
    { id: "notesPlain", type: "STRING", label: "notesPlain", purpose: "NOTES" },
  ],
  API_CREDENTIAL: [
    { id: "username", type: "STRING", label: "username" },
    { id: "credential", type: "CONCEALED", label: "credential" },
    { id: "notesPlain", type: "STRING", label: "notesPlain", purpose: "NOTES" },
  ],
  PASSWORD: [
    { id: "password", type: "CONCEALED", label: "password", purpose: "PASSWORD" },
    { id: "notesPlain", type: "STRING", label: "notesPlain", purpose: "NOTES" },
  ],
  DATABASE: [
    { id: "username", type: "STRING", label: "username" },
    { id: "password", type: "CONCEALED", label: "password" },
    { id: "notesPlain", type: "STRING", label: "notesPlain", purpose: "NOTES" },
  ],
  SECURE_NOTE: [{ id: "notesPlain", type: "STRING", label: "notesPlain", purpose: "NOTES" }],
}

/** `fields` plus any built-in field of `category` they leave out, empty. */
export const withBuiltIns = (
  category: string,
  fields: ReadonlyArray<FakeField>,
): ReadonlyArray<FakeField> => {
  const ids = new Set(fields.map((f) => f.id))
  const missing = (BUILT_IN_FIELDS[category] ?? []).filter((b) => !ids.has(b.id))
  return [...missing.map((b) => ({ ...b })), ...fields]
}

// ---------------------------------------------------------------------------
// Seeding helpers for tests
// ---------------------------------------------------------------------------

export interface SeedField {
  readonly label: string
  readonly value: string
  readonly type?: FieldType
  readonly purpose?: FieldPurpose
  readonly section?: string
  /** Defaults to a fresh random id. Use for built-in fields (`credential`, `password`). */
  readonly id?: string
}

export interface SeedItem {
  readonly title: string
  readonly category?: Category
  /** `{ label: value }` (all CONCEALED) or explicit fields. Seeds get no implicit built-ins. */
  readonly fields: Readonly<Record<string, string>> | ReadonlyArray<SeedField>
  readonly tags?: ReadonlyArray<string>
  readonly updatedAt?: string
  readonly archived?: boolean
}

export interface SeedState {
  readonly version?: string
  readonly signedIn?: boolean
  /** See `FakeOpState.access`. */
  readonly access?: ReadonlyArray<string>
  /** Vault name to items. Vaults are created even when empty. */
  readonly vaults: Readonly<Record<string, ReadonlyArray<SeedItem>>>
}

const toFields = (fields: SeedItem["fields"]): ReadonlyArray<SeedField> =>
  Array.isArray(fields)
    ? (fields as ReadonlyArray<SeedField>)
    : Object.entries(fields).map(([label, value]) => ({ label, value }))

export const buildItem = (seed: SeedItem): FakeItem => {
  const sections = new Map<string, FakeSection>()
  const fields = toFields(seed.fields).map((f): FakeField => {
    let section: FakeSection | undefined
    if (f.section !== undefined) {
      section = sections.get(f.section) ?? {
        id: `${f.section.toLowerCase()}_section`,
        label: f.section,
      }
      sections.set(f.section, section)
    }
    return {
      id: f.id ?? newId(),
      type: f.type ?? "CONCEALED",
      label: f.label,
      value: f.value,
      ...(f.purpose === undefined ? {} : { purpose: f.purpose }),
      ...(section === undefined ? {} : { section }),
    }
  })
  const at = seed.updatedAt ?? "2026-01-02T03:04:05Z"
  return {
    id: newId(),
    title: seed.title,
    version: 1,
    category: seed.category ?? "API_CREDENTIAL",
    created_at: at,
    updated_at: at,
    last_edited_by: "FAKEUSERID000000000000000A",
    ...(seed.tags === undefined ? {} : { tags: seed.tags }),
    ...(seed.archived === undefined ? {} : { archived: seed.archived }),
    ...(sections.size === 0 ? {} : { sections: [...sections.values()] }),
    fields,
  }
}

export const buildState = (seed: SeedState): FakeOpState => ({
  version: seed.version ?? "2.44.0",
  signedIn: seed.signedIn ?? true,
  account: {
    url: "my.1password.com",
    email: "fake-user@example.invalid",
    user_uuid: "FAKEUSERID000000000000000A",
    account_uuid: "FAKEACCOUNT00000000000000A",
    user_type: "HUMAN",
  },
  vaults: Object.entries(seed.vaults).map(([name, items]) => ({
    id: newId(),
    name,
    items: items.map(buildItem),
  })),
  ...(seed.access === undefined ? {} : { access: seed.access }),
})

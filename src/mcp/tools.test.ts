/**
 * `secrets_list` field summaries (S7): a link says only that it is one.
 */
import { describe, expect, it } from "@effect/vitest"
import { FieldMetadata } from "../domain/metadata.ts"
import type { FieldName } from "../domain/names.ts"
import type { LinkReference } from "../domain/reference.ts"
import type { ListedSecret } from "../provider/Registry.ts"
import { fieldSummary, SecretsList, secretSummary } from "./tools.ts"

const field = (link?: FieldMetadata["link"]) =>
  new FieldMetadata({
    name: "token" as FieldName,
    sensitive: true,
    ...(link === undefined ? {} : { link }),
  })

describe("secrets_list fields", () => {
  it("S7 L3: a linked field says linked, an unreadable link also says invalidLink, and no summary carries the reference", () => {
    const reference = "op://Personal/npm/token" as LinkReference
    expect(fieldSummary(field())).toEqual({ name: "token", sensitive: true })
    const linked = fieldSummary(field({ reference }))
    expect(linked).toEqual({ name: "token", sensitive: true, linked: true })
    expect(JSON.stringify(linked)).not.toContain("op://")
    expect(fieldSummary(field({ invalid: true }))).toEqual({
      name: "token",
      sensitive: true,
      linked: true,
      invalidLink: true,
    })
  })

  it("S7: the tool description explains linked and invalidLink without naming a reference syntax", () => {
    const description = SecretsList.description ?? ""
    expect(description).toContain("`linked: true`")
    expect(description).toContain("`invalidLink: true`")
    expect(description).not.toContain("op://")
  })

  it("S7 P5 T4: a listed secret carries its store, its expiry, and whether it is ambiguous or unusable; never its revision", () => {
    const base = {
      name: "NPM",
      fields: [field()],
      updatedAt: "2026-12-07T12:00:00.000Z",
      revision: "0123456789abcdef0123456789abcdef",
    }
    const local = {
      ...base,
      provider: "local",
      ambiguous: false,
      expiresAt: "2026-12-08T12:00:00.000Z",
    } as unknown as ListedSecret
    expect(secretSummary(local)).toEqual({
      name: "NPM",
      provider: "local",
      fields: [{ name: "token", sensitive: true }],
      updatedAt: "2026-12-07T12:00:00.000Z",
      expiresAt: "2026-12-08T12:00:00.000Z",
    })
    const op = { ...base, provider: "onepassword", ambiguous: true } as unknown as ListedSecret
    expect(secretSummary(op)).toEqual({
      name: "NPM",
      provider: "onepassword",
      fields: [{ name: "token", sensitive: true }],
      updatedAt: "2026-12-07T12:00:00.000Z",
      ambiguous: true,
    })
    const broken = {
      name: "NPM",
      fields: [],
      provider: "local",
      ambiguous: false,
      unusable: true,
    } as unknown as ListedSecret
    expect(secretSummary(broken)).toEqual({
      name: "NPM",
      provider: "local",
      fields: [],
      unusable: true,
    })
    for (const s of [local, op, broken]) {
      expect(JSON.stringify(secretSummary(s))).not.toContain("0123456789abcdef")
    }
  })

  it("S7: the tool description names both stores and explains provider, expiresAt, ambiguous and unusable", () => {
    const description = SecretsList.description ?? ""
    for (const text of [
      "`provider`",
      "`local`",
      "`onepassword`",
      "`expiresAt`",
      "`ambiguous: true`",
      "`unusable: true`",
    ]) {
      expect(description).toContain(text)
    }
    expect(description).not.toContain("password manager")
  })
})

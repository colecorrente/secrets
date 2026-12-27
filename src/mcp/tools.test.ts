/**
 * `secrets_list` field summaries (S7): a link says only that it is one.
 */
import { describe, expect, it } from "@effect/vitest"
import { Effect } from "effect"
import { ProviderUnavailable } from "../domain/errors.ts"
import { FieldMetadata } from "../domain/metadata.ts"
import type { FieldName } from "../domain/names.ts"
import type { LinkReference } from "../domain/reference.ts"
import type { ListedSecret, Listing } from "../provider/Registry.ts"
import { fieldSummary, listSecrets, SecretsList, secretSummary } from "./tools.ts"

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
      "`unavailable`",
    ]) {
      expect(description).toContain(text)
    }
    expect(description).not.toContain("password manager")
  })
})

describe("secrets_list with a store that cannot be read", () => {
  const listed = (listing: Listing) => listSecrets({ listAvailable: Effect.succeed(listing) })
  const secret = {
    name: "NPM",
    provider: "local",
    ambiguous: false,
    fields: [],
  } as unknown as ListedSecret
  const summary = { name: "NPM", provider: "local", fields: [] }
  const unlisted = {
    provider: "onepassword",
    error: new ProviderUnavailable({ reason: "not-signed-in", detail: "fixed" }),
  } as const
  const text = "Password manager unavailable (not-signed-in): fixed"

  it.effect(
    "P5 S7: the secrets of the store that answered, and the other store's id and fixed text",
    () =>
      Effect.gen(function* () {
        const local = { id: "local" } as never
        expect(
          yield* listed({
            _tag: "partial",
            answered: [local],
            found: [secret],
            unlisted: [unlisted],
          }),
        ).toEqual({
          secrets: [summary],
          unavailable: [{ provider: "onepassword", message: text }],
        })
        // A store that answered and is empty is not a failure.
        expect(
          yield* listed({ _tag: "partial", answered: [local], found: [], unlisted: [unlisted] }),
        ).toEqual({ secrets: [], unavailable: [{ provider: "onepassword", message: text }] })
        // Nothing about stores when every one was read.
        expect(yield* listed({ _tag: "complete", secrets: [secret] })).toEqual({
          secrets: [summary],
        })
      }),
  )

  it.effect("P5: an error with every store's fixed text only when none answered", () =>
    Effect.gen(function* () {
      const none = { _tag: "partial", answered: [], found: [] } as const
      const one = yield* Effect.flip(listed({ ...none, unlisted: [unlisted] }))
      expect(one.message).toBe(text)
      const both = yield* Effect.flip(
        listed({ ...none, unlisted: [{ ...unlisted, provider: "local" }, unlisted] }),
      )
      expect(both.message).toBe(`${text}. ${text}`)
    }),
  )
})

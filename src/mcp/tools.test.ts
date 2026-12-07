/**
 * `secrets_list` field summaries (S7): a link says only that it is one.
 */
import { describe, expect, it } from "@effect/vitest"
import { FieldMetadata } from "../domain/metadata.ts"
import type { FieldName } from "../domain/names.ts"
import type { LinkReference } from "../domain/reference.ts"
import { fieldSummary, SecretsList } from "./tools.ts"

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
})

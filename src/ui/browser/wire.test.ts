import { Redacted } from "effect"
import { describe, expect, it } from "vitest"
import { makeCanary } from "../../../test/support/canary.ts"
import { toWireFields } from "./wire.ts"

describe("toWireFields", () => {
  it("unwraps each value and keeps the user's sensitivity choice per field", () => {
    const canary = makeCanary()
    const wire = toWireFields({
      username: { value: Redacted.make("bob"), sensitive: false },
      password: { value: Redacted.make(canary), sensitive: true },
    })
    expect(wire).toEqual({
      username: { value: "bob", sensitive: false },
      password: { value: canary, sensitive: true },
    })
  })

  it("sends nothing for no fields", () => {
    expect(toWireFields({})).toEqual({})
  })
})

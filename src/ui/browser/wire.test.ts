import { Redacted } from "effect"
import { describe, expect, it } from "vitest"
import { makeCanary } from "../../../test/support/canary.ts"
import { carriesReference, toWireFields } from "./wire.ts"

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

  it("L2: a linked field is exactly { reference }; a stored one exactly { value, sensitive }", () => {
    const canary = makeCanary()
    const reference = `op://Private/${makeCanary()}/password`
    const fields = {
      password: { value: Redacted.make(canary), sensitive: true },
      token: { reference: Redacted.make(reference) },
    }
    expect(toWireFields(fields)).toStrictEqual({
      password: { value: canary, sensitive: true },
      token: { reference },
    })
    expect(carriesReference(fields)).toBe(true)
    expect(carriesReference({ password: fields.password })).toBe(false)
  })

  it("sends nothing for no fields", () => {
    expect(toWireFields({})).toEqual({})
  })
})

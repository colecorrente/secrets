import { describe, expect, it } from "@effect/vitest"
import { Redacted } from "effect"
import fc from "fast-check"
import { makeCanary } from "../../test/support/canary.ts"
import { scanForLeaks } from "../../test/support/leak-scanner.ts"
import { FIELD_NAME_PATTERN, type FieldName } from "../domain/names.ts"
import { LIMITS, parseSubmitBody, type Submitted, validateSubmission } from "./validate.ts"

const enc = (s: string) => new TextEncoder().encode(s)
const fields = [
  { name: "username" as FieldName, sensitive: false },
  { name: "password" as FieldName, sensitive: true },
]

describe("parseSubmitBody", () => {
  it("I2: accepts exactly { fields: { key: value } } and wraps values in Redacted", () => {
    const c = makeCanary()
    const parsed = parseSubmitBody(enc(JSON.stringify({ fields: { password: c, n: 1 } })))
    expect(parsed?.get("n")).toBeUndefined()
    expect(parsed?.has("n")).toBe(true)
    const value = parsed?.get("password")
    expect(value !== undefined && Redacted.value(value)).toBe(c)
    expect(String(value)).not.toContain(c)
  })

  it("I2 (property): never throws, whatever the bytes", () => {
    fc.assert(
      fc.property(fc.uint8Array({ maxLength: 200 }), (bytes) => {
        parseSubmitBody(bytes)
      }),
      { numRuns: 2000 },
    )
    fc.assert(
      fc.property(fc.json(), (json) => {
        parseSubmitBody(enc(json))
      }),
      { numRuns: 2000 },
    )
  })

  it("I3: more than twice the field limit is refused as malformed", () => {
    const many = Object.fromEntries(
      Array.from({ length: LIMITS.maxFields * 2 + 1 }, (_, i) => [`f${i}`, "x"]),
    )
    expect(parseSubmitBody(enc(JSON.stringify({ fields: many })))).toBeUndefined()
  })
})

describe("validateSubmission", () => {
  const sub = (entries: Record<string, string | undefined>): Submitted =>
    new Map(
      Object.entries(entries).map(([k, v]) => [k, v === undefined ? undefined : Redacted.make(v)]),
    )

  it("S5: passes sensitivity through to the sink fields", () => {
    const c = makeCanary()
    const result = validateSubmission(fields, sub({ username: "me", password: c }))
    expect(result._tag).toBe("valid")
    if (result._tag !== "valid") return
    expect(result.fields.map((f) => [f.name, f.sensitive])).toEqual([
      ["username", false],
      ["password", true],
    ])
  })

  it("I2 (property): a result never contains a value, and only echoes valid field names", () => {
    const key = fc.oneof(
      fc.constantFrom("username", "password", "extra", "constructor", "__proto__"),
      fc.string({ maxLength: 40 }),
    )
    const c = makeCanary()
    const value = fc.option(fc.string({ maxLength: 40 }), { nil: undefined })
    fc.assert(
      fc.property(fc.dictionary(key, value), (d: Record<string, string | undefined>) => {
        const withCanary: Record<string, string | undefined> = {
          ...d,
          password: d.password === undefined ? undefined : `${d.password}${c}`,
        }
        const result = validateSubmission(fields, sub(withCanary))
        if (result._tag === "invalid") {
          for (const k of Object.keys(result.fields)) expect(FIELD_NAME_PATTERN.test(k)).toBe(true)
          expect(scanForLeaks(JSON.stringify(result), [c])).toEqual([])
        }
        const exact =
          Object.keys(withCanary).length === 2 &&
          typeof withCanary.username === "string" &&
          withCanary.username.length > 0 &&
          typeof withCanary.password === "string" &&
          withCanary.password.length <= LIMITS.maxValueLength
        expect(result._tag === "valid").toBe(exact)
      }),
      { numRuns: 1000 },
    )
  })
})

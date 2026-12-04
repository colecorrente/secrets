import { describe, expect, it } from "@effect/vitest"
import { Redacted } from "effect"
import fc from "fast-check"
import { makeCanary } from "../../test/support/canary.ts"
import { scanForLeaks } from "../../test/support/leak-scanner.ts"
import { MAX_FIELDS, MAX_VALUE_LENGTH } from "../domain/limits.ts"
import { FIELD_NAME_PATTERN, type FieldName } from "../domain/names.ts"
import { hasUnsafeText } from "../domain/unicode.ts"
import {
  parseChallengeBody,
  parseSubmitBody,
  type Submitted,
  validateSubmission,
} from "./validate.ts"

const enc = (s: string) => new TextEncoder().encode(s)
const fields = ["username" as FieldName, "password" as FieldName]
const CHALLENGE = "A".repeat(43)

describe("parseSubmitBody", () => {
  it("I2: accepts exactly { challenge, fields: { key: { value, sensitive } } } and wraps values in Redacted", () => {
    const c = makeCanary()
    const parsed = parseSubmitBody(
      enc(
        JSON.stringify({
          challenge: CHALLENGE,
          fields: {
            password: { value: c, sensitive: true },
            n: 1,
            bare: "string",
            extra: { value: "x", sensitive: true, more: 1 },
            notBool: { value: "x", sensitive: "yes" },
          },
        }),
      ),
    )
    expect(parsed?.challenge).toBe(CHALLENGE)
    for (const key of ["n", "bare", "extra", "notBool"]) {
      expect(parsed?.fields.has(key)).toBe(true)
      expect(parsed?.fields.get(key)).toBeUndefined()
    }
    const entry = parsed?.fields.get("password")
    expect(entry?.sensitive).toBe(true)
    expect(entry !== undefined && Redacted.value(entry.value)).toBe(c)
    expect(String(entry?.value)).not.toContain(c)
  })

  it("I10: the challenge is required, 43 base64url characters, and no other key is allowed", () => {
    const body = (o: unknown) => parseSubmitBody(enc(JSON.stringify(o)))
    expect(body({ fields: {} })).toBeUndefined()
    expect(body({ challenge: "short", fields: {} })).toBeUndefined()
    expect(body({ challenge: `${"A".repeat(42)}=`, fields: {} })).toBeUndefined()
    expect(body({ challenge: CHALLENGE, fields: {}, x: 1 })).toBeUndefined()
    expect(body({ challenge: CHALLENGE, fields: {} })).toBeDefined()
    expect(parseChallengeBody(enc(JSON.stringify({ challenge: CHALLENGE })))).toBe(CHALLENGE)
    for (const bad of [{}, { challenge: CHALLENGE, x: 1 }, { challenge: 1 }, [CHALLENGE]]) {
      expect(parseChallengeBody(enc(JSON.stringify(bad)))).toBeUndefined()
    }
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
      Array.from({ length: MAX_FIELDS * 2 + 1 }, (_, i) => [
        `f${i}`,
        { value: "x", sensitive: false },
      ]),
    )
    expect(
      parseSubmitBody(enc(JSON.stringify({ challenge: CHALLENGE, fields: many }))),
    ).toBeUndefined()
  })
})

describe("validateSubmission", () => {
  /** The user unticks "Secret" for `username` only, as in the form. */
  const sub = (entries: Record<string, string | undefined>): Submitted =>
    new Map(
      Object.entries(entries).map(([k, v]) => [
        k,
        v === undefined ? undefined : { value: Redacted.make(v), sensitive: k !== "username" },
      ]),
    )

  it("S5: passes the user's sensitivity choice through to the sink fields", () => {
    const c = makeCanary()
    const result = validateSubmission(fields, sub({ username: "me", password: c }))
    expect(result._tag).toBe("valid")
    if (result._tag !== "valid") return
    expect(result.fields.map((f) => [f.name, f.sensitive])).toEqual([
      ["username", false],
      ["password", true],
    ])
  })

  it("S5: the user's choice, not the field name, decides the minimum length", () => {
    const pick = (sensitive: boolean, value: string): Submitted =>
      new Map([["password", { value: Redacted.make(value), sensitive }]])
    expect(validateSubmission(["password" as FieldName], pick(true, "1234"))).toEqual({
      _tag: "invalid",
      fields: { password: "too_short" },
    })
    expect(validateSubmission(["password" as FieldName], pick(false, "1234"))._tag).toBe("valid")
    expect(
      validateSubmission(
        ["username" as FieldName],
        new Map([["username", { value: Redacted.make("me"), sensitive: true }]]),
      ),
    ).toEqual({
      _tag: "invalid",
      fields: { username: "too_short" },
    })
  })

  it.each([
    ["NUL", `${"x".repeat(10)}\u0000y`, true],
    ["NUL in a short non-secret value", "a\u0000", false],
    ["lone high surrogate", `${"x".repeat(10)}\uD800`, true],
    ["lone low surrogate", `\uDC00${"x".repeat(10)}`, false],
    ["reversed pair", `\uDC00\uD800${"x".repeat(10)}`, true],
  ])("S9: a value with a %s is refused as invalid_characters", (_label, value, sensitive) => {
    const result = validateSubmission(
      ["value" as FieldName],
      new Map([["value", { value: Redacted.make(value), sensitive }]]),
    )
    expect(result).toEqual({ _tag: "invalid", fields: { value: "invalid_characters" } })
  })

  it("S9: paired surrogates (emoji) and other control characters are fine", () => {
    expect(hasUnsafeText("\u{1F511}\u{1F511}abcdefgh")).toBe(false)
    expect(hasUnsafeText("tab\there\u0001")).toBe(false)
    expect(hasUnsafeText("\uD83D\uDD11")).toBe(false)
    expect(hasUnsafeText("\uD83D")).toBe(true)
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
          !hasUnsafeText(withCanary.username) &&
          typeof withCanary.password === "string" &&
          withCanary.password.length <= MAX_VALUE_LENGTH &&
          !hasUnsafeText(withCanary.password)
        expect(result._tag === "valid").toBe(exact)
      }),
      { numRuns: 1000 },
    )
  })
})

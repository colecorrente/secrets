import { describe, expect, it } from "@effect/vitest"
import { Redacted, Result } from "effect"
import fc from "fast-check"
import { makeCanary } from "../../test/support/canary.ts"
import { TEST_LINK_VAULT, TEST_VAULT, testLinkSyntax } from "../../test/support/intake/fakes.ts"
import { scanForLeaks } from "../../test/support/leak-scanner.ts"
import { LOCAL_TTL_MAX_SECONDS, MAX_FIELDS, MAX_VALUE_LENGTH } from "../domain/limits.ts"
import { FIELD_NAME_PATTERN, type FieldName } from "../domain/names.ts"
import type { LinkReference, ReferenceSyntax } from "../domain/reference.ts"
import { LOCAL_EXPIRY_POLICY } from "../domain/storage.ts"
import { hasUnsafeText } from "../domain/unicode.ts"
import type { StorageOffer } from "./ports.ts"
import {
  checkStorage,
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
    if (entry === undefined || "reference" in entry) throw new Error("expected a value entry")
    expect(entry.sensitive).toBe(true)
    expect(Redacted.value(entry.value)).toBe(c)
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
    ["CR LF line ending (I9: the form sends LF only)", `${"x".repeat(10)}\r\ny\n`, true],
    ["lone CR", `${"x".repeat(10)}\ry`, true],
    ["trailing CR in a short non-secret value", "ab\r", false],
  ])("S9: a value with a %s is refused as invalid_characters", (_label, value, sensitive) => {
    const result = validateSubmission(
      ["value" as FieldName],
      new Map([["value", { value: Redacted.make(value), sensitive }]]),
    )
    expect(result).toEqual({ _tag: "invalid", fields: { value: "invalid_characters" } })
  })

  it("I9: a canonical value of several lines (LF, one final LF) is accepted and passed on unchanged", () => {
    const value = `${makeCanary()}\n\n${makeCanary()}\n`
    const result = validateSubmission(
      ["value" as FieldName],
      new Map([["value", { value: Redacted.make(value), sensitive: true }]]),
    )
    expect(result._tag).toBe("valid")
    if (result._tag === "valid") expect(Redacted.value(result.fields[0]!.value)).toBe(value)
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

describe("links (L2, L3)", () => {
  const syntax = testLinkSyntax
  const value = "value" as FieldName
  const token = "token" as FieldName
  const body = (f: Record<string, unknown>) =>
    parseSubmitBody(enc(JSON.stringify({ challenge: CHALLENGE, fields: f })))?.fields

  it("L2: a field is exactly { value, sensitive } or exactly { reference }; mixed or extra keys are refused", () => {
    const ref = `op://${TEST_LINK_VAULT}/npm/token`
    const parsed = body({
      link: { reference: ref },
      mixed: { value: ref, sensitive: true, reference: ref },
      halfMixed: { value: ref, reference: ref },
      refExtra: { reference: ref, sensitive: true },
      refNotText: { reference: 1 },
      refNull: { reference: null },
    })
    const link = parsed?.get("link")
    expect(link !== undefined && "reference" in link).toBe(true)
    if (link !== undefined && "reference" in link) {
      expect(Redacted.value(link.reference)).toBe(ref)
      expect(String(link.reference)).not.toContain("op://")
    }
    for (const key of ["mixed", "halfMixed", "refExtra", "refNotText", "refNull"]) {
      expect(parsed?.has(key)).toBe(true)
      expect(parsed?.get(key)).toBeUndefined()
    }
    // A malformed entry for a known field is `required`, never a link.
    const sub = new Map([[value, parsed?.get("mixed")]])
    expect(validateSubmission([value], sub, syntax)).toEqual({
      _tag: "invalid",
      fields: { value: "required" },
    })
  })

  it("L2: a value that parses as a reference is stored as a value, never as a link", () => {
    const ref = `op://${TEST_LINK_VAULT}/npm/token`
    const sub: Submitted = new Map([
      [value, { value: Redacted.make(ref), sensitive: true }],
      [token, { value: Redacted.make(` ${ref} `), sensitive: false }],
    ])
    const result = validateSubmission([value, token], sub, syntax)
    expect(result._tag).toBe("valid")
    if (result._tag === "valid") {
      expect(result.links).toEqual([])
      expect(result.fields.map((f) => [f.name, Redacted.value(f.value)])).toEqual([
        ["value", ref],
        ["token", ` ${ref} `],
      ])
    }
  })

  it("L3: a reference is parsed by the sink's syntax: trimmed, strict, and within the allowlist", () => {
    const check = (text: string) =>
      validateSubmission([value], new Map([[value, { reference: Redacted.make(text) }]]), syntax)
    expect(check(`  op://${TEST_LINK_VAULT}/npm/token\n`)).toEqual({
      _tag: "valid",
      fields: [],
      links: [{ name: "value", reference: `op://${TEST_LINK_VAULT}/npm/token` }],
    })
    for (const bad of [
      "",
      "   ",
      "op://",
      `op://${TEST_LINK_VAULT}/npm`,
      `op://${TEST_LINK_VAULT}/npm/token?attribute=otp`,
      `op://${TEST_LINK_VAULT}/npm/-token`,
      `op://${TEST_LINK_VAULT}/n\u202Epm/token`,
      `op://${TEST_LINK_VAULT}/npm/${"x".repeat(MAX_VALUE_LENGTH + 1)}`,
      "https://example.invalid/x",
    ]) {
      expect(check(bad)).toEqual({ _tag: "invalid", fields: { value: "invalid_reference" } })
    }
    for (const notAllowed of ["op://Private/npm/token", `op://${TEST_VAULT}/npm/token`]) {
      expect(check(notAllowed)).toEqual({ _tag: "invalid", fields: { value: "link_not_allowed" } })
    }
  })

  it("L1: a link on a session that does not offer linking is link_not_allowed", () => {
    const sub: Submitted = new Map([
      [value, { reference: Redacted.make(`op://${TEST_LINK_VAULT}/npm/token`) }],
    ])
    expect(validateSubmission([value], sub, undefined)).toEqual({
      _tag: "invalid",
      fields: { value: "link_not_allowed" },
    })
    expect(validateSubmission([value], sub)).toEqual({
      _tag: "invalid",
      fields: { value: "link_not_allowed" },
    })
  })

  it("L3: a parser that throws or returns something that is not a reference refuses the link", () => {
    const sub: Submitted = new Map([[value, { reference: Redacted.make("x://y") }]])
    const throwing: ReferenceSyntax = {
      ...syntax,
      parse: () => {
        throw new Error("x://y")
      },
    }
    const lying: ReferenceSyntax = {
      ...syntax,
      parse: () => Result.succeed(" spaced " as LinkReference),
    }
    for (const s of [throwing, lying]) {
      expect(validateSubmission([value], sub, s)).toEqual({
        _tag: "invalid",
        fields: { value: "invalid_reference" },
      })
    }
  })

  it("I2: a result never contains a reference, whatever it is refused for", () => {
    const c = makeCanary()
    for (const text of [`op://${TEST_LINK_VAULT}/${c}`, `op://Private/${c}/x`, `${c}`]) {
      const sub: Submitted = new Map([[value, { reference: Redacted.make(text) }]])
      for (const s of [syntax, undefined]) {
        const result = validateSubmission([value], sub, s)
        expect(result._tag).toBe("invalid")
        expect(scanForLeaks(JSON.stringify(result), [c])).toEqual([])
      }
    }
  })
})

describe("checkStorage (I11)", () => {
  const both: StorageOffer = {
    providers: [
      {
        id: "local",
        label: "local store",
        location: undefined,
        expiry: { ...LOCAL_EXPIRY_POLICY, defaultSeconds: 3600 },
        links: false,
      },
      {
        id: "onepassword",
        label: "1Password",
        location: "Agents",
        expiry: undefined,
        links: true,
      },
    ],
    defaultProvider: "local",
  }
  const onlyOnePassword: StorageOffer = {
    providers: [both.providers[1] as StorageOffer["providers"][number]],
    defaultProvider: "onepassword",
  }

  it("I11: accepts an offered store, with a whole-second lifetime within its bounds exactly when it expires", () => {
    expect(checkStorage(both, { provider: "onepassword" })).toEqual({
      provider: "onepassword",
      ttlSeconds: undefined,
    })
    for (const ttlSeconds of [60, 61, 3600, 86_400, 12_345, LOCAL_TTL_MAX_SECONDS]) {
      expect(checkStorage(both, { provider: "local", ttlSeconds })).toEqual({
        provider: "local",
        ttlSeconds,
      })
    }
  })

  it("I11: refuses anything else: other shapes, stores not offered, missing, extra or out-of-bounds lifetimes", () => {
    for (const storage of [
      undefined,
      null,
      "local",
      ["local"],
      {},
      { provider: "local" },
      { provider: "onepassword", ttlSeconds: 3600 },
      { provider: "onepassword", ttlSeconds: undefined },
      { provider: "local", ttlSeconds: 59 },
      { provider: "local", ttlSeconds: 0 },
      { provider: "local", ttlSeconds: -3600 },
      { provider: "local", ttlSeconds: LOCAL_TTL_MAX_SECONDS + 1 },
      { provider: "local", ttlSeconds: 3600.5 },
      { provider: "local", ttlSeconds: "3600" },
      { provider: "local", ttlSeconds: Number.NaN },
      { provider: "local", ttlSeconds: Number.POSITIVE_INFINITY },
      { provider: "local", ttlSeconds: 2 ** 60 },
      { provider: "local", ttlSeconds: null },
      { provider: "local", ttlSeconds: 3600, extra: 1 },
      { provider: "onepassword", extra: 1 },
      { provider: "LOCAL", ttlSeconds: 3600 },
      { provider: " onepassword" },
      { provider: "inmemory" },
      { provider: ["onepassword"] },
      { provider: { toString: () => "onepassword" } },
      { ttlSeconds: 3600 },
    ]) {
      expect(checkStorage(both, storage), JSON.stringify(storage)).toBeUndefined()
    }
    // A store that exists but was not offered (I6: an overwrite pins one).
    expect(checkStorage(onlyOnePassword, { provider: "local", ttlSeconds: 3600 })).toBeUndefined()
    expect(checkStorage(onlyOnePassword, { provider: "onepassword" })).toEqual({
      provider: "onepassword",
      ttlSeconds: undefined,
    })
  })

  it("I11: the bounds are the offered store's, not only T4's", () => {
    const narrow: StorageOffer = {
      providers: [
        {
          id: "local",
          label: "local store",
          location: undefined,
          expiry: { defaultSeconds: 3600, minSeconds: 600, maxSeconds: 7200 },
          links: false,
        },
      ],
      defaultProvider: "local",
    }
    expect(checkStorage(narrow, { provider: "local", ttlSeconds: 599 })).toBeUndefined()
    expect(checkStorage(narrow, { provider: "local", ttlSeconds: 7201 })).toBeUndefined()
    expect(checkStorage(narrow, { provider: "local", ttlSeconds: 600 })?.ttlSeconds).toBe(600)
  })

  it("I11: parseSubmitBody passes storage on as sent and refuses any other extra key", () => {
    const storage = { provider: "local", ttlSeconds: 3600 }
    const parsed = parseSubmitBody(
      enc(JSON.stringify({ challenge: CHALLENGE, fields: {}, storage })),
    )
    expect(parsed?.storage).toEqual(storage)
    expect(
      parseSubmitBody(enc(JSON.stringify({ challenge: CHALLENGE, fields: {} })))?.storage,
    ).toBe(undefined)
    expect(
      parseSubmitBody(enc(JSON.stringify({ challenge: CHALLENGE, fields: {}, storage, ttl: 1 }))),
    ).toBeUndefined()
    expect(
      parseSubmitBody(enc(JSON.stringify({ challenge: CHALLENGE, fields: {}, provider: "local" }))),
    ).toBeUndefined()
  })
})

import { describe, expect, it } from "@effect/vitest"
import { Result } from "effect"
import fc from "fast-check"
import { MAX_REFERENCE_LENGTH } from "../../domain/limits.ts"
import { isLinkReferenceText } from "../../domain/reference.ts"
import {
  isLinkableVaultName,
  LinkVault,
  OP_REFERENCE_PREFIX,
  opReferenceSyntax,
  parseOpReference,
} from "./reference.ts"

const policy = { configuredVault: "Agents", linkVaults: ["Personal", "Team.v2", "Shared Ops"] }
const parse = (text: string) => parseOpReference(text, policy)
const refusal = (text: string) => {
  const r = parse(text)
  return Result.isFailure(r) ? r.failure : "accepted"
}

describe("1Password references (L3, L4)", () => {
  it("L3: accepts three and four segments and returns the parts", () => {
    const three = parse("op://Personal/npm/token")
    expect(Result.isSuccess(three) && three.success).toMatchObject({
      reference: "op://Personal/npm/token",
      item: "npm",
      section: undefined,
      field: "token",
    })
    const four = parse("op://Shared Ops/My Item.v2/Sec_1/api-key")
    expect(Result.isSuccess(four) && four.success).toMatchObject({
      reference: "op://Shared Ops/My Item.v2/Sec_1/api-key",
      item: "My Item.v2",
      section: "Sec_1",
      field: "api-key",
    })
    expect(Result.isSuccess(four) && four.success.vault).toBeInstanceOf(LinkVault)
    expect(Result.isSuccess(four) && four.success.vault.name).toBe("Shared Ops")
  })

  it("L3: trims surrounding ASCII whitespace and folds the scheme's case into the canonical form", () => {
    for (const text of [
      " op://Personal/npm/token",
      "\t\r\nop://Personal/npm/token \n",
      "OP://Personal/npm/token",
      "Op://Personal/npm/token",
    ]) {
      const r = parse(text)
      expect(Result.isSuccess(r) && r.success.reference, JSON.stringify(text)).toBe(
        "op://Personal/npm/token",
      )
    }
  })

  const max = `op://Personal/${"i".repeat(100)}/${"f".repeat(MAX_REFERENCE_LENGTH - 15 - 100)}`

  it.each([
    ["empty", ""],
    ["only spaces", "   "],
    ["the prefix alone", "op://"],
    ["another scheme", "https://Personal/npm/token"],
    ["no scheme", "Personal/npm/token"],
    ["one slash", "op:/Personal/npm/token"],
    ["two segments", "op://Personal/npm"],
    ["five segments", "op://Personal/a/b/c/d"],
    ["a trailing slash", "op://Personal/npm/token/"],
    ["an empty segment", "op://Personal//token"],
    ["a dot segment", "op://Personal/./token"],
    ["a dot-dot segment", "op://Personal/../token"],
    ["a dots-only field", "op://Personal/npm/..."],
    ["a leading space in a segment", "op://Personal/ npm/token"],
    ["a trailing space in a segment", "op://Personal/npm /token"],
    ["a doubled space in the item", "op://Personal/deploy  key/token"],
    ["a doubled space in the field", "op://Personal/npm/api  key"],
    ["a doubled space in the section", "op://Personal/npm/Sec  1/token"],
    ["a tripled space", "op://Personal/deploy   key/token"],
    ["a leading dash (flag injection)", "op://Personal/npm/--reveal"],
    ["a dash item", "op://Personal/-/token"],
    ["a query", "op://Personal/npm/token?attribute=otp"],
    ["an ssh-format query", "op://Personal/npm/key?ssh-format=openssh"],
    ["a fragment", "op://Personal/npm/token#x"],
    ["a percent-escape", "op://Personal/npm%2Ftoken/x"],
    ["an equals sign", "op://Personal/npm/label=x"],
    ["a comma (field list split)", "op://Personal/npm/a,label=b"],
    ["a backslash", "op://Personal/npm\\x/token"],
    ["a NUL", "op://Personal/npm/tok\u0000en"],
    ["a tab inside", "op://Personal/npm/tok\ten"],
    ["a newline inside", "op://Personal/npm\n/token"],
    ["a bidi override", "op://Personal/npm/tok\u202Een"],
    ["a zero-width space", "op://Personal/n\u200Bpm/token"],
    ["a look-alike letter", "op://Personal/np\u043C/token"],
    ["a lone surrogate", "op://Personal/npm/tok\uD800en"],
    ["a no-break space around it", "\u00A0op://Personal/npm/token"],
    ["a segment over 100 characters", `op://Personal/${"i".repeat(101)}/token`],
    ["over the length limit", `${max}f`],
  ])("L3: refuses %s", (_, text) => {
    expect(refusal(text)).toBe("invalid_reference")
  })

  it("L3: the longest reference is accepted", () => {
    expect(max.length).toBe(MAX_REFERENCE_LENGTH)
    expect(refusal(max)).toBe("accepted")
  })

  it.each([
    ["the configured vault", "op://Agents/npm/token"],
    ["the configured vault in another case", "op://agents/npm/token"],
    ["a vault outside the allowlist", "op://Private/npm/token"],
    ["an allowed vault in another case", "op://personal/npm/token"],
  ])("L4: refuses %s as not allowed", (_, text) => {
    expect(refusal(text)).toBe("link_not_allowed")
  })

  it("L4: refuses the configured vault even when the allowlist names it", () => {
    const loose = { configuredVault: "Agents", linkVaults: ["Agents", "agents"] }
    for (const text of ["op://Agents/npm/token", "op://agents/npm/token"]) {
      const r = parseOpReference(text, loose)
      expect(Result.isFailure(r) && r.failure).toBe("link_not_allowed")
    }
  })

  it("L3: never constructs a LinkVault outside the parser", () => {
    expect(() => new LinkVault(Symbol("forged") as never, "Private")).toThrow()
  })

  it("L4: the syntax is undefined when no link vault is configured", () => {
    expect(opReferenceSyntax({ configuredVault: "Agents", linkVaults: [] })).toBeUndefined()
    const syntax = opReferenceSyntax(policy)
    expect(syntax?.prefix).toBe(OP_REFERENCE_PREFIX)
    expect(syntax?.label).toBe("1Password secret reference")
    expect(syntax?.example).toBe("op://Private/npm/token")
  })

  it("L4: only vault names a reference can hold are linkable", () => {
    expect(isLinkableVaultName("Personal")).toBe(true)
    expect(isLinkableVaultName("Shared Ops")).toBe(true)
    for (const bad of ["", "-x", "a/b", "My Vault (old)", " x", "x ", "..", "a\u0000", "a  b"]) {
      expect(isLinkableVaultName(bad), JSON.stringify(bad)).toBe(false)
    }
  })

  const segmentChar = fc.constantFrom(..."abcXYZ019 _.-")
  const segment = fc
    .array(segmentChar, { minLength: 1, maxLength: 12 })
    .map((cs) => cs.join(""))
    .filter(
      (s) =>
        !s.startsWith(" ") &&
        !s.endsWith(" ") &&
        !s.startsWith("-") &&
        !s.includes("  ") &&
        !/^\.+$/.test(s),
    )

  it("L3: every accepted reference is canonical printable ASCII and parses back to itself", () => {
    fc.assert(
      fc.property(
        fc.constantFrom(...policy.linkVaults),
        fc.array(segment, { minLength: 2, maxLength: 3 }),
        fc.constantFrom("", " ", "\t", "\n"),
        fc.constantFrom("op://", "OP://", "oP://"),
        (vault, rest, pad, scheme) => {
          const text = `${pad}${scheme}${[vault, ...rest].join("/")}${pad}`
          const r = parse(text)
          expect(Result.isSuccess(r)).toBe(true)
          if (Result.isFailure(r)) return
          const { reference } = r.success
          expect(isLinkReferenceText(reference)).toBe(true)
          expect(reference).toBe(`op://${[vault, ...rest].join("/")}`)
          const again = parse(reference)
          expect(Result.isSuccess(again) && again.success).toEqual(r.success)
        },
      ),
    )
  })

  it("L3: arbitrary text is either refused or accepted as canonical printable ASCII within the limit", () => {
    fc.assert(
      fc.property(
        fc.oneof(
          fc.string({ maxLength: 260 }),
          fc.string({ unit: "binary", maxLength: 80 }).map((s) => `op://Personal/${s}`),
          fc
            .array(fc.constantFrom(..."op:/Personal ?#%=,.-\\\u0000\u202E"), { maxLength: 60 })
            .map((cs) => cs.join("")),
        ),
        (text) => {
          const r = parse(text)
          if (Result.isFailure(r)) return
          expect(isLinkReferenceText(r.success.reference)).toBe(true)
          expect(r.success.reference.length).toBeLessThanOrEqual(MAX_REFERENCE_LENGTH)
          expect(r.success.reference).toMatch(/^op:\/\/[A-Za-z0-9 _./-]+$/)
          expect(r.success.reference).not.toContain("  ")
          const again = parse(r.success.reference)
          expect(Result.isSuccess(again) && again.success.reference).toBe(r.success.reference)
        },
      ),
    )
  })
})

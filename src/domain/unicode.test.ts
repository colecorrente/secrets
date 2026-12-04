import { describe, expect, it } from "@effect/vitest"
import fc from "fast-check"
import { codePointLength, hasLoneSurrogate, hasUnsafeText } from "./unicode.ts"

describe("codePointLength (S5)", () => {
  it("S5: counts code points: an astral character is one, a lone surrogate is one", () => {
    expect(codePointLength("")).toBe(0)
    expect(codePointLength("abcdefgh")).toBe(8)
    expect(codePointLength("\u{1F600}")).toBe(1)
    expect(codePointLength("\u{1F600}".repeat(4))).toBe(4)
    expect(codePointLength("\uD800")).toBe(1)
    expect(codePointLength("a\uDC00b")).toBe(3)
    expect(codePointLength("e\u0301")).toBe(2)
  })

  it("S5: equals the length of the string's code point array", () => {
    fc.assert(
      fc.property(fc.string({ unit: "binary" }), (s) => {
        expect(codePointLength(s)).toBe(Array.from(s).length)
      }),
    )
  })
})

describe("hasLoneSurrogate / hasUnsafeText (S9)", () => {
  it("S9: finds unpaired surrogates and NUL, accepts paired surrogates", () => {
    expect(hasLoneSurrogate("\u{1F600}")).toBe(false)
    expect(hasLoneSurrogate("a\uD800")).toBe(true)
    expect(hasLoneSurrogate("\uDC00a")).toBe(true)
    expect(hasUnsafeText("abc")).toBe(false)
    expect(hasUnsafeText("a\u0000b")).toBe(true)
    expect(hasUnsafeText("\uDBFF")).toBe(true)
  })
})

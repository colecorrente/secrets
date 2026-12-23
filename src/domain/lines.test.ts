import { describe, expect, it } from "@effect/vitest"
import fc from "fast-check"
import { measureCpu } from "../../test/support/cpu.ts"
import { canonicalValue, isMultiline, lineCount } from "./lines.ts"

// Sources are ASCII-only (AGENTS.md): these are built, never written literally.
const E_ACUTE = String.fromCodePoint(0xe9)
const COMBINING_ACUTE = String.fromCodePoint(0x301)
const LINE_SEPARATOR = String.fromCodePoint(0x2028)

/** Text over an alphabet rich in line breaks, spaces, tabs and astral characters. */
const text = fc
  .array(fc.constantFrom("a", "Z", " ", "\t", "\r", "\n", "\r\n", "\u{1F511}", E_ACUTE, "-"), {
    maxLength: 40,
  })
  .map((parts) => parts.join(""))

const stripBreaks = (s: string) => s.replace(/[\r\n]/g, "")

describe("canonical form of a value (I9, T9)", () => {
  it("I9 T9: multi-line means a line break before the trailing ones", () => {
    for (const v of [
      "a\nb",
      "a\rb",
      "a\r\nb\r\n",
      "\nabc",
      "a\n\nb",
      "-----BEGIN\nx\n-----END\n",
    ]) {
      expect(isMultiline(v), JSON.stringify(v)).toBe(true)
    }
    for (const v of [
      "",
      "abc",
      "abc\n",
      "abc\r\n",
      "abc\n\n\r",
      "\n",
      "\r\n\r\n",
      "a b\tc",
      `a${LINE_SEPARATOR}b`,
    ]) {
      expect(isMultiline(v), JSON.stringify(v)).toBe(false)
    }
  })

  it("I9 T9: a single-line value loses its trailing line breaks and nothing else", () => {
    expect(canonicalValue("abc")).toBe("abc")
    expect(canonicalValue(" abc \t")).toBe(" abc \t")
    expect(canonicalValue("abc\r\n")).toBe("abc")
    expect(canonicalValue("abc\n\n\r")).toBe("abc")
    expect(canonicalValue("\r\n")).toBe("")
    expect(canonicalValue("")).toBe("")
  })

  it("I9 T9: a multi-line value gets LF line endings and exactly one final LF; spaces, tabs, blank lines and Unicode are kept", () => {
    expect(canonicalValue("a\nb")).toBe("a\nb\n")
    expect(canonicalValue("a\r\nb\r\n")).toBe("a\nb\n")
    expect(canonicalValue("a\rb\r")).toBe("a\nb\n")
    expect(canonicalValue("a\r\n\r\nb\n\n\n")).toBe("a\n\nb\n")
    expect(canonicalValue("\n a\t\n")).toBe("\n a\t\n")
    expect(canonicalValue(" a \r\n\tb ")).toBe(" a \n\tb \n")
    expect(canonicalValue(`e${COMBINING_ACUTE}\n\u{1F511}`)).toBe(
      `e${COMBINING_ACUTE}\n\u{1F511}\n`,
    )
    // A lone CR, then a CR LF: two line breaks, not one.
    expect(canonicalValue("a\r\r\nb")).toBe("a\n\nb\n")
  })

  it("I9 T9: lineCount is the number of lines of the canonical value", () => {
    expect(lineCount("")).toBe(0)
    expect(lineCount("\n")).toBe(0)
    expect(lineCount("abc")).toBe(1)
    expect(lineCount("abc\r\n")).toBe(1)
    expect(lineCount("a\nb")).toBe(2)
    expect(lineCount("a\r\nb\r\n\r\n")).toBe(2)
    expect(lineCount("a\n\nb\n")).toBe(3)
  })

  it("I9 T9: canonical form is idempotent, keeps every character but line breaks in order, and never has a CR", () => {
    fc.assert(
      fc.property(text, (v) => {
        const c = canonicalValue(v)
        expect(canonicalValue(c)).toBe(c)
        expect(stripBreaks(c)).toBe(stripBreaks(v))
        expect(c.includes("\r")).toBe(false)
        expect(isMultiline(c)).toBe(isMultiline(v))
        if (isMultiline(v)) {
          expect(c.endsWith("\n") && !c.endsWith("\n\n")).toBe(true)
          expect(lineCount(v)).toBe(c.split("\n").length - 1)
        } else {
          expect(c.includes("\n")).toBe(false)
          expect(lineCount(v)).toBe(c === "" ? 0 : 1)
        }
      }),
    )
  })

  it("I9 T9: canonical form of text whose lines are already LF-separated is that text plus at most one LF", () => {
    fc.assert(
      fc.property(
        fc.array(fc.string().map(stripBreaks), { minLength: 2, maxLength: 8 }),
        (lines) => {
          const joined = lines.join("\n")
          if (!isMultiline(joined)) return
          expect(canonicalValue(joined)).toBe(`${joined.replace(/\n+$/, "")}\n`)
        },
      ),
    )
  })

  it("I9 T9: a long run of line breaks before other text is handled in linear time", () => {
    const v = `${"\n".repeat(200_000)}x${"\r".repeat(200_000)}`
    const { result, cpuMs } = measureCpu(() => lineCount(v))
    expect(result).toBe(200_001)
    expect(cpuMs).toBeLessThan(2000)
  })
})

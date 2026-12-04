/**
 * C3: the prompt's quoting is unambiguous and inert, for any string.
 */
import { describe, expect, it } from "@effect/vitest"
import { Result } from "effect"
import fc from "fast-check"
import { parseEnvVarName, parseSecretRef } from "../domain/names.ts"
import { quoteForPrompt, refLabel, renderOverwritePrompt, renderPrompt } from "./prompt.ts"

/** Independent parser for the escape format. */
const unquote = (quoted: string): string => {
  if (!quoted.startsWith('"') || !quoted.endsWith('"') || quoted.length < 2) {
    throw new Error("not quoted")
  }
  const body = quoted.slice(1, -1)
  let out = ""
  for (let i = 0; i < body.length; i++) {
    const c = body[i] as string
    if (c === '"') throw new Error("unescaped quote")
    if (c !== "\\") {
      out += c
      continue
    }
    const next = body[++i]
    if (next === "n") out += "\n"
    else if (next === "r") out += "\r"
    else if (next === "t") out += "\t"
    else if (next === '"' || next === "\\") out += next
    else if (next === "u") {
      const m = /^\{([0-9A-F]{1,6})\}/.exec(body.slice(i + 1))
      if (m === null) throw new Error("bad escape")
      out += String.fromCodePoint(Number.parseInt(m[1] as string, 16))
      i += (m[0] as string).length
    } else throw new Error("bad escape")
  }
  return out
}

const LONE_HIGH = String.fromCharCode(0xd800)

/** Strings without unpaired surrogates (those are refused before rendering). */
const wellFormed = fc.string({ unit: "grapheme-composite", maxLength: 40 })
const anyChars = fc.string({
  unit: fc.oneof(
    fc.integer({ min: 0, max: 0x7f }).map((n) => String.fromCharCode(n)),
    fc.integer({ min: 0x80, max: 0xd7ff }).map((n) => String.fromCodePoint(n)),
    fc.integer({ min: 0xe000, max: 0x10ffff }).map((n) => String.fromCodePoint(n)),
  ),
  maxLength: 60,
})

describe("approval prompt", () => {
  it("C3: quoting yields only printable ASCII without backticks, and round-trips exactly (property)", () => {
    fc.assert(
      fc.property(fc.oneof(anyChars, wellFormed), (s) => {
        const q = quoteForPrompt(s)
        expect(q).toMatch(/^"[\x20-\x5F\x61-\x7E]*"$/)
        expect(unquote(q)).toBe(s)
      }),
      { numRuns: 2000 },
    )
  })

  it("C3: control, ANSI, bidi, zero-width, look-alike and separator characters are escaped visibly", () => {
    const cases: ReadonlyArray<readonly [number, string]> = [
      [0x00, "\\u{0}"],
      [0x1b, "\\u{1B}"],
      [0x7f, "\\u{7F}"],
      [0x85, "\\u{85}"],
      [0x9b, "\\u{9B}"],
      [0xa0, "\\u{A0}"],
      [0xad, "\\u{AD}"],
      [0x200b, "\\u{200B}"],
      [0x200e, "\\u{200E}"],
      [0x202e, "\\u{202E}"],
      [0x2066, "\\u{2066}"],
      [0x2028, "\\u{2028}"],
      [0x0430, "\\u{430}"],
      [0xfeff, "\\u{FEFF}"],
      [0x1f600, "\\u{1F600}"],
      [0x60, "\\u{60}"],
    ]
    for (const [cp, shown] of cases) {
      expect(quoteForPrompt(String.fromCodePoint(cp))).toBe(`"${shown}"`)
    }
    expect(quoteForPrompt('a"b\\c\nd\re\tf')).toBe('"a\\"b\\\\c\\nd\\re\\tf"')
    // A lone surrogate would be escaped too, but request.ts refuses it first.
    expect(quoteForPrompt(LONE_HIGH)).toBe('"\\u{D800}"')
  })

  it("C3: the rendered prompt has one line per argument, each with the structural glyph, and no value", () => {
    const env = Result.getOrThrow(parseEnvVarName("TOKEN"))
    const ref = Result.getOrThrow(parseSecretRef("GITHUB"))
    const prompt = renderPrompt({
      command: ["sh", "-c", 'echo "$TOKEN"\n \u25B8 [3] "fake"'],
      cwd: "/work",
      env: [{ env, ref }],
      timeoutSeconds: 1,
    })
    const lines = prompt.split("\n")
    expect(lines.filter((l) => l.startsWith(" \u25B8 ["))).toEqual([
      ' \u25B8 [0] "sh"',
      ' \u25B8 [1] "-c"',
      ' \u25B8 [2] "echo \\"$TOKEN\\"\\n \\u{25B8} [3] \\"fake\\""',
    ])
    expect(lines).toContain("COMMAND (3 arguments)")
    expect(lines).toContain(" \u25B8 TOKEN <- GITHUB")
    expect(lines).toContain(" \u25B8 1 second")
  })

  it("refLabel: NAME for the value field, NAME.field otherwise", () => {
    expect(refLabel(Result.getOrThrow(parseSecretRef("A")))).toBe("A")
    expect(refLabel(Result.getOrThrow(parseSecretRef("A.value")))).toBe("A")
    expect(refLabel(Result.getOrThrow(parseSecretRef("A.password")))).toBe("A.password")
  })
})

describe("renderOverwritePrompt (I6)", () => {
  it("I6: names the secret, the vault and the fields on marked lines inside one fence", () => {
    const text = renderOverwritePrompt({
      name: "GITHUB_TOKEN",
      fields: ["username", "password"],
      vault: 'Agents "x"\n',
    })
    const lines = text.split("\n")
    const fence = lines.flatMap((l, i) => (l === "```" ? [i] : []))
    expect(fence).toHaveLength(2)
    const block = lines.slice((fence[0] as number) + 1, fence[1])
    expect(block).toEqual([
      "SECRET",
      " \u25B8 GITHUB_TOKEN",
      "VAULT",
      ' \u25B8 "Agents \\"x\\"\\n"',
      "FIELDS THE FORM WILL ASK FOR (2)",
      " \u25B8 username",
      " \u25B8 password",
    ])
    expect(text).toMatch(/^Replace an existing secret\?/)
    expect(text).toContain('tick "approve"')
    expect(/^[\x20-\x7E\n\u25B8]*$/.test(text)).toBe(true)
  })
})

import { describe, expect, it } from "@effect/vitest"
import { Result } from "effect"
import fc from "fast-check"
import {
  DEFAULT_PASS_ENV,
  isEnvVarNameSyntax,
  matchesEnvNamePattern,
  MINIMAL_ENV_TEXT,
} from "./env.ts"
import { parseEnvVarName } from "./names.ts"
import { ENV_VAR_NAME_PATTERN } from "./patterns.ts"

describe("isEnvVarNameSyntax (X4)", () => {
  it("X4: accepts names matching the pattern, up to 128 characters", () => {
    for (const n of ["A", "_", "a", "GITHUB_TOKEN", "x9_", "PATH", `A${"B".repeat(127)}`]) {
      expect(isEnvVarNameSyntax(n), n).toBe(true)
    }
  })

  it("X4: refuses `__proto__`, malformed names, over-long names and non-strings", () => {
    for (const n of [
      "__proto__",
      "",
      "1A",
      "A-B",
      "A B",
      "A=B",
      "A.B",
      "A\u0000",
      "\u00C9",
      "PATH\n",
      `A${"B".repeat(128)}`,
      undefined,
      null,
      42,
      ["A"],
    ]) {
      expect(isEnvVarNameSyntax(n), JSON.stringify(n)).toBe(false)
    }
  })

  it("X4: only the exact lower-case `__proto__` is excluded (other spellings are left to the denylist)", () => {
    expect(isEnvVarNameSyntax("__PROTO__")).toBe(true)
    expect(isEnvVarNameSyntax("__Proto__")).toBe(true)
  })

  it("X4: is the pattern minus `__proto__`, and every name parseEnvVarName accepts passes it", () => {
    fc.assert(
      fc.property(
        fc.oneof(fc.string(), fc.stringMatching(/^[A-Za-z_][A-Za-z0-9_]{0,130}$/)),
        (s) => {
          expect(isEnvVarNameSyntax(s)).toBe(ENV_VAR_NAME_PATTERN.test(s) && s !== "__proto__")
          if (Result.isSuccess(parseEnvVarName(s))) expect(isEnvVarNameSyntax(s)).toBe(true)
        },
      ),
    )
  })
})

describe("matchesEnvNamePattern (X3)", () => {
  it("X3: exact names match exactly; a trailing * matches any suffix", () => {
    const patterns = ["OP_SESSION", "OP_SESSION_*"]
    expect(matchesEnvNamePattern(patterns, "OP_SESSION")).toBe(true)
    expect(matchesEnvNamePattern(patterns, "OP_SESSION_abc")).toBe(true)
    expect(matchesEnvNamePattern(patterns, "OP_SESSIONX")).toBe(false)
    expect(matchesEnvNamePattern(patterns, "op_session")).toBe(false)
  })
})

describe("DEFAULT_PASS_ENV and MINIMAL_ENV_TEXT (X7)", () => {
  /** The names the prose lists, as whole words. */
  const words = new Set(MINIMAL_ENV_TEXT.match(/[A-Za-z_][A-Za-z0-9_]*/g) ?? [])

  it("X7: the prompt text names every non-LC_ entry of the list", () => {
    for (const name of DEFAULT_PASS_ENV.filter((n) => !n.startsWith("LC_"))) {
      expect(words.has(name), name).toBe(true)
    }
  })

  it("X7: the prompt text mentions the LC_ family, and the list holds only exact LC_ names", () => {
    expect(MINIMAL_ENV_TEXT).toContain("the LC_ locale variables")
    const lc = DEFAULT_PASS_ENV.filter((n) => n.startsWith("LC_"))
    expect(lc.length).toBeGreaterThan(0)
    for (const name of lc) expect(name, name).toMatch(/^LC_[A-Z]+$/)
  })

  it("X7: the prompt text names no upper-case variable that the list does not pass", () => {
    const upper = [...words].filter((w) => /^[A-Z][A-Z0-9_]*$/.test(w) && w !== "LC_")
    for (const name of upper) expect(DEFAULT_PASS_ENV.includes(name), name).toBe(true)
  })

  it("X7: the list has exact, valid, unique names", () => {
    expect(new Set(DEFAULT_PASS_ENV).size).toBe(DEFAULT_PASS_ENV.length)
    for (const name of DEFAULT_PASS_ENV) {
      expect(isEnvVarNameSyntax(name), name).toBe(true)
      expect(name.endsWith("*"), name).toBe(false)
    }
  })
})

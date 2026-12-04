import { describe, expect, it } from "@effect/vitest"
import { Result } from "effect"
import fc from "fast-check"
import {
  ENV_DENYLIST,
  ENV_DENYLIST_PREFIXES,
  FIELD_NAME_PATTERN,
  parseEnvVarName,
  parseFieldName,
  parseSecretName,
  parseSecretRef,
  SECRET_NAME_PATTERN,
} from "./names.ts"

const ok = <A, E>(r: Result.Result<A, E>): A => {
  if (Result.isFailure(r)) throw new Error("expected success")
  return r.success
}

/** Inputs crafted to be read as flags, paths, refs into other vaults, or to look like valid names. */
const HOSTILE = [
  "",
  " ",
  "-",
  "--vault=Private",
  "--vault",
  "-v",
  "a/b",
  "../x",
  "..",
  ".",
  "a b",
  "a\nb",
  "a\u0000b",
  "a\tb",
  "op://Private/x/password",
  "x;rm -rf /",
  "$(id)",
  "`id`",
  "a'b",
  'a"b',
  "1abc",
  "_abc",
  "АPI_KEY", // Cyrillic A
  "API_KEY​", // zero-width space
  "ＡPI_KEY", // fullwidth A
  "api‐key", // unicode hyphen
  "A".repeat(65),
]

describe("SecretName", () => {
  it("P2: accepts well-formed names", () => {
    for (const name of ["A", "github", "GITHUB_TOKEN", "my-api-key", "a1", `A${"b".repeat(63)}`]) {
      expect(ok(parseSecretName(name))).toBe(name)
    }
  })

  it.each(HOSTILE)("P2: rejects hostile name %j", (input) => {
    expect(Result.isFailure(parseSecretName(input))).toBe(true)
  })

  it("P2: rejects a trailing newline (no multiline anchors)", () => {
    expect(Result.isFailure(parseSecretName("API_KEY\n"))).toBe(true)
  })

  it("P2: rejects non-strings", () => {
    for (const input of [undefined, null, 1, {}, ["a"], Symbol("a")]) {
      expect(Result.isFailure(parseSecretName(input))).toBe(true)
    }
  })

  it("P2: the error never echoes the input", () => {
    const input = "--vault=Private-and-some-marker-XYZZY"
    const result = parseSecretName(input)
    if (Result.isSuccess(result)) throw new Error("expected failure")
    expect(result.failure.message).not.toContain("XYZZY")
    expect(JSON.stringify(result.failure)).not.toContain("XYZZY")
  })

  it("P2 (property): accepted iff the pattern matches", () => {
    fc.assert(
      fc.property(fc.string({ unit: "binary", maxLength: 80 }), (s) => {
        expect(Result.isSuccess(parseSecretName(s))).toBe(SECRET_NAME_PATTERN.test(s))
      }),
      { numRuns: 2000 },
    )
  })

  it("P2 (property): no accepted name can start with '-' or contain '/', '.', or whitespace", () => {
    fc.assert(
      fc.property(fc.string({ unit: "grapheme-ascii", maxLength: 70 }), (s) => {
        if (Result.isSuccess(parseSecretName(s))) {
          expect(s.startsWith("-")).toBe(false)
          expect(/[/.\s]/.test(s)).toBe(false)
          expect(s.length).toBeLessThanOrEqual(64)
        }
      }),
      { numRuns: 2000 },
    )
  })
})

describe("FieldName", () => {
  it("P2: accepts well-formed field names", () => {
    for (const f of ["value", "username", "password", "api_key2", `a${"b".repeat(31)}`]) {
      expect(ok(parseFieldName(f))).toBe(f)
    }
  })

  it.each([...HOSTILE, "Password", "PASSWORD", "pass-word", "a".repeat(33), "_x", "9x"])(
    "P2: rejects field name %j",
    (input) => {
      expect(Result.isFailure(parseFieldName(input))).toBe(true)
    },
  )

  it("P2 (property): accepted iff the pattern matches", () => {
    fc.assert(
      fc.property(fc.string({ unit: "binary", maxLength: 40 }), (s) => {
        expect(Result.isSuccess(parseFieldName(s))).toBe(FIELD_NAME_PATTERN.test(s))
      }),
      { numRuns: 2000 },
    )
  })
})

describe("SecretRef", () => {
  it("P2: NAME means NAME.value", () => {
    const ref = ok(parseSecretRef("GITHUB_TOKEN"))
    expect(ref.name).toBe("GITHUB_TOKEN")
    expect(ref.field).toBe("value")
    expect(ref.toString()).toBe("GITHUB_TOKEN.value")
  })

  it("P2: NAME.field selects a field", () => {
    const ref = ok(parseSecretRef("db-login.password"))
    expect(ref.name).toBe("db-login")
    expect(ref.field).toBe("password")
  })

  it.each([
    ...HOSTILE,
    "A.",
    ".value",
    "A.b.c",
    "A..b",
    "A.Password",
    "A.--reveal",
    "op://Agents/A/value",
    "A/value",
    "Private/A",
  ])("P2: rejects ref %j", (input) => {
    expect(Result.isFailure(parseSecretRef(input))).toBe(true)
  })

  it("P2 (property): every accepted ref round-trips through toString", () => {
    fc.assert(
      fc.property(fc.string({ unit: "grapheme-ascii", maxLength: 100 }), (s) => {
        const r = parseSecretRef(s)
        if (Result.isSuccess(r)) {
          const again = ok(parseSecretRef(r.success.toString()))
          expect(again.name).toBe(r.success.name)
          expect(again.field).toBe(r.success.field)
        }
      }),
      { numRuns: 2000 },
    )
  })

  it("P2 (property): valid name and field always parse", () => {
    const name = fc.stringMatching(SECRET_NAME_PATTERN)
    const field = fc.stringMatching(FIELD_NAME_PATTERN)
    fc.assert(
      fc.property(name, field, (n, f) => {
        const r = ok(parseSecretRef(`${n}.${f}`))
        expect([r.name, r.field]).toEqual([n, f])
      }),
    )
  })
})

describe("EnvVarName", () => {
  it("X4: accepts ordinary names", () => {
    for (const n of ["GITHUB_TOKEN", "API_KEY", "_private", "a", "NODE_AUTH_TOKEN", "GITHUB_PAT"]) {
      expect(ok(parseEnvVarName(n))).toBe(n)
    }
  })

  it.each([
    "PATH",
    "path",
    "Path",
    "LD_PRELOAD",
    "LD_LIBRARY_PATH",
    "ld_preload",
    "DYLD_INSERT_LIBRARIES",
    "NODE_OPTIONS",
    "BASH_ENV",
    "ENV",
    "PYTHONSTARTUP",
    "PYTHONPATH",
    "PERL5OPT",
    "RUBYOPT",
    "IFS",
    "GIT_SSH_COMMAND",
    "GIT_CONFIG_PARAMETERS",
    "JAVA_TOOL_OPTIONS",
    "HTTPS_PROXY",
    "https_proxy",
  ])("X4: rejects denylisted %s", (n) => {
    const r = parseEnvVarName(n)
    expect(Result.isFailure(r)).toBe(true)
    if (Result.isFailure(r)) expect(r.failure.reason).toContain("denylist")
  })

  it.each(["", "1ABC", "A-B", "A B", "A=B", "A\nB", "A\u0000", "АPI", "A".repeat(129)])(
    "X4: rejects malformed %j",
    (n) => {
      expect(Result.isFailure(parseEnvVarName(n))).toBe(true)
    },
  )

  it("X4 (property): every denylisted name is rejected in any letter case", () => {
    const names = [...ENV_DENYLIST]
    fc.assert(
      fc.property(
        fc.constantFrom(...names),
        fc.array(fc.boolean(), { minLength: 64 }),
        (n, mask) => {
          const mixed = [...n].map((c, i) => (mask[i] ? c.toLowerCase() : c)).join("")
          expect(Result.isFailure(parseEnvVarName(mixed))).toBe(true)
        },
      ),
    )
  })

  it("X4 (property): any name with a denylisted prefix is rejected", () => {
    fc.assert(
      fc.property(
        fc.constantFrom(...ENV_DENYLIST_PREFIXES),
        fc.stringMatching(/^[A-Za-z0-9_]{0,20}$/),
        (prefix, rest) => {
          expect(Result.isFailure(parseEnvVarName(prefix + rest))).toBe(true)
        },
      ),
    )
  })

  it("X4 (property): accepted names always match the pattern", () => {
    fc.assert(
      fc.property(fc.string({ unit: "binary", maxLength: 40 }), (s) => {
        if (Result.isSuccess(parseEnvVarName(s))) {
          expect(/^[A-Za-z_][A-Za-z0-9_]*$/.test(s)).toBe(true)
        }
      }),
      { numRuns: 2000 },
    )
  })
})

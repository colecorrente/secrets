import { describe, expect, it } from "@effect/vitest"
import { Result } from "effect"
import fc from "fast-check"
import {
  ENV_CREDENTIAL_NAMES,
  ENV_CREDENTIAL_SUFFIXES,
  ENV_DENYLIST_PREFIXES,
  ENV_DENYLIST_SUFFIXES,
  ENV_TOOL_PREFIXES,
} from "./envDenylist.ts"
import {
  FIELD_NAME_PATTERN,
  parseEnvVarName,
  parseFieldName,
  parseSecretName,
  parseSecretRef,
  refLabel,
  SECRET_NAME_PATTERN,
} from "./names.ts"
import * as Patterns from "./patterns.ts"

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
  "\u{410}PI_KEY", // Cyrillic A
  "API_KEY\u{200B}", // zero-width space
  "\u{FF21}PI_KEY", // fullwidth A
  "api\u{2010}key", // unicode hyphen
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

  it.each(["", "1ABC", "A-B", "A B", "A=B", "A\nB", "A\u0000", "\u{410}PI", "A".repeat(129)])(
    "X4: rejects malformed %j",
    (n) => {
      expect(Result.isFailure(parseEnvVarName(n))).toBe(true)
    },
  )

  it("X4 (property): any name with a denylisted prefix is rejected", () => {
    fc.assert(
      fc.property(
        fc.constantFrom(...ENV_DENYLIST_PREFIXES),
        fc.stringMatching(/^[A-Za-z0-9_]{0,20}$/),
        (prefix, rest) => {
          fc.pre(!ENV_CREDENTIAL_NAMES.has((prefix + rest).toUpperCase()))
          expect(Result.isFailure(parseEnvVarName(prefix + rest))).toBe(true)
        },
      ),
    )
  })

  // Names people really use for credentials: X4 must never refuse these. Those
  // it must refuse are in `envDenylist.test.ts`.
  const MUST_ALLOW = [
    "GITHUB_TOKEN",
    "GH_TOKEN",
    "GITLAB_TOKEN",
    "AWS_ACCESS_KEY_ID",
    "AWS_SECRET_ACCESS_KEY",
    "AWS_SESSION_TOKEN",
    "GOOGLE_API_KEY",
    "OPENAI_API_KEY",
    "ANTHROPIC_API_KEY",
    "STRIPE_KEY",
    "STRIPE_SECRET_KEY",
    "NPM_TOKEN",
    "NODE_AUTH_TOKEN",
    "DATABASE_URL",
    "REDIS_URL",
    "MONGODB_URI",
    "DB_HOST",
    "DB_PASSWORD",
    "PGPASSWORD",
    "PGHOST",
    "MYSQL_PWD",
    "DOCKER_PASSWORD",
    "DOCKER_USERNAME",
    "CARGO_REGISTRY_TOKEN",
    "CARGO_REGISTRIES_CRATES_IO_TOKEN",
    "YARN_NPM_AUTH_TOKEN",
    "BUN_CONFIG_TOKEN",
    "DENO_AUTH_TOKENS",
    "UV_PUBLISH_TOKEN",
    "UV_INDEX_PRIVATE_PASSWORD",
    "MAVEN_PASSWORD",
    "GRADLE_PUBLISH_KEY",
    "COMPOSER_AUTH",
    "GEM_HOST_API_KEY",
    "SSH_PRIVATE_KEY",
    "PYPI_TOKEN",
    "TWINE_PASSWORD",
    "POETRY_PYPI_TOKEN_PYPI",
    "HF_TOKEN",
    "SLACK_WEBHOOK_URL",
    "SENTRY_DSN",
    "TWILIO_AUTH_TOKEN",
    "AZURE_CLIENT_SECRET",
    "VAULT_TOKEN",
    "TF_VAR_db_password",
    "TF_TOKEN_app_terraform_io",
    "ORG_GRADLE_PROJECT_signingKey",
    "BUNDLE_GEMS__CONTRIBSYS__COM",
    "JWT_SECRET",
    "SECRET_KEY_BASE",
    "CLOUDFLARE_API_TOKEN",
    "NUGET_API_KEY",
    "GIT_TOKEN",
    "GIT_USERNAME",
    "GIT_PASSWORD",
    "RUBYGEMS_API_KEY",
    "MAVEN_GPG_PASSPHRASE",
    "SLACK_WEBHOOK",
    "DISCORD_WEBHOOK",
    "constructor",
    "prototype",
  ]

  it.each(MUST_ALLOW)("X4: allows the credential name %s", (n) => {
    expect(ok(parseEnvVarName(n))).toBe(n)
  })

  it("X4 (property): any name with a denylisted suffix is refused, whatever its prefix", () => {
    fc.assert(
      fc.property(
        fc.stringMatching(/^[A-Za-z_][A-Za-z0-9_]{0,20}$/),
        fc.constantFrom(...ENV_DENYLIST_SUFFIXES),
        (head, suffix) => {
          fc.pre(!ENV_CREDENTIAL_NAMES.has((head + suffix).toUpperCase()))
          expect(Result.isFailure(parseEnvVarName(head + suffix))).toBe(true)
        },
      ),
    )
  })

  it("X4 (property): a tool-namespace name is refused unless it ends with a credential suffix", () => {
    fc.assert(
      fc.property(
        fc.constantFrom(...ENV_TOOL_PREFIXES),
        fc.stringMatching(/^[A-Z0-9_]{0,20}$/),
        (prefix, rest) => {
          const n = prefix + rest
          const credential =
            ENV_CREDENTIAL_NAMES.has(n) || ENV_CREDENTIAL_SUFFIXES.some((s) => n.endsWith(s))
          if (!credential) expect(Result.isFailure(parseEnvVarName(n))).toBe(true)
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

describe("refLabel", () => {
  it("S2 C3: NAME for the default field, NAME.field otherwise", () => {
    expect(refLabel(ok(parseSecretRef("A")))).toBe("A")
    expect(refLabel(ok(parseSecretRef("A.value")))).toBe("A")
    expect(refLabel(ok(parseSecretRef("A.password")))).toBe("A.password")
    expect(refLabel(ok(parseSecretRef("A.values")))).toBe("A.values")
  })

  it("S2 C3: is unambiguous: distinct references get distinct labels", () => {
    fc.assert(
      fc.property(
        fc.stringMatching(SECRET_NAME_PATTERN),
        fc.stringMatching(FIELD_NAME_PATTERN),
        fc.stringMatching(SECRET_NAME_PATTERN),
        fc.stringMatching(FIELD_NAME_PATTERN),
        (n1, f1, n2, f2) => {
          const a = ok(parseSecretRef(`${n1}.${f1}`))
          const b = ok(parseSecretRef(`${n2}.${f2}`))
          if (a.name !== b.name || a.field !== b.field) expect(refLabel(a)).not.toBe(refLabel(b))
        },
      ),
    )
  })
})

describe("patterns", () => {
  it("P2 X4: names.ts re-exports the patterns of patterns.ts", () => {
    expect(SECRET_NAME_PATTERN).toBe(Patterns.SECRET_NAME_PATTERN)
    expect(FIELD_NAME_PATTERN).toBe(Patterns.FIELD_NAME_PATTERN)
  })
})

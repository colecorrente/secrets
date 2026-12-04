/**
 * Red-team: domain validation (P2, X4) and the env builder's handling of
 * names that are special to JavaScript objects.
 */
import { NodeServices } from "@effect/platform-node"
import { describe, expect, it } from "@effect/vitest"
import { Effect, Redacted, Result } from "effect"
import {
  type EnvVarName,
  parseEnvVarName,
  parseFieldName,
  parseSecretName,
  parseSecretRef,
} from "../../../src/domain/names.ts"
import { buildChildEnv } from "../../../src/runner/env.ts"
import { makeCanary } from "../../support/canary.ts"
import { observeRun } from "../../support/runner/scenarios.ts"

describe("P2/X4 withstood: anchoring, Unicode and length", () => {
  it("P2: trailing newlines, NULs, full-width and homoglyph names are refused", () => {
    for (const bad of [
      "GITHUB\n",
      "GITHUB\u0000",
      "\nGITHUB",
      "\u{FF27}\u{FF29}\u{FF34}\u{FF28}\u{FF35}\u{FF22}",
      "G\u{399}THUB",
      "GITHUB\u{200B}",
      "G\u{130}THUB",
      `A${"a".repeat(64)}`,
      "-GITHUB",
      "--vault",
    ]) {
      expect(Result.isFailure(parseSecretName(bad)), JSON.stringify(bad)).toBe(true)
    }
    expect(Result.isSuccess(parseSecretName(`A${"a".repeat(63)}`))).toBe(true)
    for (const bad of [
      "value\n",
      "Value",
      "a.b",
      "a=b",
      "a,label=x",
      `a${"b".repeat(32)}`,
      "\u{17F}",
    ]) {
      expect(Result.isFailure(parseFieldName(bad)), JSON.stringify(bad)).toBe(true)
    }
    for (const bad of ["A.b.c", "A.", ".b", "A..b", "A.b\n", "A.label=x", 5, null, {}]) {
      expect(Result.isFailure(parseSecretRef(bad)), JSON.stringify(bad)).toBe(true)
    }
  })

  it("X4: denylist is case-insensitive and anchored; `=` and non-ASCII names are refused", () => {
    for (const bad of [
      "ld_preload",
      "Ld_Library_Path",
      "Path",
      "node_options",
      "PythonPath",
      "A=B",
      "",
      "\u{FF30}",
      "PATH\n",
      `A${"B".repeat(128)}`,
    ]) {
      expect(Result.isFailure(parseEnvVarName(bad)), JSON.stringify(bad)).toBe(true)
    }
  })
})

describe("X2: env names special to JavaScript objects", () => {
  it("X2 C4: an injection named `__proto__` (valid under X4) becomes an own env entry, not the env object prototype", () => {
    const name = parseEnvVarName("__proto__")
    // X4 now refuses the name (deliberate decision, docs/security.md X4); the
    // env builder must still keep it as an own entry if a forged brand gets in.
    expect(Result.isFailure(name)).toBe(true)
    const v = Redacted.make(makeCanary())
    const env = buildChildEnv({ PATH: "/bin" }, [], [{ env: "__proto__" as EnvVarName, value: v }])
    // On a plain object the assignment would hit the prototype setter and the
    // injection would be silently lost; it must be an own property.
    expect(Object.keys(env)).toContain("__proto__")
  })

  it.live("X2: a child asked to receive `__proto__` either gets it or the run is refused", () =>
    Effect.gen(function* () {
      const value = makeCanary()
      const o = (yield* observeRun(
        {
          command: ["sh", "-c", "env | grep -c '^__proto__=' || true"],
          timeoutSeconds: 5,
          maxOutputBytes: 4096,
        },
        [
          {
            env: "__proto__" as EnvVarName,
            label: "P",
            value: Redacted.make(value),
            sensitive: true,
          },
        ],
        { childEnvDenylist: [] },
      ).pipe(Effect.provide(NodeServices.layer))) as {
        result?: { stdout: string }
        error?: { _tag: string }
      }
      if (o.error === undefined) expect(o.result?.stdout.trim()).toBe("1")
    }),
  )
})

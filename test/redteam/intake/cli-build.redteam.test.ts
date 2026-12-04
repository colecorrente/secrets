/**
 * Red team: the CLI's stdout discipline, the UI build's safety assertions,
 * and the supply-chain configuration. A failing test is a reproduced issue.
 */
import { spawnSync } from "node:child_process"
import { readFileSync } from "node:fs"
import { join } from "node:path"
import { Redacted } from "effect"
import { describe, expect, it } from "vitest"
import type { FieldName } from "../../../src/domain/names.ts"
import { validateSubmission } from "../../../src/intake/validate.ts"
import { bunExecutable } from "../../support/e2e/harness.ts"

const ROOT = join(import.meta.dirname, "..", "..", "..")
const PROBE = join(import.meta.dirname, "fixtures", "guard-probe.ts")

describe("red team: stdout guard (S1)", () => {
  it.each([
    ["bun", () => bunExecutable()],
    ["node", () => process.execPath],
  ])("S1: on %s, after guardStdout no console method writes to stdout", (_name, exe) => {
    const r = spawnSync(exe(), [PROBE], {
      cwd: ROOT,
      encoding: "utf8",
      env: { PATH: process.env.PATH ?? "" },
    })
    expect(r.status).toBe(0)
    // Everything went to stderr...
    expect(r.stderr).toContain("PROBE-log")
    // ...and stdout, which in `secrets mcp` carries MCP frames, stayed empty.
    expect(r.stdout).toBe("")
  })
})

describe("red team: intake validation (S9, unit)", () => {
  const value = { name: "value" as FieldName, sensitive: true }
  const user = { name: "username" as FieldName, sensitive: false }
  const sub = (o: Record<string, string>) =>
    new Map(Object.entries(o).map(([k, v]) => [k, Redacted.make(v)]))

  it.each([
    ["NUL", "abcdefgh\u0000ijk"],
    ["lone high surrogate", "abcdefgh\ud800"],
    ["lone low surrogate", "\udc00abcdefgh"],
  ])("S9: validateSubmission refuses a sensitive value with a %s", (_label, v) => {
    expect(validateSubmission([value], sub({ value: v }))._tag).toBe("invalid")
  })

  it("S9: validateSubmission refuses a non-sensitive value with a NUL", () => {
    expect(validateSubmission([user], sub({ username: "me\u0000" }))._tag).toBe("invalid")
  })
})

/** Extracts `assertNoEval` from the build script without running the build. */
const loadAssertNoEval = (): ((label: string, text: string) => void) => {
  const source = readFileSync(join(ROOT, "scripts/build-ui.ts"), "utf8")
  const start = source.indexOf("const assertNoEval")
  const end = source.indexOf("\n}\n", start)
  const fn = source
    .slice(start, end + 2)
    .replace("const assertNoEval = (label: string, text: string) =>", "return (label, text) =>")
  // biome-ignore lint/security/noGlobalEval: test-only extraction of the build's own check
  return new Function(fn)() as (label: string, text: string) => void
}

describe("red team: UI build safety assertions (I9)", () => {
  it("I9: the build's eval/storage check catches the plain spellings (regression)", () => {
    const check = loadAssertNoEval()
    for (const code of [
      "eval('1')",
      "new Function('x')",
      "localStorage.x=1",
      "sessionStorage",
      "document.cookie",
    ]) {
      expect(() => check("t", code), code).toThrow()
    }
  })

  it("I9: the build's eval/storage check also catches trivially re-spelled storage, cookie and eval access", () => {
    const check = loadAssertNoEval()
    const bypasses = [
      'Function("return 1")()',
      'globalThis["ev"+"al"]("1")',
      'window["local"+"Storage"].setItem("k",v)',
      'Reflect.get(self,"session"+"Storage")',
      'document["coo"+"kie"]="v="+x',
      "caches.open('x')",
      "navigator.storage.getDirectory()",
      "history.pushState({v},'')",
      "window.name=v",
    ]
    const missed = bypasses.filter((code) => {
      try {
        check("t", code)
        return true
      } catch {
        return false
      }
    })
    expect(missed).toEqual([])
  })
})

describe("red team: supply chain", () => {
  const pkg = JSON.parse(readFileSync(join(ROOT, "package.json"), "utf8")) as {
    dependencies: Record<string, string>
    devDependencies: Record<string, string>
  }
  const direct = { ...pkg.dependencies, ...pkg.devDependencies }
  const lock = readFileSync(join(ROOT, "bun.lock"), "utf8")

  it("every direct dependency is pinned exactly and locked at that version with an integrity hash (regression)", () => {
    for (const [name, version] of Object.entries(direct)) {
      expect(version, name).toMatch(/^\d+\.\d+\.\d+$/)
      const entry = new RegExp(
        `"${name.replace("/", "\\/")}": \\["${name.replace("/", "\\/")}@${version.replaceAll(".", "\\.")}", "[^"]*", .*"sha512-[A-Za-z0-9+/=]+"\\]`,
      )
      expect(lock, name).toMatch(entry)
    }
    const entries = lock.split("\n").filter((l) => /^\s{4}"[^"]+": \["/.test(l))
    expect(entries.every((l) => /"sha512-[A-Za-z0-9+/=]+"\],?$/.test(l))).toBe(true)
  })

  it("minimumReleaseAge exclusions cover only exactly-pinned direct dependencies (no transitive caret ranges skip the quarantine)", () => {
    const bunfig = readFileSync(join(ROOT, "bunfig.toml"), "utf8")
    const list = /minimumReleaseAgeExcludes\s*=\s*\[([^\]]*)\]/.exec(bunfig)?.[1] ?? ""
    const excluded = [...list.matchAll(/"([^"]+)"/g)].map((m) => m[1]!)
    const notDirect = excluded.filter((name) => direct[name] === undefined)
    // ws (^8.23.1) and undici (^8.14.0) are caret ranges of transitive deps:
    // excluded by name, every future release of them skips the 14-day delay
    // the next time the lockfile is regenerated.
    expect(notDirect).toEqual([])
  })
})

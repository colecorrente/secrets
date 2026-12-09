/**
 * Red team: the CLI's stdout discipline (S1), intake validation (S9), the UI
 * build's safety assertions (I9) and the supply-chain configuration, written
 * by an independent reviewer attacking the code.
 */
import { spawnSync } from "node:child_process"
import { readFileSync } from "node:fs"
import { join } from "node:path"
import { Redacted } from "effect"
import { describe, expect, it } from "vitest"
import type { FieldName } from "../../../src/domain/names.ts"
import { validateSubmission } from "../../../src/intake/validate.ts"
import { bunExecutable } from "../../support/bun.ts"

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
  // Sessions carry field names only; each submitted value carries the user's
  // sensitivity choice.
  const value = "value" as FieldName
  const user = "username" as FieldName
  const sub = (o: Record<string, string>, sensitive: boolean) =>
    new Map(Object.entries(o).map(([k, v]) => [k, { value: Redacted.make(v), sensitive }]))

  it.each([
    ["NUL", "abcdefgh\u0000ijk"],
    ["lone high surrogate", "abcdefgh\ud800"],
    ["lone low surrogate", "\udc00abcdefgh"],
  ])("S9: validateSubmission refuses a sensitive value with a %s", (_label, v) => {
    expect(validateSubmission([value], sub({ value: v }, true))._tag).toBe("invalid")
  })

  it("S9: validateSubmission refuses a non-sensitive value with a NUL", () => {
    expect(validateSubmission([user], sub({ username: "me\u0000" }, false))._tag).toBe("invalid")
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
  // oxlint-disable-next-line eslint/no-new-func -- test-only extraction of the build's own check
  return new Function(fn)() as (label: string, text: string) => void
}

/** Extracts `assertStylesSafe` from the build script without running the build. */
const loadAssertStylesSafe = (): ((label: string, text: string, allowFonts: boolean) => void) => {
  const source = readFileSync(join(ROOT, "scripts/build-ui.ts"), "utf8")
  const start = source.indexOf("const assertStylesSafe")
  const end = source.indexOf("\n}\n", start)
  const fn = source
    .slice(start, end + 2)
    .replace(
      "const assertStylesSafe = (label: string, text: string, allowFonts: boolean) =>",
      "return (label, text, allowFonts) =>",
    )
  // oxlint-disable-next-line eslint/no-new-func -- test-only extraction of the build's own check
  return new Function(fn)() as (label: string, text: string, allowFonts: boolean) => void
}

describe("red team: UI build stylesheet check (I4, I9)", () => {
  const FONT = "url(data:font/woff2;base64,d09GMgABAAAAAKiA+/9=)"

  it("I4: the build's stylesheet check admits the embedded fonts (localhost page only), quoted strings and the real stylesheet", () => {
    const check = loadAssertStylesSafe()
    const face = `@font-face{font-family:"A";src:${FONT} format("woff2-variations")}`
    expect(() => check("t", face, true)).not.toThrow()
    // The MCP App's stylesheet takes no url() at all, not even an embedded font.
    expect(() => check("t", face, false)).toThrow()
    for (const allowFonts of [true, false]) {
      expect(() =>
        check("t", '.a::before{content:"\\201C"} [type="checkbox"]{}', allowFonts),
      ).not.toThrow()
    }
    const styles = readFileSync(join(ROOT, "src/ui/styles.css"), "utf8").replaceAll(
      /\/\*[\s\S]*?\*\//g,
      "",
    )
    expect(() => check("styles.css", styles, false)).not.toThrow()
  })

  it("I4: the build's stylesheet check refuses every other way to fetch from CSS, even where fonts are allowed", () => {
    const check = loadAssertStylesSafe()
    const fetches = [
      "a{background:url(x.png)}",
      "a{background:URL( https://evil.example/x )}",
      'a{background:url("data:font/woff2;base64,AAAA")}',
      "a{background:url(data:image/svg+xml;base64,AAAA)}",
      "@font-face{src:url(data:font/woff;base64,AAAA)}",
      `@font-face{src:${FONT.replace(")", "")} https://x)}`,
      `@font-face{src:${FONT},url(https://evil.example/f.woff2)}`,
      'a{background:src("https://evil.example/x")}',
      'a{background:image-set("x.png" 1x)}',
      'a{background:-webkit-image-set("x.png" 1x)}',
      'a{background:image("x.png")}',
      'a{background:cross-fade("a.png","b.png",50%)}',
      '@import "https://evil.example/x.css";',
      "@import url(x.css);",
      "a{background:u\\72l(x.png)}",
      "a{background:\\75rl(x.png)}",
    ]
    const missed = fetches.filter((css) => {
      try {
        check("t", css, true)
        return true
      } catch {
        return false
      }
    })
    expect(missed).toEqual([])
  })
})

describe("red team: UI build safety assertions (I9)", () => {
  it("I9: the build's eval/storage check catches the plain spellings", () => {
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

  it("release: every direct dependency is pinned exactly and locked at that version with an integrity hash", () => {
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

  // A transitive dependency may need an exclusion (Effect 4.2.0 requires ws
  // and undici releases, by caret range, younger than 14 days). Bun 1.4
  // accepts `name@version` exclusions and matches the version exactly
  // (checked: `ws@8.23.0` does not admit 8.23.1), so the strongest check is
  // that every exclusion names one exact version, that version is the one
  // locked (and pinned, for a direct dependency), and the list carries an
  // expiry that has not passed.
  it("release: minimumReleaseAge exclusions each admit one exact, locked version (no name-wide exclusion lets future releases skip the quarantine)", () => {
    const bunfig = readFileSync(join(ROOT, "bunfig.toml"), "utf8")
    const list = /minimumReleaseAgeExcludes\s*=\s*\[([^\]]*)\]/.exec(bunfig)?.[1] ?? ""
    const excluded = [...list.matchAll(/"([^"]+)"/g)].map((m) => m[1] ?? "")
    for (const entry of excluded) {
      const m = /^((?:@[a-z0-9._-]+\/)?[a-z0-9._-]+)@(\d+\.\d+\.\d+)$/.exec(entry)
      expect(m, `${entry} is not name@exact-version`).not.toBeNull()
      const name = m?.[1] ?? ""
      const version = m?.[2] ?? ""
      if (direct[name] !== undefined) expect(direct[name], entry).toBe(version)
      const locked = new RegExp(
        `^\\s{4}"${name.replace("/", "\\/")}": \\["${name.replace("/", "\\/")}@${version.replaceAll(".", "\\.")}"`,
        "m",
      )
      expect(lock, `${entry} is not the locked version`).toMatch(locked)
    }
    if (excluded.length > 0) {
      const expiry = /^# exclusions-expire: (\d{4}-\d{2}-\d{2})$/m.exec(bunfig)?.[1]
      expect(expiry, "bunfig.toml needs an `# exclusions-expire: YYYY-MM-DD` line").toBeDefined()
      // Past the expiry every excluded version is older than 14 days: empty the list.
      expect(new Date() < new Date(`${expiry}T00:00:00Z`), "remove the expired exclusions").toBe(
        true,
      )
    }
  })
})

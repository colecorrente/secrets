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
import { MCP_APP_HTML, STYLES } from "../../../src/ui/generated/assets.ts"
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
    // A backslash before ASCII punctuation, as in a utility class's selector, spells no name.
    expect(() => check("t", ".sm\\:p-1\\.5,.w-\\[2px\\]{padding:6px}", false)).not.toThrow()
    // The stylesheets the build wrote: the App's (no font), and the page's with its fonts.
    const app = /<style>([\s\S]*)<\/style>/.exec(MCP_APP_HTML)?.[1] ?? ""
    expect(app).toContain(".intake")
    expect(() => check("App styles", app, false)).not.toThrow()
    expect(() => check("page styles", STYLES, true)).not.toThrow()
    expect(() => check("page styles", STYLES, false)).toThrow()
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
      // Any letter or digit after a backslash is an escape that can spell `url`, `src` or `import`.
      "a{background:\\url(x.png)}",
      "a{background:u\\rl(x.png)}",
      "a{background:ur\\l(x.png)}",
      "a{background:\\000075rl(x.png)}",
      "a{background:\\55 RL(x.png)}",
      "a{background:u\\\nrl(x.png)}",
      '@\\69mport "x.css";',
      "@\\import 'x.css';",
      'a{background:\\src("x.png")}',
      // An escaped quote opens no string, so what follows it is still read.
      'a{b:\\"}c{background:url(x.png);d:\\"}',
      "a{b:\\'}c{background:url(x.png);d:\\'}",
      // An escaped quote ends no string, and an escaped backslash does not escape one.
      'a{content:"\\\"";background:url(x.png);content:"\\\""}',
      'a{content:"\\\\";background:url(x.png);content:"\\\\"}',
      // Nothing that only looks closed: an unended string or a comment.
      'a{content:"x;background:url(x.png)}',
      'a{content:"\n";background:url(x.png);content:"\n"}',
      "a{background:/**/url(x.png)}",
      'a{color:red/*"*/;background:url(x.png);/*"*/}',
      "@namespace svg 'x';",
      // To CSS, CR and form feed end a string like LF does; what this check would take for the
      // inside of a string is then read as rules.
      ...["\r", "\f", "\r\n"].flatMap((eol) => [
        `a{b:"${eol}}#x{background:url(/evil)}a{b:"}`,
        `a{b:'${eol}}#x{background:url(/evil)}a{b:'}`,
        `a{b:"\\${eol}";background:url(/evil);c:"\\${eol}"}`,
      ]),
      // CSS reads U+0000 as another character, and no other control character belongs in it.
      "a{background:u\0rl(x.png)}",
      ...["\0", "\u0001", "\v", "\u001B", "\u007F"].map((c) => `a{color:red${c}}`),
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

  // Bun matches a `name@version` exclusion exactly (checked: `ws@8.23.0` does
  // not admit 8.23.1), so the strongest check is that every exclusion names
  // one exact version, that version is the one locked (and pinned, for a
  // direct dependency), and the list carries an expiry that has not passed
  // and is no further off than the 14 days any version can still need.
  const AGE_DAYS = 14
  const DAY_MS = 86_400_000

  /** What is wrong with a bunfig.toml's release-age settings (`[]`: nothing). */
  const releaseAgeProblems = (bunfig: string, now: Date): ReadonlyArray<string> => {
    const problems: Array<string> = []
    const settings = bunfig.replaceAll(/^\s*#.*$/gm, "")
    if (!new RegExp(`^minimumReleaseAge = ${AGE_DAYS * 86_400}$`, "m").test(settings)) {
      problems.push("minimumReleaseAge is not 14 days")
    }
    const mentions = settings.match(/minimumReleaseAgeExcludes/g)?.length ?? 0
    if (mentions === 0) return problems
    const list = /^minimumReleaseAgeExcludes = \[([^\]]*)\]$/m.exec(settings)?.[1]
    if (mentions > 1 || list === undefined) return [...problems, "not one plain list of exclusions"]
    const entries = list
      .split(",")
      .map((entry) => entry.trim())
      .filter((entry) => entry !== "")
    for (const entry of entries) {
      const m = /^"((?:@[a-z0-9._-]+\/)?[a-z0-9._-]+)@(\d+\.\d+\.\d+)"$/.exec(entry)
      const name = m?.[1]
      const version = m?.[2]
      if (name === undefined || version === undefined) {
        problems.push(`${entry} is not "name@exact-version"`)
        continue
      }
      if (direct[name] !== undefined && direct[name] !== version) {
        problems.push(`${entry} is not the pinned version`)
      }
      if (!lock.includes(`\n    "${name}": ["${name}@${version}"`)) {
        problems.push(`${entry} is not the locked version`)
      }
    }
    if (entries.length > 0) {
      const line = /^# exclusions-expire: (\d{4}-\d{2}-\d{2})$/m.exec(bunfig)?.[1]
      const expiry = Date.parse(`${line}T00:00:00Z`)
      if (Number.isNaN(expiry)) {
        problems.push("no `# exclusions-expire: YYYY-MM-DD` line")
      } else if (now.getTime() >= expiry) {
        problems.push("the exclusions have expired: remove them")
      } else if (expiry > now.getTime() + (AGE_DAYS + 1) * DAY_MS) {
        problems.push("the exclusions expire later than any version can need")
      }
    }
    return problems
  }

  it.each(["bunfig.toml", "docs/bunfig.toml"])(
    "release: %s refuses packages younger than 14 days, and each exclusion admits one exact, locked version until a date (no name-wide exclusion lets future releases skip the quarantine)",
    (file) => {
      expect(releaseAgeProblems(readFileSync(join(ROOT, file), "utf8"), new Date())).toEqual([])
    },
  )

  it("release: the release-age check refuses a name-wide, unlocked, undated, expired or far-dated exclusion", () => {
    const now = new Date("2030-01-10T12:00:00Z")
    const effect = `effect@${direct.effect}`
    const bunfig = (list: string, expiry = "# exclusions-expire: 2030-01-20\n", age = "1209600") =>
      `[install]\n${expiry}minimumReleaseAge = ${age}\nminimumReleaseAgeExcludes = ${list}\n`
    const problems = (...args: Parameters<typeof bunfig>) =>
      releaseAgeProblems(bunfig(...args), now).join("; ")

    // What is fine: no exclusion (dated or not), one exact and dated.
    expect(problems("[]")).toBe("")
    expect(problems("[]", "")).toBe("")
    expect(problems(`[\n  "${effect}",\n]`)).toBe("")

    expect(problems('["effect"]')).toContain("is not")
    expect(problems(`['effect']`)).toContain("is not")
    expect(problems('["effect@^4.2.0"]')).toContain("is not")
    expect(problems('["@effect/*"]')).toContain("is not")
    expect(problems('["effect@0.0.1"]')).toContain("not the pinned version")
    expect(problems('["left-pad@1.3.0"]')).toContain("not the locked version")
    expect(problems(`["${effect}"]`, "")).toContain("no `# exclusions-expire")
    expect(problems(`["${effect}"]`, "# exclusions-expire: soon\n")).toContain("no `# exclusions")
    expect(problems(`["${effect}"]`, "# exclusions-expire: 2030-01-10\n")).toContain("expired")
    expect(problems(`["${effect}"]`, "# exclusions-expire: 2099-01-01\n")).toContain("later than")
    expect(problems("[]", "", "0")).toContain("not 14 days")
    expect(
      releaseAgeProblems(`${bunfig("[]")}minimumReleaseAgeExcludes = ["effect"]\n`, now).join(),
    ).toContain("not one plain list")
  })
})

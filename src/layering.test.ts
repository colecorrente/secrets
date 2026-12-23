/**
 * The module structure, checked: every import in `src/` (tests excluded)
 * follows the dependency rule below, so the layering cannot drift silently.
 *
 * ```
 * domain            <- everything (the shared kernel; imports nothing of ours)
 * provider, masking, intake, approval, ui   <- domain only
 * runner            <- domain, masking
 * guard             <- domain, provider, runner
 * mcp               <- domain, provider, intake, approval, ui, runner, version
 *                      (ui only for the App contract; masking reaches mcp
 *                      through runner, and cli wires in the guard)
 * cli               <- every module but masking, including process
 * process           <- nothing of ours (OS-level code; only cli imports it)
 * version.ts        <- anyone; bin.ts imports cli only
 * ```
 *
 * Three closures are checked as well, because what they load matters for
 * security, not only for structure:
 *
 * - `cli/startup.ts` runs before anything else is loaded (see "Process
 *   lifecycle" in docs/design.md): everything it reaches imports no package but
 *   `node:` and `bun:` builtins, so no Effect code runs before hardening.
 * - The browser bundles (`ui/local/main.ts`, `ui/mcp/main.ts`) take from
 *   `domain/` only the files in `BROWSER_DOMAIN`, so server policy tables do
 *   not ship to the page. `storage` is there for the form's store and
 *   lifetime choice (I11): provider ids, their labels and the expiry policy
 *   shape; `sealedSubmit` and `hpke` for what the in-chat form sends (I12),
 *   which the localhost page does not load.
 * - The server (`bin.ts`) reaches no `.tsx` file and no package beside its
 *   `dependencies`: React and the rest of the form's libraries are
 *   devDependencies that run in the browser only, from the built documents
 *   (`ui/generated/assets.ts`).
 *
 * Imports are read with a regular expression over the source (static,
 * side-effect, re-export, dynamic `import()` and `require()`), which is
 * enough for this code base's single style; type-only imports count too.
 */
import { readdirSync, readFileSync } from "node:fs"
import { dirname, join, normalize, relative } from "node:path"
import { describe, expect, it } from "vitest"

const SRC = import.meta.dirname

/** Which top-level modules each module may import (besides itself). */
const ALLOWED: Readonly<Record<string, ReadonlyArray<string>>> = {
  domain: [],
  provider: ["domain"],
  masking: ["domain"],
  intake: ["domain"],
  approval: ["domain"],
  ui: ["domain"],
  runner: ["domain", "masking"],
  guard: ["domain", "provider", "runner"],
  mcp: ["domain", "provider", "intake", "approval", "ui", "runner", "version"],
  cli: [
    "domain",
    "provider",
    "intake",
    "approval",
    "ui",
    "runner",
    "guard",
    "mcp",
    "process",
    "version",
  ],
  process: [],
  version: [],
  bin: ["cli"],
}

const BROWSER_ENTRIES = ["ui/local/main.ts", "ui/mcp/main.ts"]
const BROWSER_DOMAIN = [
  "domain/base64url.ts",
  "domain/guards.ts",
  "domain/hpke.ts",
  "domain/limits.ts",
  "domain/lines.ts",
  "domain/patterns.ts",
  "domain/sealedSubmit.ts",
  "domain/storage.ts",
  "domain/unicode.ts",
]

const IMPORT =
  /(?:import|export)\s[^"'`;]*?from\s+["']([^"']+)["']|import\s+["']([^"']+)["']|import\(\s*["']([^"']+)["']\s*\)|require\(\s*["']([^"']+)["']\s*\)/g

const sourceFiles = (dir: string): Array<string> =>
  readdirSync(dir, { withFileTypes: true }).flatMap((entry) => {
    const path = join(dir, entry.name)
    if (entry.isDirectory()) return entry.name === "generated" ? [] : sourceFiles(path)
    return /\.tsx?$/.test(entry.name) && !/\.test\.tsx?$/.test(entry.name)
      ? [relative(SRC, path)]
      : []
  })

/** Import specifiers of one file: relative ones resolved to `src/`-relative paths. */
const importsOf = (file: string): { local: Array<string>; packages: Array<string> } => {
  const text = readFileSync(join(SRC, file), "utf8")
  const local: Array<string> = []
  const packages: Array<string> = []
  for (const match of text.matchAll(IMPORT)) {
    const spec = match.slice(1).find((g) => g !== undefined) as string
    if (spec.startsWith(".")) local.push(normalize(join(dirname(file), spec)))
    else packages.push(spec)
  }
  return { local, packages }
}

/** `ui/form/parts.tsx` -> `ui`; `bin.ts` -> `bin`. */
const moduleOf = (file: string): string => {
  const parts = file.split("/")
  return parts.length > 1 ? (parts[0] as string) : (parts[0] as string).replace(/\.tsx?$/, "")
}

const FILES = sourceFiles(SRC)

const closure = (entry: string): Set<string> => {
  const seen = new Set<string>()
  const queue = [entry]
  while (queue.length > 0) {
    const file = queue.pop() as string
    if (seen.has(file)) continue
    seen.add(file)
    queue.push(...importsOf(file).local)
  }
  return seen
}

describe("module layering", () => {
  it("every module is listed in the dependency rule", () => {
    for (const file of FILES) expect(ALLOWED, file).toHaveProperty([moduleOf(file)])
  })

  it("every import between modules follows the dependency rule", () => {
    const violations: Array<string> = []
    for (const file of FILES) {
      const from = moduleOf(file)
      for (const target of importsOf(file).local) {
        const to = moduleOf(target)
        if (to !== from && !(ALLOWED[from] ?? []).includes(to)) {
          violations.push(`${file} -> ${target}`)
        }
      }
    }
    expect(violations).toEqual([])
  })

  it("every relative import resolves to a source file", () => {
    const known = new Set([...FILES, "ui/generated/assets.ts", "ui/styles.css"])
    const missing = FILES.flatMap((file) =>
      importsOf(file)
        .local.filter((target) => !known.has(target))
        .map((target) => `${file} -> ${target}`),
    )
    expect(missing).toEqual([])
  })

  it("X6: what cli/startup.ts loads imports only node: and bun: builtins (no Effect before hardening)", () => {
    const loaded = closure("cli/startup.ts")
    expect(loaded.has("process/harden.ts")).toBe(true)
    const packages = [...loaded].flatMap((file) =>
      importsOf(file)
        .packages.filter((p) => !p.startsWith("node:") && !p.startsWith("bun:"))
        .map((p) => `${file} -> ${p}`),
    )
    expect(packages).toEqual([])
  })

  it("the server loads no component and no package beside its dependencies (the form's libraries run in the browser only)", () => {
    const loaded = [...closure("bin.ts")]
    expect(loaded).toContain("ui/page.ts")
    expect(loaded.filter((file) => file.endsWith(".tsx"))).toEqual([])
    const { dependencies, devDependencies } = JSON.parse(
      readFileSync(join(SRC, "..", "package.json"), "utf8"),
    ) as Record<"dependencies" | "devDependencies", Record<string, string>>
    const allowed = Object.keys(dependencies)
    const packages = loaded.flatMap((file) =>
      importsOf(file)
        .packages.filter((p) => !p.startsWith("node:") && !p.startsWith("bun:"))
        .filter((p) => !allowed.some((name) => p === name || p.startsWith(`${name}/`)))
        .map((p) => `${file} -> ${p}`),
    )
    expect(packages).toEqual([])
    // Control: the form does load them, and they are not the server's dependencies.
    const browser = BROWSER_ENTRIES.flatMap((entry) => [...closure(entry)])
    for (const name of ["react", "react-dom", "@base-ui/react", "lucide-react"]) {
      expect(devDependencies).toHaveProperty([name])
      expect(
        browser.some((file) =>
          importsOf(file).packages.some((p) => p === name || p.startsWith(`${name}/`)),
        ),
        name,
      ).toBe(true)
    }
  })

  it("process/ imports nothing of the application", () => {
    for (const file of FILES.filter((f) => moduleOf(f) === "process")) {
      for (const target of importsOf(file).local) expect(moduleOf(target), file).toBe("process")
    }
  })

  it("the browser bundles take only what they need from domain/, and only the in-chat form encrypts", () => {
    for (const entry of BROWSER_ENTRIES) {
      const domain = [...closure(entry)].filter((f) => moduleOf(f) === "domain")
      for (const file of domain) expect(BROWSER_DOMAIN, `${entry} loads ${file}`).toContain(file)
      expect(domain.includes("domain/hpke.ts"), entry).toBe(entry === "ui/mcp/main.ts")
    }
  })
})

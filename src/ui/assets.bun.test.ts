import { execFileSync } from "node:child_process"
import { createHash } from "node:crypto"
import { readFileSync } from "node:fs"
import { join } from "node:path"
import { describe, expect, it } from "vitest"
import { withoutAllowances } from "../../scripts/ui-safety.ts"
import { uiSourceHash } from "../../scripts/ui-source-hash.ts"
import { bunExecutable } from "../../test/support/bun.ts"
import {
  BUN_VERSION,
  BUNDLED_FILES,
  LOCAL_SCRIPT,
  MCP_APP_HTML,
  SOURCE_HASH,
  STYLES,
} from "./generated/assets.ts"
import {
  INTAKE_APP_MIME_TYPE,
  INTAKE_APP_URI,
  intakeAppHtml,
  intakeAppResourceContents,
  intakeAppResourceMeta,
  secretSubmitToolMeta,
} from "./index.ts"

const sha256 = (text: string) => `'sha256-${createHash("sha256").update(text).digest("base64")}'`

describe("built UI documents", () => {
  it("are fresh: built from the current sources, dependencies and Bun (run `bun run build:ui`)", () => {
    // Every file the bundler read, including each node_modules file, plus all
    // of src/ui and src/domain, the build scripts, package.json and bun.lock.
    expect(BUNDLED_FILES.some((f) => f.startsWith("node_modules/effect/"))).toBe(true)
    expect(BUNDLED_FILES).toContain("src/ui/local/main.ts")
    expect(BUNDLED_FILES).toContain("src/ui/mcp/main.ts")
    expect(SOURCE_HASH).toBe(uiSourceHash(BUNDLED_FILES, BUN_VERSION))
    const bun = execFileSync(bunExecutable(), ["--version"], { encoding: "utf8" }).trim()
    expect(BUN_VERSION).toBe(bun)
  })

  it("the bundles carry no server-side code: of src/ only src/ui and the browser-safe domain modules", () => {
    // `domain/names.ts` would bring the env-name denylist (server-only policy)
    // and the error classes into both documents; the form needs only the
    // patterns, limits, Unicode checks, shape guards, the store ids, the
    // canonical form of a value of several lines and base64url, and the App
    // the encryption of its submit (I12).
    const browserSafeDomain = [
      "src/domain/base64url.ts",
      "src/domain/guards.ts",
      "src/domain/hpke.ts",
      "src/domain/limits.ts",
      "src/domain/lines.ts",
      "src/domain/patterns.ts",
      "src/domain/sealedSubmit.ts",
      "src/domain/storage.ts",
      "src/domain/unicode.ts",
    ]
    const outside = BUNDLED_FILES.filter(
      (f) => !f.startsWith("node_modules/") && !f.startsWith("src/ui/"),
    )
    expect(outside.filter((f) => !browserSafeDomain.includes(f))).toEqual([])
    for (const code of [LOCAL_SCRIPT, MCP_APP_HTML]) expect(code).not.toContain("KUBECONFIG")
    expect(MCP_APP_HTML).toContain("HPKE-v1")
    expect(LOCAL_SCRIPT).not.toContain("HPKE-v1")
  })

  it("I4: the MCP App's own CSP allows exactly its one script and one style, no font, and no network; its stylesheet embeds no font", () => {
    const csp = /<meta http-equiv="Content-Security-Policy" content="([^"]+)">/.exec(MCP_APP_HTML)
    expect(csp).not.toBeNull()
    const policy = csp![1]!.replaceAll("&#39;", "'")
    const script = /<script>([\s\S]*)<\/script>/.exec(MCP_APP_HTML)![1]!
    const style = /<style>([\s\S]*)<\/style>/.exec(MCP_APP_HTML)![1]!
    // The localhost stylesheet is the embedded fonts' rules followed by exactly this one.
    expect(style).not.toMatch(/@font-face|url\(|data:/i)
    expect(STYLES.endsWith(`\n${style}`)).toBe(true)
    expect(STYLES.slice(0, -style.length - 1)).toMatch(/^(@font-face\{[^}]*\}\n?)+$/)
    expect(MCP_APP_HTML).not.toMatch(/@font-face|data:font|woff2/i)
    expect(policy).toContain(`script-src ${sha256(script)}`)
    expect(policy).toContain(`style-src ${sha256(style)}`)
    expect(policy).toContain("connect-src 'none'")
    expect(policy).toContain("default-src 'none'")
    const directives = policy.split("; ")
    expect(directives.filter((d) => d.startsWith("font-src"))).toEqual(["font-src 'none'"])
    // No URL but the libraries' own, each listed with its reason (`scripts/ui-safety.ts`).
    expect(withoutAllowances(MCP_APP_HTML)).not.toMatch(/https?:\/\//)
    expect([...MCP_APP_HTML.matchAll(/<script\b/g)].length).toBe(1)
  })

  it("I4: the localhost page's stylesheet embeds exactly the bundled fonts as data: URLs, byte for byte, and the font files are hashed inputs", () => {
    const fonts = [
      "node_modules/@fontsource-variable/public-sans/files/public-sans-latin-wght-normal.woff2",
      "node_modules/@fontsource-variable/public-sans/files/public-sans-latin-ext-wght-normal.woff2",
      "node_modules/@fontsource-variable/roboto-mono/files/roboto-mono-latin-wght-normal.woff2",
    ]
    // Recorded with the bundler's inputs, so a changed font file changes SOURCE_HASH.
    for (const file of fonts) expect(BUNDLED_FILES).toContain(file)
    const faces = [...STYLES.matchAll(/@font-face\{([^}]*)\}/g)].map((m) => m[1]!)
    expect(faces.map((face) => /font-family:"([^"]+)"/.exec(face)?.[1])).toEqual([
      "Public Sans Variable",
      "Public Sans Variable",
      "Roboto Mono Variable",
    ])
    for (const face of faces) {
      expect(face).toMatch(/unicode-range:U\+/)
      expect(face).toContain("font-style:normal")
    }
    const urls = [...STYLES.matchAll(/url\(([^)]*)\)/g)].map((m) => m[1]!)
    expect(urls).toHaveLength(fonts.length)
    for (const [i, url] of urls.entries()) {
      const bytes = readFileSync(join(import.meta.dirname, "..", "..", fonts[i]!))
      expect(url).toBe(`data:font/woff2;base64,${bytes.toString("base64")}`)
    }
  })

  it("I5: the resource is HTML with the MCP App MIME type and declares no csp (strictest host default)", () => {
    expect(intakeAppHtml).toBe(MCP_APP_HTML)
    expect(intakeAppResourceContents.contents[0]).toMatchObject({
      uri: INTAKE_APP_URI,
      mimeType: "text/html;profile=mcp-app",
    })
    expect(INTAKE_APP_MIME_TYPE).toBe("text/html;profile=mcp-app")
    expect(intakeAppResourceMeta.ui).not.toHaveProperty("csp")
    expect(intakeAppResourceMeta.ui).not.toHaveProperty("permissions")
    expect(secretSubmitToolMeta.ui.visibility).toEqual(["app"])
  })

  it("the bundles use no eval and make no request but the page's own (a first line; the browser tests are the guarantee)", () => {
    for (const code of [LOCAL_SCRIPT, MCP_APP_HTML]) {
      const joined = code.replace(/(["'`])\s*\+\s*\1/g, "")
      expect(joined).not.toMatch(/\beval\b|\bFunction\s*\(/)
      expect(joined).not.toMatch(
        /localStorage|sessionStorage|\bcookie|indexedDB|\bcaches\b|navigator\.storage|openDatabase/,
      )
      expect(joined).not.toMatch(/pushState|replaceState|window\.name\s*=/)
      expect(joined).not.toMatch(/sendBeacon|XMLHttpRequest|WebSocket|EventSource|importScripts/)
    }
    expect(MCP_APP_HTML).not.toMatch(/\bfetch\b/)
  })
})

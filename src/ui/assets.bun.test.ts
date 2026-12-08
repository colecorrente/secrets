import { execFileSync } from "node:child_process"
import { createHash } from "node:crypto"
import { describe, expect, it } from "vitest"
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
    // patterns, limits, Unicode checks, shape guards, the store ids and the
    // canonical form of a value of several lines.
    const browserSafeDomain = [
      "src/domain/guards.ts",
      "src/domain/limits.ts",
      "src/domain/lines.ts",
      "src/domain/patterns.ts",
      "src/domain/storage.ts",
      "src/domain/unicode.ts",
    ]
    const outside = BUNDLED_FILES.filter(
      (f) => !f.startsWith("node_modules/") && !f.startsWith("src/ui/"),
    )
    expect(outside.filter((f) => !browserSafeDomain.includes(f))).toEqual([])
    for (const code of [LOCAL_SCRIPT, MCP_APP_HTML]) expect(code).not.toContain("KUBECONFIG")
  })

  it("I4: the MCP App's own CSP allows exactly its one script and one style, and no network", () => {
    const csp = /<meta http-equiv="Content-Security-Policy" content="([^"]+)">/.exec(MCP_APP_HTML)
    expect(csp).not.toBeNull()
    const policy = csp![1]!.replaceAll("&#39;", "'")
    const script = /<script>([\s\S]*)<\/script>/.exec(MCP_APP_HTML)![1]!
    const style = /<style>([\s\S]*)<\/style>/.exec(MCP_APP_HTML)![1]!
    expect(style).toBe(STYLES)
    expect(policy).toContain(`script-src ${sha256(script)}`)
    expect(policy).toContain(`style-src ${sha256(style)}`)
    expect(policy).toContain("connect-src 'none'")
    expect(policy).toContain("default-src 'none'")
    expect(
      MCP_APP_HTML.replaceAll(/http:\/\/www\.w3\.org\/(1999\/xhtml|2000\/svg)/g, ""),
    ).not.toMatch(/https?:\/\//)
    expect([...MCP_APP_HTML.matchAll(/<script\b/g)].length).toBe(1)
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

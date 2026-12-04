/**
 * Builds the two intake UI documents and writes them, as string constants,
 * to `src/ui/generated/assets.ts` (git-ignored). Run with Bun:
 *
 *   bun scripts/build-ui.ts
 *
 * `bun run build`, `check` and every `test*` script that runs against the
 * source run it first, so the compiled binary embeds the current documents
 * (it imports the module; there is no file read at runtime). The module also
 * records every file the bundler read, the Bun version and a hash over all of
 * it (see `ui-source-hash.ts`), which `src/ui/assets.bun.test.ts` checks, so
 * stale output fails the integration project.
 *
 * Safety checks here are string matching over the minified bundles: a cheap
 * first line that catches the obvious spellings (including string literals
 * split with `+`), not a guarantee. The guarantee is at runtime: the
 * real-browser tests (`test/support/ui/browser.ts`) fail on any use of
 * storage, cookies, history state, `window.name` writes, eval/Function or an
 * unexpected request, and the CSP forbids eval and foreign connections.
 *
 * Output:
 * - LOCAL_SCRIPT / STYLES: inlined by `renderLocalPage` under the server's
 *   per-response nonce.
 * - MCP_APP_HTML: the complete `ui://secrets/intake` document, with its own
 *   `<meta>` CSP that allows exactly its one script and one style by hash.
 */
import { createHash } from "node:crypto"
import { mkdirSync, readFileSync, writeFileSync } from "node:fs"
import { join, relative, resolve } from "node:path"
import { APP_ELEMENT_ID } from "../src/ui/ids.ts"
import { repoRoot } from "./repo-root.ts"
import { uiSourceHash } from "./ui-source-hash.ts"

const out = join(repoRoot, "src/ui/generated")

interface Bundle {
  readonly code: string
  /** Repo-relative paths of every file the bundler read. */
  readonly inputs: ReadonlyArray<string>
}

const bundle = async (entry: string): Promise<Bundle> => {
  const result = await Bun.build({
    entrypoints: [join(repoRoot, entry)],
    target: "browser",
    // "production" selects effect's `#ui/dev` and `#ui/hot` stubs. The default
    // ones add hot reload (state in sessionStorage) and a devtools hook on
    // `window[Symbol.for("effect/ui/devtools")]` that receives the message log.
    conditions: ["production"],
    format: "iife",
    minify: true,
    sourcemap: "none",
    define: { "process.env.NODE_ENV": '"production"' },
    metafile: true,
  })
  if (!result.success || result.outputs.length !== 1) {
    for (const log of result.logs) console.error(log)
    throw new Error(`build-ui: bundling ${entry} failed`)
  }
  const [output] = result.outputs
  if (output === undefined) throw new Error(`build-ui: bundling ${entry} produced no output`)
  // Typed as a JSON string; Bun 1.4 returns the parsed object.
  const raw: unknown = result.metafile
  const meta = (typeof raw === "string" ? JSON.parse(raw) : (raw ?? {})) as {
    inputs?: Record<string, unknown>
  }
  const inputs = Object.keys(meta.inputs ?? {}).map((path) =>
    relative(repoRoot, resolve(repoRoot, path)),
  )
  if (inputs.length === 0 || inputs.some((path) => path.startsWith(".."))) {
    throw new Error(`build-ui: unexpected bundle inputs for ${entry}`)
  }
  return { code: (await output.text()).trim(), inputs }
}

/** Inline `<script>`/`<style>` text must not be able to close its element early. */
const assertInlineSafe = (label: string, text: string, tag: "script" | "style") => {
  if (new RegExp(`</${tag}`, "i").test(text) || /<!--/.test(text)) {
    throw new Error(`build-ui: ${label} contains </${tag} or <!-- and cannot be inlined`)
  }
}

/**
 * Patterns that would need 'unsafe-eval', touch storage or navigation state,
 * or write `window.name`. String literals joined with `+` are joined first,
 * so `"ev"+"al"` counts as `eval`. Self-contained, plain JS in the body
 * (the red-team suite extracts and runs it).
 */
const assertNoEval = (label: string, text: string) => {
  const joined = text.replace(/(["'`])\s*\+\s*\1/g, "")
  const patterns = [
    /\beval\b/,
    /\bFunction\s*\(/,
    /\bimportScripts\b/,
    /\b(localStorage|sessionStorage|indexedDB|openDatabase|caches|cookieStore)\b/,
    /\bcookie\b/i,
    /\bnavigator\s*\.\s*storage\b/,
    /\b(pushState|replaceState)\b/,
    /\b(window|self|globalThis|top|parent|frames)\s*(\.\s*name|\[\s*["'`]name["'`]\s*\])\s*=(?!=)/,
    /effect\/ui\/devtools|effect\/ui\/hot/,
  ]
  for (const pattern of patterns) {
    if (pattern.test(joined)) throw new Error(`build-ui: ${label} contains ${pattern}`)
  }
}

const sha256 = (text: string) => `'sha256-${createHash("sha256").update(text).digest("base64")}'`

const escapeTextForHtml = (text: string) =>
  text.replaceAll("&", "&amp;").replaceAll("<", "&lt;").replaceAll(">", "&gt;")

const main = async () => {
  // Comments dropped (the stylesheet has no strings that could hold "/*").
  const styles = readFileSync(join(repoRoot, "src/ui/styles.css"), "utf8")
    .replaceAll(/\/\*[\s\S]*?\*\//g, "")
    .trim()
  assertInlineSafe("styles.css", styles, "style")

  const localBundle = await bundle("src/ui/local/main.ts")
  const local = localBundle.code
  assertInlineSafe("local bundle", local, "script")
  assertNoEval("local bundle", local)

  const appBundle = await bundle("src/ui/mcp/main.ts")
  const app = appBundle.code
  assertInlineSafe("MCP App bundle", app, "script")
  assertNoEval("MCP App bundle", app)
  if (/\bfetch\b|\bXMLHttpRequest\b|\bWebSocket\b|\bEventSource\b|\bsendBeacon\b/.test(app)) {
    throw new Error("build-ui: the MCP App bundle must not make requests of its own")
  }

  // The host applies its own CSP (SEP-1865); this one only narrows it.
  const appCsp = [
    "default-src 'none'",
    `script-src ${sha256(app)}`,
    `style-src ${sha256(styles)}`,
    "img-src 'none'",
    "font-src 'none'",
    "connect-src 'none'",
    "frame-src 'none'",
    "object-src 'none'",
    "form-action 'none'",
    "base-uri 'none'",
  ].join("; ")

  const appHtml = [
    "<!doctype html>",
    '<html lang="en">',
    "<head>",
    '<meta charset="utf-8">',
    `<meta http-equiv="Content-Security-Policy" content="${escapeTextForHtml(appCsp)}">`,
    '<meta name="referrer" content="no-referrer">',
    '<meta name="viewport" content="width=device-width, initial-scale=1">',
    "<title>Store a secret</title>",
    `<style>${styles}</style>`,
    "</head>",
    "<body>",
    `<div id="${APP_ELEMENT_ID}"><main class="intake"><section class="outcome outcome-neutral" role="status">`,
    "<h2>Waiting for the request\u2026</h2>",
    "<p>The form appears once the agent's request arrives.</p>",
    "</section></main></div>",
    `<script>${app}</script>`,
    "</body>",
    "</html>",
    "",
  ].join("\n")

  const bundled = [...new Set([...localBundle.inputs, ...appBundle.inputs])].sort()
  const hash = uiSourceHash(bundled, Bun.version)
  const module = [
    "// GENERATED by scripts/build-ui.ts. Do not edit; do not commit.",
    `export const SOURCE_HASH = ${JSON.stringify(hash)}`,
    `export const BUN_VERSION = ${JSON.stringify(Bun.version)}`,
    `export const BUNDLED_FILES: ReadonlyArray<string> = ${JSON.stringify(bundled)}`,
    `export const STYLES = ${JSON.stringify(styles)}`,
    `export const LOCAL_SCRIPT = ${JSON.stringify(local)}`,
    `export const MCP_APP_HTML = ${JSON.stringify(appHtml)}`,
    "",
  ].join("\n")

  mkdirSync(out, { recursive: true })
  writeFileSync(join(out, ".gitignore"), "*\n")
  writeFileSync(join(out, "assets.ts"), module)
  const kb = (n: number) => `${(n / 1024).toFixed(0)} KiB`
  console.error(
    `build-ui: local ${kb(local.length)}, app ${kb(appHtml.length)}, styles ${kb(styles.length)}`,
  )
}

await main()

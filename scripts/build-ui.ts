/**
 * Builds the two intake UI documents and writes them, as string constants,
 * to `src/ui/generated/assets.ts` (git-ignored). Run with Bun:
 *
 *   bun scripts/build-ui.ts
 *
 * `bun run build`, `check` and every `test*` script that runs against the
 * source run it first, so the compiled binary embeds the current documents
 * (it imports the module; there is no file read at runtime). The module also
 * records every file the bundler read (and the font files), the Bun version and a hash over all of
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
 * Fonts: the `@font-face` rules of `EMBEDDED_FONTS` are generated here from
 * the fontsource packages' own CSS, each woff2 file embedded as a
 * `data:font/woff2;base64,...` URL, and put in front of `styles.css` in the
 * localhost page's stylesheet only. Its CSP allows `font-src data:` and no
 * other font source (I4), so no request is ever made for a font. The MCP App
 * embeds no font: a host following the MCP Apps default CSP (no `font-src`)
 * would block them, so its stylesheet is `styles.css` alone and its stacks
 * fall through to the system fonts. The font files are recorded with the
 * bundler's inputs, so a changed font file changes the hash.
 *
 * Output:
 * - LOCAL_SCRIPT / STYLES: inlined by `renderLocalPage` under the server's
 *   per-response nonce. STYLES is the generated `@font-face` rules followed
 *   by `styles.css`.
 * - MCP_APP_HTML inlines `styles.css` without the fonts.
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

/**
 * The only way a stylesheet may fetch anything is through its embedded fonts:
 * with `allowFonts`, every `url(` must be `url(data:font/woff2;base64,...)`;
 * without (the MCP App), no `url(` at all. Strings are removed
 * first (a quoted string fetches nothing on its own; `url(` before it stays
 * visible), then any other `url(`, `src(`, image function, `@import` or CSS
 * escape outside a string (which could spell `url`) fails the build.
 * Self-contained, plain JS in the body (the red-team suite extracts and runs it).
 */
const assertStylesSafe = (label: string, text: string, allowFonts: boolean) => {
  const rest = (
    allowFonts ? text.replace(/url\(data:font\/woff2;base64,[A-Za-z0-9+/]+={0,2}\)/g, "") : text
  ).replace(/"(?:[^"\\\n]|\\[^\n])*"|'(?:[^'\\\n]|\\[^\n])*'/g, '""')
  const patterns = [
    /url\s*\(/i,
    /\bsrc\s*\(/i,
    /image-set|\bimage\s*\(|cross-fade|\belement\s*\(/i,
    /@import|@namespace/i,
    /\\/,
  ]
  for (const pattern of patterns) {
    if (pattern.test(rest)) throw new Error(`build-ui: ${label} contains ${pattern}`)
  }
}

interface EmbeddedFont {
  /** The fontsource package (a root devDependency, pinned exactly). */
  readonly pkg: string
  /** The face's name in the package's `wght.css` (its comment and file name). */
  readonly face: string
}

/**
 * The fonts the localhost page embeds: the weight axis only, normal style (the
 * form's one `<em>` is slanted by the browser). Each face keeps the
 * package's `unicode-range`, so text outside these subsets (the agent's
 * reason can be any script) falls back to the system fonts of the stacks in
 * `styles.css`.
 */
const EMBEDDED_FONTS: ReadonlyArray<EmbeddedFont> = [
  // Public Sans Variable (weights 100-900): all text but `--mono`.
  { pkg: "@fontsource-variable/public-sans", face: "public-sans-latin-wght-normal" },
  { pkg: "@fontsource-variable/public-sans", face: "public-sans-latin-ext-wght-normal" },
  // --- Roboto Mono Variable (weights 100-700): `--mono` (names, commands,
  // paths, values). To drop it: remove this entry, its family from `--mono`
  // in styles.css, and the dependency. ---
  { pkg: "@fontsource-variable/roboto-mono", face: "roboto-mono-latin-wght-normal" },
]

const FONT_FAMILIES = new Set(["Public Sans Variable", "Roboto Mono Variable"])

/** The `@font-face` rules of `EMBEDDED_FONTS`, and every file they were built from. */
const embedFonts = () => {
  const rules: Array<string> = []
  const files = new Set<string>()
  const sizes: Array<string> = []
  for (const { pkg, face } of EMBEDDED_FONTS) {
    const cssPath = join("node_modules", pkg, "wght.css")
    const css = readFileSync(join(repoRoot, cssPath), "utf8")
    const block = new RegExp(`/\\* ${face} \\*/\\s*@font-face \\{([^}]*)\\}`).exec(css)?.[1]
    if (block === undefined) throw new Error(`build-ui: ${face} is not in ${cssPath}`)
    const decls = new Map<string, string>()
    for (const decl of block.split(";")) {
      const at = decl.indexOf(":")
      if (at > 0) decls.set(decl.slice(0, at).trim(), decl.slice(at + 1).trim())
    }
    const family = /^'([A-Za-z ]+)'$/.exec(decls.get("font-family") ?? "")?.[1]
    const weight = decls.get("font-weight") ?? ""
    const range = decls.get("unicode-range") ?? ""
    if (
      family === undefined ||
      !FONT_FAMILIES.has(family) ||
      decls.get("font-style") !== "normal" ||
      !/^\d{3} \d{3}$/.test(weight) ||
      !/^U\+[0-9A-F]+(-[0-9A-F]+)?(,U\+[0-9A-F]+(-[0-9A-F]+)?)*$/.test(range) ||
      decls.get("src") !== `url(./files/${face}.woff2) format('woff2-variations')`
    ) {
      throw new Error(`build-ui: unexpected @font-face for ${face} in ${cssPath}`)
    }
    const fontPath = join("node_modules", pkg, "files", `${face}.woff2`)
    const font = readFileSync(join(repoRoot, fontPath))
    if (font.subarray(0, 4).toString("latin1") !== "wOF2") {
      throw new Error(`build-ui: ${fontPath} is not a woff2 file`)
    }
    rules.push(
      [
        "@font-face{",
        `font-family:"${family}";`,
        "font-style:normal;",
        "font-display:swap;",
        `font-weight:${weight};`,
        `src:url(data:font/woff2;base64,${font.toString("base64")}) format("woff2-variations");`,
        `unicode-range:${range}`,
        "}",
      ].join(""),
    )
    files.add(cssPath)
    files.add(fontPath)
    sizes.push(`${face} ${(font.length / 1024).toFixed(1)} KiB`)
  }
  return { css: rules.join("\n"), files: [...files], sizes }
}

const sha256 = (text: string) => `'sha256-${createHash("sha256").update(text).digest("base64")}'`

const escapeTextForHtml = (text: string) =>
  text.replaceAll("&", "&amp;").replaceAll("<", "&lt;").replaceAll(">", "&gt;")

const main = async () => {
  // Comments dropped (the stylesheet has no strings that could hold "/*").
  const authored = readFileSync(join(repoRoot, "src/ui/styles.css"), "utf8")
    .replaceAll(/\/\*[\s\S]*?\*\//g, "")
    .trim()
  // Only the build declares fonts, and only the ones it embeds.
  if (/@font-face/i.test(authored)) throw new Error("build-ui: styles.css declares a font")
  const fonts = embedFonts()
  // The localhost page's stylesheet: the embedded fonts, then styles.css.
  const styles = `${fonts.css}\n${authored}`
  assertInlineSafe("styles", styles, "style")
  assertStylesSafe("styles", styles, true)
  // The MCP App's: styles.css alone, no font and no url() at all.
  const appStyles = authored
  assertInlineSafe("App styles", appStyles, "style")
  assertStylesSafe("App styles", appStyles, false)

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
    `style-src ${sha256(appStyles)}`,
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
    `<style>${appStyles}</style>`,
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

  const bundled = [...new Set([...localBundle.inputs, ...appBundle.inputs, ...fonts.files])].sort()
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
    `build-ui: local ${kb(local.length)} (page ${kb(local.length + styles.length)}),` +
      ` app ${kb(appHtml.length)}, styles ${kb(styles.length)} (app ${kb(appStyles.length)})` +
      ` (fonts ${kb(fonts.css.length)}: ${fonts.sizes.join(", ")})`,
  )
}

await main()

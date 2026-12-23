/**
 * Builds the two intake UI documents and writes them, as string constants,
 * to `src/ui/generated/assets.ts` (git-ignored). Run with Bun:
 *
 *   bun scripts/build-ui.ts
 *
 * `bun run build`, `check` and every `test*` script that runs against the
 * source run it first, so the compiled binary embeds the current documents
 * (it imports the module; there is no file read at runtime). The module also
 * records every file the bundler read (and the stylesheets and font files),
 * the Bun version and a hash over all of it (see `ui-source-hash.ts`), which
 * `src/ui/assets.bun.test.ts` checks, so stale output fails the integration
 * project.
 *
 * Safety checks here are string matching over the minified bundles: a cheap
 * first line that catches the obvious spellings (including string literals
 * split with `+`), not a guarantee. The guarantee is at runtime: the
 * real-browser tests (`test/support/ui/browser.ts`) fail on any use of
 * storage, cookies, history state, `window.name` writes, eval/Function or an
 * unexpected request, and the CSP forbids eval and foreign connections.
 *
 * What the libraries bring along (React DOM's `innerHTML`, a URL in an error
 * text) is checked in `ui-safety.ts`, against a list of exact strings that
 * may occur, each with its reason.
 *
 * Styles: `src/ui/styles.css` is compiled by Tailwind (`@tailwindcss/node`,
 * the way its Vite plugin does it) for the class names in the sources of
 * `src/ui` that the bundler read, and for nothing else in the repository.
 *
 * Fonts: the `@font-face` rules of `EMBEDDED_FONTS` are generated here from
 * the fontsource packages' own CSS, each woff2 file embedded as a
 * `data:font/woff2;base64,...` URL, and put in front of the compiled styles in
 * the localhost page's stylesheet only. Its CSP allows `font-src data:` and no
 * other font source (I4), so no request is ever made for a font. The MCP App
 * embeds no font: a host following the MCP Apps default CSP (no `font-src`)
 * would block them, so its stylesheet is the compiled styles alone and its
 * stacks fall through to the system fonts. The font files are recorded with the
 * bundler's inputs, so a changed font file changes the hash.
 *
 * Output:
 * - LOCAL_SCRIPT / STYLES: inlined by `renderLocalPage` under the server's
 *   per-response nonce. STYLES is the generated `@font-face` rules followed
 *   by the compiled styles.
 * - MCP_APP_HTML: the complete `ui://secrets/intake` document, with the
 *   compiled styles without the fonts, and its own `<meta>` CSP that allows
 *   exactly its one script and one style by hash.
 */
import { createHash } from "node:crypto"
import { mkdirSync, readFileSync, writeFileSync } from "node:fs"
import { extname, join, relative, resolve } from "node:path"
import { compile, optimize } from "@tailwindcss/node"
import { Scanner } from "@tailwindcss/oxide"
import { APP_ELEMENT_ID } from "../src/ui/ids.ts"
import { requirePinnedBun } from "./bun-runtimes.ts"
import { repoRoot } from "./repo-root.ts"
import { bundleProblems, escapeEmptyScriptLiteral, sourceProblems } from "./ui-safety.ts"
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
    conditions: ["production"],
    jsx: { runtime: "automatic", development: false },
    format: "iife",
    minify: true,
    sourcemap: "none",
    define: {
      "process.env.NODE_ENV": '"production"',
      // React's production build still reports every render to a devtools
      // extension's global hook. Without the name, that code is dropped.
      __REACT_DEVTOOLS_GLOBAL_HOOK__: "undefined",
    },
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
  return { code: escapeEmptyScriptLiteral((await output.text()).trim()), inputs }
}

/**
 * `src/ui/styles.css` compiled for the class names in `sources` (repo-relative
 * paths), minified, without comments; and every stylesheet file it was built
 * from. The candidates are sorted, so the output depends only on their set.
 */
const compileStyles = async (sources: ReadonlyArray<string>) => {
  const entry = "src/ui/styles.css"
  const authored = readFileSync(join(repoRoot, entry), "utf8")
  // Only the build declares fonts, and only the ones it embeds.
  if (/@font-face/i.test(authored.replaceAll(/\/\*[\s\S]*?\*\//g, ""))) {
    throw new Error("build-ui: styles.css declares a font")
  }
  const files = new Set([entry])
  const compiler = await compile(authored, {
    base: join(repoRoot, "src/ui"),
    onDependency: (path) => void files.add(relative(repoRoot, path)),
  })
  const candidates = new Scanner({}).scanFiles(
    sources.map((path) => ({
      content: readFileSync(join(repoRoot, path), "utf8"),
      extension: extname(path).slice(1),
    })),
  )
  const { code } = optimize(compiler.build(candidates.sort()), { minify: true })
  // Tailwind's license banner: its notice is in THIRD_PARTY_NOTICES.md.
  return { css: code.replace(/^\/\*! tailwindcss [^*]*\*\//, "").trim(), files: [...files] }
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
    /__REACT_DEVTOOLS/,
  ]
  for (const pattern of patterns) {
    if (pattern.test(joined)) throw new Error(`build-ui: ${label} contains ${pattern}`)
  }
}

/**
 * The only way a stylesheet may fetch anything is through its embedded fonts:
 * with `allowFonts`, every `url(` must be `url(data:font/woff2;base64,...)`;
 * without (the MCP App), no `url(` at all. The text is read from left to
 * right as CSS does: a backslash with the ASCII punctuation after it (how a
 * class such as `.sm\:p-5` is written) cannot spell a name and is replaced,
 * and so is a string (a quoted string fetches nothing on its own; `url(`
 * before it stays visible). In what is left, any `url(`, `src(`, image
 * function or `@import` fails the build, and so does whatever could hide one:
 * any other escape (`\75`, `\u` and a line break's could spell `url`), a
 * comment, or a quote without its end. So does any control character but a
 * tab and LF, wherever it is: CR and form feed are line breaks to CSS too, so
 * a string would end there and not where this check thinks. Self-contained, plain JS in the body
 * (the red-team suite extracts and runs it).
 */
const assertStylesSafe = (label: string, text: string, allowFonts: boolean) => {
  // oxlint-disable-next-line no-control-regex -- control characters are what it refuses
  const control = /[\0-\x08\x0b-\x1f\x7f]/
  if (control.test(text)) throw new Error(`build-ui: ${label} contains ${control}`)
  const rest = (
    allowFonts ? text.replace(/url\(data:font\/woff2;base64,[A-Za-z0-9+/]+={0,2}\)/g, "") : text
  ).replace(/\\[!-/:-@[-`{-~]|"(?:[^"\\\n]|\\[^\n])*"|'(?:[^'\\\n]|\\[^\n])*'/g, "_")
  const patterns = [
    /url\s*\(/i,
    /\bsrc\s*\(/i,
    /image-set|\bimage\s*\(|cross-fade|\belement\s*\(/i,
    /@import|@namespace/i,
    /\\/,
    /\/\*/,
    /["']/,
  ]
  for (const pattern of patterns) {
    if (pattern.test(rest)) throw new Error(`build-ui: ${label} contains ${pattern}`)
  }
}

/** Our own sources and the libraries' code, against `ui-safety.ts`. */
const assertScriptsSafe = (label: string, { code, inputs }: Bundle) => {
  const problems = inputs
    .filter((path) => path.startsWith("src/"))
    .flatMap((path) =>
      sourceProblems(readFileSync(join(repoRoot, path), "utf8")).map((p) => `${path}: ${p}`),
    )
  problems.push(...bundleProblems(code))
  if (problems.length > 0) throw new Error(`build-ui: ${label} contains ${problems.join("; ")}`)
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
  // Public Sans Variable (weights 100-900): all text but `--font-mono`.
  { pkg: "@fontsource-variable/public-sans", face: "public-sans-latin-wght-normal" },
  { pkg: "@fontsource-variable/public-sans", face: "public-sans-latin-ext-wght-normal" },
  // --- Roboto Mono Variable (weights 100-700): `--font-mono` (names, commands,
  // paths, values). To drop it: remove this entry, its family from `--font-mono`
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
  requirePinnedBun("build-ui")
  const localBundle = await bundle("src/ui/local/main.ts")
  const local = localBundle.code
  assertInlineSafe("local bundle", local, "script")
  assertNoEval("local bundle", local)
  assertScriptsSafe("local bundle", localBundle)

  const appBundle = await bundle("src/ui/mcp/main.ts")
  const app = appBundle.code
  assertInlineSafe("MCP App bundle", app, "script")
  assertNoEval("MCP App bundle", app)
  assertScriptsSafe("MCP App bundle", appBundle)
  if (/\bfetch\b|\bXMLHttpRequest\b|\bWebSocket\b|\bEventSource\b|\bsendBeacon\b/.test(app)) {
    throw new Error("build-ui: the MCP App bundle must not make requests of its own")
  }

  const scripts = new Set([...localBundle.inputs, ...appBundle.inputs])
  const compiled = await compileStyles(
    [...scripts].filter((path) => path.startsWith("src/ui/")).sort(),
  )
  // The MCP App's stylesheet: no font and no url() at all.
  const appStyles = compiled.css
  assertInlineSafe("App styles", appStyles, "style")
  assertStylesSafe("App styles", appStyles, false)
  // The localhost page's: the embedded fonts, then the same styles.
  const fonts = embedFonts()
  const styles = `${fonts.css}\n${appStyles}`
  assertInlineSafe("styles", styles, "style")
  assertStylesSafe("styles", styles, true)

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

  const bundled = [...new Set([...scripts, ...compiled.files, ...fonts.files])].sort()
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

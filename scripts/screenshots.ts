/**
 * Screenshots of the localhost intake form for the README and the docs site,
 * written to docs/src/assets/screenshots/ (each in light and dark):
 *
 *   intake-form.png            the default setup (local store only): one
 *                              hidden value typed in, the lifetime choice
 *   intake-form-multiline.png  the same after a value of several lines was
 *                              pasted ("Hidden value, N lines")
 *   intake-form-stores.png     both stores enabled (local,onepassword):
 *                              the store choice
 *
 * Run from the repository root:
 *
 *   bun run docs:screenshots   (or: bun scripts/screenshots.ts)
 *
 * Nothing needs to run first: the script builds the UI bundle itself
 * (`bun scripts/build-ui.ts`). It needs the headless Chromium the browser
 * tests use (`bunx playwright-core install chromium-headless-shell`; see
 * test/support/ui/browser.ts).
 *
 * Real pixels: each picture is the real `secrets mcp` (from source, or
 * `SECRETS_BIN`), started by the e2e harness (`startServer`) with its own
 * private 0700 XDG_RUNTIME_DIR and HOME in a temp directory and the fake
 * `op` first on PATH, asked for a secret over MCP in URL mode; the page at
 * the URL it gives is opened in headless Chromium and filled as a user
 * would. Values are canaries (`makeCanary`), never shown: nothing clicks
 * Show, and nothing is submitted. The harness's transcript check (no
 * canary on stdout, stderr or any `op` argv) runs after each picture, and
 * the temp directories are removed.
 *
 * Before each picture the script proves the bundled fonts drew it (see
 * `proveFonts`): every text under the form drawn with the embedded Public
 * Sans or Roboto Mono (asked of Chromium itself over the DevTools
 * protocol), both families loaded, no CSP violation, nothing on the
 * console, no request but the page's own. A picture in a fallback font is never written.
 *
 * Exits non-zero on any failure.
 */
import { spawnSync } from "node:child_process"
import { mkdirSync } from "node:fs"
import { join } from "node:path"
import type { Page } from "playwright-core"
import { makeCanary } from "../test/support/canary.ts"
import { SESSION_PROTOCOL } from "../test/support/e2e/client.ts"
import {
  type E2EProvider,
  finishServers,
  startServer,
  waitFor,
} from "../test/support/e2e/harness.ts"
import {
  browser,
  bundledFontProblems,
  closeBrowser,
  frameViolations,
  offered,
  recordViolations,
  storeSelect,
} from "../test/support/ui/browser.ts"
import { repoRoot } from "./repo-root.ts"

const OUT_DIR = join(repoRoot, "docs", "src", "assets", "screenshots")

/** CSS pixels; the form itself is 32rem wide, centred. */
const VIEWPORT = { width: 820, height: 1400 } as const
/** Page background kept around the form, in CSS pixels. */
const PADDING = 24

const fail = (message: string): never => {
  console.error(`screenshots: ${message}`)
  process.exit(1)
}

interface Shot {
  /** The file name without `.png`; `-dark` is added for the dark picture. */
  readonly file: string
  readonly providers: ReadonlyArray<E2EProvider>
  readonly name: string
  readonly reason: string
  /** The value: one line, or several (pasted, as a user would). */
  readonly value: () => string
}

/** A value of several lines built from canaries: 12 lines, none shaped like a real key. */
const multilineValue = (): string =>
  `${Array.from({ length: 12 }, (_, i) => (i === 0 ? makeCanary() : `y${makeCanary()}`)).join("\n")}\n`

const SHOTS: ReadonlyArray<Shot> = [
  {
    file: "intake-form",
    providers: ["local"],
    name: "NPM_TOKEN",
    reason: "Publish the package to the npm registry.",
    value: () => makeCanary(),
  },
  {
    file: "intake-form-multiline",
    providers: ["local"],
    name: "DEPLOY_KEY",
    reason: "Deploy the site to the staging server over SSH.",
    value: multilineValue,
  },
  {
    file: "intake-form-stores",
    providers: ["local", "onepassword"],
    name: "NPM_TOKEN",
    reason: "Publish the package to the npm registry.",
    value: () => makeCanary(),
  },
]

/** Types (or pastes) `value` into the form's value field, then moves focus away. */
const enterValue = async (page: Page, value: string): Promise<void> => {
  const input = page.getByLabel("value", { exact: true })
  if (value.replace(/\n+$/, "").includes("\n")) {
    // As test/support/e2e/local-store.ts does: typing would drop the line breaks.
    await page.context().grantPermissions(["clipboard-read", "clipboard-write"], {
      origin: new URL(page.url()).origin,
    })
    await page.evaluate((text) => navigator.clipboard.writeText(text), value)
    await input.focus()
    await page.keyboard.press("ControlOrMeta+V")
    await page.locator(".multiline-summary").waitFor()
  } else {
    await input.fill(value)
    if ((await input.getAttribute("type")) !== "password") fail("the value field is not hidden")
  }
  await page.evaluate(() => {
    const active = document.activeElement
    if (active instanceof HTMLElement) active.blur()
  })
}

/**
 * Fails unless the bundled fonts drew the form: `bundledFontProblems`
 * (Chromium's own record of the fonts it drew each element's text with, and
 * `document.fonts`), no CSP violation, nothing on the console (a blocked
 * font is reported there), and no request but the page's own.
 */
const proveFonts = async (
  page: Page,
  url: string,
  messages: ReadonlyArray<string>,
  requests: ReadonlyArray<string>,
): Promise<void> => {
  await page.evaluate(() => document.fonts.ready)
  const problems = await bundledFontProblems(page.mainFrame(), ".intake")
  problems.push(...(await frameViolations(page.mainFrame())).map((v) => `CSP violation: ${v}`))
  problems.push(...messages.map((line) => `console: ${line.slice(0, 200)}`))
  const own = new Set([`GET ${url}`, `POST ${url}/hello`, `GET ${new URL(url).origin}/favicon.ico`])
  problems.push(...requests.filter((r) => !own.has(r)).map((r) => `request: ${r.slice(0, 200)}`))
  if (problems.length > 0) {
    fail(`the bundled fonts did not draw the form:\n  ${problems.join("\n  ")}`)
  }
}

/** One picture per color scheme of the form at `url`. */
const capture = async (url: string, shot: Shot): Promise<void> => {
  const value = shot.value()
  for (const colorScheme of ["light", "dark"] as const) {
    const context = await (
      await browser()
    ).newContext({
      viewport: VIEWPORT,
      deviceScaleFactor: 2,
      colorScheme,
      locale: "en-US",
      timezoneId: "UTC",
      reducedMotion: "reduce",
    })
    try {
      await context.addInitScript(recordViolations)
      const page = await context.newPage()
      const messages: Array<string> = []
      const requests: Array<string> = []
      page.on("console", (message) => messages.push(`${message.type()}: ${message.text()}`))
      page.on("pageerror", (error) => messages.push(`pageerror: ${error.message}`))
      context.on("request", (request) => requests.push(`${request.method()} ${request.url()}`))
      await page.goto(url)
      await page.getByRole("heading", { level: 1 }).waitFor()
      await page.getByRole("button", { name: "Store secret" }).waitFor()
      await enterValue(page, value)
      if (shot.providers.includes("onepassword")) {
        if (!(await offered(storeSelect(page))).includes("1Password")) fail("no store choice")
      }
      // Never a revealed value: every secret field is still hidden.
      if ((await page.getByRole("button", { name: /^Hide\b/ }).count()) !== 0) {
        fail("a value is shown")
      }
      await proveFonts(page, url, messages, requests)
      const box = await page.locator(".intake").boundingBox()
      if (box === null) return fail("the form is not visible")
      if (box.y + box.height + PADDING > VIEWPORT.height)
        fail("the form is taller than the viewport")
      const path = join(OUT_DIR, `${shot.file}${colorScheme === "dark" ? "-dark" : ""}.png`)
      await page.screenshot({
        path,
        clip: {
          x: Math.max(0, Math.floor(box.x - PADDING)),
          y: Math.max(0, Math.floor(box.y - PADDING)),
          width: Math.ceil(box.width + 2 * PADDING),
          height: Math.ceil(box.height + 2 * PADDING),
        },
      })
      console.error(`screenshots: wrote ${path.slice(repoRoot.length + 1)}`)
    } finally {
      await context.close()
    }
  }
}

const run = async (shot: Shot): Promise<void> => {
  let url = ""
  const server = await startServer({
    providers: shot.providers,
    elicitation: {
      modes: ["form", "url"],
      answers: [
        (params) => {
          url = (params as { url: string }).url
          return { action: "accept" }
        },
      ],
    },
  })
  // Never answered: the form is not submitted, and the call ends with the server.
  const pending = server
    .callTool("secret_request", { name: shot.name, reason: shot.reason })
    .catch(() => undefined)
  try {
    if (!(await waitFor(() => url !== "", 15_000))) fail("the server gave no intake URL")
    await capture(url, shot)
  } finally {
    const problems = await finishServers(SESSION_PROTOCOL)
    await pending
    if (problems.length > 0) fail(`server check failed:\n  ${problems.join("\n  ")}`)
  }
}

const main = async (): Promise<void> => {
  const built = spawnSync(process.execPath, ["scripts/build-ui.ts"], {
    cwd: repoRoot,
    stdio: "inherit",
  })
  if (built.status !== 0) fail("bun scripts/build-ui.ts failed")
  mkdirSync(OUT_DIR, { recursive: true })
  try {
    for (const shot of SHOTS) await run(shot)
  } finally {
    await closeBrowser()
  }
}

main().then(
  () => process.exit(0),
  (error: unknown) => fail(error instanceof Error ? (error.stack ?? error.message) : String(error)),
)

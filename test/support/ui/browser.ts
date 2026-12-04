/**
 * Real-browser helpers for the intake UI tests: one headless Chromium per
 * test file (playwright-core, using the browser Playwright installed under
 * ~/.cache/ms-playwright), and a recorder for console output and CSP
 * violations of every frame.
 */
import { existsSync } from "node:fs"
import { homedir } from "node:os"
import { join } from "node:path"
import { type Browser, type BrowserContext, chromium, type Frame, type Page } from "playwright-core"

let shared: Promise<Browser> | undefined

/**
 * Launches (once per test file) headless Chromium.
 *
 * Needs the browser from `bunx playwright-core install chromium-headless-shell`
 * (its revision must match the pinned playwright-core) and the browser's
 * system libraries: with root, `bunx playwright-core install-deps chromium`;
 * without, `sh scripts/setup-browser-libs.sh`, which unpacks them into
 * `~/.cache/secrets-browser-libs` (or `$SECRETS_BROWSER_LIBS`). When that
 * directory exists, its libraries and fontconfig file are used.
 */
export const browser = (): Promise<Browser> => {
  shared ??= chromium.launch({ headless: true, env: browserEnv() })
  return shared
}

const browserEnv = (): Record<string, string> => {
  const env: Record<string, string> = {}
  for (const [key, value] of Object.entries(process.env)) if (value !== undefined) env[key] = value
  const dir = env.SECRETS_BROWSER_LIBS || join(homedir(), ".cache", "secrets-browser-libs")
  const libs = join(dir, "root", "usr", "lib", "x86_64-linux-gnu")
  if (existsSync(libs)) {
    env.LD_LIBRARY_PATH = [libs, env.LD_LIBRARY_PATH].filter(Boolean).join(":")
  }
  const fonts = join(dir, "fonts.conf")
  if (env.FONTCONFIG_FILE === undefined && existsSync(fonts)) env.FONTCONFIG_FILE = fonts
  return env
}

export const closeBrowser = async (): Promise<void> => {
  if (shared === undefined) return
  const b = await shared
  shared = undefined
  await b.close()
}

export interface Recorded {
  /** Every console message of the page and its frames, as `type: text`. */
  readonly console: Array<string>
  /** Every `securitypolicyviolation` seen in any frame, as `directive blocked-uri`. */
  readonly violations: () => Promise<Array<string>>
  readonly page: Page
  readonly context: BrowserContext
  readonly close: () => Promise<void>
}

/**
 * A fresh context and page that records console output and CSP violations.
 * The violation listener is injected through the DevTools protocol, which CSP
 * does not apply to, so it sees violations without weakening the policy.
 */
export const openPage = async (): Promise<Recorded> => {
  const context = await (await browser()).newContext()
  await context.addInitScript(() => {
    const store: Array<string> = []
    Object.defineProperty(window, "__cspViolations", { value: store })
    document.addEventListener("securitypolicyviolation", (event) => {
      store.push(`${event.effectiveDirective} ${event.blockedURI}`)
    })
  })
  const page = await context.newPage()
  const consoleMessages: Array<string> = []
  page.on("console", (message) => consoleMessages.push(`${message.type()}: ${message.text()}`))
  page.on("pageerror", (error) => consoleMessages.push(`pageerror: ${error.message}`))
  return {
    console: consoleMessages,
    page,
    context,
    violations: async () => {
      const all: Array<string> = []
      for (const frame of page.frames()) {
        try {
          all.push(
            ...(await frame.evaluate(() => [
              ...((window as unknown as { __cspViolations?: Array<string> }).__cspViolations ?? []),
            ])),
          )
        } catch {
          all.push(`unreadable frame ${frame.url()}`)
        }
      }
      return all
    },
    close: () => context.close(),
  }
}

/** Everything a frame stores or shows that a value could leak into after submit. */
export const frameSurfaces = (frame: Frame | Page) =>
  frame.evaluate(() => ({
    url: location.href,
    html: document.documentElement.outerHTML,
    text: document.documentElement.textContent ?? "",
    inputValues: Array.from(document.querySelectorAll("input")).map((input) => input.value),
    localStorage: JSON.stringify({ ...localStorage }),
    sessionStorage: JSON.stringify({ ...sessionStorage }),
    cookie: document.cookie,
    historyState: JSON.stringify(history.state),
    historyLength: history.length,
    resources: performance.getEntriesByType("resource").map((entry) => entry.name),
  }))

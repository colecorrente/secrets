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
  /** Every request any frame made (`METHOD url`), and every WebSocket opened (`WS url`). */
  readonly requests: Array<string>
  /**
   * Uses of forbidden APIs in one frame (see `installGuards`), as labels such
   * as `localStorage` or `history.pushState`. Tests of our own documents
   * expect `[]`.
   */
  readonly touches: (frame?: Frame) => Promise<Array<string>>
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
  await context.addInitScript(installGuards)
  const page = await context.newPage()
  const consoleMessages: Array<string> = []
  const requests: Array<string> = []
  page.on("console", (message) => consoleMessages.push(`${message.type()}: ${message.text()}`))
  page.on("pageerror", (error) => consoleMessages.push(`pageerror: ${error.message}`))
  context.on("request", (request) => requests.push(`${request.method()} ${request.url()}`))
  page.on("websocket", (socket) => requests.push(`WS ${socket.url()}`))
  return {
    console: consoleMessages,
    requests,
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
    touches: async (frame = page.mainFrame()) => {
      try {
        return await frame.evaluate(() => [
          ...((window as unknown as { __guardTouches?: Array<string> }).__guardTouches ?? [
            "guards missing",
          ]),
        ])
      } catch {
        return [`unreadable frame ${frame.url()}`]
      }
    },
    close: () => context.close(),
  }
}

/**
 * Runs in every frame before any page script (an init script). Wraps the
 * APIs our documents must never use, so that using them, however the code
 * spells it (`window["local"+"Storage"]`, `Reflect.get`, an indirect eval),
 * is recorded in `window.__guardTouches`. Behaviour is otherwise unchanged
 * (the call still happens), so the test sees the use rather than a broken
 * page. Calls from Playwright's own evaluation scripts are not counted, and
 * the test helpers read storage through `__guardPaused` as well.
 *
 * Guarded: localStorage, sessionStorage, indexedDB, caches, cookieStore,
 * openDatabase, navigator.storage, document.cookie (get and set),
 * history.pushState/replaceState, writes to window.name, eval, Function
 * (also via `Function.prototype.constructor`), XMLHttpRequest, WebSocket,
 * EventSource, navigator.sendBeacon, window.open, Worker, SharedWorker,
 * navigator.serviceWorker.
 */
const installGuards = () => {
  const touched: Array<string> = []
  let paused = 0
  Object.defineProperty(window, "__guardTouches", { value: touched })
  Object.defineProperty(window, "__guardPaused", {
    value: <T>(fn: () => T): T => {
      paused++
      try {
        return fn()
      } finally {
        paused--
      }
    },
  })
  // Playwright's own `evaluate` calls the page's `eval` directly from its
  // `UtilityScript.evaluate`; that call is the test, not the page.
  const fromTest = () =>
    /\n\s+at wrapped \([^\n]*\n\s+at UtilityScript\.evaluate \(/.test(new Error().stack ?? "")
  const note = (label: string) => {
    if (paused === 0 && !fromTest()) touched.push(label)
  }
  const ownerOf = (start: object, prop: string): object | undefined => {
    for (let o: object | null = start; o !== null; o = Object.getPrototypeOf(o)) {
      if (Object.getOwnPropertyDescriptor(o, prop) !== undefined) return o
    }
    return undefined
  }
  const guardGetter = (start: object, prop: string, label: string, guardSet = false) => {
    const owner = ownerOf(start, prop)
    if (owner === undefined) return
    const d = Object.getOwnPropertyDescriptor(owner, prop)
    if (d === undefined || !d.configurable) return
    const get = d.get
    const set = d.set
    const replaced: PropertyDescriptor = { configurable: true, enumerable: d.enumerable ?? false }
    if (get !== undefined) {
      replaced.get = function (this: unknown) {
        note(label)
        return get.call(this)
      }
    }
    if (set !== undefined) {
      replaced.set = function (this: unknown, value: unknown) {
        note(guardSet ? `${label} (write)` : label)
        set.call(this, value)
      }
    }
    Object.defineProperty(owner, prop, replaced)
  }
  const guardSetter = (start: object, prop: string, label: string) => {
    const owner = ownerOf(start, prop)
    if (owner === undefined) return
    const d = Object.getOwnPropertyDescriptor(owner, prop)
    if (d === undefined || !d.configurable || d.set === undefined) return
    const set = d.set
    const replaced: PropertyDescriptor = {
      configurable: true,
      enumerable: d.enumerable ?? false,
      set(this: unknown, value: unknown) {
        note(label)
        set.call(this, value)
      },
    }
    if (d.get !== undefined) replaced.get = d.get
    Object.defineProperty(owner, prop, replaced)
  }
  const guardMethod = (owner: object | undefined, prop: string, label: string) => {
    if (owner === undefined) return
    const original = (owner as Record<string, unknown>)[prop]
    if (typeof original !== "function") return
    const wrapped = function (this: unknown, ...args: Array<unknown>) {
      note(label)
      return (original as (...a: Array<unknown>) => unknown).apply(this, args)
    }
    Object.defineProperty(owner, prop, { configurable: true, writable: true, value: wrapped })
  }
  const guardConstructor = (prop: string) => {
    const original = (window as unknown as Record<string, unknown>)[prop]
    if (typeof original !== "function") return
    const Original = original as new (...a: Array<unknown>) => object
    const wrapped = new Proxy(Original, {
      construct(target, args, newTarget) {
        note(prop)
        return Reflect.construct(target, args, newTarget)
      },
      apply(target, self, args) {
        note(prop)
        return Reflect.apply(target as unknown as (...a: Array<unknown>) => unknown, self, args)
      },
    })
    Object.defineProperty(window, prop, { configurable: true, writable: true, value: wrapped })
    return wrapped
  }

  for (const prop of [
    "localStorage",
    "sessionStorage",
    "indexedDB",
    "caches",
    "cookieStore",
    "openDatabase",
  ]) {
    guardGetter(window, prop, prop)
  }
  guardGetter(navigator, "storage", "navigator.storage")
  guardGetter(navigator, "serviceWorker", "navigator.serviceWorker")
  guardGetter(document, "cookie", "document.cookie", true)
  guardMethod(History.prototype, "pushState", "history.pushState")
  guardMethod(History.prototype, "replaceState", "history.replaceState")
  guardSetter(window, "name", "window.name (write)")
  guardMethod(window, "eval", "eval")
  guardMethod(Navigator.prototype, "sendBeacon", "navigator.sendBeacon")
  guardMethod(window, "open", "window.open")
  for (const prop of ["XMLHttpRequest", "WebSocket", "EventSource", "Worker", "SharedWorker"]) {
    guardConstructor(prop)
  }
  const GuardedFunction = guardConstructor("Function")
  if (GuardedFunction !== undefined) {
    // oxlint-disable-next-line eslint/no-extend-native -- the guard replaces it on purpose
    Object.defineProperty(Function.prototype, "constructor", {
      configurable: true,
      writable: true,
      value: GuardedFunction,
    })
  }
}

/**
 * Everything a frame stores or shows that a value could leak into after
 * submit. Reads storage with the guards paused (see `installGuards`).
 */
export const frameSurfaces = (frame: Frame | Page) =>
  frame.evaluate(() => {
    const paused =
      (window as unknown as { __guardPaused?: <T>(fn: () => T) => T }).__guardPaused ??
      (<T>(fn: () => T) => fn())
    return paused(() => ({
      url: location.href,
      html: document.documentElement.outerHTML,
      text: document.documentElement.textContent ?? "",
      // Text inputs and textareas (I9: a multi-line field's value is in one only while shown).
      inputValues: [
        ...Array.from(document.querySelectorAll("input"))
          .filter((input) => input.type !== "checkbox")
          .map((input) => input.value),
        ...Array.from(document.querySelectorAll("textarea")).map((area) => area.value),
      ],
      localStorage: JSON.stringify({ ...localStorage }),
      sessionStorage: JSON.stringify({ ...sessionStorage }),
      cookie: document.cookie,
      windowName: window.name,
      historyState: JSON.stringify(history.state),
      historyLength: history.length,
      resources: performance.getEntriesByType("resource").map((entry) => entry.name),
    }))
  })

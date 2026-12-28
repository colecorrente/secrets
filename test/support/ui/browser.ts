/**
 * Real-browser helpers for the intake UI tests: one headless browser per engine
 * and test file (playwright-core, using the browsers Playwright installed under
 * ~/.cache/ms-playwright), and a recorder for console output and CSP
 * violations of every frame.
 */
import { existsSync } from "node:fs"
import { homedir } from "node:os"
import { join } from "node:path"
import {
  type Browser,
  type BrowserContext,
  type CDPSession,
  chromium,
  firefox,
  type Frame,
  type Locator,
  type Page,
  webkit,
} from "playwright-core"
import type { TestContext } from "vitest"

/**
 * A host name that reaches this machine but is no trustworthy origin, unlike
 * `localhost`: a document served from it over HTTP is outside a secure
 * context, so it has no WebCrypto. Chromium only.
 */
export const INSECURE_HOSTNAME = "app.insecure.test"

const ENGINES = { chromium, firefox, webkit } as const

/**
 * The browser engine a test runs in. Every browser test uses Chromium, the
 * default everywhere below; the other two run the smoke tests of what the
 * engines do differently (`src/ui/engines.browser.test.ts`). WebKit is
 * Safari's engine.
 */
export type Engine = keyof typeof ENGINES

const running = new Map<Engine, Promise<Browser>>()
const chromiumArgs = [`--host-resolver-rules=MAP ${INSECURE_HOSTNAME} 127.0.0.1`]

/**
 * Gives every site a process of its own in this test file's Chromium, as
 * desktop Chrome does (the headless shell does not): the MCP App's frame then
 * has a JavaScript heap and a DevTools session of its own. Call it before the
 * first `browser()`.
 */
export const isolateSites = (): void => {
  if (running.has("chromium")) throw new Error("isolateSites: the browser is already running")
  chromiumArgs.push("--site-per-process")
}

/**
 * Launches (once per test file and engine) a headless browser.
 *
 * Needs the browser from `bunx playwright-core install chromium-headless-shell`
 * (or `firefox`, `webkit`; its revision must match the pinned playwright-core)
 * and the browser's system libraries: with root,
 * `bunx playwright-core install-deps chromium` (or `firefox`, `webkit`);
 * without, for Chromium, `sh scripts/setup-browser-libs.sh`, which unpacks
 * them into `~/.cache/secrets-browser-libs` (or `$SECRETS_BROWSER_LIBS`).
 * When that directory exists, its libraries and fontconfig file are used.
 */
export const browser = (engine: Engine = "chromium"): Promise<Browser> => {
  let launched = running.get(engine)
  if (launched === undefined) {
    launched = ENGINES[engine].launch({
      headless: true,
      args: engine === "chromium" ? chromiumArgs : [],
      env: browserEnv(),
    })
    running.set(engine, launched)
  }
  return launched
}

/** The engines `skipWithout` has said are missing, so each is said once per test file. */
const saidMissing = new Set<Engine>()

/**
 * Skips the running test, saying why, when `engine` is not installed on this
 * machine. Never Chromium, which every browser test needs, and never in CI
 * (`CI` is set): there the launch fails the test. An engine that is installed
 * but does not start fails the test too.
 */
export const skipWithout = (engine: Engine, context: TestContext): void => {
  if (engine === "chromium" || (process.env.CI ?? "") !== "") return
  if (existsSync(ENGINES[engine].executablePath())) return
  const reason = `${engine} is not installed: bunx playwright-core install ${engine} (docs/testing.md, "Browser tests")`
  // Vitest prints a skipped test's reason with `--reporter verbose` only.
  if (!saidMissing.has(engine)) console.warn(`Skipped: ${reason}`)
  saidMissing.add(engine)
  context.skip(reason)
}

/** The environment a browser starts in: with the unpacked system libraries, if there are any. */
export const browserEnv = (): Record<string, string> => {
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

/** Closes every browser this test file launched. */
export const closeBrowser = async (): Promise<void> => {
  const launched = [...running.values()]
  running.clear()
  await Promise.all(launched.map(async (b) => (await b).close()))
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
 * A fresh context and page, in `engine`, that records console output and CSP
 * violations. The violation listener is injected through the browser's
 * debugging protocol, which CSP does not apply to, so it sees violations
 * without weakening the policy.
 */
export const openPage = async (engine: Engine = "chromium"): Promise<Recorded> => {
  const context = await (await browser(engine)).newContext()
  await context.addInitScript(recordViolations)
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
      for (const frame of page.frames()) all.push(...(await frameViolations(frame)))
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
 * An init script (`context.addInitScript(recordViolations)`): records every
 * `securitypolicyviolation` of every frame as `directive blocked-uri` in
 * `window.__cspViolations`, read by `frameViolations`.
 */
export const recordViolations = () => {
  const store: Array<string> = []
  Object.defineProperty(window, "__cspViolations", { value: store })
  document.addEventListener("securitypolicyviolation", (event) => {
    store.push(`${event.effectiveDirective} ${event.blockedURI}`)
  })
}

/** The violations `recordViolations` saw in `frame`. */
export const frameViolations = async (frame: Frame): Promise<Array<string>> => {
  try {
    return await frame.evaluate(() => [
      ...((window as unknown as { __cspViolations?: Array<string> }).__cspViolations ?? [
        "violation recorder missing",
      ]),
    ])
  } catch {
    return [`unreadable frame ${frame.url()}`]
  }
}

/** Font families the localhost page embeds (`scripts/build-ui.ts`), as declared in CSS. */
export const BUNDLED_FONT_FAMILIES = ["Public Sans Variable", "Roboto Mono Variable"] as const

/**
 * The family names inside the embedded font files, as Chromium reports what
 * it drew with. The Public Sans file names its family after its default
 * instance, "Public Sans Thin"; the weight axis still draws every weight the
 * stylesheet asks for.
 */
export const TEXT_FONT = "Public Sans Thin"
export const MONO_FONT = "Roboto Mono"

/** One font Chromium drew some of an element's own text with. */
export interface FontUse {
  /** The element's tag; a secret's name, which has a class for it, as `bdi.secret-name`. */
  readonly element: string
  /** The family name inside the font file (`Public Sans Thin`, `Roboto Mono`, `DejaVu Sans`). */
  readonly family: string
  /** A web font (`@font-face`), not one installed on the machine. */
  readonly custom: boolean
  readonly glyphs: number
}

interface CdpNode {
  readonly nodeId: number
  readonly nodeType: number
  readonly localName?: string
  readonly attributes?: ReadonlyArray<string>
  readonly children?: ReadonlyArray<CdpNode>
  readonly shadowRoots?: ReadonlyArray<CdpNode>
  readonly contentDocument?: CdpNode
  readonly documentURL?: string
}

/** A DevTools session that reaches `frame`'s document: its own when it is out of process. */
const sessionFor = async (frame: Frame): Promise<CDPSession> => {
  const context = frame.page().context()
  if (frame !== frame.page().mainFrame()) {
    try {
      return await context.newCDPSession(frame)
    } catch {
      // An in-process frame is part of its page's session.
    }
  }
  return context.newCDPSession(frame.page())
}

/**
 * The fonts Chromium actually drew the text of `selector` and every element
 * under it with, including the text inside form controls (their user-agent
 * shadow trees): `CSS.getPlatformFontsForNode` over the DevTools protocol,
 * which reports what the text was rendered with, not what CSS declares. A
 * face that is declared, or even loaded, but not used is not in it.
 */
export const renderedFonts = async (frame: Frame, selector: string): Promise<Array<FontUse>> => {
  const session = await sessionFor(frame)
  try {
    await session.send("DOM.enable")
    await session.send("CSS.enable")
    const { root } = (await session.send("DOM.getDocument", { depth: -1, pierce: true })) as {
      root: CdpNode
    }
    // The frame's document: the root, or an iframe's content document (pierce).
    const documentOf = (node: CdpNode): CdpNode | undefined => {
      if (node.nodeType === 9 && node.documentURL === frame.url()) return node
      for (const child of [
        ...(node.children ?? []),
        ...(node.shadowRoots ?? []),
        ...(node.contentDocument ? [node.contentDocument] : []),
      ]) {
        const found = documentOf(child)
        if (found !== undefined) return found
      }
      return undefined
    }
    const doc = documentOf(root)
    if (doc === undefined) throw new Error(`renderedFonts: no document for ${frame.url()}`)
    const { nodeId } = await session.send("DOM.querySelector", { nodeId: doc.nodeId, selector })
    if (nodeId === 0) throw new Error(`renderedFonts: no ${selector}`)
    const find = (node: CdpNode): CdpNode | undefined => {
      if (node.nodeId === nodeId) return node
      for (const child of [...(node.children ?? []), ...(node.shadowRoots ?? [])]) {
        const found = find(child)
        if (found !== undefined) return found
      }
      return undefined
    }
    const start = find(doc)
    if (start === undefined) throw new Error(`renderedFonts: ${selector} not in the tree`)
    const uses: Array<FontUse> = []
    let host = "?"
    const walk = async (node: CdpNode, owner: string): Promise<void> => {
      let label = owner
      if (node.nodeType === 1) {
        const attrs = node.attributes ?? []
        const attr = (name: string) => {
          const at = attrs.indexOf(name)
          return at >= 0 && at % 2 === 0 ? attrs[at + 1] : undefined
        }
        const named = attr("class")?.split(/\s+/).includes("secret-name") === true
        label = `${node.localName ?? "?"}${named ? ".secret-name" : ""}`
        // Text inside a control's user-agent shadow tree belongs to the control.
        if (owner.startsWith("shadow:")) label = owner.slice("shadow:".length)
        const { fonts } = (await session.send("CSS.getPlatformFontsForNode", {
          nodeId: node.nodeId,
        })) as {
          fonts: ReadonlyArray<{ familyName: string; isCustomFont: boolean; glyphCount: number }>
        }
        for (const font of fonts) {
          uses.push({
            element: label,
            family: font.familyName,
            custom: font.isCustomFont,
            glyphs: font.glyphCount,
          })
        }
        host = label
      }
      for (const child of node.children ?? []) await walk(child, label)
      for (const shadow of node.shadowRoots ?? []) await walk(shadow, `shadow:${host}`)
    }
    await walk(start, "")
    return uses
  } finally {
    await session.detach().catch(() => undefined)
  }
}

/**
 * Why the bundled fonts are not what the form was drawn with (empty when
 * they are): body text must be drawn with the embedded Public Sans, the
 * `.secret-name` (`--font-mono`) with the embedded Roboto Mono, and no element
 * under `selector` with any other font, since every text the callers render
 * is Latin. Also checks that `document.fonts` has both families loaded.
 */
export const bundledFontProblems = async (frame: Frame, selector: string) => {
  const problems: Array<string> = []
  const uses = await renderedFonts(frame, selector)
  if (uses.length === 0) problems.push(`no text drawn under ${selector}`)
  for (const use of uses) {
    if (!use.custom || (use.family !== TEXT_FONT && use.family !== MONO_FONT)) {
      problems.push(
        `${use.element}: ${use.glyphs} glyphs drawn with ${use.custom ? "web" : "local"} font "${use.family}"`,
      )
    }
  }
  const of = (element: string) => uses.filter((u) => u.element === element)
  // getPlatformFontsForNode counts an element's inline descendants too: the h1 holds the name.
  const h1 = of("h1")
  if (!h1.some((u) => u.custom && u.family === TEXT_FONT)) {
    problems.push(`h1 not drawn with the embedded ${TEXT_FONT}: ${JSON.stringify(h1)}`)
  }
  const mono = of("bdi.secret-name")
  if (!mono.some((u) => u.custom && u.family === MONO_FONT)) {
    problems.push(`.secret-name not drawn with the embedded ${MONO_FONT}: ${JSON.stringify(mono)}`)
  }
  const loaded = await frame.evaluate(() =>
    [...document.fonts].filter((face) => face.status === "loaded").map((face) => face.family),
  )
  for (const family of BUNDLED_FONT_FAMILIES) {
    if (!loaded.some((name) => name.replaceAll(/["']/g, "") === family)) {
      problems.push(`document.fonts has no loaded ${family} face`)
    }
  }
  return problems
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
  // `UtilityScript.evaluate`; that call is the test, not the page. Firefox and
  // WebKit write a stack without the class; there its `evaluate` is told from
  // one of the page's by its source, which for the page's would be a URL.
  const fromTest = () => {
    const stack = new Error().stack ?? ""
    return (
      /\n\s+at wrapped \([^\n]*\n\s+at UtilityScript\.evaluate \(/.test(stack) ||
      /\nwrapped@[^\n]*\nevaluate@(?:debugger eval code:|\n)/.test(stack)
    )
  }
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

/** The form's select for the store and the one for the lifetime (I11), by their labels. */
export const storeSelect = (form: Frame | Page): Locator =>
  form.getByLabel("Where to keep it", { exact: true })
export const lifetimeSelect = (form: Frame | Page): Locator =>
  form.getByLabel("How long to keep it", { exact: true })

/** The texts of a select's options, in order. */
export const offered = (select: Locator): Promise<Array<string>> =>
  select.evaluate((el) => [...(el as HTMLSelectElement).options].map((option) => option.text))

/** The text of a select's selected option, which is what the closed select shows. */
export const chosen = (select: Locator): Promise<string | undefined> =>
  select.evaluate((el) => (el as HTMLSelectElement).selectedOptions[0]?.text)

/**
 * Everything a frame stores or shows that a value could leak into after
 * submit. Reads storage with the guards paused (see `installGuards`). A frame
 * of an opaque origin has no storage and no cookies: reading them throws.
 */
export const frameSurfaces = (frame: Frame | Page) =>
  frame.evaluate(() => {
    const paused =
      (window as unknown as { __guardPaused?: <T>(fn: () => T) => T }).__guardPaused ??
      (<T>(fn: () => T) => fn())
    const opaque = self.origin === "null"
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
      localStorage: opaque ? "none" : JSON.stringify({ ...localStorage }),
      sessionStorage: opaque ? "none" : JSON.stringify({ ...sessionStorage }),
      cookie: opaque ? "none" : document.cookie,
      windowName: window.name,
      historyState: JSON.stringify(history.state),
      historyLength: history.length,
      resources: performance.getEntriesByType("resource").map((entry) => entry.name),
    }))
  })

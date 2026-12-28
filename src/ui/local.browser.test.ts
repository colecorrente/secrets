/**
 * The built localhost page in headless Chromium, served with the real
 * headers (CSP nonce per response) by a scripted stand-in server
 * (`test/support/ui/local-server.ts`). Every test fails on any CSP
 * violation, any console output, any use of a guarded API (storage,
 * cookies, history state, window.name writes, eval/Function, other network
 * APIs) and any request but the page's own GET, hello, submit and cancel.
 *
 * The real intake server is covered in real browsers by
 * `src/ui/real-server.browser.test.ts` (Node and Bun).
 */
import type { Locator, Page } from "playwright-core"
import { afterAll, describe, expect, it } from "vitest"
import { makeCanary } from "../../test/support/canary.ts"
import { scanForLeaks } from "../../test/support/leak-scanner.ts"
import {
  bundledFontProblems,
  chosen,
  closeBrowser,
  frameSurfaces,
  lifetimeSelect,
  offered,
  openPage,
  renderedFonts,
  storeSelect,
} from "../../test/support/ui/browser.ts"
import {
  type LocalTestServer,
  type PageSpec,
  startLocalServer,
} from "../../test/support/ui/local-server.ts"

afterAll(closeBrowser)

const inTenMinutes = () => Date.now() + 10 * 60_000

const tokenPage = (overrides: Partial<PageSpec> = {}): PageSpec => ({
  name: "GITHUB_TOKEN",
  fields: ["value"],
  reason: "Deploy the site",
  expiresAt: inTenMinutes(),
  overwrite: false,
  ...overrides,
})

const loginPage = (overrides: Partial<PageSpec> = {}) =>
  tokenPage({ name: "STRIPE_LOGIN", fields: ["username", "password"], ...overrides })

/** Opens `page` of a fresh server; asserts the page stayed clean after `body`. */
const withPage = async (
  page: PageSpec,
  body: (page: Page, server: LocalTestServer) => Promise<void>,
) => {
  const server = await startLocalServer({ tok1: page })
  const recorded = await openPage()
  const dialogs: Array<string> = []
  recorded.page.on("dialog", (dialog) => {
    dialogs.push(dialog.message())
    void dialog.dismiss()
  })
  try {
    await recorded.page.goto(server.url("tok1"))
    await recorded.page.getByRole("heading", { level: 1 }).waitFor()
    await body(recorded.page, server)
    expect(await recorded.violations()).toEqual([])
    // Chrome itself logs every non-2xx fetch ("Failed to load resource"); page
    // code cannot suppress that. Anything else on the console fails the test.
    expect(
      recorded.console.filter(
        (line) =>
          !/^error: Failed to load resource: (the server responded with a status of (400|404|409|500|503) |net::ERR_)/.test(
            line,
          ),
      ),
    ).toEqual([])
    expect(dialogs).toEqual([])
    expect(server.other.filter((request) => !request.endsWith("/favicon.ico"))).toEqual([])
    // I9 at runtime: no guarded API was touched, and only the page's own requests were made.
    if (!recorded.page.isClosed()) expect(await recorded.touches()).toEqual([])
    const base = server.url("tok1")
    const allowed = new Set([
      `GET ${base}`,
      `POST ${base}`,
      `POST ${base}/hello`,
      `POST ${base}/cancel`,
    ])
    expect(recorded.requests.filter((r) => !allowed.has(r) && !r.endsWith("/favicon.ico"))).toEqual(
      [],
    )
  } finally {
    await recorded.close()
    await server.close()
  }
}

const field = (page: Page, name: string) => page.getByLabel(name, { exact: true })
const secretBox = (page: Page, name: string) =>
  page.getByRole("checkbox", { name: `Secret (${name})` })
const store = (page: Page) => page.getByRole("button", { name: /^(Store|Replace) secret$/ })
const alert = (page: Page) => page.getByRole("alert")
const radio = (page: Page, choice: string, name: string) =>
  page.getByRole("radio", { name: `${choice} (${name})` })

const LINK = {
  label: "1Password secret reference",
  prefix: "op://",
  example: "op://Private/npm/token",
} as const

const DAY = 86_400

/** The local store as the server offers it (24 hours by default, 60 s to 7 days). */
const LOCAL = {
  id: "local",
  label: "local store",
  expiry: { defaultSeconds: DAY, minSeconds: 60, maxSeconds: 7 * DAY },
  links: false,
} as const

const ONEPASSWORD = {
  id: "onepassword",
  label: "1Password",
  location: "Agents",
  links: true,
} as const

/** Both stores, the local one preselected, with linking for 1Password. */
const BOTH = {
  link: LINK,
  storage: { providers: [LOCAL, ONEPASSWORD], defaultProvider: "local" },
} as const

/** How the form names the stores, and the lifetimes it offers for the local one. */
const ON_THIS_COMPUTER = "Local store, on this computer"
const STORES = [ON_THIS_COMPUTER, "1Password"]
const LIFETIMES = ["1 hour", "24 hours", "7 days"]
const storeNote = (page: Page) => page.locator(".store-note")
const sentBody = (server: LocalTestServer, i = 0) =>
  JSON.parse(server.posts[i]!.body) as Record<string, unknown>

describe("localhost intake page (real browser, real CSP)", { timeout: 30_000 }, () => {
  it("I2/I10: authenticates the server, then submits {challenge, fields} to its own URL and leaves no value on any surface", async () => {
    const canary = makeCanary()
    const username = makeCanary("user")
    await withPage(loginPage(), async (page, server) => {
      const before = await frameSurfaces(page)
      expect(before.html).not.toContain(server.keyOf("tok1"))
      await secretBox(page, "username").click()
      await field(page, "username").fill(username)
      await field(page, "password").fill(canary)
      await store(page).click()
      await page.getByRole("heading", { name: "Stored" }).waitFor()
      expect(await page.getByText("You can close this page.").isVisible()).toBe(true)
      expect(server.hellos).toHaveLength(1)
      expect(server.hellos[0]!.url).toBe("/s/tok1/hello")
      expect(scanForLeaks(server.hellos[0]!.body)).toEqual([])
      const hello = JSON.parse(server.hellos[0]!.body) as { challenge: string }
      expect(Object.keys(hello)).toEqual(["challenge"])
      expect(hello.challenge).toMatch(/^[A-Za-z0-9_-]{43}$/)
      expect(server.posts).toHaveLength(1)
      expect(server.posts[0]!.url).toBe("/s/tok1")
      expect(server.posts[0]!.contentType).toBe("application/json")
      const sent = JSON.parse(server.posts[0]!.body) as { challenge: string; fields: unknown }
      // I11: without a storage offer the body carries no storage.
      expect(Object.keys(sent)).toEqual(["challenge", "fields"])
      expect(sent.challenge).toMatch(/^[A-Za-z0-9_-]{43}$/)
      expect(sent.challenge).not.toBe(hello.challenge)
      expect(sent.fields).toEqual({
        username: { value: username, sensitive: false },
        password: { value: canary, sensitive: true },
      })
      // The user's "not secret" choice is reflected in the final text.
      await page.getByText("You marked username as not secret").waitFor()
      const after = await frameSurfaces(page)
      expect(after.url).toBe(before.url)
      expect(after.historyLength).toBe(before.historyLength)
      expect(after.historyState).toBe("null")
      expect(after.windowName).toBe("")
      expect(after.localStorage).toBe("{}")
      expect(after.sessionStorage).toBe("{}")
      expect(after.cookie).toBe("")
      expect(after.inputValues).toEqual([])
      expect(after.html).not.toContain(server.keyOf("tok1"))
      expect(scanForLeaks(JSON.stringify(after))).toEqual([])
    })
  })

  it("I4: the embedded Public Sans and Roboto Mono draw the form's text under the page's real CSP (font-src data:), with no request for a font", async () => {
    await withPage(tokenPage(), async (page) => {
      await field(page, "value").fill(makeCanary())
      await page.getByRole("button", { name: "Store secret" }).waitFor()
      await page.evaluate(() => document.fonts.ready)
      expect(await bundledFontProblems(page.mainFrame(), ".intake")).toEqual([])
      // The input's own text (hidden: bullets) is drawn with Roboto Mono.
      const inputFonts = (await renderedFonts(page.mainFrame(), ".intake")).filter(
        (use) => use.element === "input",
      )
      expect([...new Set(inputFonts.map((use) => use.family))]).toEqual(["Roboto Mono"])
      // Fonts never fetched: no resource entry (withPage also fails on any request).
      expect(
        (await frameSurfaces(page)).resources.filter((r) => /font|woff|^data:/.test(r)),
      ).toEqual([])
    })
  })

  it("I10: http://127.0.0.1 is a secure context with WebCrypto", async () => {
    await withPage(tokenPage(), async (page) => {
      expect(
        await page.evaluate(() => ({
          secure: window.isSecureContext,
          subtle: typeof crypto.subtle?.verify,
        })),
      ).toEqual({ secure: true, subtle: "function" })
    })
  })

  for (const [label, hello] of [
    ["a wrong proof", { status: 200, body: { status: "ready" }, proof: "wrong" }],
    ["no proof", { status: 200, body: { status: "ready" }, proof: "none" }],
    ["a stored claim instead of ready", { status: 200, body: { status: "stored" } }],
    ["a non-JSON reply", { status: 200, raw: "<html>something else</html>" }],
    ["a server error", { status: 500, body: { error: "boom" } }],
    ["a dropped connection", { status: 0, drop: true }],
  ] as const) {
    it(`I10: when hello gets ${label}, nothing is sent and the page says secrets is not running`, async () => {
      const canary = makeCanary()
      await withPage(tokenPage(), async (page, server) => {
        // Twice: Chrome may retry a request whose reused connection closed.
        server.helloWith(hello, hello)
        await field(page, "value").fill(canary)
        await store(page).click()
        await page.getByRole("heading", { name: "secrets is no longer running" }).waitFor()
        await page.getByText("Nothing was sent.", { exact: false }).waitFor()
        expect(server.posts).toEqual([])
        expect(scanForLeaks(JSON.stringify(server.hellos))).toEqual([])
        expect(await page.locator("input").count()).toBe(0)
        expect(scanForLeaks(JSON.stringify(await frameSurfaces(page)))).toEqual([])
      })
    })
  }

  it("I10: a hello answered gone sends nothing and says the request is no longer valid", async () => {
    await withPage(tokenPage(), async (page, server) => {
      server.helloWith({ status: 404, body: { error: "gone" } })
      await field(page, "value").fill("long enough value")
      await store(page).click()
      await page.getByRole("heading", { name: "This request is no longer valid" }).waitFor()
      expect(server.posts).toEqual([])
    })
  })

  for (const [label, reply] of [
    [
      "a stored claim with a wrong proof",
      { status: 200, body: { status: "stored" }, proof: "wrong" },
    ],
    ["a stored claim without a proof", { status: 200, body: { status: "stored" }, proof: "none" }],
    ["a dropped connection", { status: 0, drop: true }],
    ["a malformed reply", { status: 200, raw: "<html>proxy error</html>" }],
    ["a status that disagrees with the body", { status: 503, body: { status: "stored" } }],
  ] as const) {
    it(`I10: after the values are sent, ${label} is never shown as stored or as nothing stored`, async () => {
      await withPage(tokenPage(), async (page, server) => {
        // Chrome retries a request once when a reused connection closes before
        // any answer, so a dropped connection is scripted twice.
        const drop = "drop" in reply
        server.respondWith(...(drop ? [reply, reply] : [reply]), {
          status: 404,
          body: { error: "gone" },
        })
        await field(page, "value").fill("long enough value")
        await store(page).click()
        await alert(page).getByText("Your values were sent, but secrets didn't confirm").waitFor()
        expect(await page.getByRole("heading", { name: "Stored" }).count()).toBe(0)
        expect(await alert(page).textContent()).not.toContain("Nothing was stored")
        expect(await field(page, "value").inputValue()).toBe("long enough value")
        // A retry finds the session gone: the page must not claim nothing was stored.
        await store(page).click()
        await page.getByRole("heading", { name: "This request is no longer valid" }).waitFor()
        const text = (await page.locator("main").textContent()) ?? ""
        expect(text).toContain("may have reached secrets")
        expect(text).not.toContain("Nothing from this page was stored")
        expect(server.posts).toHaveLength(drop ? 3 : 2)
      })
    })
  }

  it("S5: every field starts secret: masked, 8+ characters; the error says how to mark a non-secret", async () => {
    await withPage(loginPage(), async (page, server) => {
      for (const name of ["username", "password"]) {
        expect(await field(page, name).getAttribute("type")).toBe("password")
        expect(await secretBox(page, name).isChecked()).toBe(true)
      }
      await field(page, "username").fill("me")
      await field(page, "password").fill("1234567")
      await store(page).click()
      await page.getByText("Use at least 8 characters", { exact: false }).first().waitFor()
      await page.getByText("untick Secret", { exact: false }).first().waitFor()
      expect(await field(page, "password").getAttribute("aria-invalid")).toBe("true")
      expect(server.hellos).toEqual([])
      expect(server.posts).toEqual([])
    })
  })

  it("I9: a real paste of several lines (Ctrl+V) into a secret field leaves no text control and no line in the DOM while hidden, only a summary row with the line count; the row takes another paste; Reveal shows a textarea where Enter adds a line and a paste is inserted at the caret; the submit sends the canonical value; a single line with a trailing line break pastes as usual", async () => {
    const first = [makeCanary(), makeCanary(), makeCanary()]
    const second = [makeCanary(), makeCanary()]
    const added = makeCanary()
    await withPage(tokenPage(), async (page, server) => {
      await page.context().grantPermissions(["clipboard-read", "clipboard-write"], {
        origin: new URL(server.url("tok1")).origin,
      })
      const toClipboard = (text: string) =>
        page.evaluate((t) => navigator.clipboard.writeText(t), text)
      const summary = page.locator(".multiline-summary")
      const single = makeCanary()
      await toClipboard(`${single}\n`)
      await field(page, "value").focus()
      await page.keyboard.press("ControlOrMeta+V")
      expect(await field(page, "value").inputValue()).toBe(single)

      await field(page, "value").fill("long enough value")
      await toClipboard(`${first.join("\r\n")}\r\n`)
      await field(page, "value").focus()
      await page.keyboard.press("ControlOrMeta+V")
      await summary.waitFor({ timeout: 5000 })
      expect(await summary.textContent()).toBe("Hidden value, 3 lines")
      expect(
        await page.getByText("Stored with LF line endings and one line break at the end.").count(),
      ).toBe(1)
      await page
        .getByRole("status")
        .filter({ hasText: "3 lines pasted; the value is hidden." })
        .waitFor()
      expect(await page.locator("textarea").count()).toBe(0)
      // The row has the focus, so the next Ctrl+V lands there and replaces the value.
      expect(await page.evaluate(() => document.activeElement?.className)).toBe("multiline-summary")
      const hidden = await frameSurfaces(page)
      for (const line of [...first, single]) expect(JSON.stringify(hidden)).not.toContain(line)
      expect(scanForLeaks(JSON.stringify(hidden))).toEqual([])

      await toClipboard(second.join("\n"))
      await page.keyboard.press("ControlOrMeta+V")
      await page.getByText("Hidden value, 2 lines").waitFor({ timeout: 5000 })
      expect(scanForLeaks(JSON.stringify(await frameSurfaces(page)))).toEqual([])

      await page.getByRole("button", { name: "Show value" }).click()
      const area = page.locator("textarea")
      expect(await area.inputValue()).toBe(`${second.join("\n")}\n`)
      expect(await area.getAttribute("rows")).toBe("2")
      await area.focus()
      await area.press("ControlOrMeta+End")
      await area.press("Enter")
      await area.pressSequentially(added)
      expect(server.hellos).toEqual([])
      expect(server.posts).toEqual([])
      expect(await area.inputValue()).toBe(`${second.join("\n")}\n\n${added}`)
      // In the textarea a paste of several lines is the browser's own: it is
      // inserted at the caret, and the value stays shown.
      const more = [makeCanary(), makeCanary()]
      await area.press("Enter")
      await toClipboard(more.join("\n"))
      await page.keyboard.press("ControlOrMeta+V")
      const edited = `${second.join("\n")}\n\n${added}\n${more.join("\n")}`
      expect(await area.inputValue()).toBe(edited)
      expect(await page.locator(".multiline-summary").count()).toBe(0)
      await page.getByRole("button", { name: "Hide value" }).click()
      await page.getByText("Hidden value, 6 lines").waitFor()
      expect(await page.locator("textarea").count()).toBe(0)

      await store(page).click()
      await page.getByRole("heading", { name: "Stored" }).waitFor()
      expect(server.posts).toHaveLength(1)
      expect(sentBody(server).fields).toEqual({
        value: { value: `${edited}\n`, sensitive: true },
      })
      for (const line of first) expect(server.posts[0]!.body).not.toContain(line)
      const after = await frameSurfaces(page)
      expect(after.inputValues).toEqual([])
      expect(scanForLeaks(JSON.stringify(after))).toEqual([])
    })
  })

  it("I9: Clear returns a multi-line field to an empty, focused single-line input; unticking Secret on a hidden one shows the textarea", async () => {
    const lines = [makeCanary(), makeCanary()]
    await withPage(tokenPage(), async (page, server) => {
      await page.context().grantPermissions(["clipboard-read", "clipboard-write"], {
        origin: new URL(server.url("tok1")).origin,
      })
      await page.evaluate((t) => navigator.clipboard.writeText(t), `${lines.join("\n")}\n`)
      await field(page, "value").focus()
      await page.keyboard.press("ControlOrMeta+V")
      await page.getByText("Hidden value, 2 lines").waitFor({ timeout: 5000 })
      await secretBox(page, "value").click()
      expect(await page.locator("textarea").inputValue()).toBe(`${lines.join("\n")}\n`)
      await page.getByRole("button", { name: "Clear value" }).click()
      expect(await page.locator("textarea").count()).toBe(0)
      expect(await field(page, "value").inputValue()).toBe("")
      expect(await page.evaluate(() => document.activeElement?.tagName)).toBe("INPUT")
      expect(scanForLeaks(JSON.stringify(await frameSurfaces(page)))).toEqual([])
      expect(server.posts).toEqual([])
    })
  })

  it("S5: unticking Secret makes a plain text field that may be short, and says what that means", async () => {
    await withPage(loginPage(), async (page, server) => {
      await secretBox(page, "username").click()
      expect(await secretBox(page, "username").isChecked()).toBe(false)
      expect(await field(page, "username").getAttribute("type")).toBe("text")
      await page
        .getByText(
          "if a command prints it and it is shorter than 8 characters, the agent can read it",
          {
            exact: false,
          },
        )
        .waitFor()
      await field(page, "username").fill("me")
      await field(page, "password").fill("long enough value")
      await store(page).click()
      await page.getByRole("heading", { name: "Stored" }).waitFor()
      expect(JSON.parse(server.posts[0]!.body).fields.username).toEqual({
        value: "me",
        sensitive: false,
      })
    })
  })

  it("S5: secret fields are masked with a working show/hide toggle", async () => {
    await withPage(loginPage(), async (page) => {
      const password = field(page, "password")
      expect(await password.getAttribute("type")).toBe("password")
      await password.fill("long enough value")
      await page.getByRole("button", { name: "Show password" }).click()
      expect(await password.getAttribute("type")).toBe("text")
      expect(await password.inputValue()).toBe("long enough value")
      await page.getByRole("button", { name: "Hide password" }).click()
      expect(await password.getAttribute("type")).toBe("password")
    })
  })

  it("I2: works with the keyboard alone: Tab through the form, Enter submits", async () => {
    await withPage(tokenPage(), async (page, server) => {
      await page.keyboard.press("Tab")
      expect(await page.evaluate(() => document.activeElement?.getAttribute("type"))).toBe(
        "checkbox",
      )
      await page.keyboard.press("Tab")
      expect(await page.evaluate(() => document.activeElement?.getAttribute("type"))).toBe(
        "password",
      )
      await page.keyboard.type("typed with keys only")
      await page.keyboard.press("Tab")
      expect(await page.evaluate(() => document.activeElement?.textContent)).toContain("Show")
      await page.keyboard.press("Tab")
      expect(await page.evaluate(() => document.activeElement?.textContent)).toBe("Store secret")
      await page.keyboard.press("Shift+Tab")
      await page.keyboard.press("Shift+Tab")
      await page.keyboard.press("Enter")
      await page.getByRole("heading", { name: "Stored" }).waitFor()
      expect(await page.evaluate(() => document.activeElement?.textContent)).toBe("Stored")
      expect(JSON.parse(server.posts[0]!.body).fields).toEqual({
        value: { value: "typed with keys only", sensitive: true },
      })
    })
  })

  it("I2: 400 marks the field, 503 keeps the values for a retry; both authenticated", async () => {
    await withPage(tokenPage(), async (page, server) => {
      server.respondWith(
        { status: 400, body: { error: "invalid", fields: { value: "too_long" } } },
        { status: 503, body: { error: "unavailable" } },
        { status: 200, body: { status: "stored" } },
      )
      await field(page, "value").fill("long enough value")
      await store(page).click()
      await alert(page).getByText("Some values weren't accepted").waitFor()
      await page.getByText("This value is too long.").waitFor()
      await field(page, "value").fill("a shorter value")
      await store(page).click()
      await alert(page).getByText("couldn't take the secret").waitFor()
      expect(await field(page, "value").inputValue()).toBe("a shorter value")
      await store(page).click()
      await page.getByRole("heading", { name: "Stored" }).waitFor()
      expect(server.posts).toHaveLength(3)
      expect(server.hellos).toHaveLength(3)
    })
  })

  it("I10: an unauthenticated rejection is not trusted (could be a different server)", async () => {
    await withPage(tokenPage(), async (page, server) => {
      server.respondWith({
        status: 400,
        body: { error: "invalid", fields: { value: "too_long" } },
        proof: "wrong",
      })
      await field(page, "value").fill("long enough value")
      await store(page).click()
      await alert(page).getByText("Your values were sent, but secrets didn't confirm").waitFor()
      expect(await page.getByText("This value is too long.").count()).toBe(0)
    })
  })

  it("I5: 404 shows the request is no longer valid", async () => {
    await withPage(tokenPage(), async (page, server) => {
      server.respondWith({ status: 404, body: { error: "gone" } })
      await field(page, "value").fill("long enough value")
      await store(page).click()
      await page.getByRole("heading", { name: "This request is no longer valid" }).waitFor()
      await page.getByText("Nothing from this page was stored", { exact: false }).waitFor()
      expect(await page.locator("input").count()).toBe(0)
    })
  })

  it("I6: an overwrite request warns, and 409 says nothing was changed", async () => {
    await withPage(tokenPage({ overwrite: true }), async (page, server) => {
      await page.getByText("This replaces an existing secret.").waitFor()
      server.respondWith({ status: 409, body: { error: "exists" } })
      await field(page, "value").fill("long enough value")
      await page.getByRole("button", { name: "Replace secret" }).click()
      await page.getByRole("heading", { name: "A secret with this name already exists" }).waitFor()
    })
  })

  it("I2: hostile reason text (markup, javascript: URL, RTL override, 100k chars) is inert", async () => {
    const reason = [
      "<script>alert(1)</script>",
      '<img src=x onerror="alert(1)">',
      "javascript:alert(1)",
      "\u202Eevil\u202C",
      "y".repeat(100_000),
    ].join(" ")
    await withPage(tokenPage({ reason }), async (page) => {
      const quote = page.locator("blockquote")
      const text = (await quote.textContent()) ?? ""
      expect(text.startsWith('<script>alert(1)</script> <img src=x onerror="alert(1)">')).toBe(true)
      expect(text).toContain("javascript:alert(1)")
      expect(text).toContain("\uFFFDevil\uFFFD")
      expect(text).not.toMatch(/[\u202A-\u202E]/)
      expect(text.length).toBeLessThan(1100)
      expect(await page.getByText("(Shortened for display.)").isVisible()).toBe(true)
      expect(await page.locator("#app img, #app a, #app iframe").count()).toBe(0)
      expect(await page.locator("script").count()).toBe(1)
    })
  })

  it("I1: the form ends itself at the expiry time", async () => {
    await withPage(tokenPage({ expiresAt: Date.now() + 1500 }), async (page, server) => {
      await field(page, "value").fill("typed before expiry")
      await page.getByRole("heading", { name: "This request has expired" }).waitFor()
      expect(await page.locator("input").count()).toBe(0)
      expect(server.posts).toEqual([])
    })
  })

  it("I9: pagehide drops typed values from the form", async () => {
    const canary = makeCanary()
    await withPage(tokenPage(), async (page) => {
      await field(page, "value").fill(canary)
      await page.evaluate(() =>
        window.dispatchEvent(new PageTransitionEvent("pagehide", { persisted: true })),
      )
      expect(await field(page, "value").inputValue()).toBe("")
      expect(scanForLeaks(JSON.stringify(await frameSurfaces(page)))).toEqual([])
    })
  })

  it("I9: switching away (visibilitychange) keeps the values, so the user can copy from their password manager", async () => {
    await withPage(tokenPage(), async (page) => {
      await field(page, "value").fill("long enough value")
      await page.evaluate(() => {
        Object.defineProperty(document, "visibilityState", { configurable: true, value: "hidden" })
        document.dispatchEvent(new Event("visibilitychange"))
      })
      expect(await field(page, "value").inputValue()).toBe("long enough value")
    })
  })

  it("I1: cancel ends the session on the server and sends no value", async () => {
    await withPage(tokenPage(), async (page, server) => {
      const canary = makeCanary()
      await field(page, "value").fill(canary)
      await page.getByRole("button", { name: "Cancel" }).click()
      await page.getByRole("heading", { name: "Cancelled" }).waitFor()
      expect(server.posts).toEqual([])
      expect(server.hellos).toEqual([])
      expect(server.cancels).toHaveLength(1)
      expect(server.cancels[0]!.url).toBe("/s/tok1/cancel")
      expect(Object.keys(JSON.parse(server.cancels[0]!.body))).toEqual(["challenge"])
      expect(scanForLeaks(server.cancels[0]!.body)).toEqual([])
    })
  })

  it("L2/I9/I10: the user's link choice sends { reference } for that field only; a proven confirming is final and clears every input", async () => {
    const ref = `op://Private/${makeCanary()}/password`
    const canary = makeCanary()
    await withPage(loginPage({ link: LINK }), async (page, server) => {
      await field(page, "username").fill(ref)
      expect(await radio(page, "Link to the existing item", "username").isChecked()).toBe(false)
      expect(await radio(page, "Store this text as the value", "username").isChecked()).toBe(false)
      await field(page, "password").fill(canary)
      await store(page).click()
      await page.getByText("Choose whether to link", { exact: false }).first().waitFor()
      expect(server.hellos).toEqual([])
      await radio(page, "Link to the existing item", "username").check()
      expect(await secretBox(page, "username").count()).toBe(0)
      expect(await field(page, "username").getAttribute("type")).toBe("text")
      await page
        .getByText("will be shown in your MCP client's approval prompt", { exact: false })
        .waitFor()
      // I9: the reference is in its input and nowhere else in the document.
      const typed = await frameSurfaces(page)
      expect(typed.inputValues).toContain(ref)
      expect(scanForLeaks(typed.html + typed.text)).toEqual([])
      server.respondWith({ status: 202, body: { status: "confirming" } })
      await store(page).click()
      await page.getByRole("heading", { name: "Approve the link in your MCP client" }).waitFor()
      await page.getByText("it is stored only if you approve", { exact: false }).waitFor()
      await page.getByText("it asks about the link only after that", { exact: false }).waitFor()
      expect(JSON.parse(server.posts[0]!.body).fields).toStrictEqual({
        username: { reference: ref },
        password: { value: canary, sensitive: true },
      })
      const after = await frameSurfaces(page)
      expect(after.inputValues).toEqual([])
      expect(scanForLeaks(JSON.stringify(after))).toEqual([])
    })
  })

  for (const [label, reply] of [
    ["a wrong proof", { status: 202, body: { status: "confirming" }, proof: "wrong" }],
    ["no proof", { status: 202, body: { status: "confirming" }, proof: "none" }],
    [
      "an echoed challenge as the proof",
      { status: 202, body: { status: "confirming" }, proof: "echo" },
    ],
    ["a 200 status", { status: 200, body: { status: "confirming" } }],
  ] as const) {
    it(`I10: a confirming claim with ${label} is Unconfirmed, never final`, async () => {
      await withPage(tokenPage({ link: LINK }), async (page, server) => {
        server.respondWith(reply)
        await field(page, "value").fill(`op://Private/${makeCanary()}/password`)
        await radio(page, "Link to the existing item", "value").check()
        await store(page).click()
        await alert(page).getByText("Your values were sent, but secrets didn't confirm").waitFor()
        expect(
          await page.getByRole("heading", { name: "Approve the link in your MCP client" }).count(),
        ).toBe(0)
        expect(server.posts).toHaveLength(1)
      })
    })
  }

  it("L2: works with the keyboard alone: Space picks link, arrow keys switch, Enter submits", async () => {
    const ref = `op://Private/${makeCanary()}/password`
    await withPage(tokenPage({ link: LINK }), async (page, server) => {
      server.respondWith({ status: 202, body: { status: "confirming" } })
      await field(page, "value").focus()
      await page.keyboard.type(ref)
      await page.keyboard.press("Tab")
      expect(await page.evaluate(() => document.activeElement?.textContent)).toContain("Show")
      await page.keyboard.press("Tab")
      expect(await page.evaluate(() => (document.activeElement as HTMLInputElement).type)).toBe(
        "radio",
      )
      await page.keyboard.press("Space")
      expect(await radio(page, "Link to the existing item", "value").isChecked()).toBe(true)
      expect(await secretBox(page, "value").count()).toBe(0)
      await page.keyboard.press("ArrowDown")
      expect(await radio(page, "Store this text as the value", "value").isChecked()).toBe(true)
      expect(await secretBox(page, "value").count()).toBe(1)
      await page.keyboard.press("ArrowUp")
      expect(await radio(page, "Link to the existing item", "value").isChecked()).toBe(true)
      await page.keyboard.press("Tab")
      expect(await page.evaluate(() => document.activeElement?.textContent)).toBe("Store secret")
      await page.keyboard.press("Enter")
      await page.getByRole("heading", { name: "Approve the link in your MCP client" }).waitFor()
      expect(JSON.parse(server.posts[0]!.body).fields).toStrictEqual({ value: { reference: ref } })
    })
  })

  it("L2: editing the text away from the prefix drops the choice and sends a value", async () => {
    await withPage(tokenPage({ link: LINK }), async (page, server) => {
      await field(page, "value").fill(`op://Private/${makeCanary()}/password`)
      await radio(page, "Link to the existing item", "value").check()
      await field(page, "value").fill("not a reference at all")
      expect(await page.getByRole("radio").count()).toBe(0)
      await field(page, "value").fill("op://typed/again/x")
      expect(await radio(page, "Link to the existing item", "value").isChecked()).toBe(false)
      await field(page, "value").fill("plain value, long enough")
      await store(page).click()
      await page.getByRole("heading", { name: "Stored" }).waitFor()
      expect(JSON.parse(server.posts[0]!.body).fields).toStrictEqual({
        value: { value: "plain value, long enough", sensitive: true },
      })
    })
  })

  it("L2: without a link offer, a prefixed value is stored as typed and nothing about linking shows", async () => {
    const ref = `op://Private/${makeCanary()}/password`
    await withPage(tokenPage(), async (page, server) => {
      await field(page, "value").fill(ref)
      expect(await page.getByRole("radio").count()).toBe(0)
      expect(await page.getByRole("combobox").count()).toBe(0)
      expect(await page.locator("fieldset").count()).toBe(0)
      expect((await page.locator("main").textContent()) ?? "").not.toContain("approval prompt")
      await store(page).click()
      await page.getByRole("heading", { name: "Stored" }).waitFor()
      expect(JSON.parse(server.posts[0]!.body).fields).toStrictEqual({
        value: { value: ref, sensitive: true },
      })
    })
  })

  it("L2: the choice fits a phone-width viewport without horizontal scrolling", async () => {
    await withPage(loginPage({ link: LINK }), async (page) => {
      await page.setViewportSize({ width: 360, height: 800 })
      await field(page, "username").fill(`op://Private/${"x".repeat(150)}/password`)
      await radio(page, "Link to the existing item", "username").check()
      await field(page, "password").fill("op://Private/npm/token")
      expect(
        await page.evaluate(() => document.documentElement.scrollWidth <= window.innerWidth),
      ).toBe(true)
    })
  })

  it("I11: the offer's default store and lifetime start selected; the submit carries exactly the choice", async () => {
    const canary = makeCanary()
    await withPage(tokenPage(BOTH), async (page, server) => {
      expect(await storeSelect(page).isVisible()).toBe(true)
      expect(await lifetimeSelect(page).isVisible()).toBe(true)
      expect(await offered(storeSelect(page))).toEqual(STORES)
      expect(await chosen(storeSelect(page))).toBe(ON_THIS_COMPUTER)
      expect(await offered(lifetimeSelect(page))).toEqual(LIFETIMES)
      expect(await chosen(lifetimeSelect(page))).toBe("24 hours")
      // I11: what the local store means is visible without any interaction.
      expect(await storeNote(page).isVisible()).toBe(true)
      expect(await storeNote(page).textContent()).toContain(
        "Kept on this computer for up to 24 hours. On Linux the system may delete it earlier, when you log out or restart. Any program running as you can read it",
      )
      await lifetimeSelect(page).selectOption({ label: "1 hour" })
      expect(await chosen(lifetimeSelect(page))).toBe("1 hour")
      expect(await storeNote(page).textContent()).toContain("for up to 1 hour.")
      await field(page, "value").fill(canary)
      // I9: the choice adds nothing that holds the value.
      const typed = await frameSurfaces(page)
      expect(scanForLeaks(typed.html + typed.text)).toEqual([])
      await store(page).click()
      await page.getByRole("heading", { name: "Stored" }).waitFor()
      const sent = sentBody(server)
      expect(Object.keys(sent)).toEqual(["challenge", "fields", "storage"])
      expect(sent.storage).toStrictEqual({ provider: "local", ttlSeconds: 3600 })
      expect(sent.fields).toStrictEqual({ value: { value: canary, sensitive: true } })
      await page.getByText("is now in the local store on this computer, for up to 1 hour").waitFor()
      const after = await frameSurfaces(page)
      expect(after.inputValues).toEqual([])
      expect(after.localStorage).toBe("{}")
      expect(after.sessionStorage).toBe("{}")
      expect(scanForLeaks(JSON.stringify(after))).toEqual([])
    })
  })

  it("I11: picking 1Password hides the lifetime picker and sends no lifetime", async () => {
    await withPage(tokenPage(BOTH), async (page, server) => {
      await storeSelect(page).selectOption({ label: "1Password" })
      expect(await chosen(storeSelect(page))).toBe("1Password")
      expect(await lifetimeSelect(page).count()).toBe(0)
      expect(await page.getByRole("combobox").count()).toBe(1)
      expect(await storeNote(page).textContent()).toBe(
        "Kept in 1Password, in the vault \u201CAgents\u201D, until you delete it.",
      )
      await field(page, "value").fill("long enough value")
      await store(page).click()
      await page.getByRole("heading", { name: "Stored" }).waitFor()
      expect(sentBody(server).storage).toStrictEqual({ provider: "onepassword" })
      await page.getByText("is now in 1Password, in the vault", { exact: false }).waitFor()
    })
  })

  it("I11: an option that something else put into the page is no choice: nothing changes and the submit carries the last choice offered", async () => {
    await withPage(tokenPage(BOTH), async (page, server) => {
      await lifetimeSelect(page).selectOption({ label: "7 days" })
      for (const select of [storeSelect(page), lifetimeSelect(page)]) {
        const before = await chosen(select)
        await select.evaluate((el) => {
          el.append(new Option("Forever", "999999999"))
          ;(el as HTMLSelectElement).value = "999999999"
          el.dispatchEvent(new Event("change", { bubbles: true }))
        })
        expect(await chosen(select)).toBe(before)
      }
      expect(await storeNote(page).textContent()).toContain("for up to 7 days.")
      await field(page, "value").fill("long enough value")
      await store(page).click()
      await page.getByRole("heading", { name: "Stored" }).waitFor()
      expect(sentBody(server).storage).toStrictEqual({ provider: "local", ttlSeconds: 7 * DAY })
    })
  })

  it("I11: one store: no store picker; a store without expiry has no lifetime picker either", async () => {
    await withPage(
      tokenPage({ storage: { providers: [LOCAL], defaultProvider: "local" } }),
      async (page, server) => {
        expect(await storeSelect(page).count()).toBe(0)
        expect(await page.getByRole("combobox").count()).toBe(1)
        expect(await offered(lifetimeSelect(page))).toEqual(LIFETIMES)
        expect(await storeNote(page).isVisible()).toBe(true)
        await field(page, "value").fill("long enough value")
        await store(page).click()
        await page.getByRole("heading", { name: "Stored" }).waitFor()
        expect(sentBody(server).storage).toStrictEqual({ provider: "local", ttlSeconds: DAY })
      },
    )
    await withPage(
      tokenPage({ storage: { providers: [ONEPASSWORD], defaultProvider: "onepassword" } }),
      async (page, server) => {
        expect(await page.getByRole("combobox").count()).toBe(0)
        expect(await page.getByRole("radio").count()).toBe(0)
        expect(await page.locator("fieldset").count()).toBe(0)
        expect(await storeNote(page).textContent()).toContain("until you delete it")
        await field(page, "value").fill("long enough value")
        await store(page).click()
        await page.getByRole("heading", { name: "Stored" }).waitFor()
        expect(sentBody(server).storage).toStrictEqual({ provider: "onepassword" })
      },
    )
  })

  it("I11/L2: works with the keyboard alone; the link choice follows the selected store", async () => {
    const ref = `op://Private/${makeCanary()}/password`
    await withPage(tokenPage(BOTH), async (page, server) => {
      await field(page, "value").focus()
      await page.keyboard.type(ref)
      // The local store takes no links: no choice, the text is a value.
      expect(await page.getByRole("radio", { name: /Link to the existing item/ }).count()).toBe(0)
      await page.keyboard.press("Tab")
      expect(await page.evaluate(() => document.activeElement?.textContent)).toContain("Show")
      const focused = (select: Locator) => select.evaluate((el) => el === document.activeElement)
      await page.keyboard.press("Tab")
      expect(await focused(storeSelect(page))).toBe(true)
      // A closed select takes the first character of an option on every
      // platform; on macOS an arrow key opens the list instead.
      await page.keyboard.press("1")
      expect(await chosen(storeSelect(page))).toBe("1Password")
      expect(await storeNote(page).textContent()).toContain("Kept in 1Password")
      expect(await radio(page, "Link to the existing item", "value").isChecked()).toBe(false)
      expect(await lifetimeSelect(page).count()).toBe(0)
      expect(await focused(storeSelect(page))).toBe(true)
      // Within a second the browser would take it as the option's next character.
      await page.waitForTimeout(1100)
      await page.keyboard.press("L")
      expect(await chosen(storeSelect(page))).toBe(ON_THIS_COMPUTER)
      expect(await storeNote(page).textContent()).toContain("for up to 24 hours.")
      expect(await page.getByRole("radio", { name: /Link to the existing item/ }).count()).toBe(0)
      await page.keyboard.press("Tab")
      expect(await focused(lifetimeSelect(page))).toBe(true)
      expect(await chosen(lifetimeSelect(page))).toBe("24 hours")
      await page.keyboard.press("7")
      expect(await chosen(lifetimeSelect(page))).toBe("7 days")
      expect(await storeNote(page).textContent()).toContain("for up to 7 days.")
      await page.keyboard.press("Tab")
      expect(await page.evaluate(() => document.activeElement?.textContent)).toBe("Store secret")
      await page.keyboard.press("Enter")
      await page.getByRole("heading", { name: "Stored" }).waitFor()
      expect(sentBody(server).fields).toStrictEqual({ value: { value: ref, sensitive: true } })
      expect(sentBody(server).storage).toStrictEqual({ provider: "local", ttlSeconds: 7 * DAY })
    })
  })

  it("L2: a link chosen for 1Password is dropped when the user switches to the local store", async () => {
    const ref = `op://Private/${makeCanary()}/password`
    await withPage(tokenPage(BOTH), async (page, server) => {
      await storeSelect(page).selectOption({ label: "1Password" })
      await field(page, "value").fill(ref)
      await radio(page, "Link to the existing item", "value").check()
      await storeSelect(page).selectOption({ label: ON_THIS_COMPUTER })
      expect(await page.getByRole("radio", { name: /Link to the existing item/ }).count()).toBe(0)
      expect(await secretBox(page, "value").isChecked()).toBe(true)
      await storeSelect(page).selectOption({ label: "1Password" })
      expect(await radio(page, "Link to the existing item", "value").isChecked()).toBe(false)
      server.respondWith({ status: 202, body: { status: "confirming" } })
      await radio(page, "Link to the existing item", "value").check()
      await store(page).click()
      await page.getByRole("heading", { name: "Approve the link in your MCP client" }).waitFor()
      expect(sentBody(server)).toMatchObject({
        fields: { value: { reference: ref } },
        storage: { provider: "onepassword" },
      })
    })
  })

  it("I11: the pickers and the store sentence fit a 360 px viewport without horizontal scrolling", async () => {
    await withPage(
      loginPage({
        ...BOTH,
        storage: {
          ...BOTH.storage,
          providers: [LOCAL, { ...ONEPASSWORD, location: "V".repeat(100) }],
        },
      }),
      async (page) => {
        await page.setViewportSize({ width: 360, height: 800 })
        const fits = () =>
          page.evaluate(() => document.documentElement.scrollWidth <= window.innerWidth)
        expect(await fits()).toBe(true)
        await storeSelect(page).selectOption({ label: "1Password" })
        expect(await fits()).toBe(true)
        expect(await storeNote(page).isVisible()).toBe(true)
      },
    )
  })

  it("readable in light and dark schemes", async () => {
    await withPage(tokenPage(), async (page) => {
      const colors = async () =>
        page.evaluate(() => {
          const main = getComputedStyle(document.querySelector("main")!)
          return { bg: main.backgroundColor, fg: main.color }
        })
      await page.emulateMedia({ colorScheme: "light" })
      const light = await colors()
      await page.emulateMedia({ colorScheme: "dark" })
      const dark = await colors()
      expect(light).not.toEqual(dark)
      expect(light.bg).toBe("rgb(255, 255, 255)")
      expect(dark.fg).toBe("oklch(0.985 0 0)")
    })
  })
})

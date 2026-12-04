/**
 * The built localhost page in headless Chromium, served with the real
 * headers (CSP nonce per response). Every test fails on any CSP violation
 * and on any console output, in any frame.
 */
import type { Page } from "playwright-core"
import { afterAll, describe, expect, it } from "vitest"
import { makeCanary } from "../../test/support/canary.ts"
import { scanForLeaks } from "../../test/support/leak-scanner.ts"
import { closeBrowser, frameSurfaces, openPage } from "../../test/support/ui/browser.ts"
import { type LocalTestServer, startLocalServer } from "../../test/support/ui/local-server.ts"
import type { LocalPageInput } from "./index.ts"

afterAll(closeBrowser)

const inTenMinutes = () => Date.now() + 10 * 60_000

const tokenPage = (overrides: Partial<Omit<LocalPageInput, "nonce">> = {}) => ({
  name: "GITHUB_TOKEN",
  fields: [{ name: "value", sensitive: true }],
  reason: "Deploy the site",
  expiresAt: inTenMinutes(),
  overwrite: false,
  ...overrides,
})

const loginPage = (overrides: Partial<Omit<LocalPageInput, "nonce">> = {}) =>
  tokenPage({
    name: "STRIPE_LOGIN",
    fields: [
      { name: "username", sensitive: false },
      { name: "password", sensitive: true },
    ],
    ...overrides,
  })

/** Opens `page` of a fresh server; asserts no CSP violation and no console output after `body`. */
const withPage = async (
  page: Omit<LocalPageInput, "nonce">,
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
          !/^error: Failed to load resource: the server responded with a status of (400|404|409|503) /.test(
            line,
          ),
      ),
    ).toEqual([])
    expect(dialogs).toEqual([])
    expect(server.other.filter((request) => !request.endsWith("/favicon.ico"))).toEqual([])
  } finally {
    await recorded.close()
    await server.close()
  }
}

const field = (page: Page, name: string) => page.getByLabel(name, { exact: true })
const store = (page: Page) => page.getByRole("button", { name: /^(Store|Replace) secret$/ })

describe("localhost intake page (real browser, real CSP)", { timeout: 30_000 }, () => {
  it("I2/I4: submits {fields} as JSON to its own URL and leaves no value on any surface", async () => {
    const canary = makeCanary()
    const username = makeCanary("user")
    await withPage(loginPage(), async (page, server) => {
      const before = await frameSurfaces(page)
      await field(page, "username").fill(username)
      await field(page, "password").fill(canary)
      await store(page).click()
      await page.getByRole("heading", { name: "Stored" }).waitFor()
      expect(await page.getByText("You can close this page.").isVisible()).toBe(true)
      expect(server.posts).toHaveLength(1)
      expect(server.posts[0]!.url).toBe("/s/tok1")
      expect(server.posts[0]!.contentType).toBe("application/json")
      expect(JSON.parse(server.posts[0]!.body)).toEqual({
        fields: { username, password: canary },
      })
      const after = await frameSurfaces(page)
      expect(after.url).toBe(before.url)
      expect(after.historyLength).toBe(before.historyLength)
      expect(after.historyState).toBe("null")
      expect(after.localStorage).toBe("{}")
      expect(after.sessionStorage).toBe("{}")
      expect(after.cookie).toBe("")
      expect(after.inputValues).toEqual([])
      expect(scanForLeaks(JSON.stringify(after))).toEqual([])
    })
  })

  it("S5: a short sensitive value is refused in the page; nothing is posted", async () => {
    await withPage(tokenPage(), async (page, server) => {
      await field(page, "value").fill("1234567")
      await store(page).click()
      await page.getByText("Use at least 8 characters.", { exact: false }).waitFor()
      expect(await field(page, "value").getAttribute("aria-invalid")).toBe("true")
      expect(server.posts).toEqual([])
    })
  })

  it("S5: sensitive fields are masked with a working show/hide toggle", async () => {
    await withPage(loginPage(), async (page) => {
      const password = field(page, "password")
      expect(await password.getAttribute("type")).toBe("password")
      expect(await field(page, "username").getAttribute("type")).toBe("text")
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
      expect(JSON.parse(server.posts[0]!.body)).toEqual({
        fields: { value: "typed with keys only" },
      })
    })
  })

  it("I2: 400 marks the field, 503 keeps the values for a retry, a malformed reply fails safe", async () => {
    await withPage(tokenPage(), async (page, server) => {
      server.respondWith(
        { status: 400, body: { error: "invalid", fields: { value: "too_long" } } },
        { status: 503, body: { error: "unavailable" } },
        { status: 200, body: undefined, raw: "<html>proxy error</html>" },
        { status: 200, body: { status: "stored" } },
      )
      await field(page, "value").fill("long enough value")
      await store(page).click()
      await page.getByRole("alert").getByText("Some values weren't accepted").waitFor()
      await page.getByText("This value is too long.").waitFor()
      await field(page, "value").fill("a shorter value")
      await store(page).click()
      await page.getByRole("alert").getByText("couldn't take the secret").waitFor()
      expect(await field(page, "value").inputValue()).toBe("a shorter value")
      await store(page).click()
      await page.getByRole("alert").getByText("Couldn't reach secrets").waitFor()
      await store(page).click()
      await page.getByRole("heading", { name: "Stored" }).waitFor()
      expect(server.posts).toHaveLength(4)
    })
  })

  it("I5: 404 shows the request is no longer valid", async () => {
    await withPage(tokenPage(), async (page, server) => {
      server.respondWith({ status: 404, body: { error: "gone" } })
      await field(page, "value").fill("long enough value")
      await store(page).click()
      await page.getByRole("heading", { name: "This request is no longer valid" }).waitFor()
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
      "‮evil‬",
      "y".repeat(100_000),
    ].join(" ")
    await withPage(tokenPage({ reason }), async (page) => {
      const quote = page.locator("blockquote")
      const text = (await quote.textContent()) ?? ""
      expect(text.startsWith('<script>alert(1)</script> <img src=x onerror="alert(1)">')).toBe(true)
      expect(text).toContain("javascript:alert(1)")
      expect(text).toContain("�evil�")
      expect(text).not.toMatch(/[‪-‮]/)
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

  it("I2: pagehide drops typed values from the form", async () => {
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

  it("I2: cancel stores nothing", async () => {
    await withPage(tokenPage(), async (page, server) => {
      await field(page, "value").fill("long enough value")
      await page.getByRole("button", { name: "Cancel" }).click()
      await page.getByRole("heading", { name: "Cancelled" }).waitFor()
      expect(server.posts).toEqual([])
    })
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
      expect(dark.fg).toBe("rgb(236, 235, 231)")
    })
  })
})

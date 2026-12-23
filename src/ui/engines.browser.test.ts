/**
 * The real localhost page against the real intake server (on Bun, the shipped
 * path) in Firefox and in WebKit, Safari's engine: open the link, store a
 * typed value, store a pasted value of several lines, cancel. A smoke test of
 * what the engines do differently, such as the `Origin` they send (I3); the
 * full suite of the page runs in Chromium (`real-server.browser.test.ts`,
 * `local.browser.test.ts`, `form.browser.test.ts`).
 *
 * An engine that is not installed is skipped with the reason, except in CI,
 * where it fails the test (`skipWithout`).
 */
import type { Page } from "playwright-core"
import { afterAll, describe, expect, it, type TestContext } from "vitest"
import { makeCanary } from "../../test/support/canary.ts"
import { sha256 } from "../../test/support/intake/fakes.ts"
import {
  type CreatedSession,
  type IntakeTarget,
  startTarget,
} from "../../test/support/intake/harness.ts"
import { scanForLeaks } from "../../test/support/leak-scanner.ts"
import {
  closeBrowser,
  frameSurfaces,
  openPage,
  skipWithout,
} from "../../test/support/ui/browser.ts"

afterAll(closeBrowser)

/**
 * Puts `text` on the clipboard as a user does, from another tab: Playwright's
 * Firefox has no permission to grant for `navigator.clipboard.writeText`.
 */
const copy = async (page: Page, text: string) => {
  const source = await page.context().newPage()
  await source.setContent("<textarea></textarea>")
  await source.locator("textarea").fill(text)
  await source.keyboard.press("ControlOrMeta+A")
  await source.keyboard.press("ControlOrMeta+C")
  await source.close()
  await page.bringToFront()
}

describe.each(["firefox", "webkit"] as const)(
  "the real page against the real server in %s",
  { timeout: 60_000 },
  (engine) => {
    /**
     * Opens a new session's link and runs `body` on the form. `ends(title)`
     * waits for the form's outcome and checks its title, but first that every
     * `POST` the page made carried the page's own origin, as the browser
     * itself reports the headers it sent: a wrong one is why the rest fails.
     */
    const withForm = async (
      context: TestContext,
      body: (ctx: {
        t: IntakeTarget
        s: CreatedSession
        page: Page
        ends: (title: string) => Promise<void>
      }) => Promise<void>,
    ) => {
      skipWithout(engine, context)
      const recorded = await openPage(engine)
      const t = await startTarget("bun", { page: "real" })
      try {
        const s = await t.create({ name: "ENGINE_TOKEN", fields: [{ name: "value" }] })
        const { page } = recorded
        const origins: Array<Promise<string | undefined>> = []
        page.on("request", (request) => {
          if (request.method() === "POST")
            origins.push(request.allHeaders().then((headers) => headers.origin))
        })
        await page.goto(s.url)
        await page.getByRole("heading", { level: 1 }).waitFor()
        const ends = async (title: string) => {
          const outcome = await page.locator("#intake-outcome").innerText()
          expect(origins.length).toBeGreaterThan(0)
          expect(new Set(await Promise.all(origins))).toEqual(new Set([new URL(s.url).origin]))
          expect(outcome).toBe(title)
        }
        await body({ t, s, page, ends })
        expect(scanForLeaks(JSON.stringify(await frameSurfaces(page)))).toEqual([])
        // Firefox asks for the site's icon under the page's CSP, which refuses it.
        const icon = `img-src ${new URL("/favicon.ico", s.url).href}`
        expect((await recorded.violations()).filter((v) => v !== icon)).toEqual([])
        expect(await recorded.touches()).toEqual([])
        // Firefox logs notes of its own (that icon, a font's tables); the page logs nothing.
        expect(recorded.console.filter((message) => message.startsWith("pageerror"))).toEqual([])
        expect(scanForLeaks(recorded.console.join("\n"))).toEqual([])
      } finally {
        await recorded.close()
        await t.close()
        expect(scanForLeaks(t.stderr())).toEqual([])
      }
    }

    it("I3/I10: a typed value is stored: the page's requests carry its own Origin, which the server requires", async (context) => {
      await withForm(context, async ({ t, s, page, ends }) => {
        const value = makeCanary()
        await page.getByLabel("value", { exact: true }).pressSequentially(value)
        await page.getByRole("button", { name: "Store secret" }).click()
        await ends("Stored")
        expect(await t.outcome(s.session)).toBe("stored")
        expect((await t.stored()).stored.map((stored) => stored.fields)).toEqual([
          [{ name: "value", sensitive: true, sha256: sha256(value) }],
        ])
      })
    })

    it("I9: a pasted value of three lines is stored byte for byte, in canonical form", async (context) => {
      await withForm(context, async ({ t, page, ends }) => {
        const lines = [makeCanary(), makeCanary(), makeCanary()]
        await copy(page, lines.join("\n"))
        await page.getByLabel("value", { exact: true }).focus()
        await page.keyboard.press("ControlOrMeta+V")
        await page.locator(".multiline-summary").waitFor()
        await page.getByRole("button", { name: "Store secret" }).click()
        await ends("Stored")
        const canonical = lines.map((line) => `${line}\n`).join("")
        expect((await t.stored()).stored.map((stored) => stored.fields)).toEqual([
          [{ name: "value", sensitive: true, sha256: sha256(canonical) }],
        ])
      })
    })

    it("I1: Cancel ends the session at once and stores nothing", async (context) => {
      await withForm(context, async ({ t, s, page, ends }) => {
        await page.getByLabel("value", { exact: true }).fill(makeCanary())
        await page.getByRole("button", { name: "Cancel" }).click()
        await ends("Cancelled")
        expect(await t.outcome(s.session)).toBe("cancelled")
        expect((await t.stored()).calls).toBe(0)
      })
    })
  },
)

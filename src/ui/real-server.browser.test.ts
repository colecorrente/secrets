/**
 * The real localhost page served by the real intake server, in headless
 * Chromium, with the server hosted under Bun (`BunHttpServer`, the shipped
 * code path) and under Node, by `test/support/intake/launcher.ts`. Covers the
 * whole page-server conversation (I10), cancel, links (L1, L2), and the page
 * outliving its session or its server.
 */
import { createServer, type Server } from "node:http"
import type { Page } from "playwright-core"
import { afterAll, describe, expect, it } from "vitest"
import { makeCanary } from "../../test/support/canary.ts"
import { refCanary, sha256, TEST_LINK_VAULT } from "../../test/support/intake/fakes.ts"
import {
  type CreatedSession,
  type IntakeTarget,
  type Runtime,
  startTarget,
} from "../../test/support/intake/harness.ts"
import { scanForLeaks } from "../../test/support/leak-scanner.ts"
import {
  bundledFontProblems,
  chosen,
  closeBrowser,
  frameSurfaces,
  lifetimeSelect,
  offered,
  openPage,
  type Recorded,
  storeSelect,
} from "../../test/support/ui/browser.ts"

afterAll(closeBrowser)

const LOGIN = { name: "REAL_LOGIN", fields: [{ name: "username" }, { name: "password" }] }

const field = (page: Page, name: string) => page.getByLabel(name, { exact: true })
const radio = (page: Page, choice: string, name: string) =>
  page.getByRole("radio", { name: `${choice} (${name})` })
const store = (page: Page) => page.getByRole("button", { name: "Store secret" })

/** Binds `port` on 127.0.0.1 as soon as it is free; records every request. */
const bindThief = async (port: number) => {
  const received: Array<string> = []
  for (let i = 0; i < 100; i++) {
    const candidate = createServer((request, response) => {
      let body = ""
      request.on("data", (d: Buffer) => {
        body += d.toString()
      })
      request.on("end", () => {
        received.push(`${request.method} ${request.url} ${body}`)
        // Echo the request back, claiming everything worked.
        response.writeHead(200, { "Content-Type": "application/json" })
        response.end(JSON.stringify({ status: "ready", proof: body, stored: true }))
      })
    })
    const bound = await new Promise<Server | undefined>((resolve) => {
      candidate.once("error", () => resolve(undefined))
      candidate.listen(port, "127.0.0.1", () => resolve(candidate))
    })
    if (bound !== undefined) {
      return {
        received,
        close: () =>
          new Promise<void>((resolve) => {
            bound.closeAllConnections()
            bound.close(() => resolve())
          }),
      }
    }
    await new Promise((r) => setTimeout(r, 100))
  }
  throw new Error("the port was never freed")
}

describe.each(["bun", "node"] as const)(
  "the real page against the real server on %s (real browser)",
  { timeout: 60_000 },
  (runtime: Runtime) => {
    let counter = 0
    const withSession = async (
      body: (ctx: {
        t: IntakeTarget
        s: CreatedSession
        page: Page
        recorded: Recorded
      }) => Promise<void>,
      options: {
        readonly link?: boolean
        /** I11: the enabled stores and the preselected one (default: 1Password alone). */
        readonly stores?: ReadonlyArray<"local" | "onepassword">
        readonly defaultProvider?: "local" | "onepassword"
      } = {},
    ) => {
      const t = await startTarget(runtime, { page: "real" })
      if (options.link === true) await t.sink({ linking: true })
      if (options.stores !== undefined) {
        await t.sink({
          stores: options.stores,
          ...(options.defaultProvider === undefined
            ? {}
            : { defaultProvider: options.defaultProvider }),
        })
      }
      const s = await t.create({
        ...LOGIN,
        name: `${LOGIN.name}_${++counter}`,
        reason: "real",
        link: options.link === true,
      })
      const recorded = await openPage()
      try {
        await recorded.page.goto(s.url)
        await recorded.page.getByRole("heading", { level: 1 }).waitFor()
        await body({ t, s, page: recorded.page, recorded })
        expect(await recorded.violations()).toEqual([])
        expect(await recorded.touches()).toEqual([])
        const allowed = new Set([
          `GET ${s.url}`,
          `POST ${s.url}`,
          `POST ${s.url}/hello`,
          `POST ${s.url}/cancel`,
        ])
        expect(
          recorded.requests.filter((r) => !allowed.has(r) && !r.endsWith("/favicon.ico")),
        ).toEqual([])
      } finally {
        await recorded.close()
        await t.close()
        expect(scanForLeaks(t.stderr())).toEqual([])
        expect(t.stderr().includes(s.token)).toBe(false)
        expect(t.stderr().includes(s.pageKey)).toBe(false)
      }
    }

    it("I2/I10/S5: stores what the user typed, with the user's sensitivity choices", async () => {
      await withSession(async ({ t, s, page }) => {
        const user = "me"
        const pass = makeCanary()
        await page.getByRole("checkbox", { name: "Secret (username)" }).click()
        await field(page, "username").fill(user)
        await field(page, "password").fill(pass)
        await store(page).click()
        await page.getByRole("heading", { name: "Stored" }).waitFor()
        expect(await t.outcome(s.session)).toBe("stored")
        expect((await t.stored()).stored.at(-1)?.fields).toEqual([
          { name: "username", sensitive: false, sha256: sha256(user) },
          { name: "password", sensitive: true, sha256: sha256(pass) },
        ])
        const surfaces = await frameSurfaces(page)
        expect(scanForLeaks(JSON.stringify(surfaces))).toEqual([])
        expect(surfaces.html).not.toContain(s.pageKey)
        expect(surfaces.windowName).toBe("")
        expect(surfaces.historyState).toBe("null")
      })
    })

    it("I4: under the real server's CSP (font-src data:) the embedded Public Sans and Roboto Mono draw the page, with no request for a font", async () => {
      await withSession(async ({ page }) => {
        await field(page, "password").fill(makeCanary())
        await page.evaluate(() => document.fonts.ready)
        expect(await bundledFontProblems(page.mainFrame(), ".intake")).toEqual([])
      })
    })

    it("L1/L2/I10: the user links a field: the real server answers a proven confirming, the inputs clear, and only the approval stores the link", async () => {
      await withSession(
        async ({ t, s, page }) => {
          const ref = `op://${TEST_LINK_VAULT}/${refCanary()}/token`
          await page.getByRole("checkbox", { name: "Secret (username)" }).click()
          await field(page, "username").fill("me")
          await field(page, "password").fill(ref)
          await radio(page, "Link to the existing item", "password").check()
          await store(page).click()
          await page.getByRole("heading", { name: "Approve the link in your MCP client" }).waitFor()
          const surfaces = await frameSurfaces(page)
          expect(surfaces.inputValues).toEqual([])
          expect(scanForLeaks(JSON.stringify(surfaces))).toEqual([])
          expect((await t.stored()).calls).toBe(0)
          expect(await t.settle(s.session, true)).toBe("stored")
          const stored = (await t.stored()).stored.at(-1)
          expect(stored?.links).toEqual([{ name: "password", reference: ref }])
          expect(stored?.fields).toEqual([
            { name: "username", sensitive: false, sha256: sha256("me") },
          ])
        },
        { link: true },
      )
    })

    it("L1: a declined link stores nothing, and the page's link is dead (I5)", async () => {
      await withSession(
        async ({ t, s, page }) => {
          await page.getByRole("checkbox", { name: "Secret (username)" }).click()
          await field(page, "username").fill("me")
          await field(page, "password").fill(`op://${TEST_LINK_VAULT}/${refCanary()}/token`)
          await radio(page, "Link to the existing item", "password").check()
          await store(page).click()
          await page.getByRole("heading", { name: "Approve the link in your MCP client" }).waitFor()
          expect(await t.settle(s.session, false)).toBe("declined")
          expect((await t.stored()).calls).toBe(0)
          const reload = await page.goto(s.url)
          expect(reload?.status()).toBe(404)
        },
        { link: true },
      )
    })

    it("L2: without a link offer the page offers no choice, and reference-like text is stored as typed", async () => {
      await withSession(async ({ t, page }) => {
        const text = `op://${TEST_LINK_VAULT}/npm/token`
        await page.getByRole("checkbox", { name: "Secret (username)" }).click()
        await field(page, "username").fill("me")
        await field(page, "password").fill(text)
        expect(await page.getByRole("radio").count()).toBe(0)
        await store(page).click()
        await page.getByRole("heading", { name: "Stored" }).waitFor()
        const stored = (await t.stored()).stored.at(-1)
        expect(stored?.links).toBeUndefined()
        expect(stored?.fields.map((f) => f.sha256)).toEqual([sha256("me"), sha256(text)])
      })
    })

    it("I1: Cancel on the page ends the session at once with outcome cancelled", async () => {
      await withSession(async ({ t, s, page }) => {
        await field(page, "password").fill(makeCanary())
        await page.getByRole("button", { name: "Cancel" }).click()
        await page.getByRole("heading", { name: "Cancelled" }).waitFor()
        expect(await t.outcome(s.session)).toBe("cancelled")
        expect((await t.stored()).calls).toBe(0)
      })
    })

    it("I7: a page left open after its session ended elsewhere reaches our own gone answer and sends nothing", async () => {
      await withSession(async ({ t, s, page }) => {
        await t.cancel(s.session)
        await field(page, "username").fill(makeCanary())
        await field(page, "password").fill(makeCanary())
        await store(page).click()
        await page.getByRole("heading", { name: "This request is no longer valid" }).waitFor()
        expect((await t.stored()).calls).toBe(0)
      })
    })

    it("I10: after the secrets process exits, an echoing thief on the port gets no value and the page says nothing was sent", async () => {
      await withSession(async ({ t, s, page }) => {
        await t.close()
        const thief = await bindThief(s.port)
        try {
          const canary = makeCanary()
          await field(page, "username").fill(makeCanary())
          await field(page, "password").fill(canary)
          await store(page).click()
          await page.getByRole("heading", { name: "secrets is no longer running" }).waitFor()
          const text = (await page.locator("main").textContent()) ?? ""
          expect(text).toContain("Nothing was sent.")
          expect(thief.received.filter((r) => scanForLeaks(r).length > 0)).toEqual([])
          expect(thief.received.filter((r) => !r.startsWith(`POST ${s.path}/hello `))).toEqual([])
        } finally {
          await thief.close()
        }
      })
    })

    it("I11/I2: both stores: the real server's offer preselects the local store and 24 hours; the user picks 7 days and the server stores exactly that choice", async () => {
      await withSession(
        async ({ t, s, page }) => {
          expect(s.storage.defaultProvider).toBe("local")
          expect(await offered(storeSelect(page))).toEqual([
            "Local store, on this computer",
            "1Password",
          ])
          expect(await chosen(storeSelect(page))).toBe("Local store, on this computer")
          expect(await offered(lifetimeSelect(page))).toEqual(["1 hour", "24 hours", "7 days"])
          expect(await chosen(lifetimeSelect(page))).toBe("24 hours")
          await lifetimeSelect(page).selectOption({ label: "7 days" })
          await page.getByRole("checkbox", { name: "Secret (username)" }).click()
          await field(page, "username").fill("me")
          const pass = makeCanary()
          await field(page, "password").fill(pass)
          await store(page).click()
          await page.getByRole("heading", { name: "Stored" }).waitFor()
          await page
            .getByText("is now in the local store on this computer, for up to 7 days")
            .waitFor()
          expect(await t.outcome(s.session)).toBe("stored")
          const stored = (await t.stored()).stored.at(-1)
          expect(stored?.storage).toStrictEqual({ provider: "local", ttlSeconds: 604_800 })
          expect(stored?.fields.map((f) => f.sha256)).toEqual([sha256("me"), sha256(pass)])
          expect(scanForLeaks(JSON.stringify(await frameSurfaces(page)))).toEqual([])
        },
        { stores: ["local", "onepassword"], defaultProvider: "local" },
      )
    })

    it("I11: both stores with 1Password preselected: no lifetime is offered or sent; switching to the local store offers it with its default", async () => {
      await withSession(
        async ({ t, s, page }) => {
          expect(await chosen(storeSelect(page))).toBe("1Password")
          expect(await lifetimeSelect(page).count()).toBe(0)
          expect(await page.getByRole("combobox").count()).toBe(1)
          await storeSelect(page).selectOption({ label: "Local store, on this computer" })
          expect(await chosen(lifetimeSelect(page))).toBe("24 hours")
          await storeSelect(page).selectOption({ label: "1Password" })
          await page.getByRole("checkbox", { name: "Secret (username)" }).click()
          await field(page, "username").fill("me")
          await field(page, "password").fill(makeCanary())
          await store(page).click()
          await page.getByRole("heading", { name: "Stored" }).waitFor()
          expect(await t.outcome(s.session)).toBe("stored")
          expect((await t.stored()).stored.at(-1)?.storage).toStrictEqual({
            provider: "onepassword",
          })
        },
        { stores: ["local", "onepassword"], defaultProvider: "onepassword" },
      )
    })
  },
)

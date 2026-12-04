/**
 * The real localhost page served by the real intake server, in headless
 * Chromium, with the server hosted under Bun (`BunHttpServer`, the shipped
 * code path) and under Node, by `test/support/intake/launcher.ts`. Covers the
 * whole page-server conversation (I10), cancel, and the page outliving its
 * session or its server.
 */
import { createServer, type Server } from "node:http"
import type { Page } from "playwright-core"
import { afterAll, describe, expect, it } from "vitest"
import { makeCanary } from "../../test/support/canary.ts"
import { sha256 } from "../../test/support/intake/fakes.ts"
import {
  type CreatedSession,
  type IntakeTarget,
  type Runtime,
  startTarget,
} from "../../test/support/intake/harness.ts"
import { scanForLeaks } from "../../test/support/leak-scanner.ts"
import {
  closeBrowser,
  frameSurfaces,
  openPage,
  type Recorded,
} from "../../test/support/ui/browser.ts"

afterAll(closeBrowser)

const LOGIN = { name: "REAL_LOGIN", fields: [{ name: "username" }, { name: "password" }] }

const field = (page: Page, name: string) => page.getByLabel(name, { exact: true })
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
    ) => {
      const t = await startTarget(runtime, { page: "real" })
      const s = await t.create({ ...LOGIN, name: `${LOGIN.name}_${++counter}`, reason: "real" })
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
  },
)

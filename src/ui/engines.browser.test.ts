/**
 * Both forms in Firefox and in WebKit, Safari's engine: the real localhost
 * page against the real intake server (on Bun, the shipped path), and the MCP
 * App in a test host. Open it, store a typed value, store a pasted value of
 * several lines, cancel. A smoke test of what the engines do differently,
 * such as the `Origin` they send (I3) and their WebCrypto (I12); the full
 * suites run in Chromium (`real-server.browser.test.ts`,
 * `local.browser.test.ts`, `mcp.browser.test.ts`, `form.browser.test.ts`).
 *
 * The App also stores in every way a host embeds it (`EMBEDDINGS`), in all
 * three engines: what an opaque origin may do is up to the engine.
 *
 * An engine that is not installed is skipped with the reason, except in CI,
 * where it fails the test (`skipWithout`).
 */
import type { Frame, Page } from "playwright-core"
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
  type Engine,
  frameSurfaces,
  openPage,
  skipWithout,
} from "../../test/support/ui/browser.ts"
import {
  appFrame,
  appMessages,
  EMBEDDINGS,
  type Embedding,
  startMcpHost,
} from "../../test/support/ui/mcp-host.ts"
import { makeReceiver } from "../../test/support/ui/receiver.ts"
import { INTAKE_META_KEY } from "./index.ts"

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

/** Presses Enter on Store with the field still empty: the focus is then on the field, which its error describes. */
const refusedByKeyboard = async (page: Page, form: Page | Frame) => {
  await form.getByRole("button", { name: "Store secret" }).focus()
  await page.keyboard.press("Enter")
  const value = form.getByLabel("value", { exact: true })
  await expect.poll(() => value.evaluate((el) => el === document.activeElement)).toBe(true)
  expect(await value.getAttribute("aria-invalid")).toBe("true")
  expect((await value.getAttribute("aria-describedby"))!.split(" ")).toContain(
    await form.locator(".error").getAttribute("id"),
  )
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

    it("a submit refused for an empty field moves the focus there from Store, by keyboard alone; Enter then stores what is typed", async (context) => {
      await withForm(context, async ({ t, page, ends }) => {
        await refusedByKeyboard(page, page)
        const value = makeCanary()
        await page.keyboard.type(value)
        await page.keyboard.press("Enter")
        await ends("Stored")
        expect((await t.stored()).stored.map((stored) => stored.fields)).toEqual([
          [{ name: "value", sensitive: true, sha256: sha256(value) }],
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

const TOKEN = `tok_${"0123456789".repeat(3)}ab`

/**
 * Runs `body` on the App's form in a test host. `ends(title)` waits for the
 * form's outcome and for the App to tell the host; `calls()` is what the host
 * was asked to call, `sent()` what the server's own code opens in it (I12).
 */
const withApp = async (
  context: TestContext,
  { engine, embed, status }: { engine: Engine; embed?: Embedding; status: string },
  body: (ctx: {
    page: Page
    form: Frame
    ends: (title: string) => Promise<void>
    calls: () => Promise<Array<unknown>>
    sent: () => Promise<Array<unknown>>
  }) => Promise<void>,
) => {
  skipWithout(engine, context)
  const receiver = await makeReceiver()
  const host = await startMcpHost({
    ...(embed === undefined ? {} : { embed }),
    toolInput: {},
    toolResult: {
      content: [{ type: "text", text: "Showing the form to the user." }],
      structuredContent: { name: "ENGINE_TOKEN", status: "pending" },
      _meta: {
        [INTAKE_META_KEY]: {
          token: TOKEN,
          submitKey: receiver.submitKey,
          name: "ENGINE_TOKEN",
          fields: ["value"],
          reason: "Deploy the site",
          expiresAt: Date.now() + 10 * 60_000,
          overwrite: false,
        },
      },
    },
    toolCallResults: [{ content: [], structuredContent: { status } }],
  })
  const recorded = await openPage(engine)
  try {
    const { page } = recorded
    await page.goto(host.hostUrl)
    const form = await appFrame(page)
    // The form, not the notice the App shows when it cannot encrypt (I12).
    await form.getByRole("heading", { level: 1 }).waitFor()
    expect(await form.getByLabel("value", { exact: true }).count()).toBe(1)
    const calls = async () =>
      (await appMessages(page)).filter((m) => m.method === "tools/call").map((m) => m.params)
    await body({
      page,
      form,
      ends: async (title) => {
        await form.getByRole("heading", { name: title, exact: true }).waitFor()
        await expect
          .poll(async () => (await appMessages(page)).map((m) => m.method))
          .toContain("ui/message")
      },
      calls,
      sent: async () => Promise.all((await calls()).map(receiver.read)),
    })
    expect(scanForLeaks(JSON.stringify(await appMessages(page)))).toEqual([])
    // Nor did the host get any message it did not take as the App's.
    expect(
      await page.evaluate(() => (window as unknown as { __foreign: Array<unknown> }).__foreign),
    ).toEqual([])
    expect(scanForLeaks(JSON.stringify(await frameSurfaces(form)))).toEqual([])
    expect(await recorded.violations()).toEqual([])
    expect(await recorded.touches(form)).toEqual([])
    expect(recorded.console.filter((message) => message.startsWith("pageerror"))).toEqual([])
    expect(scanForLeaks(recorded.console.join("\n"))).toEqual([])
  } finally {
    await recorded.close()
    await host.close()
  }
}

/** Types a value and stores it: what reaches the host opens to exactly that value. */
const expectTypedStored = (context: TestContext, engine: Engine, embed?: Embedding) =>
  withApp(
    context,
    { engine, status: "stored", ...(embed && { embed }) },
    async ({ form, ends, sent }) => {
      const value = makeCanary()
      await form.getByLabel("value", { exact: true }).pressSequentially(value)
      await form.getByRole("button", { name: "Store secret" }).click()
      await ends("Stored")
      expect(await sent()).toEqual([{ fields: { value: { value, sensitive: true } } }])
    },
  )

describe.each(["firefox", "webkit"] as const)(
  "the MCP App in a test host in %s",
  { timeout: 60_000 },
  (engine) => {
    it("I12: a typed value reaches the host only encrypted, and the server's code opens it", (context) =>
      expectTypedStored(context, engine))

    it("I9/I12: a pasted value of three lines reaches the host only encrypted, and opens byte for byte in canonical form", async (context) => {
      await withApp(context, { engine, status: "stored" }, async ({ page, form, ends, sent }) => {
        const lines = [makeCanary(), makeCanary(), makeCanary()]
        await copy(page, lines.join("\n"))
        await form.getByLabel("value", { exact: true }).focus()
        await page.keyboard.press("ControlOrMeta+V")
        await form.locator(".multiline-summary").waitFor()
        await form.getByRole("button", { name: "Store secret" }).click()
        await ends("Stored")
        const canonical = lines.map((line) => `${line}\n`).join("")
        expect(await sent()).toEqual([{ fields: { value: { value: canonical, sensitive: true } } }])
      })
    })

    it("a submit refused for an empty field moves the focus there from Store, by keyboard alone; Enter then stores what is typed", async (context) => {
      await withApp(context, { engine, status: "stored" }, async ({ page, form, ends, sent }) => {
        await refusedByKeyboard(page, form)
        const value = makeCanary()
        await page.keyboard.type(value)
        await page.keyboard.press("Enter")
        await ends("Stored")
        expect(await sent()).toEqual([{ fields: { value: { value, sensitive: true } } }])
      })
    })

    it("I1: Cancel ends the session through the host and sends nothing the user typed", async (context) => {
      await withApp(context, { engine, status: "cancelled" }, async ({ form, ends, calls }) => {
        await form.getByLabel("value", { exact: true }).fill(makeCanary())
        await form.getByRole("button", { name: "Cancel" }).click()
        await ends("Cancelled")
        expect(await calls()).toEqual([
          { name: "secret_submit", arguments: { token: TOKEN, cancel: true } },
        ])
      })
    })
  },
)

/** All but the default, which every other test of the App is in. */
const embeddings = (Object.keys(EMBEDDINGS) as Array<Embedding>).slice(1)

describe.each(["chromium", "firefox", "webkit"] as const)(
  "the MCP App, however a host embeds it, in %s",
  { timeout: 60_000 },
  (engine) => {
    it.for(embeddings)("I12: encrypts and stores in %s", (embed, context) =>
      expectTypedStored(context, engine, embed),
    )
  },
)

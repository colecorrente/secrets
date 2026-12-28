/**
 * What a browser with a profile on disk keeps of the intake form (I9).
 * Chromium writes the text of controls to its session files, to bring them
 * back after a restart, while the tab is open and also after it was closed.
 * Every way to have a value in the form is tried in one profile, in a tab of
 * its own, in both hosts; then all of the profile's files are searched, for
 * the form's values and for those of ordinary controls, which must be there.
 */
import type { Frame, Page } from "playwright-core"
import { expect, it } from "vitest"
import { makeCanary } from "../../test/support/canary.ts"
import { strangersKey } from "../../test/support/intake/seal.ts"
import { bothStores, onePasswordOnly } from "../../test/support/ui/form.ts"
import { control, heading, linkRadio, paste, press } from "../../test/support/ui/hosts.ts"
import { startLocalServer } from "../../test/support/ui/local-server.ts"
import { startMcpHost } from "../../test/support/ui/mcp-host.ts"
import { openProfile, type Profile } from "../../test/support/ui/profile.ts"
import { INTAKE_META_KEY } from "./index.ts"

/** One way to use the form: `enter`, `hide` and `leave` each end before the browser saves again. */
interface Way {
  readonly enter: (form: Frame, value: string) => Promise<void>
  readonly hide?: (form: Frame) => Promise<void>
  /** Without it the tab is still open when the browser is closed. */
  readonly leave?: (form: Frame, page: Page) => Promise<void>
}

const type = (form: Frame, text: string) => control(form, "value").pressSequentially(text)
const store = (form: Frame) => press(form, "Store secret")
const closeTab = (_: Frame, page: Page) => page.close()

const WAYS: Record<string, Way> = {
  "typed, never shown, stored": { enter: type, leave: store },
  "typed, shown, stored": {
    enter: async (form, value) => {
      await type(form, value)
      await press(form, "Show value")
    },
    leave: store,
  },
  "shown, typed, hidden again, cancelled": {
    enter: async (form, value) => {
      await press(form, "Show value")
      await type(form, value)
    },
    hide: (form) => press(form, "Hide value"),
    leave: (form) => press(form, "Cancel"),
  },
  "typed, shown, tab closed": {
    enter: async (form, value) => {
      await type(form, value)
      await press(form, "Show value")
    },
    leave: closeTab,
  },
  "typed, shown, page loaded again": {
    enter: async (form, value) => {
      await type(form, value)
      await press(form, "Show value")
    },
    leave: async (_, page) => {
      await page.reload()
    },
  },
  "typed, shown, left open": {
    enter: async (form, value) => {
      await type(form, value)
      await press(form, "Show value")
    },
  },
  "not secret": {
    enter: async (form, value) => {
      await form.getByRole("checkbox", { name: "Secret (value)" }).click()
      await type(form, value)
    },
    leave: closeTab,
  },
  "several lines, never shown": {
    enter: async (form, value) => {
      await paste(control(form, "value"), `first\n${value}\n`)
    },
  },
  "several lines, shown, stored": {
    enter: async (form, value) => {
      await paste(control(form, "value"), `first\n${value}\n`)
      await press(form, "Show value")
    },
    leave: store,
  },
  "several lines, shown, hidden again": {
    enter: async (form, value) => {
      await paste(control(form, "value"), `first\n${value}\n`)
      await press(form, "Show value")
    },
    hide: (form) => press(form, "Hide value"),
  },
  "a reference": {
    enter: async (form, value) => {
      // The form offers the link once the text starts like a reference.
      await type(form, "op://")
      await linkRadio(form, "value").click()
      // Not the End key, which leaves the caret where it is on macOS. With the
      // focus, or the typing below would first put the caret at the start.
      await control(form, "value").focus()
      await control(form, "value").evaluate((el) => {
        const input = el as HTMLInputElement
        input.setSelectionRange(input.value.length, input.value.length)
      })
      await type(form, `Private/${value}/token`)
      expect(await control(form, "value").inputValue()).toBe(`op://Private/${value}/token`)
    },
    leave: closeTab,
  },
}

const frameOf = async (page: Page): Promise<Frame> => {
  const app = await page.$("iframe#app")
  const frame = app === null ? page.mainFrame() : await app.contentFrame()
  if (frame === null) throw new Error("no app frame")
  await frame.getByRole("heading", { level: 1 }).waitFor()
  return frame
}

/** Waits until the browser has written what every tab holds now. */
const untilSaved = async ({ context, filesWith }: Profile) => {
  const page = await context.newPage()
  const ordinary = `<form><input aria-label="line"><textarea aria-label="area"></textarea></form>`
  await page.route("http://ordinary.test/**", (route) =>
    route.fulfill({
      contentType: "text/html",
      body: route.request().url().endsWith("/frame")
        ? ordinary
        : `${ordinary}<iframe src="/frame"></iframe>`,
    }),
  )
  await page.goto("http://ordinary.test/")
  const inner = page.frameLocator("iframe")
  const typed = [
    { place: "an input", at: page.getByLabel("line"), text: makeCanary() },
    { place: "a textarea", at: page.getByLabel("area"), text: makeCanary() },
    { place: "an input in a frame", at: inner.getByLabel("line"), text: makeCanary() },
  ]
  for (const { at, text } of typed) await at.pressSequentially(text)
  // The control of this test: the search finds what the browser does keep.
  const missing = () =>
    typed.filter(({ text }) => filesWith(text).length === 0).map(({ place }) => place)
  await expect.poll(missing, { timeout: 30_000, interval: 500 }).toEqual([])
  // A tab in the background tells the browser of its changes up to 5 seconds
  // later, and the browser writes them up to 2.5 seconds after that.
  await page.waitForTimeout(8000)
  await page.close()
}

/** What is looked for of a value: its start, since the browser may save while the user types. */
const startOf = (value: string) => value.slice(0, 12)

it("I9: the browser writes no value to its profile: typed, shown, hidden again, of several lines, not secret or a reference; after storing, cancelling, a reload, closing the tab and closing the browser; in both hosts", async (test) => {
  const profile = await openProfile(test)
  const { context, filesWith } = profile
  const expiresAt = Date.now() + 10 * 60_000
  const server = await startLocalServer({
    tok1: { ...bothStores, expiresAt },
    tok2: { ...onePasswordOnly, expiresAt },
  })
  const inTheApp = (offer: typeof bothStores) =>
    startMcpHost({
      toolInput: {},
      toolResult: {
        content: [{ type: "text", text: "Showing the form to the user." }],
        structuredContent: { name: offer.name, status: "pending" },
        _meta: {
          [INTAKE_META_KEY]: {
            ...offer,
            token: `tok_${"0123456789".repeat(3)}ab`,
            submitKey: strangersKey(),
            expiresAt,
          },
        },
      },
      toolCallResults: [
        {
          content: [{ type: "text", text: "Stored." }],
          structuredContent: { status: "stored" },
        },
      ],
    })
  const app = await inTheApp(bothStores)
  const linkingApp = await inTheApp(onePasswordOnly)
  try {
    const tabs: Array<{ title: string; way: Way; page: Page; value: string }> = []
    for (const [title, way] of Object.entries(WAYS)) {
      const linking = title === "a reference"
      for (const [host, url] of [
        ["localhost page", server.url(linking ? "tok2" : "tok1")],
        ["MCP App", (linking ? linkingApp : app).hostUrl],
      ] as const) {
        const page = await context.newPage()
        await page.goto(url)
        const value = makeCanary()
        await way.enter(await frameOf(page), value)
        tabs.push({ title: `${host}: ${title}`, way, page, value })
      }
    }
    const kept = () =>
      Object.fromEntries(
        tabs
          .map(({ title, value }) => [title, filesWith(startOf(value))] as const)
          .filter(([, files]) => files.length > 0),
      )
    await untilSaved(profile)
    expect(kept(), "while the form is open").toEqual({})

    for (const { way, page } of tabs) await way.hide?.(await frameOf(page))
    await untilSaved(profile)
    expect(kept(), "after Hide").toEqual({})

    for (const { way, page, title } of tabs) {
      await way.leave?.(await frameOf(page), page)
      if (title === "localhost page: typed, shown, stored") {
        await heading(page.mainFrame(), "Stored")
      }
      if (title.endsWith("page loaded again")) {
        expect(await control(await frameOf(page), "value").inputValue(), title).toBe("")
      }
    }
    await untilSaved(profile)
    expect(kept(), "after the form").toEqual({})

    await profile.quit()
    expect(kept(), "after the browser was closed").toEqual({})
  } finally {
    await profile.remove()
    await Promise.all([server.close(), app.close(), linkingApp.close()])
  }
}, 480_000)

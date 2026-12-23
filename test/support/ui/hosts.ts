/**
 * The intake form open in headless Chromium, in either host: the localhost
 * page under its real headers (`onLocalPage`), and the MCP App in the test
 * host's sandboxed frame (`inTheApp`); and what a test does to it there.
 * Both fail on a CSP violation in any frame, and record what the document
 * adds to itself (`insertions`, `traces.ts`).
 */
import type { Frame, Page } from "playwright-core"
import { expect } from "vitest"
import { INTAKE_META_KEY } from "../../../src/ui/index.ts"
import { strangersKey } from "../intake/seal.ts"
import { openPage } from "./browser.ts"
import { token } from "./form.ts"
import { type LocalTestServer, type PageSpec, startLocalServer } from "./local-server.ts"
import { type McpHostConfig, startMcpHost } from "./mcp-host.ts"
import { recordInsertions } from "./traces.ts"

const inTenMinutes = () => Date.now() + 10 * 60_000

/** Opens `url`, runs `body` on the frame that holds the form, and checks CSP in every frame. */
const withForm = async (
  url: string,
  find: (page: Page) => Promise<Frame>,
  body: (form: Frame, page: Page) => Promise<void>,
) => {
  const recorded = await openPage()
  try {
    await recorded.context.addInitScript(recordInsertions)
    await recorded.page.goto(url)
    const form = await find(recorded.page)
    await form.getByRole("heading", { level: 1 }).waitFor()
    await body(form, recorded.page)
    expect(await recorded.violations()).toEqual([])
  } finally {
    await recorded.close()
  }
}

export const onLocalPage = async (
  page: Partial<PageSpec>,
  body: (form: Frame, page: Page, server: LocalTestServer) => Promise<void>,
  prepare: (server: LocalTestServer) => void = () => {},
) => {
  const server = await startLocalServer({ tok1: { ...token, expiresAt: inTenMinutes(), ...page } })
  prepare(server)
  try {
    await withForm(
      server.url("tok1"),
      async (p) => p.mainFrame(),
      (form, p) => body(form, p, server),
    )
  } finally {
    await server.close()
  }
}

export const inTheApp = async (
  page: Partial<PageSpec>,
  body: (form: Frame, page: Page) => Promise<void>,
  config: Partial<McpHostConfig> = {},
) => {
  const session = {
    token: `tok_${"0123456789".repeat(3)}ab`,
    // I12: nothing here opens a submit; `mcp.browser.test.ts` does.
    submitKey: strangersKey(),
    ...token,
    expiresAt: inTenMinutes(),
    ...page,
  }
  const host = await startMcpHost({
    toolInput: {},
    toolResult: {
      content: [{ type: "text", text: "Showing the form to the user." }],
      structuredContent: { name: session.name, status: "pending" },
      _meta: { [INTAKE_META_KEY]: session },
    },
    ...config,
  })
  try {
    await withForm(
      host.hostUrl,
      async (p) => {
        const frame = await (await p.waitForSelector("iframe#app")).contentFrame()
        if (frame === null) throw new Error("no app frame")
        return frame
      },
      body,
    )
  } finally {
    await host.close()
  }
}

/** Both hosts, for what has to hold in each. */
export const HOSTS = [
  ["the localhost page", onLocalPage],
  ["the MCP App", inTheApp],
] as const satisfies ReadonlyArray<
  readonly [
    string,
    (page: Partial<PageSpec>, body: (form: Frame, page: Page) => Promise<void>) => Promise<void>,
  ]
>

/** Gives the form a window `width` pixels wide: the page's, or the App's frame in its host. */
export const setWidth = async (form: Frame, page: Page, width: number): Promise<void> => {
  if (form === page.mainFrame()) await page.setViewportSize({ width, height: 900 })
  else {
    await page.locator("iframe#app").evaluate((frame, pixels) => {
      ;(frame as HTMLIFrameElement).width = String(pixels)
    }, width)
  }
  await expect.poll(() => form.evaluate(() => window.innerWidth)).toBe(width)
}

export const control = (form: Frame, name: string) => form.getByLabel(name, { exact: true })
export const press = (form: Frame, name: string) =>
  form.getByRole("button", { name, exact: true }).click()
export const linkRadio = (form: Frame, name: string) =>
  form.getByRole("radio", { name: `Link to the existing item (${name})` })
export const heading = (form: Frame, name: string) =>
  form.getByRole("heading", { name, exact: true }).waitFor()
export const summary = (form: Frame) => form.locator(".multiline-summary")

/** Pastes exactly `text` into `target`; whether the page took the paste from the browser. */
export const paste = (target: ReturnType<Frame["locator"]>, text: string): Promise<boolean> =>
  target.evaluate((element, data) => {
    const clipboardData = new DataTransfer()
    clipboardData.setData("text/plain", data)
    return !element.dispatchEvent(
      new ClipboardEvent("paste", { clipboardData, bubbles: true, cancelable: true }),
    )
  }, text)

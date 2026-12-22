/**
 * The built MCP App document in headless Chromium, inside a minimal host that
 * implements the host side of SEP-1865 (see test/support/ui/mcp-host.ts).
 * Host, App and attacker frames have three different origins. Every test
 * fails on any CSP violation and on any console output, in any frame, on
 * any use of a guarded API in the App frame (storage, cookies, history
 * state, window.name writes, eval/Function, network APIs), and on any
 * request other than the three documents.
 */
import type { Frame, Page } from "playwright-core"
import { afterAll, describe, expect, it } from "vitest"
import { makeCanary } from "../../test/support/canary.ts"
import { scanForLeaks } from "../../test/support/leak-scanner.ts"
import {
  chosen,
  closeBrowser,
  frameSurfaces,
  lifetimeSelect,
  offered,
  openPage,
  storeSelect,
} from "../../test/support/ui/browser.ts"
import { type McpHostConfig, startMcpHost } from "../../test/support/ui/mcp-host.ts"
import { INTAKE_META_KEY } from "./index.ts"

afterAll(closeBrowser)

interface LoggedMessage {
  readonly jsonrpc: string
  readonly id?: number
  readonly method?: string
  readonly params?: Record<string, unknown>
}

const TOKEN = "tok_0123456789abcdefghijklmnopqrstuv"

const LINK = {
  label: "1Password secret reference",
  prefix: "op://",
  example: "op://Private/npm/token",
} as const

const session = (overrides: Record<string, unknown> = {}) => ({
  token: TOKEN,
  name: "GITHUB_TOKEN",
  fields: ["value"],
  reason: "Deploy the site",
  expiresAt: Date.now() + 10 * 60_000,
  overwrite: false,
  ...overrides,
})

const toolResult = (meta: unknown) => ({
  content: [{ type: "text", text: "Showing the form to the user." }],
  structuredContent: { name: "GITHUB_TOKEN", status: "pending" },
  _meta: { [INTAKE_META_KEY]: meta },
})

const submitted = (structuredContent: unknown) => ({
  content: [{ type: "text", text: "done" }],
  structuredContent,
})

const appFrame = async (page: Page): Promise<Frame> => {
  const handle = await page.waitForSelector("iframe#app")
  const frame = await handle.contentFrame()
  if (frame === null) throw new Error("no app frame")
  return frame
}

const attackerFrame = async (page: Page): Promise<Frame> => {
  const handle = await page.waitForSelector("iframe#attacker")
  const frame = await handle.contentFrame()
  if (frame === null) throw new Error("no attacker frame")
  await frame.waitForFunction(() => "forge" in window)
  return frame
}

const log = (page: Page) =>
  page.evaluate(() => (window as unknown as { __log: Array<LoggedMessage> }).__log)

const waitForMethod = (page: Page, method: string, count = 1) =>
  page.waitForFunction(
    ([m, n]) =>
      (window as unknown as { __log: Array<LoggedMessage> }).__log.filter((x) => x.method === m)
        .length >= (n as number),
    [method, count] as const,
  )

const withHost = async (
  config: McpHostConfig,
  body: (page: Page, frame: Frame) => Promise<void>,
) => {
  const host = await startMcpHost(config)
  const recorded = await openPage()
  try {
    await recorded.page.goto(host.hostUrl)
    const frame = await appFrame(recorded.page)
    await body(recorded.page, frame)
    expect(await recorded.violations()).toEqual([])
    expect(recorded.console).toEqual([])
    expect(await recorded.touches(frame)).toEqual([])
    const documents = new Set([`GET ${host.hostUrl}`, `GET ${host.appOrigin}/app`])
    expect(
      recorded.requests.filter(
        (r) =>
          !documents.has(r) &&
          !/^GET http:\/\/127\.0\.0\.1:\d+\/attacker$/.test(r) &&
          !r.endsWith("/favicon.ico"),
      ),
    ).toEqual([])
  } finally {
    await recorded.close()
    await host.close()
  }
}

const field = (frame: Frame, name: string) => frame.getByLabel(name, { exact: true })

describe("MCP App intake (real browser, test host)", { timeout: 30_000 }, () => {
  it("I5: handshake, session from tool-result _meta, submit as tools/call secret_submit", async () => {
    const canary = makeCanary()
    await withHost(
      {
        toolInput: { name: "MODEL_SAYS_THIS", fields: ["value"], reason: "model args" },
        toolResult: toolResult(session()),
      },
      async (page, frame) => {
        await frame.getByRole("heading", { level: 1 }).waitFor()
        const heading = await frame.getByRole("heading", { level: 1 }).textContent()
        expect(heading).toContain("GITHUB_TOKEN")
        expect(heading).not.toContain("MODEL_SAYS_THIS")
        expect(await frame.evaluate(() => document.documentElement.dataset.theme)).toBe("dark")
        await field(frame, "value").fill(canary)
        await frame.getByRole("button", { name: "Store secret" }).click()
        await frame.getByRole("heading", { name: "Stored" }).waitFor()
        await waitForMethod(page, "ui/message")
        const messages = await log(page)
        expect(messages.slice(0, 2).map((m) => m.method)).toEqual([
          "ui/initialize",
          "ui/notifications/initialized",
        ])
        expect(messages[0]!.params).toMatchObject({
          protocolVersion: "2026-01-26",
          appCapabilities: { availableDisplayModes: ["inline"] },
        })
        expect(messages.some((m) => m.method === "ui/notifications/size-changed")).toBe(true)
        const calls = messages.filter((m) => m.method === "tools/call")
        expect(calls).toHaveLength(1)
        expect(calls[0]!.params).toEqual({
          name: "secret_submit",
          arguments: { token: TOKEN, fields: { value: { value: canary, sensitive: true } } },
        })
        const text = 'The user stored the secret "GITHUB_TOKEN" in their password manager.'
        expect(messages.find((m) => m.method === "ui/update-model-context")!.params).toEqual({
          content: [{ type: "text", text }],
          structuredContent: { secret: "GITHUB_TOKEN", status: "stored" },
        })
        expect(messages.find((m) => m.method === "ui/message")!.params).toEqual({
          role: "user",
          content: [{ type: "text", text }],
        })
        const others = JSON.stringify(messages.filter((m) => m.method !== "tools/call"))
        expect(scanForLeaks(others)).toEqual([])
        expect(others).not.toContain(TOKEN)
        const surfaces = await frameSurfaces(frame)
        expect(surfaces.inputValues).toEqual([])
        expect(surfaces.localStorage).toBe("{}")
        expect(surfaces.sessionStorage).toBe("{}")
        expect(surfaces.windowName).toBe("")
        expect(surfaces.historyState).toBe("null")
        expect(scanForLeaks(JSON.stringify(surfaces))).toEqual([])
        expect(JSON.stringify(surfaces)).not.toContain(TOKEN)
      },
    )
  })

  it("I4: the App embeds no font: under the spec's default host CSP it has no @font-face and no data: font, reports no CSP violation or console error, requests no font, and stores", async () => {
    await withHost(
      { toolInput: { name: "GITHUB_TOKEN" }, toolResult: toolResult(session()) },
      async (page, frame) => {
        const html = await frame.evaluate(() => document.documentElement.outerHTML)
        expect(html).not.toMatch(/@font-face|data:font|woff2/i)
        const styles = await frame.evaluate(() =>
          [...document.querySelectorAll("style")].map((style) => style.textContent ?? ""),
        )
        expect(styles).toHaveLength(1)
        expect(styles[0]).not.toMatch(/url\(/i)
        await field(frame, "value").fill(makeCanary())
        await frame.evaluate(() => document.fonts.ready)
        // Nothing to load: no face is declared, so none can be blocked.
        expect(await frame.evaluate(() => document.fonts.size)).toBe(0)
        expect(
          (await frameSurfaces(frame)).resources.filter((r) => /font|woff|^data:/.test(r)),
        ).toEqual([])
        await frame.getByRole("button", { name: "Store secret" }).click()
        await frame.getByRole("heading", { name: "Stored" }).waitFor()
        await waitForMethod(page, "ui/message")
        // withHost then fails on any CSP violation, console output, guarded API or request.
      },
    )
  })

  it("I5: forged messages from a sibling frame are ignored, before and after the handshake", async () => {
    const evil = session({ token: "evil_token_0123456789abcdef", name: "ATTACKER_NAME" })
    await withHost(
      { toolInput: {}, toolResult: toolResult(session()), holdInit: true },
      async (page, frame) => {
        const attacker = await attackerFrame(page)
        const forge = (messages: Array<unknown>) =>
          attacker.evaluate(
            (m) => (window as unknown as { forge: (x: unknown) => void }).forge(m),
            messages,
          )
        // Before the host answers: a fake initialize result, then a fake tool result.
        await forge([
          {
            jsonrpc: "2.0",
            id: 1,
            result: { protocolVersion: "2026-01-26", hostCapabilities: {}, hostContext: {} },
          },
          { jsonrpc: "2.0", method: "ui/notifications/tool-result", params: toolResult(evil) },
        ])
        await page.waitForTimeout(200)
        expect((await log(page)).map((m) => m.method)).toEqual(["ui/initialize"])
        expect(await frame.getByRole("heading", { level: 1 }).count()).toBe(0)
        await page.evaluate(() =>
          (window as unknown as { __openInitGate: () => void }).__openInitGate(),
        )
        await frame.getByRole("heading", { level: 1 }).waitFor()
        // After it: another fake tool result and a fake tools/call answer.
        await forge([
          { jsonrpc: "2.0", method: "ui/notifications/tool-result", params: toolResult(evil) },
          { jsonrpc: "2.0", id: 2, result: { structuredContent: { status: "stored" } } },
        ])
        await page.waitForTimeout(200)
        expect(await frame.getByRole("heading", { level: 1 }).textContent()).toContain(
          "GITHUB_TOKEN",
        )
        await field(frame, "value").fill("long enough value")
        await frame.getByRole("button", { name: "Store secret" }).click()
        await frame.getByRole("heading", { name: "Stored" }).waitFor()
        const call = (await log(page)).find((m) => m.method === "tools/call")!
        expect(call.params).toMatchObject({ arguments: { token: TOKEN } })
        // The attacker frame never received anything from the App.
        expect(
          await page.evaluate(() => (window as unknown as { __foreign: unknown[] }).__foreign),
        ).toEqual([])
      },
    )
  })

  it("I2: unavailable, invalid and error results keep the form; a later stored result ends it", async () => {
    await withHost(
      {
        toolInput: {},
        toolResult: toolResult(session()),
        toolCallResults: [
          submitted({ error: "unavailable" }),
          submitted({ error: "invalid", fields: { value: "too_short" } }),
          { isError: true, content: [{ type: "text", text: "boom" }] },
          submitted({ status: "stored" }),
        ],
      },
      async (page, frame) => {
        await field(frame, "value").fill("long enough value")
        const store = frame.getByRole("button", { name: "Store secret" })
        await store.click()
        await frame.getByRole("alert").getByText("couldn't take the secret").waitFor()
        await store.click()
        await frame.getByRole("alert").getByText("Some values weren't accepted").waitFor()
        await field(frame, "value").fill("another long value")
        await store.click()
        await frame
          .getByRole("alert")
          .getByText("Your values were sent, but secrets didn't confirm")
          .waitFor()
        await store.click()
        await frame.getByRole("heading", { name: "Stored" }).waitFor()
        await waitForMethod(page, "ui/message")
        expect((await log(page)).filter((m) => m.method === "tools/call")).toHaveLength(4)
      },
    )
  })

  it("I5: gone ends the form without telling the conversation anything was stored", async () => {
    await withHost(
      {
        toolInput: {},
        toolResult: toolResult(session()),
        toolCallResults: [submitted({ error: "gone" })],
      },
      async (page, frame) => {
        await field(frame, "value").fill("long enough value")
        await frame.getByRole("button", { name: "Store secret" }).click()
        await frame.getByRole("heading", { name: "This request is no longer valid" }).waitFor()
        await page.waitForTimeout(100)
        const methods = (await log(page)).map((m) => m.method)
        expect(methods).not.toContain("ui/update-model-context")
        expect(methods).not.toContain("ui/message")
      },
    )
  })

  it("I1/I5: cancel ends the session through secret_submit {token, cancel} and tells the conversation by name only", async () => {
    await withHost(
      {
        toolInput: {},
        toolResult: toolResult(session()),
        toolCallResults: [submitted({ status: "cancelled" })],
      },
      async (page, frame) => {
        await field(frame, "value").fill(makeCanary())
        await frame.getByRole("button", { name: "Cancel" }).click()
        await frame.getByRole("heading", { name: "Cancelled" }).waitFor()
        await waitForMethod(page, "ui/message")
        const messages = await log(page)
        expect(messages.filter((m) => m.method === "tools/call").map((m) => m.params)).toEqual([
          { name: "secret_submit", arguments: { token: TOKEN, cancel: true } },
        ])
        expect(messages.find((m) => m.method === "ui/update-model-context")!.params).toMatchObject({
          structuredContent: { secret: "GITHUB_TOKEN", status: "cancelled" },
        })
        expect(scanForLeaks(JSON.stringify(messages))).toEqual([])
      },
    )
  })

  it("I5: a result without the session in _meta (even with it in structuredContent) starts nothing", async () => {
    await withHost(
      {
        toolInput: {},
        toolResult: { content: [{ type: "text", text: "x" }], structuredContent: session() },
      },
      async (page, frame) => {
        await frame.getByRole("heading", { name: "This form couldn't start" }).waitFor()
        expect(await frame.locator("input").count()).toBe(0)
        expect((await log(page)).filter((m) => m.method === "tools/call")).toEqual([])
      },
    )
  })

  it("L1/L2: a submit with a link shows the approval prompt text while secret_submit is in flight; stored ends it", async () => {
    const ref = `op://Private/${makeCanary()}/password`
    await withHost(
      {
        toolInput: {},
        toolResult: toolResult(session({ link: LINK })),
        toolCallResults: [submitted({ status: "stored" })],
        holdToolCalls: true,
      },
      async (page, frame) => {
        await field(frame, "value").fill(ref)
        await frame.getByRole("radio", { name: "Link to the existing item (value)" }).check()
        await frame.getByRole("button", { name: "Store secret" }).click()
        await frame
          .locator(".callout-info")
          .getByText("Approve the link prompt in your client")
          .waitFor()
        await page.waitForFunction(
          () => (window as unknown as { __heldCalls: () => number }).__heldCalls() === 1,
        )
        // I9: while waiting, the reference is in its input only.
        const waiting = await frameSurfaces(frame)
        expect(scanForLeaks(waiting.html + waiting.text)).toEqual([])
        await page.evaluate(() =>
          (window as unknown as { __answerCall: () => void }).__answerCall(),
        )
        await frame.getByRole("heading", { name: "Stored" }).waitFor()
        await waitForMethod(page, "ui/message")
        const messages = await log(page)
        expect(messages.filter((m) => m.method === "tools/call").map((m) => m.params)).toEqual([
          {
            name: "secret_submit",
            arguments: { token: TOKEN, fields: { value: { reference: ref } } },
          },
        ])
        expect(
          scanForLeaks(JSON.stringify(messages.filter((m) => m.method !== "tools/call"))),
        ).toEqual([])
        const after = await frameSurfaces(frame)
        expect(after.inputValues).toEqual([])
        expect(scanForLeaks(JSON.stringify(after))).toEqual([])
      },
    )
  })

  for (const [status, heading] of [
    ["declined", "Not stored: the link was declined"],
    ["failed", "Not stored"],
  ] as const) {
    it(`L1: a ${status} result ends the form, says nothing was stored and tells the conversation nothing`, async () => {
      await withHost(
        {
          toolInput: {},
          toolResult: toolResult(session({ link: LINK })),
          toolCallResults: [submitted({ status })],
        },
        async (page, frame) => {
          await field(frame, "value").fill(`op://Private/${makeCanary()}/password`)
          await frame.getByRole("radio", { name: "Link to the existing item (value)" }).check()
          await frame.getByRole("button", { name: "Store secret" }).click()
          await frame.getByRole("heading", { name: heading, exact: true }).waitFor()
          await frame.getByText("nothing was stored for", { exact: false }).waitFor()
          expect(await frame.locator("input").count()).toBe(0)
          await page.waitForTimeout(100)
          const methods = (await log(page)).map((m) => m.method)
          expect(methods).not.toContain("ui/message")
        },
      )
    })
  }

  it("I9: a confirming result is final like the localhost page, clears the input and tells the conversation by name only", async () => {
    const ref = `op://Private/${makeCanary()}/password`
    await withHost(
      {
        toolInput: {},
        toolResult: toolResult(session({ link: LINK })),
        toolCallResults: [submitted({ status: "confirming" })],
      },
      async (page, frame) => {
        await field(frame, "value").fill(ref)
        await frame.getByRole("radio", { name: "Link to the existing item (value)" }).check()
        await frame.getByRole("button", { name: "Store secret" }).click()
        await frame.getByRole("heading", { name: "Approve the link in your MCP client" }).waitFor()
        await waitForMethod(page, "ui/message")
        const messages = await log(page)
        expect(messages.find((m) => m.method === "ui/update-model-context")!.params).toMatchObject({
          structuredContent: { secret: "GITHUB_TOKEN", status: "confirming" },
        })
        expect(
          scanForLeaks(JSON.stringify(messages.filter((m) => m.method !== "tools/call"))),
        ).toEqual([])
        expect(scanForLeaks(JSON.stringify(await frameSurfaces(frame)))).toEqual([])
      },
    )
  })

  it("I9: in the App too, a real paste of several lines leaves no line in the DOM while hidden, the frame reports its new height when the textarea appears and goes, and the submit sends the canonical value", async () => {
    const lines = [makeCanary(), makeCanary(), makeCanary()]
    await withHost({ toolInput: {}, toolResult: toolResult(session()) }, async (page, frame) => {
      // The clipboard is written from the host page; the paste is the user's Ctrl+V in the App.
      await page.context().grantPermissions(["clipboard-read", "clipboard-write"], {
        origin: new URL(page.url()).origin,
      })
      const heights = async () =>
        (await log(page))
          .filter((m) => m.method === "ui/notifications/size-changed")
          .map((m) => (m.params as { height: number }).height)
      await page.evaluate((t) => navigator.clipboard.writeText(t), `${lines.join("\r\n")}\r\n`)
      await field(frame, "value").fill("long enough value")
      await field(frame, "value").focus()
      await page.keyboard.press("ControlOrMeta+V")
      await frame.getByText("Hidden value, 3 lines").waitFor({ timeout: 5000 })
      expect(await frame.locator("textarea").count()).toBe(0)
      const hidden = JSON.stringify(await frameSurfaces(frame))
      for (const line of lines) expect(hidden).not.toContain(line)
      expect(scanForLeaks(hidden)).toEqual([])
      const before = (await heights()).length
      const hiddenHeight = (await heights()).at(-1) ?? 0

      await frame.getByRole("button", { name: "Show value" }).click()
      await frame.locator("textarea").waitFor()
      await page.waitForFunction(
        ([n, h]) =>
          (
            window as unknown as { __log: Array<{ method?: string; params?: { height?: number } }> }
          ).__log
            .filter((m) => m.method === "ui/notifications/size-changed")
            .slice(n as number)
            .some((m) => (m.params?.height ?? 0) > (h as number)),
        [before, hiddenHeight] as const,
      )
      const shownHeight = Math.max(...(await heights()).slice(before))
      await frame.getByRole("button", { name: "Hide value" }).click()
      await page.waitForFunction(
        (h) =>
          ((
            window as unknown as { __log: Array<{ method?: string; params?: { height?: number } }> }
          ).__log
            .filter((m) => m.method === "ui/notifications/size-changed")
            .at(-1)?.params?.height ?? 0) < (h as number),
        shownHeight,
      )

      expect((await log(page)).filter((m) => m.method === "tools/call")).toEqual([])
      await frame.getByRole("button", { name: "Store secret" }).click()
      await frame.getByRole("heading", { name: "Stored" }).waitFor()
      const call = (await log(page)).find((m) => m.method === "tools/call")!
      expect(call.params).toEqual({
        name: "secret_submit",
        arguments: {
          token: TOKEN,
          fields: { value: { value: `${lines.join("\n")}\n`, sensitive: true } },
        },
      })
      // Only the one tools/call carries the lines; every other message is clean.
      const others = (await log(page)).filter((m) => m.method !== "tools/call")
      expect(scanForLeaks(JSON.stringify(others))).toEqual([])
      expect(scanForLeaks(JSON.stringify(await frameSurfaces(frame)))).toEqual([])
    })
  })

  it("L2: without a link offer, the App shows no choice and sends a prefixed value as typed", async () => {
    const ref = `op://Private/${makeCanary()}/password`
    await withHost({ toolInput: {}, toolResult: toolResult(session()) }, async (page, frame) => {
      await field(frame, "value").fill(ref)
      expect(await frame.getByRole("radio").count()).toBe(0)
      await frame.getByRole("button", { name: "Store secret" }).click()
      await frame.getByRole("heading", { name: "Stored" }).waitFor()
      const call = (await log(page)).find((m) => m.method === "tools/call")!
      expect(call.params).toEqual({
        name: "secret_submit",
        arguments: { token: TOKEN, fields: { value: { value: ref, sensitive: true } } },
      })
    })
  })

  it("I11/I2: the App sends the store choice beside the fields and shows where and until when", async () => {
    const canary = makeCanary()
    const until = "2026-12-08T14:05:00.000Z"
    const storage = {
      providers: [
        {
          id: "local",
          label: "local store",
          expiry: { defaultSeconds: 86_400, minSeconds: 60, maxSeconds: 604_800 },
          links: false,
        },
        { id: "onepassword", label: "1Password", location: "Agents", links: true },
      ],
      defaultProvider: "local",
    }
    await withHost(
      {
        toolInput: {},
        toolResult: toolResult(session({ link: LINK, storage })),
        toolCallResults: [submitted({ status: "stored", provider: "local", storedUntil: until })],
      },
      async (page, frame) => {
        expect(await offered(storeSelect(frame))).toEqual([
          "Local store, on this computer",
          "1Password",
        ])
        expect(await chosen(storeSelect(frame))).toBe("Local store, on this computer")
        expect(await offered(lifetimeSelect(frame))).toEqual(["1 hour", "24 hours", "7 days"])
        expect(await chosen(lifetimeSelect(frame))).toBe("24 hours")
        expect(await frame.locator(".store-note").isVisible()).toBe(true)
        await lifetimeSelect(frame).selectOption({ label: "7 days" })
        await field(frame, "value").fill(canary)
        await frame.getByRole("button", { name: "Store secret" }).click()
        await frame.getByRole("heading", { name: "Stored" }).waitFor()
        const formatted = await frame.evaluate(
          (ms) =>
            new Date(ms).toLocaleString(undefined, {
              weekday: "short",
              month: "short",
              day: "numeric",
              hour: "2-digit",
              minute: "2-digit",
            }),
          Date.parse(until),
        )
        await frame
          .getByText(`is now in the local store on this computer, until ${formatted}`, {
            exact: false,
          })
          .waitFor()
        await waitForMethod(page, "ui/message")
        const messages = await log(page)
        const call = messages.find((m) => m.method === "tools/call")!
        expect(call.params).toStrictEqual({
          name: "secret_submit",
          arguments: {
            token: TOKEN,
            fields: { value: { value: canary, sensitive: true } },
            storage: { provider: "local", ttlSeconds: 604_800 },
          },
        })
        const text = 'The user stored the secret "GITHUB_TOKEN".'
        expect(messages.find((m) => m.method === "ui/message")!.params).toEqual({
          role: "user",
          content: [{ type: "text", text }],
        })
        const surfaces = await frameSurfaces(frame)
        expect(surfaces.inputValues).toEqual([])
        expect(scanForLeaks(JSON.stringify(surfaces))).toEqual([])
      },
    )
  })

  it("I11/L2: picking 1Password sends no lifetime and offers the link choice", async () => {
    const ref = `op://Private/${makeCanary()}/password`
    const storage = {
      providers: [
        {
          id: "local",
          label: "local store",
          expiry: { defaultSeconds: 86_400, minSeconds: 60, maxSeconds: 604_800 },
          links: false,
        },
        { id: "onepassword", label: "1Password", location: "Agents", links: true },
      ],
      defaultProvider: "local",
    }
    await withHost(
      {
        toolInput: {},
        toolResult: toolResult(session({ link: LINK, storage })),
        toolCallResults: [submitted({ status: "stored" })],
      },
      async (page, frame) => {
        await field(frame, "value").fill(ref)
        expect(await frame.getByRole("radio", { name: /Link to the existing item/ }).count()).toBe(
          0,
        )
        await storeSelect(frame).selectOption({ label: "1Password" })
        expect(await lifetimeSelect(frame).count()).toBe(0)
        expect(await frame.getByRole("combobox").count()).toBe(1)
        await frame.getByRole("radio", { name: "Store this text as the value (value)" }).check()
        await frame.getByRole("button", { name: "Store secret" }).click()
        await frame.getByRole("heading", { name: "Stored" }).waitFor()
        const call = (await log(page)).find((m) => m.method === "tools/call")!
        expect(call.params).toStrictEqual({
          name: "secret_submit",
          arguments: {
            token: TOKEN,
            fields: { value: { value: ref, sensitive: true } },
            storage: { provider: "onepassword" },
          },
        })
      },
    )
  })

  it("I5: a cancelled tool call shows that nothing will be stored", async () => {
    await withHost({ toolInput: {} }, async (page, frame) => {
      await waitForMethod(page, "ui/notifications/initialized")
      await page.evaluate(() =>
        (window as unknown as { __send: (m: unknown) => void }).__send({
          method: "ui/notifications/tool-cancelled",
          params: { reason: "user" },
        }),
      )
      await frame.getByRole("heading", { name: "Cancelled" }).waitFor()
    })
  })
})

/**
 * The built MCP App document in headless Chromium, inside a minimal host that
 * implements the host side of SEP-1865 (see test/support/ui/mcp-host.ts).
 * Host, App and attacker frames have three different origins. Every test
 * fails on any CSP violation and on any console output, in any frame, on
 * any use of a guarded API in the App frame (storage, cookies, history
 * state, window.name writes, eval/Function, network APIs), and on any
 * request other than the three documents, and (I12) if any message the App
 * ever sent its host, submits included, carries a canary in any encoding the
 * leak scanner knows.
 */
import type { Frame, Page } from "playwright-core"
import { afterAll, describe, expect, it } from "vitest"
import { makeCanary } from "../../test/support/canary.ts"
import { scanForLeaks } from "../../test/support/leak-scanner.ts"
import {
  chosen,
  closeBrowser,
  frameSurfaces,
  INSECURE_HOSTNAME,
  lifetimeSelect,
  offered,
  openPage,
  storeSelect,
} from "../../test/support/ui/browser.ts"
import { paste } from "../../test/support/ui/hosts.ts"
import {
  appFrame,
  type AppMessage,
  appMessages as log,
  type McpHostConfig,
  startMcpHost,
} from "../../test/support/ui/mcp-host.ts"
import { makeReceiver, type SealedArguments } from "../../test/support/ui/receiver.ts"
import { INTAKE_META_KEY } from "./index.ts"

afterAll(closeBrowser)

const TOKEN = "tok_0123456789abcdefghijklmnopqrstuv"

const LINK = {
  label: "1Password secret reference",
  prefix: "op://",
  example: "op://Private/npm/token",
} as const

/** Both stores, the local one first (I11). */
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

/** The session's key, and what opens a submit sealed for it (I12). */
const receiver = await makeReceiver()

const session = (overrides: Record<string, unknown> = {}) => ({
  token: TOKEN,
  submitKey: receiver.submitKey,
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

const attackerFrame = async (page: Page): Promise<Frame> => {
  const handle = await page.waitForSelector("iframe#attacker")
  const frame = await handle.contentFrame()
  if (frame === null) throw new Error("no attacker frame")
  await frame.waitForFunction(() => "forge" in window)
  return frame
}

/** The `tools/call`s the App made, as the host saw them. */
const toolCalls = async (page: Page) =>
  (await log(page)).filter((m) => m.method === "tools/call").map((m) => m.params)

/** What the user sent in them, oldest first: opened with the session's key. */
const submits = async (page: Page) => Promise.all((await toolCalls(page)).map(receiver.read))

const heights = async (page: Page) =>
  (await log(page))
    .filter((m) => m.method === "ui/notifications/size-changed")
    .map((m) => (m.params as { height: number }).height)

const waitForMethod = (page: Page, method: string, count = 1) =>
  page.waitForFunction(
    ([m, n]) =>
      (window as unknown as { __log: Array<AppMessage> }).__log.filter((x) => x.method === m)
        .length >= (n as number),
    [method, count] as const,
  )

const withHost = async (
  config: McpHostConfig,
  body: (page: Page, frame: Frame) => Promise<void>,
  /** Runs in every frame before its own scripts. */
  initScript?: () => void,
) => {
  const host = await startMcpHost(config)
  const recorded = await openPage()
  try {
    if (initScript !== undefined) await recorded.context.addInitScript(initScript)
    await recorded.page.goto(host.hostUrl)
    const frame = await appFrame(recorded.page)
    await body(recorded.page, frame)
    expect(scanForLeaks(JSON.stringify(await log(recorded.page)))).toEqual([])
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
        expect(await toolCalls(page)).toMatchObject([
          { name: "secret_submit", arguments: { token: TOKEN } },
        ])
        expect(await submits(page)).toEqual([
          { fields: { value: { value: canary, sensitive: true } } },
        ])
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
        expect(await toolCalls(page)).toHaveLength(4)
      },
    )
  })

  it("I9: a refused submit, which moves the focus, tells the host nothing but the frame's size", async () => {
    await withHost(
      {
        toolInput: {},
        toolResult: toolResult(session({ fields: ["one", "two"], link: LINK })),
      },
      async (page, frame) => {
        const store = frame.getByRole("button", { name: "Store secret" })
        const link = frame.getByRole("radio", { name: "Link to the existing item (one)" })
        await field(frame, "one").fill(`op://${makeCanary()}/a/b`)
        const before = (await log(page)).length
        for (const target of [link, field(frame, "one"), field(frame, "two")]) {
          await store.click()
          await expect.poll(() => target.evaluate((el) => el === document.activeElement)).toBe(true)
          if (target === link) {
            await link.check()
            await field(frame, "one").fill(`op://${makeCanary()}/\u00E9`)
          } else await field(frame, "one").fill(makeCanary())
        }
        // A message sent for the last one has arrived when the answer to a later one has.
        await field(frame, "two").fill(makeCanary())
        await store.click()
        await waitForMethod(page, "tools/call")
        const sent = (await log(page)).slice(before)
        const refused = sent.slice(
          0,
          sent.findIndex((m) => m.method === "tools/call"),
        )
        // The errors make the form taller.
        expect(new Set(refused.map((m) => m.method))).toEqual(
          new Set(["ui/notifications/size-changed"]),
        )
        for (const { params } of refused) {
          expect(Object.keys(params as object).sort()).toEqual(["height", "width"])
        }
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
        expect(await toolCalls(page)).toEqual([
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
        expect(await toolCalls(page)).toEqual([])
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
        expect(scanForLeaks(JSON.stringify(messages))).toEqual([])
        expect(await submits(page)).toEqual([{ fields: { value: { reference: ref } } }])
        const after = await frameSurfaces(frame)
        expect(after.inputValues).toEqual([])
        expect(scanForLeaks(JSON.stringify(after))).toEqual([])
      },
    )
  })

  for (const [status, heading] of [
    ["declined", "Not stored: the link was not approved"],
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

  it("L1 C7: a host that hands the App the question of a link approval, instead of asking it, sees 'sent, but not confirmed', never 'stored'", async () => {
    const ref = `op://Private/${makeCanary()}/password`
    const question = {
      resultType: "input_required",
      inputRequests: {
        question: {
          method: "elicitation/create",
          params: { mode: "form", message: "LINK", requestedSchema: { type: "object" } },
        },
      },
      requestState: "A".repeat(43),
    }
    await withHost(
      {
        toolInput: {},
        toolResult: toolResult(session({ link: LINK })),
        // The second one also claims an outcome, which a question cannot have.
        toolCallResults: [
          question,
          { ...question, ...submitted({ status: "stored" }) },
          { resultType: "complete", ...submitted({ error: "gone" }) },
        ],
      },
      async (page, frame) => {
        await field(frame, "value").fill(ref)
        await frame.getByRole("radio", { name: "Link to the existing item (value)" }).check()
        const store = frame.getByRole("button", { name: "Store secret" })
        for (const count of [1, 2]) {
          await store.click()
          await waitForMethod(page, "tools/call", count)
          await frame
            .getByRole("alert")
            .getByText("Your values were sent, but secrets didn't confirm")
            .waitFor()
          expect(await frame.getByRole("heading", { name: "Stored" }).count()).toBe(0)
        }
        // The token is spent, so sending again cannot store it either.
        await store.click()
        await frame.getByRole("heading", { name: "no longer valid" }).waitFor()
        await page.waitForTimeout(100)
        expect((await log(page)).map((m) => m.method)).not.toContain("ui/message")
      },
    )
  })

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
        expect(await frame.getByText(/close this page|Go back/).count()).toBe(0)
        await waitForMethod(page, "ui/message")
        const messages = await log(page)
        expect(messages.find((m) => m.method === "ui/update-model-context")!.params).toMatchObject({
          structuredContent: { secret: "GITHUB_TOKEN", status: "confirming" },
        })
        expect(scanForLeaks(JSON.stringify(messages))).toEqual([])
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
      await page.evaluate((t) => navigator.clipboard.writeText(t), `${lines.join("\r\n")}\r\n`)
      await field(frame, "value").fill("long enough value")
      await field(frame, "value").focus()
      await page.keyboard.press("ControlOrMeta+V")
      await frame.getByText("Hidden value, 3 lines").waitFor({ timeout: 5000 })
      expect(await frame.locator("textarea").count()).toBe(0)
      const hidden = JSON.stringify(await frameSurfaces(frame))
      for (const line of lines) expect(hidden).not.toContain(line)
      expect(scanForLeaks(hidden)).toEqual([])
      const before = (await heights(page)).length
      const hiddenHeight = (await heights(page)).at(-1) ?? 0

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
      const shownHeight = Math.max(...(await heights(page)).slice(before))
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

      expect(await toolCalls(page)).toEqual([])
      await frame.getByRole("button", { name: "Store secret" }).click()
      await frame.getByRole("heading", { name: "Stored" }).waitFor()
      expect(await submits(page)).toEqual([
        { fields: { value: { value: `${lines.join("\n")}\n`, sensitive: true } } },
      ])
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
      expect(await submits(page)).toEqual([{ fields: { value: { value: ref, sensitive: true } } }])
    })
  })

  it("I11/I2: the App sends the store choice beside the fields and shows where and until when", async () => {
    const canary = makeCanary()
    const until = "2026-12-08T14:05:00.000Z"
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
        expect(await submits(page)).toStrictEqual([
          {
            fields: { value: { value: canary, sensitive: true } },
            storage: { provider: "local", ttlSeconds: 604_800 },
          },
        ])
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
        expect(await submits(page)).toStrictEqual([
          {
            fields: { value: { value: ref, sensitive: true } },
            storage: { provider: "onepassword" },
          },
        ])
      },
    )
  })

  const store = (frame: Frame) =>
    frame.getByRole("button", { name: /^(Store|Replace) secret$/ }).click()
  const isStored = (frame: Frame) => frame.getByRole("heading", { name: "Stored" }).waitFor()
  const typed = makeCanary()
  const lines = [makeCanary(), makeCanary(), makeCanary()]
  const item = makeCanary()
  const reference = `op://Private/${item}/password`
  const first = makeCanary()

  // What a client that logs everything has, after one form used in each way there is.
  it.each([
    {
      what: "a value",
      use: async (frame: Frame) => field(frame, "value").fill(typed),
      sent: [{ fields: { value: { value: typed, sensitive: true } } }],
    },
    {
      what: "a value of several lines",
      use: async (frame: Frame) => void (await paste(field(frame, "value"), lines.join("\r\n"))),
      sent: [{ fields: { value: { value: `${lines.join("\n")}\n`, sensitive: true } } }],
    },
    {
      what: "a link, with its store",
      page: { link: LINK, storage },
      use: async (frame: Frame) => {
        await storeSelect(frame).selectOption({ label: "1Password" })
        await field(frame, "value").fill(reference)
        await frame.getByRole("radio", { name: "Link to the existing item (value)" }).check()
      },
      sent: [{ fields: { value: { reference } }, storage: { provider: "onepassword" } }],
    },
    {
      what: "an overwrite",
      page: { overwrite: true, removedFields: ["old"], fields: ["username", "password"], storage },
      use: async (frame: Frame) => {
        await field(frame, "username").fill(first)
        await field(frame, "password").fill(typed)
      },
      sent: [
        {
          fields: {
            username: { value: first, sensitive: true },
            password: { value: typed, sensitive: true },
          },
          storage: { provider: "local", ttlSeconds: 86_400 },
        },
      ],
    },
    {
      what: "a retry after the server refused the first",
      results: [submitted({ error: "invalid", fields: { value: "too_short" } })],
      use: async (frame: Frame) => {
        await field(frame, "value").fill(first)
        await store(frame)
        await frame.getByRole("alert").getByText("Some values weren't accepted").waitFor()
        await field(frame, "value").fill(typed)
      },
      sent: [
        { fields: { value: { value: first, sensitive: true } } },
        { fields: { value: { value: typed, sensitive: true } } },
      ],
    },
  ])(
    "I12: $what reaches the host only encrypted, and the server's code opens it",
    async ({ page: overrides, results, use, sent }) => {
      await withHost(
        {
          toolInput: {},
          toolResult: toolResult(session(overrides)),
          toolCallResults: results ?? [],
        },
        async (page, frame) => {
          await use(frame)
          await store(frame)
          await isStored(frame)
          await waitForMethod(page, "ui/message")
          const everything = JSON.stringify(await log(page))
          expect(scanForLeaks(everything)).toEqual([])
          for (const secret of [typed, first, item, reference, ...lines]) {
            expect(everything).not.toContain(secret)
          }
          const calls = await toolCalls(page)
          // Nor which kind of value it was, its field, its store or its lifetime.
          // Whole JSON strings: a short word turns up in ciphertext by chance.
          expect(JSON.stringify(calls)).not.toMatch(
            /"(fields|value|sensitive|reference|username|password|storage|provider|local|onepassword|ttlSeconds)\\?"/,
          )
          expect(await submits(page)).toEqual(sent)
          // A fresh ephemeral key each time, a retry included.
          const encs = calls.map((c) => (c as { arguments: SealedArguments }).arguments.sealed.enc)
          expect(new Set(encs).size).toBe(sent.length)
          expect(encs).not.toContain(receiver.submitKey)
        },
      )
    },
  )

  it("I12: neither a submit's size nor the frame's height tells how long a value is or how many lines it has", async () => {
    const seen: Array<unknown> = []
    for (const value of [
      "eight ch",
      "p".repeat(300),
      "two\nlines",
      Array.from({ length: 40 }, (_, i) => `line ${i}`).join("\n"),
    ]) {
      await withHost({ toolInput: {}, toolResult: toolResult(session()) }, async (page, frame) => {
        if (!value.includes("\n")) await field(frame, "value").fill(value)
        else {
          await paste(field(frame, "value"), value)
          await frame.getByText("Hidden value,").waitFor()
          await frame.getByRole("button", { name: "Show value" }).click()
          await frame.locator("textarea").waitFor()
          // Two frames, so the observer has reported what the textarea did.
          await frame.evaluate(
            () => new Promise((done) => requestAnimationFrame(() => requestAnimationFrame(done))),
          )
        }
        const shown = (await heights(page)).at(-1)
        await store(frame)
        await isStored(frame)
        const [call] = (await toolCalls(page)) as Array<{ arguments: SealedArguments }>
        const canonical = value.includes("\n") ? `${value}\n` : value
        expect(await submits(page)).toEqual([
          { fields: { value: { value: canonical, sensitive: true } } },
        ])
        seen.push({
          ct: call?.arguments.sealed.ct.length,
          multiline: value.includes("\n") ? shown : "no",
        })
      })
    }
    const [short, long, two, forty] = seen as Array<{ ct: number; multiline: unknown }>
    expect(new Set([short?.ct, long?.ct, two?.ct, forty?.ct])).toEqual(new Set([5483]))
    expect(forty?.multiline).toBeGreaterThan(0)
    expect(forty?.multiline).toBe(two?.multiline)
  })

  const removeEncrypt = () => {
    SubtleCrypto.prototype.encrypt = () => Promise.reject(new Error("no AES here"))
  }
  const offCurve = Buffer.concat([Buffer.from([4]), Buffer.alloc(64, 1)]).toString("base64url")

  it.each([
    { why: "the chat app shows it outside a secure context", appHostname: INSECURE_HOSTNAME },
    { why: "WebCrypto does not work", initScript: removeEncrypt },
    { why: "the session has no key", key: { submitKey: undefined } },
    { why: "the key is no point on the curve", key: { submitKey: offCurve } },
    { why: "the key is too short", key: { submitKey: receiver.submitKey.slice(4) } },
  ])(
    "I12: takes no input and sends nothing when $why; it names the command instead",
    async ({ appHostname, initScript, key }) => {
      await withHost(
        {
          toolInput: {},
          toolResult: toolResult(session({ storage, ...key })),
          ...(appHostname === undefined ? {} : { appHostname }),
        },
        async (page, frame) => {
          await frame
            .getByRole("heading", { name: "This chat app can't encrypt what you type" })
            .waitFor()
          expect(await frame.evaluate(() => isSecureContext)).toBe(appHostname === undefined)
          await frame.getByText("run secrets add GITHUB_TOKEN, which").waitFor()
          expect(await frame.locator("input, textarea, select, button, form").count()).toBe(0)
          await page.waitForTimeout(200)
          expect(new Set((await log(page)).map((m) => m.method))).toEqual(
            new Set([
              "ui/initialize",
              "ui/notifications/initialized",
              "ui/notifications/size-changed",
            ]),
          )
        },
        initScript,
      )
    },
  )

  it("I12: when a submit cannot be encrypted after all, nothing is sent and the form says nothing was stored", async () => {
    await withHost({ toolInput: {}, toolResult: toolResult(session()) }, async (page, frame) => {
      await field(frame, "value").fill(makeCanary())
      await frame.evaluate(removeEncrypt)
      await store(frame)
      await frame.getByRole("alert").getByText("nothing was stored", { exact: false }).waitFor()
      expect(await toolCalls(page)).toEqual([])
    })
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

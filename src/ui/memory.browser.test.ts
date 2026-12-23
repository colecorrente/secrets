/**
 * I9: once the form has ended, nothing in the page's memory holds what was
 * typed. A heap snapshot of the real document, in both hosts, after every way
 * the form can end; the same search finds every value while the user is still
 * editing, so an empty answer means something.
 *
 * `form.browser.test.ts` has the rest of what a real DOM is needed for.
 */
import type { Frame, Page } from "playwright-core"
import { afterAll, describe, expect, it } from "vitest"
import { makeCanary } from "../../test/support/canary.ts"
import { closeBrowser, isolateSites } from "../../test/support/ui/browser.ts"
import { linkable } from "../../test/support/ui/form.ts"
import { heldInHeap, holdersInHeap } from "../../test/support/ui/heap.ts"
import {
  control,
  heading,
  inTheApp,
  linkRadio,
  onLocalPage,
  paste,
  press,
} from "../../test/support/ui/hosts.ts"
import type { LocalTestServer } from "../../test/support/ui/local-server.ts"

// The test host keeps what the App sent it: that is not the App's memory.
isolateSites()
afterAll(closeBrowser)

const FIELDS = ["secret", "plain", "linked", "several"]
const page = { ...linkable, fields: FIELDS }

/** Types a canary into each kind of field; the texts to look for. */
const typeAll = async (form: Frame): Promise<ReadonlyArray<string>> => {
  const [secret, plain, linked, first, second] = Array.from({ length: 5 }, () => makeCanary())
  await control(form, "secret").pressSequentially(secret!)
  await form.getByRole("checkbox", { name: "Secret (plain)" }).click()
  await control(form, "plain").fill(plain!)
  await control(form, "linked").fill(`op://Private/${linked}/password `)
  await linkRadio(form, "linked").click()
  await paste(control(form, "several"), `${first}\r\nmore\r\n`)
  await press(form, "Show several")
  await control(form, "several").focus()
  await form.page().keyboard.press("ControlOrMeta+End")
  await form.page().keyboard.type(second!)
  // Without the end: a copy from a keystroke earlier is a leak too.
  return [secret, plain, linked, first, second].map((canary) => canary!.slice(0, -4))
}

const hide = (form: Frame) =>
  form.evaluate(() => {
    window.dispatchEvent(new PageTransitionEvent("pagehide", { persisted: true }))
  })

/** Types, ends the form, and expects the heap to hold every value before and none after. */
const expectForgotten = async (form: Frame, end: () => Promise<void>) => {
  const typed = await typeAll(form)
  expect(await heldInHeap(form, typed)).toEqual(typed.map((_, i) => i))
  await end()
  // What still runs when the result is drawn (the submit's last steps) may take a moment.
  await expect.poll(() => holdersInHeap(form, typed), { timeout: 10_000 }).toEqual([])
}

describe("the localhost page's memory", { timeout: 60_000 }, () => {
  const answers = (status: number, body: object) => (server: LocalTestServer) =>
    server.respondWith({ status, body })
  for (const [title, last, prepare] of [
    ["Stored", "Store secret", undefined],
    ["This request is no longer valid", "Store secret", answers(404, { error: "gone" })],
    ["A secret with this name already exists", "Store secret", answers(409, { error: "exists" })],
    ["Approve the link in your MCP client", "Store secret", answers(202, { status: "confirming" })],
    [
      "secrets is no longer running",
      "Store secret",
      (server: LocalTestServer) => server.helloWith({ status: 500, body: { error: "boom" } }),
    ],
    ["Cancelled", "Cancel", undefined],
  ] as const) {
    it(`I9: after "${title}" no typed value is left in it`, async () => {
      const body = (form: Frame) =>
        expectForgotten(form, async () => {
          await press(form, last)
          await heading(form, title)
        })
      await onLocalPage(page, body, prepare)
    })
  }

  it('I9: after "This request has expired" no typed value is left in it', async () => {
    await onLocalPage({ ...page, expiresAt: Date.now() + 8000 }, (form) =>
      expectForgotten(form, () => heading(form, "This request has expired")),
    )
  })

  it("I9: after pagehide no typed value is left in it, though the form is still there", async () => {
    await onLocalPage(page, async (form) => {
      await expectForgotten(form, () => hide(form))
      expect(await form.getByRole("button", { name: "Store secret" }).count()).toBe(1)
    })
  })

  it("I9: after pagehide during a submit no typed value is left in it once the submit is answered", async () => {
    await onLocalPage(page, async (form, _page, server) => {
      await expectForgotten(form, async () => {
        await form.evaluate(() => {
          const buttons = [...document.querySelectorAll("button")]
          buttons.find((button) => button.textContent === "Store secret")?.click()
          window.dispatchEvent(new PageTransitionEvent("pagehide", { persisted: true }))
        })
        await heading(form, "Stored")
      })
      // The submit still had its values.
      expect(server.posts).toHaveLength(1)
      expect(server.posts[0]!.body).toMatch(/cnry\+/)
    })
  })

  it("I9: a value that was refused, and the one that replaced it, are both gone after the retry", async () => {
    const refused = { status: 400, body: { error: "invalid", fields: { secret: "too_short" } } }
    await onLocalPage(page, async (form, _page, server) => {
      server.respondWith(refused)
      const again = makeCanary()
      await expectForgotten(form, async () => {
        await press(form, "Store secret")
        await form.getByRole("alert").waitFor()
        await control(form, "secret").fill(again)
        await press(form, "Store secret")
        await heading(form, "Stored")
      })
      expect(await holdersInHeap(form, [again])).toEqual([])
    })
  })
})

describe("the MCP App's memory", { timeout: 60_000 }, () => {
  const answer = (structuredContent: object) => ({
    toolCallResults: [{ content: [{ type: "text", text: "done" }], structuredContent }],
  })
  const ends = async (form: Frame, last: string, title: string) => {
    await press(form, last)
    await heading(form, title)
  }
  for (const [title, last, config] of [
    ["Stored", "Store secret", answer({ status: "stored" })],
    ["Not stored: the link was not approved", "Store secret", answer({ status: "declined" })],
    ["Not stored", "Store secret", answer({ status: "failed" })],
    ["Approve the link in your MCP client", "Store secret", answer({ status: "confirming" })],
    ["This request is no longer valid", "Store secret", answer({ error: "gone" })],
    ["A secret with this name already exists", "Store secret", answer({ error: "exists" })],
    ["Cancelled", "Cancel", {}],
  ] as const) {
    it(`I9: after "${title}" no typed value is left in it`, async () => {
      await inTheApp(page, (form) => expectForgotten(form, () => ends(form, last, title)), config)
    })
  }

  it('I9: after "This request has expired" no typed value is left in it', async () => {
    await inTheApp({ ...page, expiresAt: Date.now() + 8000 }, (form) =>
      expectForgotten(form, () => heading(form, "This request has expired")),
    )
  })

  it("I9: after pagehide, and after the host ends the frame, no typed value is left in it", async () => {
    await inTheApp(page, (form) => expectForgotten(form, () => hide(form)))
    await inTheApp(page, (form: Frame, host: Page) =>
      expectForgotten(form, async () => {
        await host.evaluate(() => {
          const { __send } = window as unknown as { __send: (message: unknown) => void }
          __send({ id: 99, method: "ui/resource-teardown", params: {} })
        })
        await expect.poll(() => control(form, "secret").inputValue()).toBe("")
      }),
    )
  })
})

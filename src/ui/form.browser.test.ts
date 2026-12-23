/**
 * The intake form in headless Chromium, in both hosts: the localhost page
 * under its real headers, and the MCP App in the test host's sandboxed frame.
 * What a real DOM is needed for: that events reach the form as the right
 * messages (paste, Enter, clicks), where the text a user types is and is not
 * (I9), and that the running form adds no style and no script (I4). What each
 * state looks like is in `IntakeForm.test.ts`; each host's protocol, in
 * `local.browser.test.ts` and `mcp.browser.test.ts`.
 *
 * Every test fails on a CSP violation in any frame.
 */
import type { ElementHandle, Frame } from "playwright-core"
import { afterAll, describe, expect, it } from "vitest"
import { makeCanary } from "../../test/support/canary.ts"
import { scanForLeaks } from "../../test/support/leak-scanner.ts"
import {
  closeBrowser,
  frameSurfaces,
  lifetimeSelect,
  storeSelect,
} from "../../test/support/ui/browser.ts"
import { bothStores, linkable, login, token } from "../../test/support/ui/form.ts"
import {
  control,
  heading,
  HOSTS,
  inTheApp,
  linkRadio,
  onLocalPage,
  paste,
  press,
  setWidth,
  summary,
} from "../../test/support/ui/hosts.ts"
import type { LocalTestServer } from "../../test/support/ui/local-server.ts"
import { insertions, textContrasts, valueTraces } from "../../test/support/ui/traces.ts"
import { MULTILINE_TEXT } from "./form/text.ts"

afterAll(closeBrowser)

const lines = (n = 3) => Array.from({ length: n }, () => makeCanary())
const sent = (server: LocalTestServer, i = 0) =>
  (JSON.parse(server.posts[i]!.body) as { fields: Record<string, unknown> }).fields

describe("typing and pasting", { timeout: 30_000 }, () => {
  it("I2: Enter in a field submits; a stored result says the page can be closed", async () => {
    await onLocalPage({}, async (form, _page, server) => {
      const value = makeCanary()
      await control(form, "value").fill(value)
      const defaultPrevented = await control(form, "value").evaluate(
        (input) =>
          !input.dispatchEvent(
            new KeyboardEvent("keydown", { key: "Enter", bubbles: true, cancelable: true }),
          ),
      )
      expect(defaultPrevented).toBe(true)
      await heading(form, "Stored")
      expect(await form.getByText("You can close this page.").isVisible()).toBe(true)
      expect(await form.locator("input").count()).toBe(0)
      expect(server.posts).toHaveLength(1)
      expect(sent(server)).toEqual({ value: { value, sensitive: true } })
    })
  })

  it("I2: Enter that ends an input method's composition does not submit", async () => {
    await onLocalPage({}, async (form, _page, server) => {
      await control(form, "value").fill("long enough value")
      await control(form, "value").evaluate((input) =>
        input.dispatchEvent(
          new KeyboardEvent("keydown", {
            key: "Enter",
            bubbles: true,
            cancelable: true,
            isComposing: true,
          }),
        ),
      )
      expect(await form.getByRole("button", { name: "Store secret" }).isEnabled()).toBe(true)
      expect(server.hellos).toEqual([])
    })
  })

  it("I9: typing in the middle of a value keeps the caret and every character, shown, hidden and in a textarea", async () => {
    await onLocalPage({}, async (form, page, server) => {
      const input = control(form, "value")
      await input.fill("abcdefgh")
      await input.focus()
      await page.keyboard.press("Home")
      await page.keyboard.press("ArrowRight")
      await page.keyboard.type("123")
      await press(form, "Show value")
      await input.focus()
      expect(await input.inputValue()).toBe("a123bcdefgh")
      await input.evaluate((el) => (el as HTMLInputElement).setSelectionRange(2, 2))
      await page.keyboard.type("xy")
      expect(await input.inputValue()).toBe("a1xy23bcdefgh")
      expect(await input.evaluate((el) => (el as HTMLInputElement).selectionStart)).toBe(4)
      await paste(input, "first\nsecond\n")
      await press(form, "Show value")
      const area = form.locator("textarea")
      await area.evaluate((el) => (el as HTMLTextAreaElement).setSelectionRange(5, 5))
      await area.focus()
      await page.keyboard.type("-1")
      expect(await area.inputValue()).toBe("first-1\nsecond\n")
      expect(await area.evaluate((el) => (el as HTMLTextAreaElement).selectionStart)).toBe(7)
      await press(form, "Store secret")
      await heading(form, "Stored")
      expect(sent(server)).toEqual({ value: { value: "first-1\nsecond\n", sensitive: true } })
    })
  })

  it("I9: while a multi-line secret is hidden the DOM has no text control and no part of the value: a focusable summary row with the line count, Reveal and Clear, the fixed helper text, and the announcement", async () => {
    await onLocalPage({}, async (form, _page, server) => {
      const three = lines()
      await control(form, "value").fill("typed before the paste")
      for (const eol of ["\n", "\r\n", "\r"]) {
        // The first paste goes to the input; then the summary row takes it and replaces the value.
        const target = eol === "\n" ? control(form, "value") : summary(form)
        expect(await paste(target, `${three.join(eol)}${eol}`)).toBe(true)
        expect(await summary(form).evaluate((row) => row === document.activeElement)).toBe(true)
      }
      // No textarea, and the only input left is the Secret checkbox.
      expect(await form.locator("textarea").count()).toBe(0)
      const types = await form
        .locator("input")
        .evaluateAll((all) => all.map((el) => el.getAttribute("type")))
      expect(types).toEqual(["checkbox"])
      const row = form.getByRole("group", { name: "value Hidden value, 3 lines", exact: true })
      expect(await row.getAttribute("class")).toBe("multiline-summary")
      expect(await row.textContent()).toBe("Hidden value, 3 lines")
      expect(await row.getAttribute("tabindex")).toBe("0")
      const hint = form.getByText(MULTILINE_TEXT.hint, { exact: true })
      expect((await row.getAttribute("aria-describedby"))!.split(" ")).toContain(
        await hint.getAttribute("id"),
      )
      expect(await form.getByRole("button", { name: "Show value" }).count()).toBe(1)
      expect(await form.getByRole("button", { name: "Clear value" }).count()).toBe(1)
      const status = form.getByRole("status")
      expect(await status.textContent()).toBe("3 lines pasted; the value is hidden.")
      expect((await valueTraces(form, three, token.name)).found).toEqual([])
      expect(scanForLeaks(JSON.stringify(await frameSurfaces(form)))).toEqual([])
      // The summary row holds no text: a single line pasted there replaces the value too.
      const one = makeCanary()
      expect(await paste(summary(form), `${one}\r\n`)).toBe(true)
      expect(await summary(form).textContent()).toBe("Hidden value, 1 line")
      expect(await status.textContent()).toBe("1 line pasted; the value is hidden.")
      expect((await valueTraces(form, [...three, one], token.name)).found).toEqual([])
      await press(form, "Store secret")
      await heading(form, "Stored")
      expect(sent(server)).toEqual({ value: { value: one, sensitive: true } })
    })
  })

  it("I9: revealed, or with Secret unticked, a multi-line field is a textarea that holds the canonical value (at most 12 rows) where Enter is a line break, never a submit", async () => {
    await onLocalPage({}, async (form, page, server) => {
      const value = `${lines().join("\n")}\n`
      await paste(control(form, "value"), value.replaceAll("\n", "\r\n"))
      await press(form, "Show value")
      const area = form.locator("textarea")
      expect(await area.inputValue()).toBe(value)
      expect(await area.getAttribute("rows")).toBe("3")
      expect(await area.getAttribute("name")).toBeNull()
      expect(await area.evaluate((el) => getComputedStyle(el).whiteSpace)).toBe("pre")
      expect(await area.evaluate((el) => getComputedStyle(el).fontFamily)).toMatch(/^"Roboto Mono/)
      expect(await control(form, "value").evaluate((el) => el.tagName)).toBe("TEXTAREA")
      await area.focus()
      await page.keyboard.press("ControlOrMeta+End")
      await page.keyboard.press("Enter")
      expect(await area.inputValue()).toBe(`${value}\n`)
      await press(form, "Hide value")
      expect(await area.count()).toBe(0)
      // Unticking Secret shows the textarea, as it shows a single-line value.
      await form.getByRole("checkbox", { name: "Secret (value)" }).click()
      expect(await area.inputValue()).toBe(`${value}\n`)
      // A paste into the textarea is the browser's own, so more lines arrive as an edit.
      const many = `${lines(20).join("\n")}\n`
      expect(await paste(area, many)).toBe(false)
      await area.fill(many)
      expect(await area.getAttribute("rows")).toBe("12")
      expect(await area.inputValue()).toBe(many)
      expect(server.hellos).toEqual([])
    })
  })

  it("I9: a paste into the summary row replaces the value again; Clear returns to an empty single-line input", async () => {
    await onLocalPage({}, async (form, _page, server) => {
      const first = lines()
      const second = lines(2)
      server.respondWith({ status: 503, body: { error: "unavailable" } })
      await paste(control(form, "value"), `${first.join("\n")}\n`)
      expect(await paste(summary(form), second.join("\r\n"))).toBe(true)
      expect(await summary(form).textContent()).toBe("Hidden value, 2 lines")
      await press(form, "Store secret")
      await form.getByRole("alert").waitFor()
      expect(sent(server)).toEqual({ value: { value: `${second.join("\n")}\n`, sensitive: true } })
      await press(form, "Clear value")
      const input = control(form, "value")
      expect(await input.getAttribute("type")).toBe("password")
      expect(await input.inputValue()).toBe("")
      expect(await input.evaluate((el) => el === document.activeElement)).toBe(true)
      expect(await summary(form).count()).toBe(0)
      expect((await valueTraces(form, [...first, ...second], token.name)).found).toEqual([])
      expect(scanForLeaks(JSON.stringify(await frameSurfaces(form)))).toEqual([])
    })
  })

  it("I9 S5: the checks run on the canonical value of a paste: too short, too long, a NUL", async () => {
    await onLocalPage({}, async (form, _page, server) => {
      const error = form.locator(".error")
      // "ab\ncd" is "ab\ncd\n" stored: 6 characters, too short for a secret.
      await paste(control(form, "value"), "ab\r\ncd")
      await press(form, "Store secret")
      expect(await error.textContent()).toContain("at least 8 characters")
      expect(await summary(form).getAttribute("aria-invalid")).toBe("true")
      const line = "x".repeat(8191)
      await paste(summary(form), `${line}\n${line}x`)
      await press(form, "Store secret")
      expect(await error.textContent()).toBe("This value is too long.")
      await paste(summary(form), `${makeCanary()}\n\u0000${makeCanary()}`)
      await press(form, "Store secret")
      expect(await error.textContent()).toContain("null character")
      expect(server.hellos).toEqual([])
      // 16 384 characters with the final line break: just fits.
      await paste(summary(form), `${line}\n${line}\n\n`)
      await press(form, "Store secret")
      await heading(form, "Stored")
      expect(sent(server)).toEqual({ value: { value: `${line}\n${line}\n`, sensitive: true } })
    })
  })

  it("I9 L2: in link mode a paste of several lines is cancelled: the input keeps its reference and shows the fixed problem (aria-invalid, described by it), and the text is nowhere", async () => {
    await onLocalPage(linkable, async (form, _page, server) => {
      const three = lines()
      const ref = `op://Private/${makeCanary()}/password`
      const input = control(form, "value")
      await input.fill(ref)
      await linkRadio(form, "value").click()
      for (const eol of ["\n", "\r\n", "\r"]) {
        expect(await paste(input, `${three.join(eol)}${eol}`)).toBe(true)
      }
      expect(await input.inputValue()).toBe(ref)
      expect(await input.getAttribute("aria-invalid")).toBe("true")
      const error = form.locator(".error")
      expect(await error.textContent()).toBe(MULTILINE_TEXT.referenceOneLine)
      expect((await input.getAttribute("aria-describedby"))!.split(" ")).toContain(
        await error.getAttribute("id"),
      )
      expect(await form.locator("textarea").count()).toBe(0)
      // The reference is in its input, as typed; no pasted line is anywhere.
      const traces = await valueTraces(form, three, token.name)
      expect(traces.found).toEqual([])
      expect(traces.controls).toEqual([ref])
      await press(form, "Store secret")
      expect(server.hellos).toEqual([])
    })
  })

  it("I9: a single-line paste, with or without a trailing line break, is the browser's own", async () => {
    await onLocalPage({}, async (form) => {
      const input = control(form, "value")
      for (const text of [makeCanary(), `${makeCanary()}\n`, `${makeCanary()}\r\n`]) {
        expect(await paste(input, text)).toBe(false)
      }
      expect(await form.locator(".error").count()).toBe(0)
      expect(await summary(form).count()).toBe(0)
      expect(await input.inputValue()).toBe("")
    })
  })
})

describe("a password manager's fill, and names", { timeout: 30_000 }, () => {
  for (const [where, open] of HOSTS) {
    it(`I9: in ${where} filling every field first and only then telling the page of each keeps them all`, async () => {
      const values = lines(3)
      await open({ fields: ["one", "two", "three"] }, async (form) => {
        const seen = await form.evaluate((texts) => {
          const inputs = [...document.querySelectorAll<HTMLInputElement>('input[type="password"]')]
          // Past React's own accessor, as an extension's script in its own world does.
          const { set } = Object.getOwnPropertyDescriptor(HTMLInputElement.prototype, "value")!
          inputs.forEach((input, i) => set!.call(input, texts[i]))
          return inputs.map((input) => {
            input.dispatchEvent(new Event("input", { bubbles: true }))
            input.dispatchEvent(new Event("change", { bubbles: true }))
            return inputs.map((each) => each.value)
          })
        }, values)
        expect(seen).toEqual([values, values, values])
        const now = () =>
          Promise.all(["one", "two", "three"].map((n) => control(form, n).inputValue()))
        expect(await now()).toEqual(values)
        // Nor does what happens next in the form take one back: an error, another field's choice.
        await control(form, "two").focus()
        await control(form, "three").focus()
        await form.getByRole("checkbox", { name: "Secret (one)" }).click()
        expect(await now()).toEqual(values)
        await press(form, "Store secret")
        await heading(form, "Stored")
      })
    })

    it(`I9: in ${where} a control that is enabled again shows what the form holds, not what reached it while it was disabled`, async () => {
      const value = makeCanary()
      const refused = { error: "invalid", fields: { value: "too_long" } }
      const result = { content: [{ type: "text", text: "no" }], structuredContent: refused }
      const run = async (form: Frame) => {
        await control(form, "value").fill(value)
        await form.evaluate(() => {
          const { set } = Object.getOwnPropertyDescriptor(HTMLInputElement.prototype, "value")!
          const input = document.querySelector<HTMLInputElement>('input[type="password"]')!
          const buttons = [...document.querySelectorAll("button")]
          buttons.find((button) => button.textContent === "Store secret")!.click()
          new MutationObserver(() => {
            if (input.disabled) set!.call(input, "set while disabled")
          }).observe(input, { attributes: true, attributeFilter: ["disabled"] })
        })
        await form.getByRole("alert").waitFor()
        expect(await control(form, "value").inputValue()).toBe(value)
      }
      if (open === onLocalPage) {
        await onLocalPage({}, run, (s) => s.respondWith({ status: 400, body: refused }))
      } else await inTheApp({}, run, { toolCallResults: [result] })
    })

    it(`I2: in ${where} a field named "constructor" is a field like any other: checked, refused by the server, corrected and stored`, async () => {
      const value = makeCanary()
      const refused = { error: "invalid", fields: { constructor: "too_long" } }
      const result = { content: [{ type: "text", text: "no" }], structuredContent: refused }
      const run = async (form: Frame) => {
        const input = control(form, "constructor")
        expect(await form.locator(".error").count()).toBe(0)
        await press(form, "Store secret")
        expect(await form.locator(".error").textContent()).toBe("Enter a value.")
        await input.fill(`${value}, first`)
        expect(await form.locator(".error").count()).toBe(0)
        expect(await input.getAttribute("aria-invalid")).toBeNull()
        await press(form, "Store secret")
        await form.getByRole("alert").waitFor()
        expect(await form.locator(".error").textContent()).toBe("This value is too long.")
        await input.fill(value)
        await press(form, "Store secret")
        await heading(form, "Stored")
      }
      const page = { fields: ["constructor"] }
      if (open === onLocalPage) {
        await onLocalPage(
          page,
          async (form, _page, server) => {
            await run(form)
            expect(sent(server, 1)).toEqual({ constructor: { value, sensitive: true } })
          },
          (s) => s.respondWith({ status: 400, body: refused }),
        )
      } else await inTheApp(page, run, { toolCallResults: [result] })
    })
  }
})

describe("a refused submit", { timeout: 60_000 }, () => {
  type Target = ReturnType<Frame["locator"]>

  /** That `target` has the focus, is marked invalid, and is described by a text that matches `error`. */
  const expectFocused = async (target: Target, error: RegExp) => {
    await expect.poll(() => target.evaluate((el) => el === document.activeElement)).toBe(true)
    expect(await target.getAttribute("aria-invalid")).toBe("true")
    const described = await target.evaluate((el) =>
      (el.getAttribute("aria-describedby") ?? "")
        .split(" ")
        .map((id) => document.getElementById(id)?.textContent),
    )
    expect(described).toContainEqual(expect.stringMatching(error))
  }

  for (const [where, open] of HOSTS) {
    it(`in ${where} moves the focus to the first field that needs attention, described by its error, and is announced: empty, too short, several lines, an undecided link, an invalid reference`, async () => {
      await open({ ...linkable, fields: ["one", "two"] }, async (form, page) => {
        const one = control(form, "one")
        const status = form.getByRole("status")
        /** Chooses Store by the keyboard, as someone who cannot see the errors does. */
        const refused = async (target: Target, error: RegExp, problems = 2) => {
          await form.getByRole("button", { name: "Store secret" }).focus()
          await page.keyboard.press("Enter")
          await expectFocused(target, error)
          expect(await status.textContent()).toBe(
            `Not sent: ${problems} ${problems === 1 ? "field needs" : "fields need"} attention.`,
          )
        }
        await refused(one, /^Enter a value\.$/)
        await page.keyboard.type("short")
        expect(await status.textContent()).toBe("")
        // Enter in the field itself: the focus is already there.
        await page.keyboard.press("Enter")
        await expectFocused(one, /at least 8 characters/)
        expect(await status.textContent()).toBe("Not sent: 2 fields need attention.")
        await refused(one, /at least 8 characters/)

        await paste(one, "a\nb\n")
        await refused(summary(form), /at least 8 characters/)
        await press(form, "Show one")
        await refused(form.locator("textarea"), /at least 8 characters/)
        await press(form, "Clear one")

        await one.fill("op://Private/npm/token")
        await refused(linkRadio(form, "one"), /^Choose whether to link/)
        // The focus chose nothing (L2).
        expect(await form.getByRole("radio", { checked: true }).count()).toBe(0)
        await page.keyboard.press("Space")
        expect(await linkRadio(form, "one").isChecked()).toBe(true)
        await one.fill("op://")
        await refused(one, /reference/)

        await one.fill(makeCanary())
        await refused(control(form, "two"), /^Enter a value\.$/, 1)
        await page.keyboard.type(makeCanary())
        await page.keyboard.press("Enter")
        await heading(form, "Stored")
      })
    })

    it(`in ${where} a click on Store or Cancel counts though the field the user was in has a problem, which appears above the buttons`, async () => {
      await open({ fields: ["one", "two"] }, async (form, page) => {
        await control(form, "two").focus()
        await page.keyboard.type("short")
        await press(form, "Store secret")
        await expectFocused(control(form, "one"), /^Enter a value\.$/)
      })
      await open({}, async (form, page) => {
        await control(form, "value").focus()
        await page.keyboard.type("short")
        await press(form, "Cancel")
        await heading(form, "Cancelled")
      })
    })

    it(`S5: in ${where} a field the server refuses gets the focus, with its value, and the notice is an alert`, async () => {
      const value = makeCanary()
      const refused = { error: "invalid", fields: { two: "invalid_characters" } }
      const result = { content: [{ type: "text", text: "no" }], structuredContent: refused }
      const run = async (form: Frame) => {
        // "one" last: a focus already on "two" would show nothing, and be seen before the answer.
        await control(form, "two").fill(value)
        await control(form, "one").fill(makeCanary())
        await press(form, "Store secret")
        await expectFocused(control(form, "two"), /can't be stored safely/)
        expect(await form.getByRole("alert").textContent()).toBe(
          "Some values weren't accepted. Nothing was stored. Fix the marked fields.",
        )
        expect(await control(form, "two").inputValue()).toBe(value)
      }
      const page = { fields: ["one", "two"] }
      if (open === onLocalPage) {
        await onLocalPage(page, run, (s) => s.respondWith({ status: 400, body: refused }))
      } else await inTheApp(page, run, { toolCallResults: [result] })
    })
  }
})

describe("where a typed value is", { timeout: 60_000 }, () => {
  for (const [where, open] of HOSTS) {
    it(`I9: in ${where} a typed value is only in its control's own text: in no attribute, text node or markup, and React's props and state hold neither it nor a Redacted, for a secret, a revealed, a plain, a link-mode and a multi-line field`, async () => {
      const fields = ["secret", "revealed", "plain", "linked", "several"]
      await open({ ...linkable, fields }, async (form) => {
        const typed = Object.fromEntries(fields.map((field) => [field, makeCanary()]))
        const ref = `op://Private/${typed.linked}/password`
        await control(form, "secret").fill(typed.secret!)
        await press(form, "Show revealed")
        await control(form, "revealed").pressSequentially(typed.revealed!)
        await form.getByRole("checkbox", { name: "Secret (plain)" }).click()
        await control(form, "plain").pressSequentially(typed.plain!)
        await control(form, "linked").fill(ref)
        const undecided = await valueTraces(form, Object.values(typed), token.name)
        expect(undecided.found).toEqual([])
        await linkRadio(form, "linked").click()
        const extra = makeCanary()
        const several = `${typed.several}\n${extra}\n`
        await paste(control(form, "several"), several)
        await press(form, "Show several")

        const values = [...Object.values(typed), extra]
        const { found, reactObjects, reachedMarker, controls } = await valueTraces(
          form,
          values,
          token.name,
        )
        expect(found).toEqual([])
        // Control: the text is in the controls, and the search went through React's own objects.
        expect(controls).toEqual([typed.secret, typed.revealed, typed.plain, ref, several])
        expect(reactObjects).toBeGreaterThan(1000)
        expect(reachedMarker).toBe(true)
        // Control: the search does see a value once it is put where it must not be.
        await control(form, "secret").evaluate((el) => {
          el.setAttribute("value", (el as HTMLInputElement).value)
        })
        expect((await valueTraces(form, values, token.name)).found).toEqual([
          "attribute value of input",
          "defaultValue of input",
          "the document's markup",
        ])
      })
    })

    it(`I9: in ${where}, pagehide empties every input and textarea at once, and the form shows none of it again`, async () => {
      const fields = ["single", "several"]
      await open({ fields }, async (form) => {
        const values = lines(3)
        await control(form, "single").fill(values[0]!)
        await paste(control(form, "several"), `${values[1]}\n${values[2]}\n`)
        await press(form, "Show several")
        expect(await control(form, "several").evaluate((el) => el.tagName)).toBe("TEXTAREA")
        // Read in the same task as the event: nothing may be left for a later render.
        const left = await form.evaluate(() => {
          const controls = [
            ...document.querySelectorAll<HTMLInputElement | HTMLTextAreaElement>(
              'input:not([type="checkbox"]), textarea',
            ),
          ]
          const before = controls.map((c) => c.value.length)
          window.dispatchEvent(new PageTransitionEvent("pagehide", { persisted: true }))
          return { before, after: controls.map((c) => c.value) }
        })
        expect(left.before.every((length) => length > 0)).toBe(true)
        expect(left.after).toEqual(["", ""])
        expect((await valueTraces(form, values, token.name)).controls).toEqual(["", ""])
        expect(scanForLeaks(JSON.stringify(await frameSurfaces(form)))).toEqual([])
      })
    })
  }
})

describe("final outcomes", { timeout: 60_000 }, () => {
  /** What the detached controls and React's trackers of their text still hold. */
  const leftIn = (controls: ReadonlyArray<ElementHandle<Node>>) =>
    Promise.all(
      controls.map((handle) =>
        handle.evaluate((node) => {
          const element = node as (HTMLInputElement | HTMLTextAreaElement) & {
            readonly _valueTracker?: { readonly getValue: () => string }
          }
          return [
            element.isConnected,
            element.value,
            element.defaultValue,
            element._valueTracker?.getValue() ?? "",
          ]
        }),
      ),
    )

  /** Fills a single-line, a link and a shown multi-line field, ends the form, and looks at what is left. */
  const expectEmptyAfter = async (form: Frame, end: () => Promise<void>, title: string) => {
    const values = lines(4)
    await control(form, "single").fill(values[0]!)
    await control(form, "linked").fill(`op://Private/${values[1]}/password`)
    await linkRadio(form, "linked").click()
    await paste(control(form, "several"), `${values[2]}\n${values[3]}\n`)
    await press(form, "Show several")
    const controls = await form
      .locator('input:not([type="checkbox"], [type="radio"]), textarea')
      .elementHandles()
    expect(controls).toHaveLength(3)
    for (const handle of controls) {
      expect(await handle.evaluate((el) => (el as HTMLInputElement).value)).not.toBe("")
    }
    await end()
    await heading(form, title)
    expect(await form.locator("input, textarea").count()).toBe(0)
    // The elements are gone from the page and hold nothing, so whatever still points at them does not either.
    expect(await leftIn(controls)).toEqual(controls.map(() => [false, "", "", ""]))
    expect((await valueTraces(form, values, token.name)).found).toEqual([])
    expect(scanForLeaks(JSON.stringify(await frameSurfaces(form)))).toEqual([])
    // The outcome's heading has the focus.
    expect(await form.evaluate(() => document.activeElement?.textContent)).toBe(title)
  }
  const page = { ...linkable, fields: ["single", "linked", "several"] }

  for (const [title, prepare, last] of [
    ["Stored", undefined, "Store secret"],
    [
      "This request is no longer valid",
      (s: LocalTestServer) => s.respondWith({ status: 404, body: { error: "gone" } }),
      "Store secret",
    ],
    [
      "A secret with this name already exists",
      (s: LocalTestServer) => s.respondWith({ status: 409, body: { error: "exists" } }),
      "Store secret",
    ],
    [
      "secrets is no longer running",
      (s: LocalTestServer) => s.helloWith({ status: 500, body: { error: "boom" } }),
      "Store secret",
    ],
    [
      "Approve the link in your MCP client",
      (s: LocalTestServer) => s.respondWith({ status: 202, body: { status: "confirming" } }),
      "Store secret",
    ],
    ["Cancelled", undefined, "Cancel"],
  ] as const) {
    it(`I9: "${title}" leaves every input and textarea empty`, async () => {
      await onLocalPage(
        page,
        (form) => expectEmptyAfter(form, () => press(form, last), title),
        prepare,
      )
    })
  }

  it('I9: "This request has expired" leaves every input and textarea empty', async () => {
    await onLocalPage({ ...page, expiresAt: Date.now() + 4000 }, (form) =>
      expectEmptyAfter(form, async () => {}, "This request has expired"),
    )
  })

  for (const [title, status] of [
    ["Stored", "stored"],
    ["Not stored: the link was not approved", "declined"],
    ["Not stored", "failed"],
  ] as const) {
    it(`I9: in the MCP App "${title}" leaves every input and textarea empty`, async () => {
      const answer = { content: [{ type: "text", text: "done" }], structuredContent: { status } }
      await inTheApp(
        page,
        (form) => expectEmptyAfter(form, () => press(form, "Store secret"), title),
        {
          toolCallResults: [answer],
        },
      )
    })
  }
})

describe("styles and scripts", { timeout: 60_000 }, () => {
  for (const [where, open, served] of [
    // One stylesheet; the session's data block and the one script.
    ["the localhost page", onLocalPage, ["style", "script", "script"]],
    ["the MCP App", inTheApp, ["style", "script"]],
  ] as const) {
    it(`I4: in ${where} the form adds no style or script element, no inline style and no CSS rule, whatever it shows, and violates no CSP`, async () => {
      const overwrite = { overwrite: true, removedFields: ["old"], fields: login.fields }
      await open({ ...bothStores, ...overwrite }, async (form, page) => {
        const rules = () =>
          form.evaluate(() => [...document.styleSheets].map((sheet) => sheet.cssRules.length))
        const before = await rules()
        expect(before).toHaveLength(1)
        // Through what the form can show: errors, both pickers, a link, a textarea, a result.
        await press(form, "Replace secret")
        await form.locator(".error").first().waitFor()
        await lifetimeSelect(form).selectOption({ label: "7 days" })
        await storeSelect(form).selectOption({ label: "1Password" })
        await control(form, "username").fill(`op://Private/${makeCanary()}/username`)
        await linkRadio(form, "username").click()
        await form.getByRole("button", { name: "Show password" }).hover()
        await paste(control(form, "password"), `${lines().join("\n")}\n`)
        await press(form, "Show password")
        await page.keyboard.press("Tab")
        await press(form, "Replace secret")
        await heading(form, "Stored")
        expect(await insertions(form)).toEqual(served)
        expect(await rules()).toEqual(before)
        // Control: the recorder sees an element added at run time.
        await form.evaluate(() => {
          document.head.append(document.createElement("link"))
        })
        expect(await insertions(form)).toEqual([...served, "link"])
      })
    })
  }
})

describe("the look", { timeout: 60_000 }, () => {
  /** The texts with too little contrast, in the state the form is in now. */
  const tooFaint = async (form: Frame) => {
    const texts = await textContrasts(form)
    expect(texts.length).toBeGreaterThan(4)
    return texts.filter(({ ratio }) => ratio < 4.5)
  }

  for (const scheme of ["light", "dark"] as const) {
    it(`every text has a contrast of at least 4.5:1 in the ${scheme} scheme: warnings, errors, choices, notices and results`, async () => {
      const overwrite = { overwrite: true, removedFields: ["old"], fields: login.fields }
      const invalid = { status: 400, body: { error: "invalid", fields: { username: "too_long" } } }
      await onLocalPage({ ...bothStores, ...overwrite }, async (form, page, server) => {
        await page.emulateMedia({ colorScheme: scheme })
        await press(form, "Replace secret")
        await form.locator(".error").first().waitFor()
        expect(await tooFaint(form)).toEqual([])
        await storeSelect(form).selectOption({ label: "1Password" })
        await form.getByRole("checkbox", { name: "Secret (username)" }).click()
        await control(form, "username").fill("op://Private/npm/token")
        expect(await tooFaint(form)).toEqual([])
        await linkRadio(form, "username").click()
        await paste(control(form, "password"), "first line\nsecond line\n")
        server.respondWith(invalid)
        await press(form, "Replace secret")
        await form.getByRole("alert").waitFor()
        expect(await tooFaint(form)).toEqual([])
        // Each tone of result: something went wrong, stored, neither.
        await control(form, "username").fill("me@example.com")
        server.respondWith({ status: 404, body: { error: "gone" } })
        await press(form, "Replace secret")
        await heading(form, "This request is no longer valid")
        expect(await tooFaint(form)).toEqual([])
        // Control: the check sees a text that is too faint.
        await form
          .locator(".outcome p")
          .first()
          .evaluate((el) => el.classList.add("opacity-50"))
        await form
          .locator(".outcome h2")
          .evaluate((el) => ((el as HTMLElement).style.color = "rgb(128 128 128 / 0.4)"))
        expect(await tooFaint(form)).toHaveLength(1)
      })
      for (const last of ["Store secret", "Cancel"]) {
        await onLocalPage({}, async (form, page) => {
          await page.emulateMedia({ colorScheme: scheme })
          await control(form, "value").fill("long enough value")
          await press(form, last)
          await form.locator(".outcome").waitFor()
          expect(await tooFaint(form)).toEqual([])
        })
      }
    })
  }

  it("the MCP App follows the host's theme over the system's, both ways", async () => {
    await inTheApp({}, async (form, page) => {
      const text = () => form.evaluate(() => getComputedStyle(document.body).color)
      const setTheme = (theme: string) =>
        page.evaluate((value) => {
          const { __send } = window as unknown as { __send: (message: unknown) => void }
          __send({ method: "ui/notifications/host-context-changed", params: { theme: value } })
        }, theme)
      const seen: Record<string, string> = {}
      for (const system of ["light", "dark"] as const) {
        await page.emulateMedia({ colorScheme: system })
        for (const host of ["light", "dark"] as const) {
          await setTheme(host)
          await form.locator(`html[data-theme="${host}"]`).waitFor()
          seen[`${host} in a ${system} system`] = await text()
        }
      }
      const [light, dark] = [seen["light in a light system"], seen["dark in a dark system"]]
      expect(light).not.toBe(dark)
      expect(seen["light in a dark system"]).toBe(light)
      expect(seen["dark in a light system"]).toBe(dark)
    })
  })

  for (const [where, open] of HOSTS) {
    it(`in ${where} the two pickers share a row or are stacked, one alone is as wide as the form, and no choice is cut off at any width`, async () => {
      await open(bothStores, async (form, page) => {
        const layout = () =>
          form.evaluate(() => {
            const context = document.createElement("canvas").getContext("2d")!
            const whole = document.querySelector("form")!.getBoundingClientRect().width
            const input = document.querySelector('input[type="password"]')!
            const boxes = [...document.querySelectorAll("select")].map((select) => {
              const style = getComputedStyle(select)
              context.font = style.font
              const texts = [...select.options].map((o) => context.measureText(o.text).width)
              const padding =
                Number.parseFloat(style.paddingLeft) + Number.parseFloat(style.paddingRight)
              return {
                top: select.getBoundingClientRect().top,
                width: select.getBoundingClientRect().width,
                fits: Math.max(...texts) <= select.clientWidth - padding,
                likeInput:
                  style.fontSize === getComputedStyle(input).fontSize &&
                  select.offsetHeight === (input as HTMLElement).offsetHeight,
              }
            })
            const [first, second] = boxes
            return {
              fits: boxes.every((box) => box.fits),
              likeInput: boxes.every((box) => box.likeInput),
              layout: boxes.every((box) => box.width === whole)
                ? "full width"
                : first!.top === second!.top && first!.width === second!.width
                  ? "halves"
                  : "neither",
            }
          })
        const good = { fits: true, likeInput: true }
        const seen: Array<string> = []
        for (const width of [320, 480, 512, 560, 640, 767, 768, 1000]) {
          await setWidth(form, page, width)
          const now = await layout()
          expect(now, `${width} px`).toMatchObject(good)
          seen.push(now.layout)
        }
        expect(seen[0]).toBe("full width")
        expect(seen.at(-1)).toBe("halves")
        expect(seen).not.toContain("neither")
        await storeSelect(form).selectOption({ label: "1Password" })
        expect(await layout()).toEqual({ ...good, layout: "full width" })
      })
    })
  }

  it("nothing scrolls sideways at 320 px, with long unbroken names, a warning, both pickers and errors", async () => {
    const long = "L".repeat(64)
    const page = {
      ...bothStores,
      name: long,
      fields: ["f".repeat(32), "value"],
      reason: "x".repeat(400),
      overwrite: true,
      removedFields: ["r".repeat(32)],
    }
    await onLocalPage(page, async (form, p) => {
      await p.setViewportSize({ width: 320, height: 900 })
      await press(form, "Replace secret")
      await form.locator(".error").first().waitFor()
      const width = () =>
        form.evaluate(() => {
          const wide = [...document.querySelectorAll("main *")].filter(
            (el) => el.closest(".sr-only") === null && el.getBoundingClientRect().right > 320,
          )
          return [document.documentElement.scrollWidth, ...wide.map((el) => el.tagName)]
        })
      expect(await width()).toEqual([320])
      await paste(control(form, "value"), "first\nsecond\n")
      await press(form, "Show value")
      expect(await width()).toEqual([320])
    })
  })
})

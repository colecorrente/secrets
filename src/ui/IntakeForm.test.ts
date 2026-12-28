/**
 * The markup the form draws for each state, as React writes it
 * (`react-dom/server`): roles, names, ARIA wiring, attributes and fixed text.
 * The states come from the form's own `update` (`form/update.test.ts` tests
 * it). What needs a browser (that a click, a key or a paste sends the right
 * message, focus, and what the text controls hold) is in
 * `form.browser.test.ts`.
 */
import { describe, expect, it } from "vitest"
import { makeCanary } from "../../test/support/canary.ts"
import { scanForLeaks } from "../../test/support/leak-scanner.ts"
import {
  bothStores,
  came,
  changed,
  chose,
  choseLifetime,
  choseStore,
  classesOf,
  DAY,
  drive,
  type Driver,
  type El,
  idsIn,
  linkable,
  LOCAL,
  localOnly,
  login,
  ONEPASSWORD,
  onePasswordOnly,
  pasted,
  reference,
  type Rendered,
  render,
  SUBMIT,
  submission,
  textOf,
  token,
  untick,
} from "../../test/support/ui/form.ts"
import { type FinalPhase, IntakeFormMessage } from "./form/model.ts"
import { displayText, formatDateTime, MULTILINE_TEXT, PAGE_TEXT } from "./form/text.ts"
import { type IntakeFormProps, SubmitOutcome } from "./session.ts"

const { cases } = SubmitOutcome

/** A form for `session`, with what it draws after each `send`. */
const show = (session: IntakeFormProps) => {
  const driver = drive(session)
  const view = {
    driver: driver as Driver,
    get now(): Rendered {
      return render(session, driver.model)
    },
    send: (...messages: ReadonlyArray<IntakeFormMessage>): Rendered => {
      driver.send(...messages)
      return view.now
    },
  }
  return view
}

const checked = (view: Rendered, name: string): boolean | undefined => {
  const control = view.choice(name)
  return control === undefined ? undefined : "checked" in control.attrs
}
const radios = (view: Rendered) => view.all((el) => el.attrs.type === "radio")
const selects = (view: Rendered) => view.all("select")
const fieldsets = (view: Rendered) => view.all("fieldset")
const headings = (view: Rendered) => view.all("h2").map(textOf)
const note = (view: Rendered) => textOf(view.one(".store-note"))
const callout = (view: Rendered) => textOf(view.one((el) => el.attrs.id === "intake-overwrite"))
const outcome = (view: Rendered) => textOf(view.one(".outcome"))
const byText = (view: Rendered, text: string) => view.all((el) => textOf(el) === text).at(-1) as El
const LONG_ENOUGH = "long enough value"
const FINAL_PHASES = [
  "stored",
  "gone",
  "exists",
  "expired",
  "cancelled",
  "confirming",
  "declined",
  "failed",
  "notRunning",
] as const satisfies ReadonlyArray<FinalPhase>

describe("the form", () => {
  it("S5: fields are password inputs with a show/hide toggle until the user unticks Secret", () => {
    const s = show(login)
    expect(s.now.control("username").attrs.type).toBe("password")
    expect(checked(s.now, "Secret (username)")).toBe(true)
    const view = s.send(untick("username"))
    expect(checked(view, "Secret (username)")).toBe(false)
    const password = view.control("password").attrs
    expect(password).toMatchObject({
      type: "password",
      autoComplete: "new-password",
      spellCheck: "false",
      autoCapitalize: "off",
      autoCorrect: "off",
    })
    const username = view.control("username").attrs
    expect(username).toMatchObject({ type: "text", autoComplete: "off", spellCheck: "false" })
    for (const attrs of [password, username]) expect(attrs).not.toHaveProperty("name")
    expect(view.button("Show password")!.attrs["aria-pressed"]).toBe("false")
    const shown = s.send(IntakeFormMessage.ToggledReveal({ field: "password" }))
    // I9: a text control now, whose content a browser keeps on disk unless this is off.
    expect(shown.control("password").attrs).toMatchObject({ type: "text", autoComplete: "off" })
    expect(shown.one("form").attrs.autoComplete).toBe("off")
    expect(shown.button("Hide password")!.attrs["aria-pressed"]).toBe("true")
  })

  it("S5: errors show after a tried submit and are tied to their field", () => {
    const s = show(login)
    expect(s.send(untick("username"), changed("password", "short")).all(".error")).toEqual([])
    const view = s.send(SUBMIT)
    expect(s.driver.effects.map(({ _tag }) => _tag)).toEqual(["Focus"])
    const errors = view.all(".error")
    expect(errors).toHaveLength(2)
    for (const [index, name] of ["username", "password"].entries()) {
      const control = view.control(name)
      expect(control.attrs["aria-invalid"]).toBe("true")
      expect(idsIn(control, "aria-describedby")).toContain(errors[index]!.attrs.id)
    }
    expect(textOf(errors[1]!)).toContain("at least 8 characters")
    expect(textOf(errors[1]!)).toContain("untick Secret")
  })

  it("I6: an overwrite request says so and the button says Replace", () => {
    const view = show({ ...token, overwrite: true }).now
    expect(callout(view)).toContain("This replaces an existing secret.")
    // The button that replaces is described by the warning.
    expect(view.button("Replace secret")!.attrs["aria-describedby"]).toBe("intake-overwrite")
    expect(view.button("Store secret")).toBeUndefined()
  })

  it("I6: an overwrite says the whole item is replaced and names the fields it is known to remove", () => {
    const text = callout(
      show({
        ...token,
        fields: ["password"],
        overwrite: true,
        removedFields: ["username", "recovery_codes"],
      }).now,
    )
    expect(text).toContain("Saving replaces the whole item")
    expect(text).toContain("afterwards it holds only the fields in this form")
    expect(text).toContain("It removes these fields: username, recovery_codes, and any other field")
    expect(text).toContain("can be incomplete")
    expect(text).toContain("1Password keeps the previous version in the item's history.")
    const none = callout(show({ ...token, overwrite: true }).now)
    expect(none).toContain("Every other field on the item is removed")
    expect(none).toContain("1Password keeps the previous version")
  })

  it("I2: after a stored result the local page says to go on in the client, and that the page can be closed", () => {
    const view = show(token).send(
      changed("value", LONG_ENOUGH),
      SUBMIT,
      came(cases.Stored.make({})),
    )
    expect(headings(view)).toEqual(["Stored"])
    expect(byText(view, PAGE_TEXT.back).tag).toBe("p")
    expect(byText(view, "You can close this page.").tag).toBe("p")
    expect(view.all("input")).toEqual([])
  })

  for (const phase of FINAL_PHASES) {
    it(`"${phase}": the local page says where to go on, and the form in the chat says nothing of a page`, () => {
      const { model } = drive(token)
      const onPage = outcome(render(token, { ...model, phase }))
      expect(onPage).toContain("You can close this page.")
      expect(onPage.includes("Go back to your MCP client now")).toBe(phase !== "notRunning")
      // L1: a client that waits for the user asks about the link only afterwards.
      expect(onPage.includes("it asks about the link only after that")).toBe(phase === "confirming")
      const inChat = outcome(render(token, { ...model, phase }, true))
      expect(inChat).not.toMatch(/close this page|Go back/)
    })
  }

  for (const [tag, made, heading] of [
    ["Gone", cases.Gone.make({}), "This request is no longer valid"],
    ["Exists", cases.Exists.make({}), "A secret with this name already exists"],
    ["NotRunning", cases.NotRunning.make({}), "secrets is no longer running"],
  ] as const) {
    it(`I5/I6/I10: ${tag} shows its own final state`, () => {
      const view = show(token).send(changed("value", LONG_ENOUGH), SUBMIT, came(made))
      expect(headings(view)).toEqual([heading])
      expect(view.all("input")).toEqual([])
    })
  }

  for (const [tag, made, text] of [
    [
      "Unavailable",
      cases.Unavailable.make({}),
      /1Password couldn't take the secret\. Nothing was stored\. It may be locked, or its service account may not be allowed to write to this vault\./,
    ],
    [
      "Unconfirmed",
      cases.Unconfirmed.make({}),
      /Your values were sent, but secrets didn't confirm/,
    ],
    [
      "Rejected",
      cases.Rejected.make({ fields: { value: "too_long" } }),
      /Some values weren't accepted/,
    ],
  ] as const) {
    it(`I2: ${tag} shows an alert and keeps the form`, () => {
      const view = show(token).send(changed("value", LONG_ENOUGH), SUBMIT, came(made))
      expect(textOf(view.one((el) => el.attrs.role === "alert"))).toMatch(text)
      expect(view.control("value").tag).toBe("input")
    })
  }

  it("I10: after an unconfirmed submit, no final state claims nothing was stored", () => {
    const uncertain = drive(login).send(
      changed("username", makeCanary("user")),
      changed("password", makeCanary()),
      SUBMIT,
      came(cases.Unconfirmed.make({})),
    ).model
    for (const phase of ["gone", "expired", "cancelled", "notRunning"] as const) {
      const text = outcome(render(login, { ...uncertain, phase }))
      expect(text, phase).toContain("may have reached secrets")
      expect(text, phase).toContain("check your password manager")
      expect(text, phase).not.toContain("Nothing was stored")
      expect(text, phase).not.toContain("Nothing from this page was stored")
    }
    // Control: without an earlier attempt, those states do say it.
    for (const phase of ["gone", "expired", "cancelled"] as const) {
      const text = outcome(render(login, { ...uncertain, uncertain: false, phase }))
      expect(text, phase).toMatch(/Nothing (was|from this page was) stored/)
    }
  })
})

describe("hostile text is inert", () => {
  const hostile = [
    "<script>alert(1)</script>",
    '<img src=x onerror="alert(1)">',
    "javascript:alert(1)",
    '"><svg onload=alert(1)>',
    "\u202Egnp.exe\u202C and \u2066isolate\u2069 \u200F",
    "&lt;b&gt; &amp; </blockquote><b>x</b>",
  ].join(" ")

  it("I2: reason with markup, URLs and bidi overrides becomes text only (server HTML)", () => {
    const { html } = show({ ...token, reason: hostile }).now
    expect(html).not.toContain("<script")
    expect(html).not.toContain("<img")
    expect(html).not.toContain("<b>")
    // Text escapes "<", so every "<" left starts a real tag: none may carry
    // an event handler or a URL attribute.
    expect(html).not.toMatch(/<[^>]*\son[a-z]+=/i)
    expect(html).not.toMatch(/<[^>]*\s(href|src|action|formaction)=/i)
    expect(html).not.toMatch(/[\u202A-\u202E\u2066-\u2069\u200E\u200F]/)
    expect(html).toContain("&lt;script&gt;alert(1)&lt;/script&gt;")
    expect(html).toContain("\uFFFDgnp.exe\uFFFD")
    // The same tags, in the same order, as for a harmless reason (icons are `<svg>`).
    const tags = (view: Rendered) => view.all(() => true).map((el) => el.tag)
    expect(tags(show({ ...token, reason: hostile }).now)).toEqual(tags(show(token).now))
  })

  it("I2: the reason sits in one isolated quote; no element comes from it", () => {
    const view = show({ ...token, reason: hostile }).now
    const quote = view.one("blockquote")
    expect(quote.attrs.dir).toBe("auto")
    expect(quote.children).toEqual([displayText(hostile, 1000).text])
    for (const tag of ["script", "img", "a", "iframe", "b"]) expect(view.all(tag)).toEqual([])
    const svgs = (v: Rendered) => v.all("svg").length
    expect(svgs(view)).toBe(svgs(show(token).now))
  })

  it("I2: a very long reason is cut for display and says so", () => {
    const long = displayText("x".repeat(100_000), 1000)
    expect(long.cut).toBe(true)
    expect(Array.from(long.text)).toHaveLength(1001)
    const view = show({ ...token, reason: "x".repeat(100_000) }).now
    expect(textOf(view.one("blockquote"))).toBe(long.text)
    expect(byText(view, "(Shortened for display.)").tag).toBe("p")
  })

  it("I9: names, reasons and offers are in no attribute: ids, classes and groups are the form's own", () => {
    const marked = {
      ...bothStores,
      name: "ZZNAME",
      fields: ["zzfield", "zzother"],
      reason: "zzreason",
      overwrite: true,
      removedFields: ["zzremoved"],
      link: { label: "zzlabel", prefix: "zz://", example: "zzexample" },
      storage: {
        providers: [LOCAL, { ...ONEPASSWORD, location: "zzvault" }],
        defaultProvider: "onepassword",
      },
    } as const satisfies IntakeFormProps
    const s = show(marked)
    const views = [
      s.send(changed("zzfield", "zz://a/b"), pasted("zzother", "zz1\nzz2\n")),
      s.send(chose("zzfield", "link"), SUBMIT),
      s.send(came(cases.Stored.make({}))),
    ]
    for (const view of views) {
      expect(view.html).toMatch(/zzreason|ZZNAME/)
      for (const el of view.all(() => true)) expect(JSON.stringify(el.attrs)).not.toMatch(/zz/i)
    }
  })
})

describe("values of several lines", () => {
  const lines = (n = 3) => Array.from({ length: n }, () => makeCanary())

  it("I9: while a multi-line secret is hidden the markup has no text control and no part of the value: a focusable summary row with the line count, Reveal and Clear, the fixed helper text, and the announcement", () => {
    const three = lines()
    const s = show(token)
    const view = s.send(pasted("value", `${three.join("\n")}\n`))
    // No textarea, and the only input left is the Secret checkbox.
    expect(view.all("textarea")).toEqual([])
    expect(view.all("input").map((el) => el.attrs.type)).toEqual(["checkbox"])
    const row = view.one(".multiline-summary")
    expect(row.attrs.class).toBe("multiline-summary")
    expect(textOf(row)).toBe("Hidden value, 3 lines")
    expect(row.attrs).toMatchObject({ tabindex: "0", role: "group" })
    const label = view.all("label")[0]!
    expect(textOf(label)).toBe("value")
    // Not a label for a control: the row is not labelable.
    expect(label.attrs).not.toHaveProperty("for")
    expect(idsIn(row, "aria-labelledby")).toContain(label.attrs.id)
    expect(idsIn(row, "aria-describedby")).toContain(byText(view, MULTILINE_TEXT.hint).attrs.id)
    expect(view.button("Show value")).toBeDefined()
    expect(view.button("Clear value")).toBeDefined()
    const status = (v: Rendered) => textOf(v.one((el) => el.attrs.role === "status"))
    expect(status(view)).toBe("3 lines pasted; the value is hidden.")
    for (const line of three) expect(view.html).not.toContain(line)
    expect(scanForLeaks(view.html)).toEqual([])
    const one = s.send(pasted("value", makeCanary()))
    expect(textOf(one.one(".multiline-summary"))).toBe("Hidden value, 1 line")
    expect(status(one)).toBe("1 line pasted; the value is hidden.")
    expect(scanForLeaks(one.html)).toEqual([])
  })

  it("I9: revealed, or with Secret unticked, a multi-line field is a monospace textarea (no wrap, at most 12 rows, no autocomplete or spellcheck, password managers told to keep out), and its text is not in the markup", () => {
    const s = show(token)
    s.send(pasted("value", `${lines().join("\n")}\n`))
    const shown = s.send(IntakeFormMessage.ToggledReveal({ field: "value" }))
    const area = shown.one("textarea")
    expect(area.attrs).toMatchObject({
      rows: "3",
      wrap: "off",
      autoComplete: "off",
      spellCheck: "false",
      autoCapitalize: "off",
      autoCorrect: "off",
      "data-1p-ignore": "",
      "data-lpignore": "true",
    })
    expect(classesOf(area)).toContain("font-mono")
    expect(area.attrs).not.toHaveProperty("name")
    expect(shown.control("value")).toBe(area)
    expect(textOf(area)).toBe("")
    expect(scanForLeaks(shown.html)).toEqual([])
    expect(s.send(IntakeFormMessage.ToggledReveal({ field: "value" })).all("textarea")).toEqual([])
    // Unticking Secret shows the textarea, as it shows a single-line value.
    expect(s.send(untick("value")).one("textarea").attrs.rows).toBe("3")
    // More than 12 lines: 12 rows, the rest scrolls.
    const many = s.send(changed("value", `${lines(20).join("\n")}\n`))
    expect(many.one("textarea").attrs.rows).toBe("12")
  })

  it("I9 S5: the checks run on the canonical value and show as for one line: too short, too long, a NUL", () => {
    const s = show(token)
    const error = () => textOf(s.now.one(".error"))
    // "ab\ncd\n": 6 characters, too short for a secret.
    s.send(pasted("value", "ab\ncd\n"), SUBMIT)
    expect(s.driver.effects.map(({ _tag }) => _tag)).toEqual(["Focus"])
    expect(error()).toContain("at least 8 characters")
    expect(s.now.one(".multiline-summary").attrs["aria-invalid"]).toBe("true")
    // 16 384 characters with the final line break: just fits.
    const line = "x".repeat(8191)
    submission(s.driver.send(pasted("value", `${line}\n${line}\n`), SUBMIT))
    s.send(came(cases.Unavailable.make({})), pasted("value", `${line}\n${line}x\n`), SUBMIT)
    expect(s.driver.effects.map(({ _tag }) => _tag)).toEqual(["Focus"])
    expect(error()).toBe("This value is too long.")
    s.send(pasted("value", `${makeCanary()}\n\u0000${makeCanary()}\n`), SUBMIT)
    expect(s.driver.effects.map(({ _tag }) => _tag)).toEqual(["Focus"])
    expect(error()).toContain("null character")
  })

  it("I9 L2: in link mode a refused paste of several lines shows the fixed problem (aria-invalid, described by it)", () => {
    const view = show(linkable).send(
      changed("value", reference()),
      chose("value", "link"),
      IntakeFormMessage.PastedLinesIntoReference({ field: "value" }),
    )
    const input = view.control("value")
    expect(input).toMatchObject({ tag: "input", attrs: { "aria-invalid": "true" } })
    const error = view.one(".error")
    expect(textOf(error)).toBe(MULTILINE_TEXT.referenceOneLine)
    expect(idsIn(input, "aria-describedby")).toContain(error.attrs.id)
    expect(view.all("textarea")).toEqual([])
    expect(scanForLeaks(view.html)).toEqual([])
  })
})

describe("links", () => {
  const LINK_IT = "Link to the existing item (value)"
  const STORE_IT = "Store this text as the value (value)"

  it("L2: without a link offer nothing about linking is shown", () => {
    const view = show(token).send(changed("value", reference()))
    expect(fieldsets(view)).toEqual([])
    expect(radios(view)).toEqual([])
    expect(view.choice("Secret (value)")).toBeDefined()
    expect(view.control("value").attrs.type).toBe("password")
    expect(textOf(view.one("main"))).not.toContain("reference")
  })

  it("L2: prefixed text shows a required radio group with a legend and nothing checked", () => {
    const s = show(linkable)
    expect(fieldsets(s.now)).toEqual([])
    const view = s.send(changed("value", reference()))
    expect(fieldsets(view)).toHaveLength(1)
    expect(checked(view, LINK_IT)).toBe(false)
    expect(checked(view, STORE_IT)).toBe(false)
    expect(textOf(view.one("legend"))).toContain("1Password secret reference")
    const [first, second, ...rest] = radios(view)
    expect(rest).toEqual([])
    expect(first!.attrs.name).toMatch(/./)
    expect(first!.attrs.name).toBe(second!.attrs.name)
    expect(first!.attrs.required).toBe("")
    const tried = s.send(SUBMIT)
    expect(s.driver.effects.map(({ _tag }) => _tag)).toEqual(["Focus"])
    const error = tried.one(".error")
    expect(textOf(error)).toMatch(/Choose whether to link/)
    for (const radio of radios(tried)) {
      expect(idsIn(radio, "aria-describedby")).toEqual([error.attrs.id])
      expect(radio.attrs["aria-invalid"]).toBe("true")
    }
    expect(textOf(tried.one((el) => el.attrs.role === "status"))).toBe(
      "Not sent: 1 field needs attention.",
    )
    for (const radio of radios(s.send(chose("value", "link")))) {
      expect(radio.attrs).not.toHaveProperty("aria-describedby")
      expect(radio.attrs).not.toHaveProperty("aria-invalid")
    }
  })

  it("S5: link mode hides the Secret switch, shows plain text and says what linking means", () => {
    const s = show(linkable)
    const view = s.send(changed("value", reference()), chose("value", "link"))
    expect(checked(view, LINK_IT)).toBe(true)
    expect(view.all((el) => el.attrs.type === "checkbox")).toEqual([])
    expect(view.button("Show value")).toBeUndefined()
    expect(view.control("value").attrs).toMatchObject({ type: "text", autoComplete: "off" })
    expect(view.control("value").attrs).not.toHaveProperty("name")
    const hint = textOf(view.one(".hint"))
    expect(hint).toContain("shown in your MCP client's approval prompt")
    expect(hint).toContain(
      "Every command you approve with this secret will receive that item's value.",
    )
    expect(hint).toContain("op://Private/npm/token")
    const back = s.send(chose("value", "value"))
    expect(checked(back, "Secret (value)")).toBe(true)
    expect(back.control("value").attrs.type).toBe("password")
  })

  it("I9: the reference is nowhere in the markup, while editing, waiting for approval and after", () => {
    const s = show(linkable)
    const editing = s.send(changed("value", reference()), chose("value", "link"))
    expect(scanForLeaks(editing.html)).toEqual([])
    const waiting = s.send(SUBMIT)
    expect(waiting.all("button").map(textOf)).toContainEqual(
      expect.stringMatching(/Waiting for approval/),
    )
    expect(textOf(waiting.one(".callout-info"))).toContain("Approve the link prompt in your client")
    expect(scanForLeaks(waiting.html)).toEqual([])
    const confirming = s.send(came(cases.Confirming.make({})))
    expect(headings(confirming)).toEqual(["Approve the link in your MCP client"])
    expect(outcome(confirming)).toContain("it is stored only if you approve")
    expect(confirming.all("input")).toEqual([])
  })

  it("L1, C6: says nothing false while the link's prompt waits for its turn, or never comes", () => {
    const s = show(linkable)
    const waiting = s.send(changed("value", reference()), chose("value", "link"), SUBMIT)
    const pending = textOf(waiting.one(".callout-info"))
    expect(pending).toContain("Your MCP client will ask you to approve the link")
    expect(pending).not.toMatch(/is asking/)
    const declined = s.send(came(cases.Declined.make({})))
    expect(headings(declined)).toEqual(["Not stored: the link was not approved"])
    expect(outcome(declined)).toContain(
      "The link prompt was declined, not answered or could not be shown, so nothing was stored for ",
    )
  })

  it("L2: the offer's label and example are shown as inert text", () => {
    const view = show({
      ...token,
      link: { label: "<b>x</b>\u202Eevil", prefix: "op://", example: '<img src=x onerror="1">' },
    }).send(changed("value", "op://a/b/c"), chose("value", "link"))
    expect(textOf(view.one("legend"))).toContain("<b>x</b>\uFFFDevil")
    expect(textOf(view.one("code"))).toContain('<img src=x onerror="1">')
    for (const tag of ["b", "img"]) expect(view.all(tag)).toEqual([])
  })
})

describe("where and for how long", () => {
  const STORE = "Where to keep it"
  const LIFETIME = "How long to keep it"
  const STORES = ["Local store, on this computer", "1Password"]
  const LIFETIMES = ["1 hour", "24 hours", "7 days"]
  /** What the picker labelled `name` offers, and what is selected in it. */
  const picker = (view: Rendered, name: string) => {
    const { offered, selected } = view.select(name)
    return { offered, selected }
  }

  it("I11: two stores: a store picker and a lifetime picker, each a labelled select with the default selected", () => {
    const s = show(bothStores)
    const first = s.now
    expect(selects(first)).toEqual([first.select(STORE).el, first.select(LIFETIME).el])
    expect(picker(first, STORE)).toEqual({ offered: STORES, selected: [STORES[0]] })
    expect(picker(first, LIFETIME)).toEqual({ offered: LIFETIMES, selected: ["24 hours"] })
    const noteId = first.one(".store-note").attrs.id
    expect(noteId).toMatch(/./)
    for (const { attrs } of selects(first)) {
      expect(attrs["aria-describedby"]).toBe(noteId)
      expect(attrs.autoComplete).toBe("off")
      // I9: a browser form payload holds nothing.
      expect(attrs).not.toHaveProperty("name")
      expect(attrs).not.toHaveProperty("disabled")
    }
    // I11: what the local store means is on screen without any interaction.
    expect(note(first)).toBe(
      "Kept on this computer for up to 24 hours. On Linux the system may delete it earlier, when you log out or restart. Any program running as you can read it, including every command you approve and an AI agent with its own shell. For a credential that would do real harm if leaked, choose 1Password.",
    )
    expect(note(s.send(choseLifetime(7 * DAY)))).toContain("for up to 7 days.")
    const op = s.send(choseStore("onepassword"))
    expect(selects(op)).toEqual([op.select(STORE).el])
    expect(picker(op, STORE)).toEqual({ offered: STORES, selected: ["1Password"] })
    expect(note(op)).toBe(
      "Kept in 1Password, in the vault \u201CAgents\u201D, until you delete it.",
    )
    expect(picker(s.send(choseStore("local")), LIFETIME).selected).toEqual(["7 days"])
    s.send(changed("value", LONG_ENOUGH), SUBMIT)
    expect(submission(s.driver).storage).toEqual({ provider: "local", ttlSeconds: 7 * DAY })
    expect(outcome(s.send(came(cases.Stored.make({}))))).toContain(
      "is now in the local store on this computer, for up to 7 days",
    )
  })

  it("I11: one store: no store picker; the lifetime picker only for a store that expires", () => {
    const local = show(localOnly).now
    expect(selects(local)).toEqual([local.select(LIFETIME).el])
    expect(picker(local, LIFETIME)).toEqual({ offered: LIFETIMES, selected: ["24 hours"] })
    expect(note(local)).toContain("Kept on this computer for up to 24 hours.")
    expect(note(local)).not.toContain("1Password")
    const op = show(onePasswordOnly).now
    expect(selects(op)).toEqual([])
    expect(fieldsets(op)).toEqual([])
    expect(radios(op)).toEqual([])
    expect(note(op)).toBe(
      "Kept in 1Password, in the vault \u201CAgents\u201D, until you delete it.",
    )
    const noVault = show({
      ...token,
      storage: {
        providers: [{ id: "onepassword", label: "1Password", links: false }],
        defaultProvider: "onepassword",
      },
    }).now
    expect(note(noVault)).toBe("Kept in 1Password until you delete it.")
  })

  it("I11: a lifetime outside the presets is listed and selected; presets keep to the policy", () => {
    const view = show({
      ...token,
      storage: {
        providers: [
          { ...LOCAL, expiry: { defaultSeconds: 3 * 3600, minSeconds: 60, maxSeconds: DAY } },
        ],
        defaultProvider: "local",
      },
    }).now
    expect(picker(view, LIFETIME)).toEqual({
      offered: ["1 hour", "3 hours", "24 hours"],
      selected: ["3 hours"],
    })
  })

  it("I11: while the form is being submitted neither picker can be changed; after a refusal both can", () => {
    const s = show(bothStores)
    const disabled = (view: Rendered) => selects(view).map((el) => "disabled" in el.attrs)
    expect(disabled(s.send(changed("value", LONG_ENOUGH), SUBMIT))).toEqual([true, true])
    expect(disabled(s.send(came(cases.Unavailable.make({}))))).toEqual([false, false])
  })

  it("I11: without a storage offer the form shows nothing about stores", () => {
    const view = show(token).now
    expect(selects(view)).toEqual([])
    expect(fieldsets(view)).toEqual([])
    expect(view.all(".store-note")).toEqual([])
    expect(textOf(view.one("h1"))).toMatch(/in your password manager/)
  })

  it("L2: the link choice appears only while a store with links is selected", () => {
    const LINK_IT = "Link to the existing item (value)"
    const s = show(bothStores)
    expect(s.send(changed("value", reference())).choice(LINK_IT)).toBeUndefined()
    expect(checked(s.send(choseStore("onepassword")), LINK_IT)).toBe(false)
    const back = s.send(chose("value", "link"), choseStore("local"))
    expect(back.choice(LINK_IT)).toBeUndefined()
    expect(checked(back, "Secret (value)")).toBe(true)
  })

  it("I9: the location is shown as inert text; no typed value is in the markup", () => {
    const s = show({
      ...token,
      storage: {
        providers: [LOCAL, { ...ONEPASSWORD, location: "<b>x</b>\u202Eevil" }],
        defaultProvider: "onepassword",
      },
    })
    const view = s.send(changed("value", makeCanary()))
    expect(note(view)).toContain("<b>x</b>\uFFFDevil")
    expect(view.all("b")).toEqual([])
    expect(scanForLeaks(view.html)).toEqual([])
    expect(scanForLeaks(s.send(choseStore("local"), choseLifetime(3600)).html)).toEqual([])
  })

  it("P5: a failed save into the local store says that a locked 1Password can be why", () => {
    const text =
      "The local store couldn't take the secret right now. Nothing was stored. Try again; if you also use 1Password, unlock it first: secrets looks there for the same name."
    // An overwrite is offered the local store only, whatever else is enabled.
    for (const session of [bothStores, localOnly]) {
      const view = show(session).send(
        changed("value", LONG_ENOUGH),
        SUBMIT,
        came(cases.Unavailable.make({})),
      )
      expect(byText(view, text)).toBeDefined()
    }
  })

  it("I6: an overwrite in the local store says it keeps no copy of the old version", () => {
    const text = callout(show({ ...localOnly, overwrite: true }).now)
    expect(text).toContain("already exists in the local store")
    expect(text).toContain("The local store keeps no copy of the previous version.")
    expect(text).not.toContain("1Password")
    expect(callout(show({ ...onePasswordOnly, overwrite: true }).now)).toContain(
      "1Password keeps the previous version in the item's history.",
    )
  })

  it("I2: the stored state shows the server's expiry as a formatted time", () => {
    const until = Date.UTC(2026, 11, 8, 14, 5)
    const stored = (session: IntakeFormProps, made: SubmitOutcome) =>
      outcome(show(session).send(changed("value", LONG_ENOUGH), SUBMIT, came(made)))
    expect(
      stored(localOnly, cases.Stored.make({ provider: "local", storedUntil: until })),
    ).toContain(`is now in the local store on this computer, until ${formatDateTime(until)}.`)
    expect(stored(onePasswordOnly, cases.Stored.make({}))).toContain(
      "is now in 1Password, in the vault \u201CAgents\u201D. The agent can use it",
    )
  })
})

/**
 * The form's behaviour as a function of its messages: `update`, the checks
 * and the storage choice, without a view. What each state looks like is in
 * `../IntakeForm.test.ts`; that the page's events send these messages, in the
 * real-browser tests.
 */
import { inspect } from "node:util"
import { Redacted } from "effect"
import { describe, expect, it } from "vitest"
import { makeCanary } from "../../../test/support/canary.ts"
import { scanForLeaks } from "../../../test/support/leak-scanner.ts"
import {
  asValue,
  bothStores,
  came,
  CANCEL,
  changed,
  chose,
  choseLifetime,
  choseStore,
  DAY,
  drive,
  type Driver,
  HIDE,
  LINK,
  linkable,
  LOCAL,
  localOnly,
  login,
  onePasswordOnly,
  pasted,
  reference,
  SUBMIT,
  submission,
  token,
  untick,
  values,
} from "../../../test/support/ui/form.ts"
import { SubmitOutcome } from "../session.ts"
import { checkField, checkReference, fieldMode, matchesLinkPrefix } from "./checks.ts"
import { FormEffect, IntakeFormEvent, IntakeFormMessage } from "./model.ts"
import { submitStorage } from "./storage.ts"
import { viewState } from "./viewState.ts"

const { cases } = SubmitOutcome
const secret = (value: string) => Redacted.make(value)

const FOCUS_OUTCOME = FormEffect.Focus({ target: { on: "outcome" } })
const FOCUS_NOTICE = FormEffect.Focus({ target: { on: "notice" } })
const focusField = (field: string) => FormEffect.Focus({ target: { on: "field", field } })
const focusChoice = (field: string) => FormEffect.Focus({ target: { on: "choice", field } })
const emit = (tag: IntakeFormEvent["_tag"]) => FormEffect.Emit({ event: IntakeFormEvent[tag]() })

/** Every renderer a log or a debugger would use finds no canary in `thing`. */
const expectRedacted = (thing: unknown) => {
  for (const text of [JSON.stringify(thing), String(thing), inspect(thing, { depth: 12 })]) {
    expect(scanForLeaks(text)).toEqual([])
  }
}

describe("validation", () => {
  it("S5: a sensitive value shorter than 8 characters is refused; no submit runs", () => {
    const s = drive(token).send(changed("value", "1234567"), SUBMIT)
    expect(s.effects).toEqual([focusField("value")])
    expect(s.model).toMatchObject({ phase: "editing", attempted: true })
    submission(s.send(changed("value", "12345678"), SUBMIT))
    s.send(came(cases.Stored.make({})))
    expect(s.effects).toEqual([emit("Stored"), FOCUS_OUTCOME])
  })

  it("S5: length counts code points, so 7 emoji (14 UTF-16 units) are still too short", () => {
    expect(checkField(true, secret("\u{1F511}".repeat(7)))).toBe("too_short")
    expect(checkField(true, secret("\u{1F511}".repeat(8)))).toBeUndefined()
  })

  it("S5: every field starts secret; only the user's untick allows a short value", () => {
    expect(checkField(false, secret(""))).toBe("required")
    expect(checkField(false, secret("a"))).toBeUndefined()
    const s = drive(login)
    expect(s.model.secret).toEqual({ username: true, password: true })
    s.send(changed("password", "long enough"), changed("username", "a"), SUBMIT)
    expect(s.effects).toEqual([focusField("username")])
    const { fields } = submission(s.send(untick("username"), untick("ghost"), SUBMIT))
    expect(s.model.secret).toEqual({ username: false, password: true })
    expect(asValue(fields.username).sensitive).toBe(false)
    expect(asValue(fields.password).sensitive).toBe(true)
  })

  it("S9: NUL and lone surrogates are refused client-side too", () => {
    expect(checkField(false, secret("a\u0000"))).toBe("invalid_characters")
    expect(checkField(true, secret(`${"x".repeat(9)}\uD800`))).toBe("invalid_characters")
    expect(checkField(true, secret("\u{1F511}".repeat(8)))).toBeUndefined()
  })

  it("I2: only declared fields can be set; a change to any other name is dropped", () => {
    const s = drive(token)
    const before = s.model
    for (const field of ["__proto__", "other", "constructor"]) {
      s.send(
        changed(field, "x".repeat(20)),
        pasted(field, "x\ny\n"),
        untick(field),
        IntakeFormMessage.ToggledReveal({ field }),
        IntakeFormMessage.ClearedField({ field }),
        IntakeFormMessage.LeftField({ field }),
        IntakeFormMessage.PastedLinesIntoReference({ field }),
      )
    }
    expect(s.model).toBe(before)
    expect(Object.keys(s.model.values)).toEqual(["value"])
  })
})

describe("field names", () => {
  // What an object inherits. The session admits only `constructor` of these (P2).
  const INHERITED = ["constructor", "toString", "valueOf", "hasOwnProperty", "__proto__"]

  it("I2: a field named like something every object has starts like any other, is checked, and is sent with its own value", () => {
    const session = { ...linkable, fields: INHERITED }
    const s = drive(session)
    for (const field of viewState(session, s.model).fields) {
      expect(field).toMatchObject({ mode: "plain", secret: true, problem: undefined, written: 0 })
    }
    // Empty: refused, by the client's check and not by an inherited "rejection".
    expect(s.send(SUBMIT).effects).toEqual([focusField("constructor")])
    const problems = () => viewState(session, s.model).fields.map(({ problem }) => problem)
    expect(problems()).toEqual(INHERITED.map(() => "required"))

    const typed = INHERITED.map((field) => [field, makeCanary()] as const)
    s.send(...typed.map(([field, text]) => changed(field, text)))
    expect(problems()).toEqual(INHERITED.map(() => undefined))
    const { fields } = submission(s.send(SUBMIT))
    expect(Object.keys(fields)).toEqual(INHERITED)
    for (const [field, text] of typed) {
      expect(
        Redacted.value(asValue(Object.getOwnPropertyDescriptor(fields, field)?.value).value),
      ).toBe(text)
    }
  })

  it("L2/S5: its rejection, its link choice and its Secret choice are its own", () => {
    for (const name of INHERITED) {
      const session = { ...linkable, fields: [name] }
      const s = drive(session)
      const only = () => viewState(session, s.model).fields[0]!
      s.send(changed(name, reference()))
      expect(only().mode).toBe("undecided")
      expect(s.send(SUBMIT).effects).toEqual([focusChoice(name)])
      submission(s.send(chose(name, "link"), SUBMIT))
      const rejected = Object.fromEntries([[name, "invalid_reference" as const]])
      s.send(came(cases.Rejected.make({ fields: rejected })))
      expect(only()).toMatchObject({ mode: "link", problem: "invalid_reference" })
      s.send(changed(name, "ab"), untick(name))
      expect(only()).toMatchObject({ mode: "plain", secret: false, problem: undefined })
      submission(s.send(SUBMIT))
    }
  })
})

describe("what a control has to be given", () => {
  it("I9: a field's `written` counts the changes of its value that were not typed into its own control, and nothing else", () => {
    const s = drive(login)
    const written = () => viewState(login, s.model).fields.map((field) => field.written)
    s.send(changed("username", "me@example.com"), changed("password", makeCanary()))
    s.send(untick("username"), IntakeFormMessage.LeftField({ field: "password" }))
    s.send(IntakeFormMessage.ToggledReveal({ field: "password" }))
    expect(written()).toEqual([0, 0])
    s.send(pasted("password", `${makeCanary()}\n${makeCanary()}\n`))
    expect(written()).toEqual([0, 1])
    s.send(changed("password", "edited\nin place\n"))
    expect(written()).toEqual([0, 1])
    s.send(IntakeFormMessage.ClearedField({ field: "password" }))
    expect(written()).toEqual([0, 2])
    s.send(changed("password", makeCanary()), SUBMIT, came(cases.Unavailable.make({})))
    expect(written()).toEqual([0, 2])
    s.send(HIDE)
    expect(written()).toEqual([1, 3])
    s.send(HIDE)
    expect(written()).toEqual([1, 3])
  })
})

describe("typed values stay Redacted", () => {
  it("I2: values are Redacted in the Model, the message and the submit effect", () => {
    const canary = makeCanary()
    const message = changed("value", canary)
    const s = drive(token).send(message, SUBMIT)
    const { value } = asValue(submission(s).fields.value)
    expect(Redacted.isRedacted(value)).toBe(true)
    expect(Redacted.value(value)).toBe(canary)
    for (const thing of [message, s.model, s.model.values.value, s.effects]) expectRedacted(thing)
  })

  it("I9: a reference is Redacted in the Model, the messages and the submit effect", () => {
    const message = changed("value", reference())
    const s = drive(linkable).send(message, chose("value", "link"), SUBMIT)
    expect(submission(s).fields.value).toHaveProperty("reference")
    for (const thing of [message, s.model, s.effects]) expectRedacted(thing)
  })
})

describe("outcomes", () => {
  const submitted = (canary: string) => {
    const s = drive(login).send(
      untick("username"),
      changed("username", "alice"),
      changed("password", canary),
      SUBMIT,
    )
    submission(s)
    expect(s.model.phase).toBe("submitting")
    return s
  }
  const cleared = { username: "", password: "" }

  it("I2: stored clears every value, tells the host, and is final", () => {
    const s = submitted(makeCanary()).send(came(cases.Stored.make({})))
    expect(s.effects).toEqual([emit("Stored"), FOCUS_OUTCOME])
    expect(s.model.phase).toBe("stored")
    expect(values(s.model)).toEqual(cleared)
    const final = s.model
    s.send(changed("password", "x".repeat(10)), SUBMIT, CANCEL, HIDE)
    expect(s.model).toBe(final)
    expect(s.effects).toEqual([])
  })

  for (const [tag, made, phase] of [
    ["Gone", cases.Gone.make({}), "gone"],
    ["Exists", cases.Exists.make({}), "exists"],
    ["NotRunning", cases.NotRunning.make({}), "notRunning"],
  ] as const) {
    it(`I5/I6: ${tag} is final and clears the values`, () => {
      const s = submitted(makeCanary()).send(came(made))
      expect(s.effects).toEqual([FOCUS_OUTCOME])
      expect(s.model.phase).toBe(phase)
      expect(values(s.model)).toEqual(cleared)
    })
  }

  for (const [tag, made, notice] of [
    ["Unavailable", cases.Unavailable.make({}), "unavailable"],
    ["Unconfirmed", cases.Unconfirmed.make({}), "unconfirmed"],
  ] as const) {
    it(`I2: ${tag} keeps the values for a retry and shows a notice`, () => {
      const canary = makeCanary()
      const s = submitted(canary).send(came(made))
      expect(s.effects).toEqual([FOCUS_NOTICE])
      expect(s.model).toMatchObject({ phase: "editing", notice })
      expect(values(s.model)).toEqual({ username: "alice", password: canary })
      submission(s.send(SUBMIT))
      expect(s.model.notice).toBeNull()
      s.send(came(cases.Stored.make({})))
      expect(s.effects).toEqual([emit("Stored"), FOCUS_OUTCOME])
    })
  }

  it("S5: a server rejection marks known fields until they change; unknown ones are dropped", () => {
    const s = submitted(makeCanary()).send(
      came(cases.Rejected.make({ fields: { password: "too_long", ghost: "unexpected" } })),
    )
    expect(s.effects).toEqual([focusField("password")])
    expect(s.model).toMatchObject({ phase: "editing", notice: "rejected" })
    expect(s.model.rejected).toEqual({ password: "too_long" })
    expect(s.send(SUBMIT).effects).toEqual([focusField("password")])
    s.send(changed("password", "different and long"))
    expect(s.model.rejected).toEqual({})
    submission(s.send(SUBMIT))
  })

  it("I2: a second submit while one is running issues nothing", () => {
    const s = submitted(makeCanary())
    const running = s.model
    for (const message of [SUBMIT, CANCEL, IntakeFormMessage.ReachedExpiry()]) {
      expect(s.send(message).effects).toEqual([])
      expect(s.model).toBe(running)
    }
    expect(s.send(came(cases.Gone.make({}))).model.phase).toBe("gone")
  })

  it("I1/I2: cancel clears the values, ends the session through the host, then tells it", () => {
    const s = drive(login).send(changed("password", makeCanary()), CANCEL)
    expect(s.effects).toEqual([FormEffect.Cancel()])
    expect(s.model.phase).toBe("cancelling")
    expect(values(s.model)).toEqual(cleared)
    expect(s.send(SUBMIT).effects).toEqual([])
    expect(s.model.phase).toBe("cancelling")
    s.send(IntakeFormMessage.FinishedCancel())
    expect(s.effects).toEqual([emit("Cancelled"), FOCUS_OUTCOME])
    expect(s.model.phase).toBe("cancelled")
  })

  it("I10: after an unconfirmed submit, no later outcome claims nothing was stored", () => {
    const s = submitted(makeCanary()).send(came(cases.Unconfirmed.make({})))
    expect(s.model.uncertain).toBe(true)
    submission(s.send(SUBMIT))
    s.send(came(cases.Gone.make({})))
    // What each final state then says: "I10: ... " in `../IntakeForm.test.ts`.
    expect(s.model).toMatchObject({ phase: "gone", uncertain: true })
  })

  it("I1: reaching the expiry ends the form and clears the values", () => {
    const s = drive(token).send(changed("value", makeCanary()), IntakeFormMessage.ReachedExpiry())
    expect(s.effects).toEqual([FOCUS_OUTCOME])
    expect(s.model.phase).toBe("expired")
    expect(values(s.model)).toEqual({ value: "" })
  })

  it("I2: hiding the page drops typed values, while editing and while submitting", () => {
    const s = drive(login).send(changed("username", "alice"), changed("password", makeCanary()))
    s.send(HIDE)
    expect(values(s.model)).toEqual(cleared)
    expect(s.model.phase).toBe("editing")
    const t = submitted(makeCanary()).send(HIDE)
    expect(values(t.model)).toEqual(cleared)
    expect(t.model.phase).toBe("submitting")
  })
})

describe("a refused submit", () => {
  const { PastedLinesIntoReference } = IntakeFormMessage
  const LONG = "x".repeat(10)

  for (const [problem, messages, target] of [
    ["empty", [], focusField("value")],
    ["too short", [changed("value", "short")], focusField("value")],
    ["too long", [changed("value", "x".repeat(16_385))], focusField("value")],
    ["a NUL", [changed("value", `${LONG}\u0000`)], focusField("value")],
    ["several lines, too short", [pasted("value", "a\nb\n")], focusField("value")],
    ["an undecided link", [changed("value", "op://v/i/f")], focusChoice("value")],
    [
      "an invalid reference",
      [changed("value", "op://"), chose("value", "link")],
      focusField("value"),
    ],
    [
      "a refused paste into a reference",
      [
        changed("value", "op://v/i/f"),
        chose("value", "link"),
        PastedLinesIntoReference({ field: "value" }),
      ],
      focusField("value"),
    ],
  ] as const) {
    it(`moves the focus to what has to change and announces it: ${problem}`, () => {
      const s = drive(linkable).send(...messages, SUBMIT)
      expect(s.effects).toEqual([target])
      expect(s.model).toMatchObject({ phase: "editing", announced: { on: "refused", fields: 1 } })
      // Focusing a link choice makes none (L2).
      if (problem === "an undecided link") expect(s.model.mode).toEqual({})
      expect(s.send(changed("value", LONG)).model.announced).toBeNull()
    })
  }

  it("goes to the first field with a problem, in the order they are drawn, and counts them all", () => {
    const session = { ...linkable, fields: ["one", "two", "three", "four"] }
    const s = drive(session).send(
      changed("four", "short"),
      changed("three", "op://v/i/f"),
      changed("one", LONG),
      SUBMIT,
    )
    expect(s.effects).toEqual([focusField("two")])
    expect(viewState(session, s.model).announcement).toBe("Not sent: 3 fields need attention.")
    expect(s.send(changed("two", LONG), SUBMIT).effects).toEqual([focusChoice("three")])
    expect(viewState(session, s.model).announcement).toBe("Not sent: 2 fields need attention.")
    expect(s.send(chose("three", "link")).model.announced).toBeNull()
    expect(s.send(SUBMIT).effects).toEqual([focusField("four")])
    expect(viewState(session, s.model).announcement).toBe("Not sent: 1 field needs attention.")
    submission(s.send(changed("four", LONG), SUBMIT))
  })

  it("by the server goes to the first refused field, or to the notice when it names none of the form's", () => {
    const refusedBy = (fields: Parameters<typeof cases.Rejected.make>[0]["fields"]) =>
      drive({ ...login, fields: ["one", "two", "three"] }).send(
        ...["one", "two", "three"].map((field) => changed(field, LONG)),
        SUBMIT,
        came(cases.Rejected.make({ fields })),
      )
    const s = refusedBy({ three: "too_long", two: "invalid_characters" })
    expect(s.effects).toEqual([focusField("two")])
    // The notice says it, as an alert: nothing else is announced.
    expect(s.model).toMatchObject({ notice: "rejected", announced: null })
    // Sent again unchanged, the form itself refuses it, for the same field.
    expect(s.send(SUBMIT).effects).toEqual([focusField("two")])
    expect(refusedBy({ ghost: "unexpected" }).effects).toEqual([FOCUS_NOTICE])
    expect(refusedBy({}).effects).toEqual([FOCUS_NOTICE])
  })

  it("I9: neither the request for the focus nor the announcement has any of a value", () => {
    const session = { ...linkable, fields: ["one", "two"] }
    const s = drive(session).send(changed("one", `${makeCanary()}\u0000`), SUBMIT)
    expect(s.effects).toEqual([focusField("one")])
    expectRedacted(s.effects)
    s.send(changed("one", reference()), SUBMIT)
    expect(s.effects).toEqual([focusChoice("one")])
    expectRedacted([s.effects, s.model.announced, viewState(session, s.model)])
  })

  it("I10: after an unconfirmed submit, a refused one does not say that nothing was stored", () => {
    const s = drive(token).send(
      changed("value", LONG),
      SUBMIT,
      came(cases.Unconfirmed.make({})),
      changed("value", ""),
      SUBMIT,
    )
    expect(s.model).toMatchObject({ uncertain: true })
    expect(viewState(token, s.model).announcement).toMatch(/^Not sent: /)
  })
})

describe("values of several lines", () => {
  /** One canary per line. */
  const lines = (n = 3) => Array.from({ length: n }, () => makeCanary())
  const sent = (s: Driver) => Redacted.value(asValue(submission(s).fields.value).value)

  it("I9: a paste of several lines makes a multi-line field holding the canonical value; it stays one while edited and is submitted canonical, as a single-line value if edited down to one line", () => {
    const [a, b, c] = lines() as [string, string, string]
    const s = drive(token).send(pasted("value", `${a}\n${b}\n${c}\n`))
    expect(s.effects).toEqual([focusField("value")])
    s.send(pasted("ghost", "a\nb\n"))
    expect(s.model).toMatchObject({
      multiline: ["value"],
      announced: { on: "pasted", field: "value" },
    })
    expect(values(s.model)).toEqual({ value: `${a}\n${b}\n${c}\n` })
    // Edited in the textarea: CR LF, no final line break. Still multi-line.
    s.send(changed("value", `${a}\r\n${b}`))
    expect(s.model).toMatchObject({ multiline: ["value"], announced: null })
    expect(sent(s.send(SUBMIT))).toBe(`${a}\n${b}\n`)
    s.send(came(cases.Unavailable.make({})))
    expect(sent(s.send(changed("value", `${c}\n\n`), SUBMIT))).toBe(c)
    s.send(came(cases.Stored.make({})))
    expect(s.model.multiline).toEqual([])
  })

  it("I9: Clear empties a multi-line field and makes it one line again; the page being hidden drops it too", () => {
    const s = drive(login).send(
      pasted("password", `${lines().join("\n")}\n`),
      IntakeFormMessage.ClearedField({ field: "password" }),
    )
    expect(s.effects).toEqual([focusField("password")])
    expect(s.model.multiline).toEqual([])
    expect(values(s.model)).toEqual({ username: "", password: "" })
    s.send(pasted("username", `${lines().join("\n")}\n`), HIDE)
    expect(s.model.multiline).toEqual([])
    expect(values(s.model)).toEqual({ username: "", password: "" })
  })

  it("I9 L2: a field in link mode stays one line: a paste of several lines is refused until the field is edited; a multi-line value is never offered as a link", () => {
    const ref = reference()
    const s = drive(linkable).send(
      changed("value", ref),
      chose("value", "link"),
      IntakeFormMessage.PastedLinesIntoReference({ field: "value" }),
      // The update refuses pasted lines for a field in link mode too.
      pasted("value", `${lines().join("\n")}\n`),
    )
    expect(s.model).toMatchObject({ refusedPaste: ["value"], multiline: [] })
    expect(values(s.model)).toEqual({ value: ref })
    expect(s.send(SUBMIT).effects).toEqual([focusField("value")])
    s.send(changed("value", `${ref}x`))
    expect(s.model.refusedPaste).toEqual([])

    // Text of several lines that starts like a reference is a value, with no choice to make.
    const text = `op://Private/${makeCanary()}/password\n${makeCanary()}\n`
    const t = drive(linkable).send(pasted("value", text))
    expect(fieldMode(LINK, t.model, "value")).toBe("plain")
    expect(sent(t.send(SUBMIT))).toBe(text)
  })

  it("I9: a pasted secret starts hidden, also when the field was revealed", () => {
    const s = drive(token).send(
      IntakeFormMessage.ToggledReveal({ field: "value" }),
      pasted("value", `${lines().join("\n")}\n`),
    )
    expect(s.model.revealed).toEqual([])
  })
})

describe("links", () => {
  it("L2: no default: text with the prefix blocks submit until the user chooses", () => {
    const ref = reference()
    const s = drive(linkable).send(changed("value", ref), SUBMIT)
    expect(s.effects).toEqual([focusChoice("value")])
    expect(s.model).toMatchObject({ mode: {}, phase: "editing" })
    expect(fieldMode(LINK, s.model, "value")).toBe("undecided")
    const entry = submission(s.send(chose("value", "link"), SUBMIT)).fields.value!
    expect(Object.keys(entry)).toEqual(["reference"])
    expect(Redacted.value((entry as { reference: Redacted.Redacted<string> }).reference)).toBe(ref)
  })

  /** The one field was sent as a value, sensitive, with exactly `text`. */
  const expectValue = (s: Driver, text: string) => {
    const entry = submission(s).fields.value!
    expect(Object.keys(entry).sort()).toEqual(["sensitive", "value"])
    expect(Redacted.value(asValue(entry).value)).toBe(text)
    expect(asValue(entry).sensitive).toBe(true)
  }

  it("L2: a field in value mode is sent as { value, sensitive }, never as a link", () => {
    const ref = reference()
    expectValue(drive(linkable).send(changed("value", ref), chose("value", "value"), SUBMIT), ref)
  })

  it("L2: editing the text away from the prefix drops the choice; back again is undecided", () => {
    const s = drive(linkable).send(changed("value", reference()), chose("value", "link"))
    expect(s.model.mode).toEqual({ value: "link" })
    s.send(changed("value", "a plain value, long enough"))
    expect(s.model.mode).toEqual({})
    expect(fieldMode(LINK, s.model, "value")).toBe("plain")
    s.send(changed("value", reference()))
    expect(fieldMode(LINK, s.model, "value")).toBe("undecided")
    expect(s.send(SUBMIT).effects).toEqual([focusChoice("value")])
    // A choice made for some text does not survive the page being hidden.
    s.send(chose("value", "link"), HIDE)
    expect(s.model.mode).toEqual({})
  })

  it("L2: a choice is taken only for a known field whose text has the prefix", () => {
    const s = drive(linkable).send(
      chose("value", "link"),
      changed("value", "long enough plain value"),
      chose("value", "link"),
      chose("ghost", "link"),
      chose("__proto__", "link"),
    )
    expect(s.model.mode).toEqual({})
    expectValue(s.send(SUBMIT), "long enough plain value")
  })

  it("L2: without a link offer, prefixed text is a plain value and no choice is taken", () => {
    const ref = reference()
    const s = drive(token).send(changed("value", ref), chose("value", "link"))
    expect(s.model.mode).toEqual({})
    expect(fieldMode(undefined, s.model, "value")).toBe("plain")
    expectValue(s.send(SUBMIT), ref)
  })

  it("L2: the prefix matches after trimming ASCII whitespace, ignoring ASCII case only", () => {
    for (const text of ["op://a/b/c", "  OP://a/b/c", "\tOp://x", "op://"]) {
      expect(matchesLinkPrefix(LINK, secret(text)), text).toBe(true)
    }
    for (const text of ["op:/a", "xop://a", "\u00A0op://a", "\u0130p://a", "o\u200Bp://a", ""]) {
      expect(matchesLinkPrefix(LINK, secret(text)), text).toBe(false)
    }
    expect(matchesLinkPrefix(undefined, secret("op://a/b/c"))).toBe(false)
  })

  it("L2: link mode checks a reference instead of the 8-character minimum", () => {
    expect(checkReference(LINK, secret("op://ab"))).toBeUndefined()
    expect(checkReference(LINK, secret(` ${"op://v/i/f"} `))).toBeUndefined()
    expect(checkReference(LINK, secret(""))).toBe("required")
    for (const bad of [
      "op://",
      `op://${"a".repeat(196)}`,
      "op://v/i/f\u0000",
      "op://v/i/\u202Ef",
      "op://v/\uD800/f",
      "op://v/\u00E9/f",
      "op://v/i\nj/f",
    ]) {
      expect(checkReference(LINK, secret(bad)), JSON.stringify(bad)).toBe("invalid_reference")
    }
    expect(checkReference(LINK, secret(`op://${"a".repeat(195)}`))).toBeUndefined()
  })

  it("S5: a short reference passes in link mode; the same text as a value must be 8+", () => {
    const s = drive(linkable).send(changed("value", "op://ab"), chose("value", "value"), SUBMIT)
    expect(s.effects).toEqual([focusField("value")])
    submission(s.send(chose("value", "link"), SUBMIT))
  })

  for (const [tag, made, phase] of [
    ["Confirming", cases.Confirming.make({}), "confirming"],
    ["Declined", cases.Declined.make({}), "declined"],
    ["Failed", cases.Failed.make({}), "failed"],
  ] as const) {
    it(`I9: ${tag} is final and clears every value and reference`, () => {
      const s = drive({ ...login, link: LINK }).send(
        changed("username", reference()),
        chose("username", "link"),
        changed("password", makeCanary()),
        SUBMIT,
      )
      submission(s)
      s.send(came(made))
      expect(s.effects).toEqual(
        tag === "Confirming" ? [emit("Confirming"), FOCUS_OUTCOME] : [FOCUS_OUTCOME],
      )
      expect(s.model.phase).toBe(phase)
      expect(values(s.model)).toEqual({ username: "", password: "" })
      expect(s.send(changed("password", "x".repeat(10)), SUBMIT).effects).toEqual([])
      expect(values(s.model)).toEqual({ username: "", password: "" })
    })
  }

  it("L2: a server link_not_allowed marks the field until the user changes the choice", () => {
    const ref = reference()
    const s = drive(linkable).send(changed("value", ref), chose("value", "link"), SUBMIT)
    submission(s)
    s.send(came(cases.Rejected.make({ fields: { value: "link_not_allowed" } })))
    expect(s.model.rejected).toEqual({ value: "link_not_allowed" })
    expect(s.send(SUBMIT).effects).toEqual([focusField("value")])
    s.send(chose("value", "value"))
    expect(s.model.rejected).toEqual({})
    expectValue(s.send(SUBMIT), ref)
  })
})

describe("where and for how long", () => {
  it("I11: the offer's default store and default lifetime start selected and are sent", () => {
    const s = drive(bothStores)
    expect(s.model).toMatchObject({ provider: "local", lifetimes: { local: DAY } })
    s.send(changed("value", makeCanary()), SUBMIT)
    expect(submission(s).storage).toEqual({ provider: "local", ttlSeconds: DAY })
    const one = drive({
      ...bothStores,
      storage: { ...bothStores.storage!, defaultProvider: "onepassword" },
    })
    expect(one.model.provider).toBe("onepassword")
  })

  it("I11: the submit carries exactly the selection, a lifetime only for a store that expires", () => {
    const s = drive(bothStores).send(
      choseLifetime(3600),
      choseStore("onepassword"),
      changed("value", makeCanary()),
      SUBMIT,
    )
    expect(submission(s).storage).toStrictEqual({ provider: "onepassword" })
    const back = drive(bothStores).send(
      choseLifetime(7 * DAY),
      choseStore("onepassword"),
      choseStore("local"),
      changed("value", makeCanary()),
      SUBMIT,
    )
    expect(submission(back).storage).toStrictEqual({ provider: "local", ttlSeconds: 7 * DAY })
  })

  it("I11: a store or lifetime outside the offer cannot be selected", () => {
    const s = drive(localOnly).send(choseStore("onepassword"))
    for (const seconds of [0, 59, 60, 1800, 12_345, 7 * DAY + 1, -3600, 2 * DAY]) {
      s.send(choseLifetime(seconds))
    }
    expect(s.model.provider).toBe("local")
    expect(s.model.lifetimes).toEqual({ local: DAY })
    // A store without expiry takes no lifetime.
    const op = drive(onePasswordOnly).send(choseLifetime(3600), choseStore("local"))
    expect(op.model.provider).toBe("onepassword")
    expect(op.model.lifetimes).toEqual({})
    // Nothing changes once submitting.
    s.send(changed("value", makeCanary()), SUBMIT)
    expect(submission(s).storage).toEqual({ provider: "local", ttlSeconds: DAY })
    s.send(choseLifetime(3600), choseStore("local"))
    expect(s.model.lifetimes).toEqual({ local: DAY })
  })

  it("I11: a configured default outside the presets is listed and selected; presets keep to the policy", () => {
    const s = drive({
      ...token,
      storage: {
        providers: [
          { ...LOCAL, expiry: { defaultSeconds: 3 * 3600, minSeconds: 60, maxSeconds: DAY } },
        ],
        defaultProvider: "local",
      },
    })
    expect(s.model.lifetimes).toEqual({ local: 3 * 3600 })
    expect(s.send(choseLifetime(7 * DAY)).model.lifetimes).toEqual({ local: 3 * 3600 })
    expect(s.send(choseLifetime(3600)).model.lifetimes).toEqual({ local: 3600 })
    expect(s.send(choseLifetime(3 * 3600)).model.lifetimes).toEqual({ local: 3 * 3600 })
  })

  it("I11: without a storage offer there is no choice and the submit carries no storage", () => {
    const s = drive(token).send(choseStore("local"), choseLifetime(3600))
    expect(s.model).toMatchObject({ provider: null, lifetimes: {} })
    s.send(changed("value", makeCanary()), SUBMIT)
    expect(submission(s)).not.toHaveProperty("storage")
  })

  it("L2: linking follows the selected store: a store without links drops every choice", () => {
    const ref = reference()
    // The local store takes no links: the prefixed text is simply a value.
    const s = drive(bothStores).send(changed("value", ref), chose("value", "link"))
    expect(s.model.mode).toEqual({})
    s.send(choseStore("onepassword"))
    expect(fieldMode(LINK, s.model, "value")).toBe("undecided")
    expect(s.send(SUBMIT).effects).toEqual([focusChoice("value")])
    s.send(chose("value", "link"))
    expect(s.model.mode).toEqual({ value: "link" })
    s.send(choseStore("local"))
    expect(s.model.mode).toEqual({})
    const { fields, storage } = submission(s.send(SUBMIT))
    expect(Object.keys(fields.value!).sort()).toEqual(["sensitive", "value"])
    expect(storage).toEqual({ provider: "local", ttlSeconds: DAY })
    // Back on 1Password the choice is open again, not remembered.
    const again = drive(bothStores).send(
      choseStore("onepassword"),
      changed("value", ref),
      chose("value", "link"),
      choseStore("local"),
      choseStore("onepassword"),
    )
    expect(fieldMode(LINK, again.model, "value")).toBe("undecided")
  })

  it("L2: a link rejection goes with the store change; a 1Password-only offer has the link choice too", () => {
    const s = drive(bothStores).send(
      choseStore("onepassword"),
      changed("value", reference()),
      chose("value", "link"),
      SUBMIT,
    )
    submission(s)
    s.send(came(cases.Rejected.make({ fields: { value: "link_not_allowed" } })))
    expect(s.model.rejected).toEqual({ value: "link_not_allowed" })
    expect(s.send(choseStore("local")).model.rejected).toEqual({})
    const op = drive(onePasswordOnly).send(changed("value", reference()))
    expect(fieldMode(LINK, op.model, "value")).toBe("undecided")
  })

  it("I9: the choice holds no typed value, and every final outcome still clears the values", () => {
    for (const made of [
      cases.Stored.make({}),
      cases.Gone.make({}),
      cases.Exists.make({}),
      cases.NotRunning.make({}),
      cases.Confirming.make({}),
      cases.Declined.make({}),
      cases.Failed.make({}),
    ]) {
      const s = drive(bothStores).send(choseLifetime(3600), changed("value", makeCanary()))
      expectRedacted({ provider: s.model.provider, lifetimes: s.model.lifetimes })
      expectRedacted(submitStorage(bothStores, s.model))
      expectRedacted(submission(s.send(SUBMIT)).storage)
      s.send(came(made))
      expect(s.effects.at(-1)).toEqual(FOCUS_OUTCOME)
      expect(s.effects.slice(0, -1)).toEqual(
        made._tag === "Stored" || made._tag === "Confirming" ? [emit(made._tag)] : [],
      )
      expect(values(s.model)).toEqual({ value: "" })
    }
  })

  it("I2: a stored result keeps the server's expiry only for the store the user chose", () => {
    const until = Date.UTC(2026, 11, 8, 14, 5)
    const storedUntil = (made: SubmitOutcome) =>
      drive(bothStores).send(changed("value", makeCanary()), SUBMIT, came(made)).model.storedUntil
    expect(storedUntil(cases.Stored.make({ storedUntil: until }))).toBe(until)
    expect(storedUntil(cases.Stored.make({ provider: "local", storedUntil: until }))).toBe(until)
    expect(
      storedUntil(cases.Stored.make({ provider: "onepassword", storedUntil: until })),
    ).toBeNull()
    expect(storedUntil(cases.Stored.make({}))).toBeNull()
  })
})

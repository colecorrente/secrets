/**
 * Component tests of the intake form with Effect UI's own testing tools:
 * Stories drive `update`, Scenes drive the rendered view, server rendering
 * gives the exact HTML, and a Play runs the real runtime on TestHost to read
 * its message log.
 */
import { inspect } from "node:util"
import { assert, describe, it } from "@effect/vitest"
import { Effect, Layer, Redacted } from "effect"
import { Component, MessageLog } from "effect/ui"
import { HtmlCommand, HtmlServer } from "effect/ui/html"
import { HtmlLocator, HtmlPlay, HtmlScene } from "effect/ui/html/testing"
import { Locator, Story, TestHost } from "effect/ui/testing"
import { makeCanary } from "../../test/support/canary.ts"
import { scanForLeaks } from "../../test/support/leak-scanner.ts"
import { checkField, checkReference, fieldMode, matchesLinkPrefix } from "./form/checks.ts"
import {
  IntakeFormEvents,
  IntakeFormMessage,
  type SubmitEntry,
  type SubmitFields,
} from "./form/model.ts"
import { submitStorage } from "./form/storage.ts"
import { displayText, formatDateTime, MULTILINE_TEXT } from "./form/text.ts"
import { CancelSecret, hostLayer, IntakeForm, SubmitSecret } from "./IntakeForm.ts"
import { type IntakeFormProps, SubmitOutcome } from "./session.ts"

const token: IntakeFormProps = {
  name: "GITHUB_TOKEN",
  fields: ["value"],
  reason: "Deploy the site",
  expiresAt: Date.now() + 600_000,
  overwrite: false,
}

const login: IntakeFormProps = {
  name: "STRIPE_LOGIN",
  fields: ["username", "password"],
  reason: "Check payouts",
  expiresAt: Date.now() + 600_000,
  overwrite: false,
}

/** The 1Password offer, as the server sends it when linking is possible. */
const LINK = {
  label: "1Password secret reference",
  prefix: "op://",
  example: "op://Private/npm/token",
} as const

const linkable: IntakeFormProps = { ...token, link: LINK }

/** A reference that carries a canary, so the leak scanner knows it. */
const reference = () => `op://Private/${makeCanary()}/password`

const secret = (value: string) => Redacted.make(value)
const chose = (field: string, mode: "value" | "link") =>
  IntakeFormMessage.ChoseMode({ field, mode })

/** A submitted entry that must be a value (not a link). */
const asValue = (entry: SubmitEntry | undefined) => {
  if (entry === undefined || !("value" in entry)) throw new Error("not a value entry")
  return entry
}
const changed = (field: string, value: string) =>
  IntakeFormMessage.ChangedField({ field, value: secret(value) })
const outcome = (o: SubmitOutcome) => IntakeFormMessage.Submitted({ outcome: o })
const untick = (field: string) => IntakeFormMessage.ToggledSecret({ field })
const cases = SubmitOutcome.cases
const focused = { found: true }

/** Every value in the Model, unwrapped (for asserting they were cleared). */
const values = (model: { readonly values: Readonly<Record<string, Redacted.Redacted<string>>> }) =>
  Object.fromEntries(Object.entries(model.values).map(([k, v]) => [k, Redacted.value(v)]))

describe("IntakeForm validation (Story)", () => {
  it.effect("S5: a sensitive value shorter than 8 characters is refused; no submit runs", () =>
    Effect.gen(function* () {
      const s = yield* Story.make(IntakeForm, token)
      s.send(changed("value", "1234567")).send(IntakeFormMessage.SubmittedForm()).expectNone()
      assert.strictEqual(s.model.phase, "editing")
      assert.isTrue(s.model.attempted)
      s.send(changed("value", "12345678"))
        .send(IntakeFormMessage.SubmittedForm())
        .expectExact(SubmitSecret)
        .resolve(SubmitSecret, outcome(cases.Stored.make({})))
        .emitted(IntakeFormEvents.Stored())
        .resolve(HtmlCommand.Focus, focused)
    }),
  )

  it("S5: length counts code points, so 7 emoji (14 UTF-16 units) are still too short", () => {
    assert.strictEqual(checkField(true, secret("\u{1F511}".repeat(7))), "too_short")
    assert.isUndefined(checkField(true, secret("\u{1F511}".repeat(8))))
  })

  it.effect("S5: every field starts secret; only the user's untick allows a short value", () =>
    Effect.gen(function* () {
      assert.strictEqual(checkField(false, secret("")), "required")
      assert.isUndefined(checkField(false, secret("a")))
      const s = yield* Story.make(IntakeForm, login)
      assert.deepStrictEqual(s.model.secret, { username: true, password: true })
      s.send(changed("password", "long enough"))
        .send(changed("username", "a"))
        .send(IntakeFormMessage.SubmittedForm())
        .expectNone()
        .send(untick("username"))
        .send(untick("ghost"))
        .send(IntakeFormMessage.SubmittedForm())
        .expectExact(SubmitSecret)
      assert.deepStrictEqual(s.model.secret, { username: false, password: true })
      const args = s.pending[0]!.command.args as { fields: SubmitFields }
      assert.deepStrictEqual(
        Object.fromEntries(Object.entries(args.fields).map(([k, v]) => [k, asValue(v).sensitive])),
        { username: false, password: true },
      )
      s.resolve(SubmitSecret, outcome(cases.Unavailable.make({}))).resolve(
        HtmlCommand.Focus,
        focused,
      )
    }),
  )

  it("S9: NUL and lone surrogates are refused client-side too", () => {
    assert.strictEqual(checkField(false, secret("a\u0000")), "invalid_characters")
    assert.strictEqual(checkField(true, secret(`${"x".repeat(9)}\uD800`)), "invalid_characters")
    assert.isUndefined(checkField(true, secret("\u{1F511}".repeat(8))))
  })

  it.effect("I2: only declared fields can be set; a change to any other name is dropped", () =>
    Effect.gen(function* () {
      const s = yield* Story.make(IntakeForm, token)
      s.send(changed("__proto__", "x".repeat(20))).send(changed("other", "x".repeat(20)))
      assert.deepStrictEqual(Object.keys(s.model.values), ["value"])
    }),
  )
})

describe("IntakeForm secrets stay Redacted (Story)", () => {
  it.effect("I2: values are Redacted in the Model, the message and the SubmitSecret args", () =>
    Effect.gen(function* () {
      const canary = makeCanary()
      const s = yield* Story.make(IntakeForm, token)
      s.send(changed("value", canary)).send(IntakeFormMessage.SubmittedForm())
      const args = s.pending[0]!.command.args as { fields: SubmitFields }
      assert.isTrue(Redacted.isRedacted(asValue(args.fields.value).value))
      assert.strictEqual(Redacted.value(asValue(args.fields.value).value), canary)
      for (const rendering of [
        JSON.stringify(s.model),
        String(s.model.values.value),
        inspect(s.model, { depth: 10 }),
        inspect(s.pending, { depth: 10 }),
        JSON.stringify(args),
      ]) {
        assert.deepStrictEqual(scanForLeaks(rendering), [])
      }
      s.resolve(SubmitSecret, outcome(cases.Stored.make({})))
        .emitted(IntakeFormEvents.Stored())
        .resolve(HtmlCommand.Focus, focused)
    }),
  )
})

describe("IntakeForm outcomes (Story)", () => {
  const submitted = (canary: string) =>
    Effect.gen(function* () {
      const s = yield* Story.make(IntakeForm, login)
      s.send(untick("username"))
        .send(changed("username", "alice"))
        .send(changed("password", canary))
        .send(IntakeFormMessage.SubmittedForm())
        .expectExact(SubmitSecret)
      assert.strictEqual(s.model.phase, "submitting")
      return s
    })

  it.effect("I2: stored clears every value, tells the host, and is final", () =>
    Effect.gen(function* () {
      const s = yield* submitted(makeCanary())
      s.resolve(SubmitSecret, outcome(cases.Stored.make({})))
        .emitted(IntakeFormEvents.Stored())
        .resolve(HtmlCommand.Focus, focused)
      assert.strictEqual(s.model.phase, "stored")
      assert.deepStrictEqual(values(s.model), { username: "", password: "" })
      s.send(changed("password", "x".repeat(10))).send(IntakeFormMessage.SubmittedForm())
      assert.deepStrictEqual(values(s.model), { username: "", password: "" })
      s.expectNone()
    }),
  )

  for (const [tag, made, phase] of [
    ["Gone", cases.Gone.make({}), "gone"],
    ["Exists", cases.Exists.make({}), "exists"],
    ["NotRunning", cases.NotRunning.make({}), "notRunning"],
  ] as const) {
    it.effect(`I5/I6: ${tag} is final and clears the values`, () =>
      Effect.gen(function* () {
        const s = yield* submitted(makeCanary())
        s.resolve(SubmitSecret, outcome(made)).resolve(HtmlCommand.Focus, focused)
        assert.strictEqual(s.model.phase, phase)
        assert.deepStrictEqual(values(s.model), { username: "", password: "" })
      }),
    )
  }

  for (const [tag, made, notice] of [
    ["Unavailable", cases.Unavailable.make({}), "unavailable"],
    ["Unconfirmed", cases.Unconfirmed.make({}), "unconfirmed"],
  ] as const) {
    it.effect(`I2: ${tag} keeps the values for a retry and shows a notice`, () =>
      Effect.gen(function* () {
        const canary = makeCanary()
        const s = yield* submitted(canary)
        s.resolve(SubmitSecret, outcome(made)).resolve(HtmlCommand.Focus, focused)
        assert.strictEqual(s.model.phase, "editing")
        assert.strictEqual(s.model.notice, notice)
        assert.deepStrictEqual(values(s.model), { username: "alice", password: canary })
        s.send(IntakeFormMessage.SubmittedForm())
          .expectExact(SubmitSecret)
          .resolve(SubmitSecret, outcome(cases.Stored.make({})))
          .emitted(IntakeFormEvents.Stored())
          .resolve(HtmlCommand.Focus, focused)
      }),
    )
  }

  it.effect(
    "S5: a server rejection marks known fields until they change; unknown ones are dropped",
    () =>
      Effect.gen(function* () {
        const s = yield* submitted(makeCanary())
        s.resolve(
          SubmitSecret,
          outcome(cases.Rejected.make({ fields: { password: "too_long", ghost: "unexpected" } })),
        ).resolve(HtmlCommand.Focus, focused)
        assert.strictEqual(s.model.phase, "editing")
        assert.strictEqual(s.model.notice, "rejected")
        assert.deepStrictEqual(s.model.rejected, { password: "too_long" })
        s.send(IntakeFormMessage.SubmittedForm()).expectNone()
        s.send(changed("password", "different and long"))
        assert.deepStrictEqual(s.model.rejected, {})
        s.send(IntakeFormMessage.SubmittedForm()).expectExact(SubmitSecret)
        s.resolve(SubmitSecret, outcome(cases.Stored.make({})))
          .emitted(IntakeFormEvents.Stored())
          .resolve(HtmlCommand.Focus, focused)
      }),
  )

  it.effect("I2: a second submit while one is running issues nothing", () =>
    Effect.gen(function* () {
      const s = yield* submitted(makeCanary())
      s.keepPending(SubmitSecret)
        .send(IntakeFormMessage.SubmittedForm())
        .send(IntakeFormMessage.ClickedCancel())
      assert.strictEqual(s.pending.length, 1)
      assert.strictEqual(s.model.phase, "submitting")
      s.resolve(SubmitSecret, outcome(cases.Gone.make({}))).resolve(HtmlCommand.Focus, focused)
    }),
  )

  it.effect(
    "I1/I2: cancel clears the values, ends the session through the host, then tells it",
    () =>
      Effect.gen(function* () {
        const s = yield* Story.make(IntakeForm, login)
        s.send(changed("password", makeCanary()))
          .send(IntakeFormMessage.ClickedCancel())
          .expectExact(CancelSecret)
        assert.strictEqual(s.model.phase, "cancelling")
        assert.deepStrictEqual(values(s.model), { username: "", password: "" })
        s.keepPending(CancelSecret).send(IntakeFormMessage.SubmittedForm())
        assert.strictEqual(s.pending.length, 1)
        s.resolve(CancelSecret, IntakeFormMessage.FinishedCancel())
          .emitted(IntakeFormEvents.Cancelled())
          .resolve(HtmlCommand.Focus, focused)
        assert.strictEqual(s.model.phase, "cancelled")
      }),
  )

  it.effect("I10: after an unconfirmed submit, no later outcome claims nothing was stored", () =>
    Effect.gen(function* () {
      const s = yield* submitted(makeCanary())
      s.resolve(SubmitSecret, outcome(cases.Unconfirmed.make({}))).resolve(
        HtmlCommand.Focus,
        focused,
      )
      assert.isTrue(s.model.uncertain)
      s.send(IntakeFormMessage.SubmittedForm())
        .expectExact(SubmitSecret)
        .resolve(SubmitSecret, outcome(cases.Gone.make({})))
        .resolve(HtmlCommand.Focus, focused)
      assert.strictEqual(s.model.phase, "gone")
      assert.isTrue(s.model.uncertain)
    }),
  )

  it.effect("I1: reaching the expiry ends the form and clears the values", () =>
    Effect.gen(function* () {
      const s = yield* Story.make(IntakeForm, token)
      assert.deepStrictEqual(s.subscriptions, [`expiry:${token.expiresAt}`])
      s.send(changed("value", makeCanary()))
        .send(IntakeFormMessage.ReachedExpiry())
        .resolve(HtmlCommand.Focus, focused)
      assert.strictEqual(s.model.phase, "expired")
      assert.deepStrictEqual(values(s.model), { value: "" })
      assert.deepStrictEqual(s.subscriptions, [])
    }),
  )

  it.effect("I2: hiding the page drops typed values", () =>
    Effect.gen(function* () {
      const s = yield* Story.make(IntakeForm, login)
      s.send(changed("username", "alice")).send(changed("password", makeCanary()))
      s.send(IntakeFormMessage.HidPage())
      assert.deepStrictEqual(values(s.model), { username: "", password: "" })
    }),
  )
})

describe("IntakeForm view (Scene)", () => {
  const field = (name: string) => HtmlLocator.label(name, { exact: true })

  it.effect(
    "S5: fields are password inputs with a show/hide toggle until the user unticks Secret",
    () =>
      Effect.gen(function* () {
        const s = yield* HtmlScene.make(IntakeForm, login)
        s.expect(field("username"))
          .toHaveAttribute("type", "password")
          .click(HtmlLocator.role("checkbox", { name: "Secret (username)" }))
          .expect(field("password"))
          .toHaveAttributes({
            type: "password",
            autocomplete: "new-password",
            spellcheck: "false",
            autocapitalize: "off",
            autocorrect: "off",
            name: false,
          })
          .expect(field("username"))
          .toHaveAttributes({ type: "text", autocomplete: "off", spellcheck: "false", name: false })
          .click(HtmlLocator.role("button", { name: "Show password" }))
          .expect(field("password"))
          .toHaveAttribute("type", "text")
          .expect(HtmlLocator.role("button", { name: "Hide password" }))
          .toHaveAttribute("aria-pressed", "true")
      }),
  )

  it.effect("S5: errors show after a tried submit and are tied to their field", () =>
    Effect.gen(function* () {
      const s = yield* HtmlScene.make(IntakeForm, login)
      s.click(HtmlLocator.role("checkbox", { name: "Secret (username)" }))
      s.type(field("password"), "short")
        .expect(Locator.className("error"))
        .toBeAbsent()
        .click(HtmlLocator.role("button", { name: "Store secret" }))
        .expectNone()
      const password = s.get(field("password"))
      const describedBy = password.attrs?.["aria-describedby"] ?? ""
      assert.strictEqual(password.attrs?.["aria-invalid"], "true")
      const errors = s.all(Locator.className("error"))
      assert.strictEqual(errors.length, 2)
      for (const error of errors) {
        assert.include(
          describedBy
            .split(" ")
            .concat((s.get(field("username")).attrs?.["aria-describedby"] ?? "").split(" ")),
          error.attrs?.id,
        )
      }
      assert.include(Locator.textOf(errors[1]!), "at least 8 characters")
      assert.include(Locator.textOf(errors[1]!), "untick Secret")
    }),
  )

  it.effect("I6: an overwrite request says so and the button says Replace", () =>
    Effect.gen(function* () {
      const s = yield* HtmlScene.make(IntakeForm, { ...token, overwrite: true })
      s.expect(Locator.text("This replaces an existing secret."))
        .toExist()
        .expect(HtmlLocator.role("button", { name: "Replace secret" }))
        .toExist()
    }),
  )

  it.effect(
    "I6: an overwrite says the whole item is replaced and names the fields it is known to remove",
    () =>
      Effect.gen(function* () {
        const s = yield* HtmlScene.make(IntakeForm, {
          ...token,
          fields: ["password"],
          overwrite: true,
          removedFields: ["username", "recovery_codes"],
        })
        const callout = Locator.textOf(s.get(Locator.className("callout-warning")))
        assert.include(callout, "Saving replaces the whole item")
        assert.include(callout, "afterwards it holds only the fields in this form")
        assert.include(
          callout,
          "It removes these fields: username, recovery_codes, and any other field",
        )
        assert.include(callout, "can be incomplete")
        assert.include(callout, "1Password keeps the previous version in the item's history.")
        const none = yield* HtmlScene.make(IntakeForm, { ...token, overwrite: true })
        const text = Locator.textOf(none.get(Locator.className("callout-warning")))
        assert.include(text, "Every other field on the item is removed")
        assert.include(text, "1Password keeps the previous version")
      }),
  )

  it.effect("I2: Enter in a field submits; a stored result says the page can be closed", () =>
    Effect.gen(function* () {
      const s = yield* HtmlScene.make(IntakeForm, token)
      s.type(field("value"), "long enough value")
        .keydown(field("value"), "Enter")
        .expectExact(SubmitSecret)
      assert.isTrue(s.defaultPrevented)
      s.resolve(SubmitSecret, outcome(cases.Stored.make({})))
        .emitted(IntakeFormEvents.Stored())
        .resolve(HtmlCommand.Focus, focused)
        .expect(HtmlLocator.role("heading", { name: "Stored" }))
        .toExist()
        .expect(Locator.text("You can close this page."))
        .toExist()
        .expect(Locator.tag("input"))
        .toHaveCount(0)
    }),
  )

  for (const [tag, made, heading] of [
    ["Gone", cases.Gone.make({}), "This request is no longer valid"],
    ["Exists", cases.Exists.make({}), "A secret with this name already exists"],
    ["NotRunning", cases.NotRunning.make({}), "secrets is no longer running"],
  ] as const) {
    it.effect(`I5/I6/I10: ${tag} shows its own final state`, () =>
      Effect.gen(function* () {
        const s = yield* HtmlScene.make(IntakeForm, token)
        s.type(field("value"), "long enough value")
          .click(HtmlLocator.role("button", { name: "Store secret" }))
          .resolve(SubmitSecret, outcome(made))
          .resolve(HtmlCommand.Focus, focused)
          .expect(HtmlLocator.role("heading", { name: heading }))
          .toExist()
          .expect(Locator.tag("input"))
          .toHaveCount(0)
      }),
    )
  }

  for (const [tag, made, text] of [
    ["Unavailable", cases.Unavailable.make({}), /couldn't take the secret/],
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
    it.effect(`I2: ${tag} shows an alert and keeps the form`, () =>
      Effect.gen(function* () {
        const s = yield* HtmlScene.make(IntakeForm, token)
        s.type(field("value"), "long enough value")
          .click(HtmlLocator.role("button", { name: "Store secret" }))
          .resolve(SubmitSecret, outcome(made))
          .resolve(HtmlCommand.Focus, focused)
          .expect(HtmlLocator.role("alert"))
          .toHaveText(text)
          .expect(field("value"))
          .toExist()
      }),
    )
  }
})

describe("IntakeForm renders hostile text inert", () => {
  const hostile = [
    "<script>alert(1)</script>",
    '<img src=x onerror="alert(1)">',
    "javascript:alert(1)",
    '"><svg onload=alert(1)>',
    "\u202Egnp.exe\u202C and \u2066isolate\u2069 \u200F",
    "&lt;b&gt; &amp; </blockquote><b>x</b>",
  ].join(" ")

  const stub = hostLayer({
    submit: () => Effect.succeed(cases.Unconfirmed.make({})),
    cancel: () => Effect.void,
  })

  it.effect("I2: reason with markup, URLs and bidi overrides becomes text only (server HTML)", () =>
    Effect.gen(function* () {
      const rendered = yield* HtmlServer.renderToHtml(IntakeForm.pipe(Component.provide(stub)), {
        ...token,
        reason: hostile,
      })
      const html = rendered.html
      assert.notInclude(html, "<script")
      assert.notInclude(html, "<img")
      assert.notInclude(html, "<svg")
      assert.notInclude(html, "<b>")
      // Text escapes "<", so every "<" left starts a real tag: none may carry
      // an event handler or a URL attribute.
      assert.notMatch(html, /<[^>]*\son[a-z]+=/i)
      assert.notMatch(html, /<[^>]*\s(href|src|action|formaction)=/i)
      assert.notMatch(html, /[\u202A-\u202E\u2066-\u2069\u200E\u200F]/)
      assert.include(html, "&lt;script&gt;alert(1)&lt;/script&gt;")
      assert.include(html, "\uFFFDgnp.exe\uFFFD")
    }),
  )

  it.effect("I2: the reason sits in one isolated quote; no element comes from it (Scene)", () =>
    Effect.gen(function* () {
      const s = yield* HtmlScene.make(IntakeForm, { ...token, reason: hostile })
      const quote = s.get(Locator.tag("blockquote"))
      assert.strictEqual(quote.attrs?.dir, "auto")
      assert.deepStrictEqual(
        (quote.children ?? []).map((child) => child.tag),
        [undefined],
      )
      assert.strictEqual(Locator.textOf(quote), displayText(hostile, 1000).text)
      for (const tag of ["script", "img", "svg", "a", "iframe"]) {
        s.expect(Locator.tag(tag)).toHaveCount(0)
      }
    }),
  )

  it("I2: a very long reason is cut for display and says so", () => {
    const long = displayText("x".repeat(100_000), 1000)
    assert.isTrue(long.cut)
    assert.strictEqual(Array.from(long.text).length, 1001)
  })
})

describe("IntakeForm message log (Play on TestHost)", () => {
  it.effect("I2: typed values are absent from the message log, raw and wire-encoded", () =>
    Effect.gen(function* () {
      const canary = makeCanary()
      const seen: Array<SubmitFields> = []
      const submit = hostLayer({
        submit: (fields) =>
          Effect.sync(() => {
            seen.push(fields)
            return cases.Stored.make({})
          }),
        cancel: () => Effect.void,
      })
      const play = yield* HtmlPlay.make(IntakeForm.pipe(Component.provide(submit)), token)
      yield* play.type(HtmlLocator.label("value", { exact: true }), canary)
      yield* play.click(HtmlLocator.role("button", { name: "Store secret" }))
      yield* play.expect(HtmlLocator.role("heading", { name: "Stored" })).toExist()
      assert.strictEqual(Redacted.value(asValue(seen[0]!.value).value), canary)
      const log = play.root.log()
      assert.isAbove(log.length, 3)
      const encoder = MessageLog.makeEncoder()
      const wire = JSON.stringify(log.map((entry) => encoder.encode(entry)))
      assert.include(wire, "~redacted")
      assert.deepStrictEqual(scanForLeaks(wire), [])
      assert.deepStrictEqual(scanForLeaks(inspect(log, { depth: 12 })), [])
      assert.deepStrictEqual(scanForLeaks(TestHost.formatTimeline(log)), [])
    }).pipe(Effect.provide(Layer.empty.pipe(Layer.provideMerge(TestHost.layer())))),
  )
})

describe("IntakeForm values of several lines", () => {
  const field = (name: string) => HtmlLocator.label(name, { exact: true })
  const summary = Locator.className("multiline-summary")
  /** One canary per line. */
  const pasted = (n = 3) => Array.from({ length: n }, () => makeCanary())
  const pastedLines = (name: string, value: string) =>
    IntakeFormMessage.PastedLines({ field: name, value: secret(value) })
  /**
   * Every line of `lines` is absent from the rendered tree; with `scan`, the
   * leak scanner finds no canary at all (not when a reference shows one).
   */
  const nowhereIn = (s: { readonly root: unknown }, lines: ReadonlyArray<string>, scan = true) => {
    const tree = inspect(s.root, { depth: 40, maxStringLength: Infinity })
    for (const line of lines) assert.notInclude(tree, line)
    if (scan) assert.deepStrictEqual(scanForLeaks(tree), [])
  }

  it.effect(
    "I9: a paste of several lines makes a multi-line field holding the canonical value; it stays one while edited and is submitted canonical, as a single-line value if edited down to one line",
    () =>
      Effect.gen(function* () {
        const lines = pasted()
        const s = yield* Story.make(IntakeForm, token)
        s.send(pastedLines("value", `${lines.join("\n")}\n`))
          .expectExact(HtmlCommand.Focus)
          .resolve(HtmlCommand.Focus, focused)
          .send(pastedLines("ghost", "a\nb\n"))
        assert.deepStrictEqual(s.model.multiline, ["value"])
        assert.strictEqual(s.model.announced, "value")
        assert.deepStrictEqual(values(s.model), { value: `${lines.join("\n")}\n` })
        // Edited in the textarea: CR LF, no final line break. Still multi-line.
        s.send(changed("value", `${lines[0]}\r\n${lines[1]}`))
        assert.deepStrictEqual(s.model.multiline, ["value"])
        assert.isNull(s.model.announced)
        s.send(IntakeFormMessage.SubmittedForm()).expectExact(SubmitSecret)
        const args = s.pending[0]!.command.args as { fields: SubmitFields }
        assert.strictEqual(
          Redacted.value(asValue(args.fields.value).value),
          `${lines[0]}\n${lines[1]}\n`,
        )
        s.resolve(SubmitSecret, outcome(cases.Unavailable.make({}))).resolve(
          HtmlCommand.Focus,
          focused,
        )
        s.send(changed("value", `${lines[2]}\n\n`)).send(IntakeFormMessage.SubmittedForm())
        const single = s.pending[0]!.command.args as { fields: SubmitFields }
        assert.strictEqual(Redacted.value(asValue(single.fields.value).value), lines[2])
        s.resolve(SubmitSecret, outcome(cases.Stored.make({})))
          .emitted(IntakeFormEvents.Stored())
          .resolve(HtmlCommand.Focus, focused)
        assert.deepStrictEqual(s.model.multiline, [])
      }),
  )

  it.effect(
    "I9: Clear empties a multi-line field and makes it one line again; the page being hidden drops it too",
    () =>
      Effect.gen(function* () {
        const s = yield* Story.make(IntakeForm, login)
        s.send(pastedLines("password", `${pasted().join("\n")}\n`))
          .resolve(HtmlCommand.Focus, focused)
          .send(IntakeFormMessage.ClearedField({ field: "password" }))
          .expectExact(HtmlCommand.Focus)
          .resolve(HtmlCommand.Focus, focused)
        assert.deepStrictEqual(s.model.multiline, [])
        assert.deepStrictEqual(values(s.model), { username: "", password: "" })
        s.send(pastedLines("username", `${pasted().join("\n")}\n`)).resolve(
          HtmlCommand.Focus,
          focused,
        )
        s.send(IntakeFormMessage.HidPage())
        assert.deepStrictEqual(s.model.multiline, [])
        assert.deepStrictEqual(values(s.model), { username: "", password: "" })
      }),
  )

  it.effect(
    "I9 L2: a field in link mode stays one line: a paste of several lines is refused until the field is edited; a multi-line value is never offered as a link",
    () =>
      Effect.gen(function* () {
        const ref = reference()
        const s = yield* Story.make(IntakeForm, linkable)
        s.send(changed("value", ref)).send(chose("value", "link"))
        s.send(IntakeFormMessage.PastedLinesIntoReference({ field: "value" }))
        // The update refuses pasted lines for a field in link mode too.
        s.send(pastedLines("value", `${pasted().join("\n")}\n`))
        assert.deepStrictEqual(s.model.refusedPaste, ["value"])
        assert.deepStrictEqual(s.model.multiline, [])
        assert.deepStrictEqual(values(s.model), { value: ref })
        s.send(IntakeFormMessage.SubmittedForm()).expectNone()
        s.send(changed("value", `${ref}x`))
        assert.deepStrictEqual(s.model.refusedPaste, [])

        // Text of several lines that starts like a reference is a value, with no choice to make.
        const lines = [`op://Private/${makeCanary()}/password`, makeCanary()]
        const t = yield* Story.make(IntakeForm, linkable)
        t.send(pastedLines("value", `${lines.join("\n")}\n`)).resolve(HtmlCommand.Focus, focused)
        assert.strictEqual(fieldMode(LINK, t.model, "value"), "plain")
        t.send(IntakeFormMessage.SubmittedForm()).expectExact(SubmitSecret)
        const args = t.pending[0]!.command.args as { fields: SubmitFields }
        assert.deepStrictEqual(
          Redacted.value(asValue(args.fields.value).value),
          `${lines.join("\n")}\n`,
        )
        t.resolve(SubmitSecret, outcome(cases.Stored.make({})))
          .emitted(IntakeFormEvents.Stored())
          .resolve(HtmlCommand.Focus, focused)
      }),
  )

  it.effect(
    "I9: while a multi-line secret is hidden the DOM has no text control and no part of the value: a focusable summary row with the line count, Reveal and Clear, the fixed helper text, and the announcement",
    () =>
      Effect.gen(function* () {
        const lines = pasted()
        const s = yield* HtmlScene.make(IntakeForm, token)
        s.type(field("value"), "typed before the paste")
        for (const eol of ["\n", "\r\n", "\r"]) {
          // The first paste goes to the input; then the summary row takes it and replaces the value.
          const target = eol === "\n" ? field("value") : summary
          s.fire(target, "paste", { text: `${lines.join(eol)}${eol}`, files: [] })
          assert.isTrue(s.defaultPrevented)
          s.resolve(HtmlCommand.Focus, focused)
        }
        // No textarea, and the only input left is the Secret checkbox.
        s.expect(Locator.tag("textarea")).toHaveCount(0)
        const inputs = s.all(Locator.tag("input"))
        assert.deepStrictEqual(
          inputs.map((i) => i.attrs?.type),
          ["checkbox"],
        )
        const row = s.get(summary)
        assert.strictEqual(Locator.textOf(row), "Hidden value, 3 lines")
        assert.strictEqual(row.attrs?.tabindex, "0")
        assert.strictEqual(row.attrs?.role, "group")
        const label = s.all(Locator.tag("label"))[0]!
        assert.strictEqual(Locator.textOf(label), "value")
        assert.include((row.attrs?.["aria-labelledby"] ?? "").split(" "), label.attrs?.id)
        const hint = s.get(Locator.text(MULTILINE_TEXT.hint))
        assert.include((row.attrs?.["aria-describedby"] ?? "").split(" "), hint.attrs?.id)
        s.expect(HtmlLocator.role("button", { name: "Show value" }))
          .toExist()
          .expect(HtmlLocator.role("button", { name: "Clear value" }))
          .toExist()
          .expect(HtmlLocator.role("status"))
          .toHaveText("3 lines pasted; the value is hidden.")
        nowhereIn(s, lines)
        // The summary row holds no text: a single line pasted there replaces the value too.
        const one = makeCanary()
        s.fire(summary, "paste", { text: `${one}\r\n`, files: [] })
        assert.isTrue(s.defaultPrevented)
        s.resolve(HtmlCommand.Focus, focused)
        assert.strictEqual(Locator.textOf(s.get(summary)), "Hidden value, 1 line")
        s.expect(HtmlLocator.role("status")).toHaveText("1 line pasted; the value is hidden.")
        nowhereIn(s, [one])
        s.click(HtmlLocator.role("button", { name: "Store secret" })).expectExact(SubmitSecret)
        const args = s.pending[0]!.command.args as { fields: SubmitFields }
        assert.strictEqual(Redacted.value(asValue(args.fields.value).value), one)
        s.resolve(SubmitSecret, outcome(cases.Unavailable.make({}))).resolve(
          HtmlCommand.Focus,
          focused,
        )
      }),
  )

  it.effect(
    "I9: revealed, or with Secret unticked, a multi-line field is a monospace textarea (no wrap, at most 12 rows, no autocomplete or spellcheck, password managers told to keep out) where Enter is a line break, never a submit",
    () =>
      Effect.gen(function* () {
        const lines = pasted()
        const value = `${lines.join("\n")}\n`
        const s = yield* HtmlScene.make(IntakeForm, token)
        s.fire(field("value"), "paste", { text: value, files: [] }).resolve(
          HtmlCommand.Focus,
          focused,
        )
        s.click(HtmlLocator.role("button", { name: "Show value" }))
        const area = s.get(Locator.tag("textarea"))
        assert.strictEqual(area.props?.value, value)
        assert.deepInclude(area.attrs, {
          rows: "3",
          wrap: "off",
          autocomplete: "off",
          spellcheck: "false",
          autocapitalize: "off",
          autocorrect: "off",
          "data-1p-ignore": "",
          "data-lpignore": "true",
        })
        assert.isUndefined(area.attrs?.name)
        // No keydown handler: Enter is the textarea's own line break (the browser tests press it).
        s.expect(field("value")).toExist()
        s.click(HtmlLocator.role("button", { name: "Hide value" }))
          .expect(Locator.tag("textarea"))
          .toHaveCount(0)
        // Unticking Secret shows the textarea, as it shows a single-line value.
        s.click(HtmlLocator.role("checkbox", { name: "Secret (value)" }))
        assert.strictEqual(s.get(Locator.tag("textarea")).props?.value, value)
        // More than 12 lines: 12 rows, the rest scrolls. The textarea has no
        // paste handler (a paste there is the browser's own, at the caret),
        // so the new text arrives as an edit.
        const many = `${pasted(20).join("\n")}\n`
        s.type(field("value"), many)
        assert.strictEqual(s.get(Locator.tag("textarea")).attrs?.rows, "12")
        assert.strictEqual(s.get(Locator.tag("textarea")).props?.value, many)
      }),
  )

  it.effect(
    "I9: a paste into the summary row replaces the value again; Clear returns to an empty single-line input",
    () =>
      Effect.gen(function* () {
        const first = pasted()
        const second = pasted(2)
        const s = yield* HtmlScene.make(IntakeForm, token)
        s.fire(field("value"), "paste", { text: `${first.join("\n")}\n`, files: [] }).resolve(
          HtmlCommand.Focus,
          focused,
        )
        s.fire(summary, "paste", { text: `${second.join("\r\n")}`, files: [] })
        assert.isTrue(s.defaultPrevented)
        s.resolve(HtmlCommand.Focus, focused)
        assert.strictEqual(Locator.textOf(s.get(summary)), "Hidden value, 2 lines")
        s.click(HtmlLocator.role("button", { name: "Store secret" })).expectExact(SubmitSecret)
        assert.strictEqual(
          Redacted.value(
            asValue((s.pending[0]!.command.args as { fields: SubmitFields }).fields.value).value,
          ),
          `${second.join("\n")}\n`,
        )
        s.resolve(SubmitSecret, outcome(cases.Unavailable.make({}))).resolve(
          HtmlCommand.Focus,
          focused,
        )
        s.click(HtmlLocator.role("button", { name: "Clear value" }))
          .expectExact(HtmlCommand.Focus)
          .resolve(HtmlCommand.Focus, focused)
        s.expect(field("value")).toHaveAttribute("type", "password")
        assert.strictEqual(s.get(field("value")).props?.value, "")
        s.expect(summary).toBeAbsent()
        nowhereIn(s, [...first, ...second])
      }),
  )

  it.effect(
    "I9 S5: the checks run on the canonical value and show as today: too short, too long, a NUL",
    () =>
      Effect.gen(function* () {
        const s = yield* HtmlScene.make(IntakeForm, token)
        // "ab\ncd" is "ab\ncd\n" stored: 6 characters, too short for a secret.
        s.fire(field("value"), "paste", { text: "ab\r\ncd", files: [] })
          .resolve(HtmlCommand.Focus, focused)
          .click(HtmlLocator.role("button", { name: "Store secret" }))
          .expectNone()
        assert.include(Locator.textOf(s.get(Locator.className("error"))), "at least 8 characters")
        assert.strictEqual(s.get(summary).attrs?.["aria-invalid"], "true")
        const line = "x".repeat(8191)
        s.fire(summary, "paste", { text: `${line}\n${line}\n\n`, files: [] }).resolve(
          HtmlCommand.Focus,
          focused,
        )
        // 16 384 characters with the final line break: just fits.
        s.click(HtmlLocator.role("button", { name: "Store secret" })).expectExact(SubmitSecret)
        s.resolve(SubmitSecret, outcome(cases.Unavailable.make({}))).resolve(
          HtmlCommand.Focus,
          focused,
        )
        s.fire(summary, "paste", { text: `${line}\n${line}x`, files: [] })
          .resolve(HtmlCommand.Focus, focused)
          .click(HtmlLocator.role("button", { name: "Store secret" }))
          .expectNone()
        assert.strictEqual(
          Locator.textOf(s.get(Locator.className("error"))),
          "This value is too long.",
        )
        s.fire(summary, "paste", { text: `${makeCanary()}\n\u0000${makeCanary()}`, files: [] })
          .resolve(HtmlCommand.Focus, focused)
          .click(HtmlLocator.role("button", { name: "Store secret" }))
          .expectNone()
        assert.include(Locator.textOf(s.get(Locator.className("error"))), "null character")
      }),
  )

  it.effect(
    "I9 L2: in link mode a paste of several lines is cancelled: the input keeps its reference and shows the fixed problem (aria-invalid, described by it), and the text is nowhere",
    () =>
      Effect.gen(function* () {
        const lines = pasted()
        const ref = reference()
        const s = yield* HtmlScene.make(IntakeForm, linkable)
        s.type(field("value"), ref).click(
          HtmlLocator.role("radio", { name: /Link to the existing item/ }),
        )
        for (const eol of ["\n", "\r\n", "\r"]) {
          s.fire(field("value"), "paste", { text: `${lines.join(eol)}${eol}`, files: [] })
          assert.isTrue(s.defaultPrevented)
        }
        const input = s.get(field("value"))
        assert.strictEqual(input.props?.value, ref)
        assert.strictEqual(input.attrs?.["aria-invalid"], "true")
        const error = s.get(Locator.className("error"))
        assert.strictEqual(Locator.textOf(error), MULTILINE_TEXT.referenceOneLine)
        assert.include((input.attrs?.["aria-describedby"] ?? "").split(" "), error.attrs?.id)
        s.expect(Locator.tag("textarea")).toHaveCount(0)
        // The reference is in its input, as typed; no pasted line is anywhere.
        nowhereIn(s, lines, false)
        s.click(HtmlLocator.role("button", { name: "Store secret" })).expectNone()
      }),
  )

  it.effect(
    "I9: a single-line paste, with or without a trailing line break, is the browser's own",
    () =>
      Effect.gen(function* () {
        const s = yield* HtmlScene.make(IntakeForm, token)
        for (const text of [makeCanary(), `${makeCanary()}\n`, `${makeCanary()}\r\n`]) {
          s.fire(field("value"), "paste", { text, files: [] })
            .expectIgnored()
            .expectDefaultPrevented(false)
        }
        s.expect(Locator.className("error")).toBeAbsent()
        s.expect(summary).toBeAbsent()
      }),
  )
})

describe("IntakeForm links (Story)", () => {
  /** Ends a Story whose submit is still pending (the tests above look only at what was sent). */
  const settle = (s: Story.Steps<typeof IntakeForm>) =>
    s.resolve(SubmitSecret, outcome(cases.Gone.make({}))).resolve(HtmlCommand.Focus, focused)
  const submittedArgs = (s: { readonly pending: ReadonlyArray<{ readonly command: unknown }> }) =>
    (s.pending[0]!.command as { readonly args: { readonly fields: SubmitFields } }).args.fields

  it.effect("L2: no default: text with the prefix blocks submit until the user chooses", () =>
    Effect.gen(function* () {
      const ref = reference()
      const s = yield* Story.make(IntakeForm, linkable)
      s.send(changed("value", ref)).send(IntakeFormMessage.SubmittedForm()).expectNone()
      assert.deepStrictEqual(s.model.mode, {})
      assert.strictEqual(fieldMode(LINK, s.model, "value"), "undecided")
      assert.strictEqual(s.model.phase, "editing")
      s.send(chose("value", "link"))
        .send(IntakeFormMessage.SubmittedForm())
        .expectExact(SubmitSecret)
      const entry = submittedArgs(s).value!
      assert.deepStrictEqual(Object.keys(entry), ["reference"])
      assert.strictEqual(
        Redacted.value((entry as { reference: Redacted.Redacted<string> }).reference),
        ref,
      )
      settle(s)
    }),
  )

  it.effect("L2: a field in value mode is sent as { value, sensitive }, never as a link", () =>
    Effect.gen(function* () {
      const ref = reference()
      const s = yield* Story.make(IntakeForm, linkable)
      s.send(changed("value", ref))
        .send(chose("value", "value"))
        .send(IntakeFormMessage.SubmittedForm())
        .expectExact(SubmitSecret)
      const entry = submittedArgs(s).value!
      assert.deepStrictEqual(Object.keys(entry).sort(), ["sensitive", "value"])
      assert.strictEqual(Redacted.value(asValue(entry).value), ref)
      assert.isTrue(asValue(entry).sensitive)
      settle(s)
    }),
  )

  it.effect(
    "L2: editing the text away from the prefix drops the choice; back again is undecided",
    () =>
      Effect.gen(function* () {
        const s = yield* Story.make(IntakeForm, linkable)
        s.send(changed("value", reference())).send(chose("value", "link"))
        assert.deepStrictEqual(s.model.mode, { value: "link" })
        s.send(changed("value", "a plain value, long enough"))
        assert.deepStrictEqual(s.model.mode, {})
        assert.strictEqual(fieldMode(LINK, s.model, "value"), "plain")
        s.send(changed("value", reference()))
        assert.strictEqual(fieldMode(LINK, s.model, "value"), "undecided")
        s.send(IntakeFormMessage.SubmittedForm()).expectNone()
        // A choice made for some text does not survive the page being hidden.
        s.send(chose("value", "link")).send(IntakeFormMessage.HidPage())
        assert.deepStrictEqual(s.model.mode, {})
      }),
  )

  it.effect("L2: a choice is taken only for a known field whose text has the prefix", () =>
    Effect.gen(function* () {
      const s = yield* Story.make(IntakeForm, linkable)
      s.send(chose("value", "link"))
      s.send(changed("value", "long enough plain value")).send(chose("value", "link"))
      s.send(chose("ghost", "link")).send(chose("__proto__", "link"))
      assert.deepStrictEqual(s.model.mode, {})
      s.send(IntakeFormMessage.SubmittedForm()).expectExact(SubmitSecret)
      assert.deepStrictEqual(Object.keys(submittedArgs(s).value!).sort(), ["sensitive", "value"])
      settle(s)
    }),
  )

  it.effect("L2: without a link offer, prefixed text is a plain value and no choice is taken", () =>
    Effect.gen(function* () {
      const ref = reference()
      const s = yield* Story.make(IntakeForm, token)
      s.send(changed("value", ref)).send(chose("value", "link"))
      assert.deepStrictEqual(s.model.mode, {})
      assert.strictEqual(fieldMode(undefined, s.model, "value"), "plain")
      s.send(IntakeFormMessage.SubmittedForm()).expectExact(SubmitSecret)
      const entry = submittedArgs(s).value!
      assert.deepStrictEqual(Object.keys(entry).sort(), ["sensitive", "value"])
      assert.strictEqual(Redacted.value(asValue(entry).value), ref)
      settle(s)
    }),
  )

  it("L2: the prefix matches after trimming ASCII whitespace, ignoring ASCII case only", () => {
    for (const text of ["op://a/b/c", "  OP://a/b/c", "\tOp://x", "op://"]) {
      assert.isTrue(matchesLinkPrefix(LINK, secret(text)), text)
    }
    for (const text of ["op:/a", "xop://a", "\u00A0op://a", "\u0130p://a", "o\u200Bp://a", ""]) {
      assert.isFalse(matchesLinkPrefix(LINK, secret(text)), text)
    }
    assert.isFalse(matchesLinkPrefix(undefined, secret("op://a/b/c")))
  })

  it("L2: link mode checks a reference instead of the 8-character minimum", () => {
    assert.isUndefined(checkReference(LINK, secret("op://ab")))
    assert.isUndefined(checkReference(LINK, secret(` ${"op://v/i/f"} `)))
    assert.strictEqual(checkReference(LINK, secret("")), "required")
    for (const bad of [
      "op://",
      `op://${"a".repeat(196)}`,
      "op://v/i/f\u0000",
      "op://v/i/\u202Ef",
      "op://v/\uD800/f",
      "op://v/\u00E9/f",
      "op://v/i\nj/f",
    ]) {
      assert.strictEqual(
        checkReference(LINK, secret(bad)),
        "invalid_reference",
        JSON.stringify(bad),
      )
    }
    assert.isUndefined(checkReference(LINK, secret(`op://${"a".repeat(195)}`)))
  })

  it.effect("S5: a short reference passes in link mode; the same text as a value must be 8+", () =>
    Effect.gen(function* () {
      const s = yield* Story.make(IntakeForm, linkable)
      s.send(changed("value", "op://ab"))
        .send(chose("value", "value"))
        .send(IntakeFormMessage.SubmittedForm())
        .expectNone()
        .send(chose("value", "link"))
        .send(IntakeFormMessage.SubmittedForm())
        .expectExact(SubmitSecret)
      settle(s)
    }),
  )

  it.effect(
    "I9: a reference is Redacted in the Model, the messages and the SubmitSecret args",
    () =>
      Effect.gen(function* () {
        const ref = reference()
        const s = yield* Story.make(IntakeForm, linkable)
        s.send(changed("value", ref))
          .send(chose("value", "link"))
          .send(IntakeFormMessage.SubmittedForm())
        const fields = submittedArgs(s)
        for (const rendering of [
          JSON.stringify(s.model),
          inspect(s.model, { depth: 10 }),
          inspect(s.pending, { depth: 10 }),
          JSON.stringify(fields),
        ]) {
          assert.deepStrictEqual(scanForLeaks(rendering), [])
        }
        settle(s)
      }),
  )

  for (const [tag, made, phase] of [
    ["Confirming", cases.Confirming.make({}), "confirming"],
    ["Declined", cases.Declined.make({}), "declined"],
    ["Failed", cases.Failed.make({}), "failed"],
  ] as const) {
    it.effect(`I9: ${tag} is final and clears every value and reference`, () =>
      Effect.gen(function* () {
        const s = yield* Story.make(IntakeForm, { ...login, link: LINK })
        s.send(changed("username", reference()))
          .send(chose("username", "link"))
          .send(changed("password", makeCanary()))
          .send(IntakeFormMessage.SubmittedForm())
          .expectExact(SubmitSecret)
        s.resolve(SubmitSecret, outcome(made))
        if (tag === "Confirming") s.emitted(IntakeFormEvents.Confirming())
        s.resolve(HtmlCommand.Focus, focused)
        assert.strictEqual(s.model.phase, phase)
        assert.deepStrictEqual(values(s.model), { username: "", password: "" })
        s.send(changed("password", "x".repeat(10))).send(IntakeFormMessage.SubmittedForm())
        s.expectNone()
      }),
    )
  }

  it.effect("L2: a server link_not_allowed marks the field until the user changes the choice", () =>
    Effect.gen(function* () {
      const s = yield* Story.make(IntakeForm, linkable)
      s.send(changed("value", reference()))
        .send(chose("value", "link"))
        .send(IntakeFormMessage.SubmittedForm())
        .expectExact(SubmitSecret)
        .resolve(
          SubmitSecret,
          outcome(cases.Rejected.make({ fields: { value: "link_not_allowed" } })),
        )
        .resolve(HtmlCommand.Focus, focused)
      assert.deepStrictEqual(s.model.rejected, { value: "link_not_allowed" })
      s.send(IntakeFormMessage.SubmittedForm()).expectNone()
      s.send(chose("value", "value"))
      assert.deepStrictEqual(s.model.rejected, {})
      s.send(IntakeFormMessage.SubmittedForm()).expectExact(SubmitSecret)
      assert.deepStrictEqual(Object.keys(submittedArgs(s).value!).sort(), ["sensitive", "value"])
      settle(s)
    }),
  )
})

describe("IntakeForm links (Scene)", () => {
  const field = (name: string) => HtmlLocator.label(name, { exact: true })
  const radio = (name: string) => HtmlLocator.role("radio", { name })

  /** Every text, attribute and property in the view except the inputs' own values. */
  const outsideInputs = (node: Locator.Node): string => {
    const props = Object.entries(node.props ?? {}).filter(
      ([key]) => !(node.tag === "input" && key === "value"),
    )
    return [
      node.text ?? "",
      JSON.stringify(node.attrs ?? {}),
      JSON.stringify(props.map(([k, v]) => [k, typeof v === "function" ? "fn" : v])),
      ...(node.children ?? []).map(outsideInputs),
    ].join("\n")
  }

  it.effect("L2: without a link offer nothing about linking is shown", () =>
    Effect.gen(function* () {
      const s = yield* HtmlScene.make(IntakeForm, token)
      s.type(field("value"), reference())
        .expect(Locator.tag("fieldset"))
        .toHaveCount(0)
        .expect(HtmlLocator.role("radio"))
        .toHaveCount(0)
        .expect(HtmlLocator.role("checkbox", { name: "Secret (value)" }))
        .toExist()
        .expect(field("value"))
        .toHaveAttribute("type", "password")
      assert.notInclude(Locator.textOf(s.get(Locator.tag("main"))), "reference")
    }),
  )

  it.effect(
    "L2: prefixed text shows a required radio group with a legend and nothing checked",
    () =>
      Effect.gen(function* () {
        const s = yield* HtmlScene.make(IntakeForm, linkable)
        s.expect(Locator.tag("fieldset")).toHaveCount(0)
        s.type(field("value"), reference())
          .expect(Locator.tag("fieldset"))
          .toHaveCount(1)
          .expect(radio("Link to the existing item (value)"))
          .toBeChecked(false)
          .expect(radio("Store this text as the value (value)"))
          .toBeChecked(false)
        const legend = Locator.textOf(s.get(Locator.tag("legend")))
        assert.include(legend, "1Password secret reference")
        const radios = s.all(HtmlLocator.role("radio"))
        assert.strictEqual(radios.length, 2)
        assert.strictEqual(radios[0]!.attrs?.name, radios[1]!.attrs?.name)
        assert.strictEqual(radios[0]!.attrs?.required, "")
        s.click(HtmlLocator.role("button", { name: "Store secret" }))
          .expectNone()
          .expect(Locator.className("error"))
          .toHaveText(/Choose whether to link/)
      }),
  )

  it.effect(
    "S5: link mode hides the Secret switch, shows plain text and says what linking means",
    () =>
      Effect.gen(function* () {
        const s = yield* HtmlScene.make(IntakeForm, linkable)
        s.type(field("value"), reference())
          .click(radio("Link to the existing item (value)"))
          .expect(radio("Link to the existing item (value)"))
          .toBeChecked(true)
          .expect(HtmlLocator.role("checkbox"))
          .toHaveCount(0)
          .expect(HtmlLocator.role("button", { name: "Show value" }))
          .toHaveCount(0)
          .expect(field("value"))
          .toHaveAttributes({ type: "text", autocomplete: "off", name: false })
        const hint = Locator.textOf(s.get(Locator.className("hint")))
        assert.include(hint, "shown in your MCP client's approval prompt")
        assert.include(
          hint,
          "Every command you approve with this secret will receive that item's value.",
        )
        assert.include(hint, "op://Private/npm/token")
        s.click(radio("Store this text as the value (value)"))
          .expect(HtmlLocator.role("checkbox", { name: "Secret (value)" }))
          .toBeChecked(true)
          .expect(field("value"))
          .toHaveAttribute("type", "password")
      }),
  )

  it.effect("I9: the reference is in no text, attribute or property but its own input", () =>
    Effect.gen(function* () {
      const ref = reference()
      const s = yield* HtmlScene.make(IntakeForm, linkable)
      s.type(field("value"), ref).click(radio("Link to the existing item (value)"))
      const main = s.get(Locator.tag("main"))
      assert.deepStrictEqual(scanForLeaks(outsideInputs(main)), [])
      // Control: the walker does see the input's value property.
      assert.include(JSON.stringify(s.get(field("value")).props ?? {}), ref)
      s.click(HtmlLocator.role("button", { name: "Store secret" }))
        .expect(HtmlLocator.role("button", { name: /Waiting for approval/ }))
        .toExist()
        .expect(Locator.text("Approve the link prompt in your client", { exact: false }))
        .toExist()
      assert.deepStrictEqual(scanForLeaks(outsideInputs(s.get(Locator.tag("main")))), [])
      s.resolve(SubmitSecret, outcome(cases.Confirming.make({})))
        .emitted(IntakeFormEvents.Confirming())
        .resolve(HtmlCommand.Focus, focused)
        .expect(HtmlLocator.role("heading", { name: "Approve the link in your MCP client" }))
        .toExist()
        .expect(Locator.text("it is stored only if you approve", { exact: false }))
        .toExist()
        .expect(Locator.tag("input"))
        .toHaveCount(0)
    }),
  )

  it.effect("L2: the offer's label and example are shown as inert text", () =>
    Effect.gen(function* () {
      const s = yield* HtmlScene.make(IntakeForm, {
        ...token,
        link: { label: "<b>x</b>\u202Eevil", prefix: "op://", example: '<img src=x onerror="1">' },
      })
      s.type(field("value"), "op://a/b/c").click(radio("Link to the existing item (value)"))
      const legend = s.get(Locator.tag("legend"))
      assert.include(Locator.textOf(legend), "<b>x</b>\uFFFDevil")
      assert.include(Locator.textOf(s.get(Locator.tag("code"))), '<img src=x onerror="1">')
      for (const tag of ["b", "img"]) s.expect(Locator.tag(tag)).toHaveCount(0)
    }),
  )
})

// ---------------------------------------------------------------------------
// Where and for how long (I11)

const DAY = 86_400

/** The local store as the server offers it (24 hours by default, 60 s to 7 days). */
const LOCAL = {
  id: "local",
  label: "local store",
  expiry: { defaultSeconds: DAY, minSeconds: 60, maxSeconds: 7 * DAY },
  links: false,
} as const

/** 1Password as the server offers it: a vault, no expiry, links. */
const ONEPASSWORD = {
  id: "onepassword",
  label: "1Password",
  location: "Agents",
  links: true,
} as const

const both: IntakeFormProps = {
  ...token,
  link: LINK,
  storage: { providers: [LOCAL, ONEPASSWORD], defaultProvider: "local" },
}
const localOnly: IntakeFormProps = {
  ...token,
  storage: { providers: [LOCAL], defaultProvider: "local" },
}
const onePasswordOnly: IntakeFormProps = {
  ...token,
  link: LINK,
  storage: { providers: [ONEPASSWORD], defaultProvider: "onepassword" },
}

const choseStore = (provider: "local" | "onepassword") => IntakeFormMessage.ChoseStore({ provider })
const choseLifetime = (seconds: number) => IntakeFormMessage.ChoseLifetime({ seconds })

/** The args of the first pending SubmitSecret. */
const submitArgs = (s: { readonly pending: ReadonlyArray<{ readonly command: unknown }> }) =>
  (s.pending[0]!.command as { readonly args: Record<string, unknown> }).args

describe("IntakeForm storage (Story)", () => {
  const settle = (s: Story.Steps<typeof IntakeForm>) =>
    s.resolve(SubmitSecret, outcome(cases.Gone.make({}))).resolve(HtmlCommand.Focus, focused)

  it.effect("I11: the offer's default store and default lifetime start selected and are sent", () =>
    Effect.gen(function* () {
      const s = yield* Story.make(IntakeForm, both)
      assert.strictEqual(s.model.provider, "local")
      assert.deepStrictEqual(s.model.lifetimes, { local: DAY })
      s.send(changed("value", makeCanary()))
        .send(IntakeFormMessage.SubmittedForm())
        .expectExact(SubmitSecret)
      assert.deepStrictEqual(submitArgs(s).storage, { provider: "local", ttlSeconds: DAY })
      settle(s)
      const one = yield* Story.make(IntakeForm, {
        ...both,
        storage: { ...both.storage!, defaultProvider: "onepassword" },
      })
      assert.strictEqual(one.model.provider, "onepassword")
    }),
  )

  it.effect(
    "I11: the submit carries exactly the selection, a lifetime only for a store that expires",
    () =>
      Effect.gen(function* () {
        const s = yield* Story.make(IntakeForm, both)
        s.send(choseLifetime(3600))
          .send(choseStore("onepassword"))
          .send(changed("value", makeCanary()))
          .send(IntakeFormMessage.SubmittedForm())
          .expectExact(SubmitSecret)
        assert.deepStrictEqual(submitArgs(s).storage, { provider: "onepassword" })
        assert.notProperty(submitArgs(s).storage, "ttlSeconds")
        settle(s)
        const back = yield* Story.make(IntakeForm, both)
        back
          .send(choseLifetime(7 * DAY))
          .send(choseStore("onepassword"))
          .send(choseStore("local"))
          .send(changed("value", makeCanary()))
          .send(IntakeFormMessage.SubmittedForm())
          .expectExact(SubmitSecret)
        assert.deepStrictEqual(submitArgs(back).storage, { provider: "local", ttlSeconds: 7 * DAY })
        settle(back)
      }),
  )

  it.effect("I11: a store or lifetime outside the offer cannot be selected", () =>
    Effect.gen(function* () {
      const s = yield* Story.make(IntakeForm, localOnly)
      s.send(choseStore("onepassword"))
      for (const seconds of [0, 59, 60, 1800, 12_345, 7 * DAY + 1, -3600, 2 * DAY]) {
        s.send(choseLifetime(seconds))
      }
      assert.strictEqual(s.model.provider, "local")
      assert.deepStrictEqual(s.model.lifetimes, { local: DAY })
      // A store without expiry takes no lifetime.
      const op = yield* Story.make(IntakeForm, onePasswordOnly)
      op.send(choseLifetime(3600)).send(choseStore("local"))
      assert.strictEqual(op.model.provider, "onepassword")
      assert.deepStrictEqual(op.model.lifetimes, {})
      // Nothing changes once submitting.
      s.send(changed("value", makeCanary()))
        .send(IntakeFormMessage.SubmittedForm())
        .expectExact(SubmitSecret)
        .keepPending(SubmitSecret)
        .send(choseLifetime(3600))
        .send(choseStore("local"))
      assert.deepStrictEqual(s.model.lifetimes, { local: DAY })
      assert.deepStrictEqual(submitArgs(s).storage, { provider: "local", ttlSeconds: DAY })
      settle(s)
    }),
  )

  it.effect(
    "I11: a configured default outside the presets is listed and selected; presets keep to the policy",
    () =>
      Effect.gen(function* () {
        const s = yield* Story.make(IntakeForm, {
          ...token,
          storage: {
            providers: [
              { ...LOCAL, expiry: { defaultSeconds: 3 * 3600, minSeconds: 60, maxSeconds: DAY } },
            ],
            defaultProvider: "local",
          },
        })
        assert.deepStrictEqual(s.model.lifetimes, { local: 3 * 3600 })
        s.send(choseLifetime(7 * DAY))
        assert.deepStrictEqual(s.model.lifetimes, { local: 3 * 3600 })
        s.send(choseLifetime(3600))
        assert.deepStrictEqual(s.model.lifetimes, { local: 3600 })
      }),
  )

  it.effect(
    "I11: without a storage offer there is no choice and the submit carries no storage",
    () =>
      Effect.gen(function* () {
        const s = yield* Story.make(IntakeForm, token)
        assert.isNull(s.model.provider)
        s.send(choseStore("local")).send(choseLifetime(3600))
        assert.isNull(s.model.provider)
        assert.deepStrictEqual(s.model.lifetimes, {})
        s.send(changed("value", makeCanary()))
          .send(IntakeFormMessage.SubmittedForm())
          .expectExact(SubmitSecret)
        assert.deepStrictEqual(Object.keys(submitArgs(s)), ["fields"])
        settle(s)
      }),
  )

  it.effect(
    "L2: linking follows the selected store: a store without links drops every choice",
    () =>
      Effect.gen(function* () {
        const ref = reference()
        const s = yield* Story.make(IntakeForm, both)
        // The local store takes no links: the prefixed text is simply a value.
        s.send(changed("value", ref)).send(chose("value", "link"))
        assert.deepStrictEqual(s.model.mode, {})
        s.send(choseStore("onepassword"))
        assert.strictEqual(fieldMode(LINK, s.model, "value"), "undecided")
        s.send(IntakeFormMessage.SubmittedForm()).expectNone()
        s.send(chose("value", "link"))
        assert.deepStrictEqual(s.model.mode, { value: "link" })
        s.send(choseStore("local"))
        assert.deepStrictEqual(s.model.mode, {})
        s.send(IntakeFormMessage.SubmittedForm()).expectExact(SubmitSecret)
        const args = submitArgs(s) as { fields: SubmitFields; storage: unknown }
        assert.deepStrictEqual(Object.keys(args.fields.value!).sort(), ["sensitive", "value"])
        assert.deepStrictEqual(args.storage, { provider: "local", ttlSeconds: DAY })
        settle(s)
        // Back on 1Password the choice is open again, not remembered.
        const again = yield* Story.make(IntakeForm, both)
        again
          .send(choseStore("onepassword"))
          .send(changed("value", ref))
          .send(chose("value", "link"))
          .send(choseStore("local"))
          .send(choseStore("onepassword"))
        assert.strictEqual(fieldMode(LINK, again.model, "value"), "undecided")
      }),
  )

  it.effect(
    "L2: a link rejection goes with the store change; a 1Password-only offer links as before",
    () =>
      Effect.gen(function* () {
        const s = yield* Story.make(IntakeForm, both)
        s.send(choseStore("onepassword"))
          .send(changed("value", reference()))
          .send(chose("value", "link"))
          .send(IntakeFormMessage.SubmittedForm())
          .expectExact(SubmitSecret)
          .resolve(
            SubmitSecret,
            outcome(cases.Rejected.make({ fields: { value: "link_not_allowed" } })),
          )
          .resolve(HtmlCommand.Focus, focused)
        assert.deepStrictEqual(s.model.rejected, { value: "link_not_allowed" })
        s.send(choseStore("local"))
        assert.deepStrictEqual(s.model.rejected, {})
        const op = yield* Story.make(IntakeForm, onePasswordOnly)
        op.send(changed("value", reference()))
        assert.strictEqual(fieldMode(LINK, op.model, "value"), "undecided")
      }),
  )

  it.effect(
    "I9: the choice holds no typed value, and every final outcome still clears the values",
    () =>
      Effect.gen(function* () {
        for (const made of [
          cases.Stored.make({}),
          cases.Gone.make({}),
          cases.Exists.make({}),
          cases.NotRunning.make({}),
          cases.Confirming.make({}),
          cases.Declined.make({}),
          cases.Failed.make({}),
        ]) {
          const canary = makeCanary()
          const s = yield* Story.make(IntakeForm, both)
          s.send(choseLifetime(3600)).send(changed("value", canary))
          for (const rendering of [
            JSON.stringify({ provider: s.model.provider, lifetimes: s.model.lifetimes }),
            JSON.stringify(submitStorageOf(s)),
          ]) {
            assert.deepStrictEqual(scanForLeaks(rendering), [])
          }
          s.send(IntakeFormMessage.SubmittedForm()).expectExact(SubmitSecret)
          assert.deepStrictEqual(scanForLeaks(JSON.stringify(submitArgs(s).storage)), [])
          s.resolve(SubmitSecret, outcome(made))
          if (made._tag === "Stored") s.emitted(IntakeFormEvents.Stored())
          if (made._tag === "Confirming") s.emitted(IntakeFormEvents.Confirming())
          s.resolve(HtmlCommand.Focus, focused)
          assert.deepStrictEqual(values(s.model), { value: "" })
        }
      }),
  )

  it.effect("I2: a stored result keeps the server's expiry only for the store the user chose", () =>
    Effect.gen(function* () {
      const until = Date.UTC(2026, 11, 8, 14, 5)
      const run = (made: SubmitOutcome) =>
        Effect.gen(function* () {
          const s = yield* Story.make(IntakeForm, both)
          s.send(changed("value", makeCanary()))
            .send(IntakeFormMessage.SubmittedForm())
            .resolve(SubmitSecret, outcome(made))
            .emitted(IntakeFormEvents.Stored())
            .resolve(HtmlCommand.Focus, focused)
          return s.model.storedUntil
        })
      assert.strictEqual(yield* run(cases.Stored.make({ storedUntil: until })), until)
      assert.strictEqual(
        yield* run(cases.Stored.make({ provider: "local", storedUntil: until })),
        until,
      )
      assert.isNull(yield* run(cases.Stored.make({ provider: "onepassword", storedUntil: until })))
      assert.isNull(yield* run(cases.Stored.make({})))
    }),
  )
})

/** What the form would submit now (the pure helper the update uses). */
const submitStorageOf = (s: { readonly model: IntakeFormModelLike }) => submitStorage(both, s.model)

type IntakeFormModelLike = Parameters<typeof submitStorage>[1]

describe("IntakeForm storage (Scene)", () => {
  const field = (name: string) => HtmlLocator.label(name, { exact: true })
  const radio = (name: string) => HtmlLocator.role("radio", { name })
  const note = (s: { readonly get: (l: Locator.Locator) => Locator.Node }) =>
    Locator.textOf(s.get(Locator.className("store-note")))

  it.effect(
    "I11: two stores: a store picker and a lifetime picker, each a radio group with a legend",
    () =>
      Effect.gen(function* () {
        const s = yield* HtmlScene.make(IntakeForm, both)
        const legends = s.all(Locator.tag("legend")).map((l) => Locator.textOf(l))
        assert.deepStrictEqual(legends, ["Where to keep it", "How long to keep it"])
        s.expect(radio("Local store, on this computer"))
          .toBeChecked(true)
          .expect(radio("1Password"))
          .toBeChecked(false)
          .expect(radio("1 hour"))
          .toBeChecked(false)
          .expect(radio("24 hours"))
          .toBeChecked(true)
          .expect(radio("7 days"))
          .toBeChecked(false)
          .expect(HtmlLocator.role("radio"))
          .toHaveCount(5)
        const radios = s.all(HtmlLocator.role("radio"))
        assert.strictEqual(radios[0]!.attrs?.name, radios[1]!.attrs?.name)
        assert.strictEqual(radios[2]!.attrs?.name, radios[4]!.attrs?.name)
        assert.notStrictEqual(radios[0]!.attrs?.name, radios[2]!.attrs?.name)
        // I11: what the local store means is on screen without any interaction.
        assert.strictEqual(
          note(s),
          "Kept on this computer for up to 24 hours. Any program running as you can read it, including every command you approve and an AI agent with its own shell. For a credential that would do real harm if leaked, choose 1Password.",
        )
        s.click(radio("7 days"))
        assert.include(note(s), "for up to 7 days.")
        s.click(radio("1Password"))
          .expect(HtmlLocator.role("radio"))
          .toHaveCount(2)
          .expect(Locator.tag("fieldset"))
          .toHaveCount(1)
        assert.strictEqual(
          note(s),
          "Kept in 1Password, in the vault \u201CAgents\u201D, until you delete it.",
        )
        s.click(radio("Local store, on this computer")).expect(radio("7 days")).toBeChecked(true)
        s.type(field("value"), "long enough value")
          .click(HtmlLocator.role("button", { name: "Store secret" }))
          .expectExact(SubmitSecret)
        assert.deepStrictEqual(submitArgs(s).storage, { provider: "local", ttlSeconds: 7 * DAY })
        s.resolve(SubmitSecret, outcome(cases.Stored.make({})))
          .emitted(IntakeFormEvents.Stored())
          .resolve(HtmlCommand.Focus, focused)
          .expect(
            Locator.text("is now in the local store on this computer, for up to 7 days", {
              exact: false,
            }),
          )
          .toExist()
      }),
  )

  it.effect(
    "I11: one store: no store picker; the lifetime picker only for a store that expires",
    () =>
      Effect.gen(function* () {
        const local = yield* HtmlScene.make(IntakeForm, localOnly)
        local
          .expect(Locator.tag("fieldset"))
          .toHaveCount(1)
          .expect(HtmlLocator.role("radio"))
          .toHaveCount(3)
          .expect(radio("1Password"))
          .toHaveCount(0)
        assert.strictEqual(Locator.textOf(local.get(Locator.tag("legend"))), "How long to keep it")
        assert.include(note(local), "Kept on this computer for up to 24 hours.")
        assert.notInclude(note(local), "1Password")
        const op = yield* HtmlScene.make(IntakeForm, onePasswordOnly)
        op.expect(Locator.tag("fieldset"))
          .toHaveCount(0)
          .expect(HtmlLocator.role("radio"))
          .toHaveCount(0)
        assert.strictEqual(
          note(op),
          "Kept in 1Password, in the vault \u201CAgents\u201D, until you delete it.",
        )
        const noVault = yield* HtmlScene.make(IntakeForm, {
          ...token,
          storage: {
            providers: [{ id: "onepassword", label: "1Password", links: false }],
            defaultProvider: "onepassword",
          },
        })
        assert.strictEqual(note(noVault), "Kept in 1Password until you delete it.")
      }),
  )

  it.effect("I11: without a storage offer the form shows nothing about stores", () =>
    Effect.gen(function* () {
      const s = yield* HtmlScene.make(IntakeForm, token)
      s.expect(Locator.tag("fieldset"))
        .toHaveCount(0)
        .expect(Locator.className("store-note"))
        .toHaveCount(0)
        .expect(HtmlLocator.role("heading", { name: /in your password manager/ }))
        .toExist()
    }),
  )

  it.effect("L2: the link choice appears only while a store with links is selected", () =>
    Effect.gen(function* () {
      const s = yield* HtmlScene.make(IntakeForm, both)
      s.type(field("value"), reference())
        .expect(radio("Link to the existing item (value)"))
        .toHaveCount(0)
        .click(radio("1Password"))
        .expect(radio("Link to the existing item (value)"))
        .toBeChecked(false)
        .click(radio("Link to the existing item (value)"))
        .click(radio("Local store, on this computer"))
        .expect(radio("Link to the existing item (value)"))
        .toHaveCount(0)
        .expect(HtmlLocator.role("checkbox", { name: "Secret (value)" }))
        .toBeChecked(true)
    }),
  )

  it.effect("I9: the location is shown as inert text; no typed value leaves its input", () =>
    Effect.gen(function* () {
      const canary = makeCanary()
      const s = yield* HtmlScene.make(IntakeForm, {
        ...token,
        storage: {
          providers: [LOCAL, { ...ONEPASSWORD, location: "<b>x</b>\u202Eevil" }],
          defaultProvider: "onepassword",
        },
      })
      s.type(field("value"), canary)
      assert.include(note(s), "<b>x</b>\uFFFDevil")
      s.expect(Locator.tag("b")).toHaveCount(0)
      s.click(radio("Local store, on this computer")).click(radio("1 hour"))
      const main = s.get(Locator.tag("main"))
      const withoutInputValues = JSON.stringify(main, (key, value) =>
        key === "value" && typeof value === "string" ? "" : value,
      )
      assert.deepStrictEqual(scanForLeaks(withoutInputValues), [])
      // Control: the walk does see the input's value.
      assert.include(JSON.stringify(main), canary)
    }),
  )

  it.effect("I6: an overwrite in the local store says it keeps no copy of the old version", () =>
    Effect.gen(function* () {
      const s = yield* HtmlScene.make(IntakeForm, { ...localOnly, overwrite: true })
      const callout = Locator.textOf(s.get(Locator.className("callout-warning")))
      assert.include(callout, "already exists in the local store")
      assert.include(callout, "The local store keeps no copy of the previous version.")
      assert.notInclude(callout, "1Password")
      const op = yield* HtmlScene.make(IntakeForm, { ...onePasswordOnly, overwrite: true })
      assert.include(
        Locator.textOf(op.get(Locator.className("callout-warning"))),
        "1Password keeps the previous version in the item's history.",
      )
    }),
  )

  it.effect("I2: the stored state shows the server's expiry as a formatted time", () =>
    Effect.gen(function* () {
      const until = Date.UTC(2026, 11, 8, 14, 5)
      const s = yield* HtmlScene.make(IntakeForm, localOnly)
      s.type(field("value"), "long enough value")
        .click(HtmlLocator.role("button", { name: "Store secret" }))
        .resolve(
          SubmitSecret,
          outcome(cases.Stored.make({ provider: "local", storedUntil: until })),
        )
        .emitted(IntakeFormEvents.Stored())
        .resolve(HtmlCommand.Focus, focused)
      const text = Locator.textOf(s.get(Locator.className("outcome")))
      assert.include(
        text,
        `is now in the local store on this computer, until ${formatDateTime(until)}.`,
      )
      const op = yield* HtmlScene.make(IntakeForm, onePasswordOnly)
      op.type(field("value"), "long enough value")
        .click(HtmlLocator.role("button", { name: "Store secret" }))
        .resolve(SubmitSecret, outcome(cases.Stored.make({})))
        .emitted(IntakeFormEvents.Stored())
        .resolve(HtmlCommand.Focus, focused)
      assert.include(
        Locator.textOf(op.get(Locator.className("outcome"))),
        "is now in 1Password, in the vault \u201CAgents\u201D. The agent can use it",
      )
    }),
  )
})

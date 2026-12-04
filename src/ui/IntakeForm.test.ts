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
import { checkField } from "./form/checks.ts"
import { IntakeFormEvents, IntakeFormMessage, type SubmitFields } from "./form/model.ts"
import { displayText } from "./form/text.ts"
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

const secret = (value: string) => Redacted.make(value)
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
        Object.fromEntries(Object.entries(args.fields).map(([k, v]) => [k, v.sensitive])),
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
      assert.isTrue(Redacted.isRedacted(args.fields.value!.value))
      assert.strictEqual(Redacted.value(args.fields.value!.value), canary)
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
      assert.strictEqual(Redacted.value(seen[0]!.value!.value), canary)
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

/**
 * The intake form: the one component both hosts mount (the localhost page and
 * the MCP App). Hosts differ only in the props they decode and in the Layer
 * they provide for `SubmitSecret` (see `submitSecretLayer`).
 *
 * Secret handling:
 *
 * - Every value is `Redacted` in the Model, in messages and in the Command's
 *   args, so the message log and devtools show `<redacted>`. A `Redacted` in
 *   the Model also keeps the whole state out of `history.state` and server
 *   page state (we use neither).
 * - A value is unwrapped in exactly two places: to fill its own `<input>`
 *   (`view`) and in the host's submit implementation.
 * - Inputs carry no `name` attribute, so the browser's form payload (which
 *   `submit` handlers receive) holds nothing, and the submit message is a
 *   constant.
 * - After a terminal outcome (stored, gone, exists, expired, cancelled) and
 *   on `HidPage` (hosts send it on `pagehide`), the values are dropped from
 *   the Model, which empties the inputs (they are controlled).
 *
 * Hostile text: `name` and `reason` are rendered as text nodes only, after
 * `displayText` replaces control and bidi-override characters, inside
 * elements that isolate their direction.
 */
import { Effect, Redacted, Schema, Stream } from "effect"
import { Command, Component, Subscription, UiSchema } from "effect/ui"
import { Html, HtmlCommand } from "effect/ui/html"
import {
  type FieldProblem,
  FieldProblems,
  IntakeSession,
  MAX_REASON_DISPLAY,
  MIN_SENSITIVE_LENGTH,
  type SubmitOutcome,
  SubmitOutcome as SubmitOutcomeSchema,
} from "./session.ts"

export const Secret = Schema.Redacted(Schema.String)
export type Secret = typeof Secret.Type

const Phase = Schema.Literals([
  "editing",
  "submitting",
  "stored",
  "gone",
  "exists",
  "expired",
  "cancelled",
])
export type Phase = typeof Phase.Type

/** A retryable problem shown above the actions while still editing. */
const Notice = Schema.NullOr(Schema.Literals(["unavailable", "failed", "rejected"]))

export const IntakeFormMessage = UiSchema.TaggedEnum({
  ChangedField: { field: Schema.String, value: Secret },
  LeftField: { field: Schema.String },
  ToggledReveal: { field: Schema.String },
  SubmittedForm: {},
  Submitted: { outcome: SubmitOutcomeSchema },
  ClickedCancel: {},
  ReachedExpiry: {},
  HidPage: {},
})
export type IntakeFormMessage = typeof IntakeFormMessage.Type

/** Reported to the host, which may tell the conversation (MCP App). */
export const IntakeFormEvents = UiSchema.TaggedEnum({
  Stored: {},
  Cancelled: {},
})
export type IntakeFormEvents = typeof IntakeFormEvents.Type

export const IntakeFormModel = Schema.Struct({
  values: Schema.Record(Schema.String, Secret),
  revealed: Schema.Array(Schema.String),
  touched: Schema.Array(Schema.String),
  attempted: Schema.Boolean,
  rejected: FieldProblems,
  phase: Phase,
  notice: Notice,
})
export type IntakeFormModel = typeof IntakeFormModel.Type

/**
 * Sends the values to wherever this host stores them. Each host provides its
 * own Layer with `submitSecretLayer`; the args are `Redacted` so the log and
 * a Story see `<redacted>`.
 */
export class SubmitSecret extends Command.Service<SubmitSecret>()("secrets/SubmitSecret", {
  args: { fields: Schema.Record(Schema.String, Secret) },
  success: IntakeFormMessage,
}) {}

/**
 * Builds a host's `SubmitSecret` Layer from a function that submits the
 * values and reports the outcome. The function must not fail: a host maps
 * every failure to `Failed` (or a more precise outcome) itself.
 */
export const submitSecretLayer = <E, R>(
  make: Effect.Effect<
    (fields: Readonly<Record<string, Redacted.Redacted<string>>>) => Effect.Effect<SubmitOutcome>,
    E,
    R
  >,
) =>
  SubmitSecret.toLayer(
    Effect.map(
      make,
      (submit) =>
        ({ fields }: { readonly fields: Readonly<Record<string, Redacted.Redacted<string>>> }) =>
          Effect.map(submit(fields), (outcome) => IntakeFormMessage.Submitted({ outcome })),
    ),
  )

// ---------------------------------------------------------------------------
// Validation (S5 mirrored client-side; the server is authoritative)

/** Length in code points, so a value is never shorter than the server counts it. */
export const codePointLength = (value: string): number => {
  let length = 0
  for (const _ of value) length++
  return length
}

/** The client-side check for one field: `undefined` when it passes. */
export const checkField = (
  sensitive: boolean,
  value: Redacted.Redacted<string>,
): FieldProblem | undefined => {
  const raw = Redacted.value(value)
  if (raw.length === 0) return "required"
  if (sensitive && codePointLength(raw) < MIN_SENSITIVE_LENGTH) return "too_short"
  return undefined
}

const problemText = (problem: FieldProblem, sensitive: boolean): string => {
  switch (problem) {
    case "required":
      return "Enter a value."
    case "too_short":
      return sensitive
        ? `Use at least ${MIN_SENSITIVE_LENGTH} characters. Shorter secrets can't be masked safely.`
        : "This value is too short."
    case "too_long":
      return "This value is too long."
    case "unexpected":
      return "This field wasn't expected. Ask the agent to start a new request."
  }
}

/** The problem a field shows now: a server rejection, else a client check once shown. */
const shownProblem = (
  model: IntakeFormModel,
  field: { readonly name: string; readonly sensitive: boolean },
): FieldProblem | undefined => {
  const rejected = model.rejected[field.name]
  if (rejected !== undefined) return rejected
  if (!model.attempted && !model.touched.includes(field.name)) return undefined
  return checkField(field.sensitive, model.values[field.name] ?? empty)
}

// ---------------------------------------------------------------------------
// Display of hostile text

const BIDI_AND_CONTROL =
  // biome-ignore lint/suspicious/noControlCharactersInRegex: matching them is the point
  /[\u0000-\u0008\u000B-\u001F\u007F-\u009F؜‎‏‪-‮⁦-⁩﻿]/g

/**
 * Makes agent-written text safe to show as text: control, bidi embedding,
 * override and isolate characters become U+FFFD (visible, so an attempt to
 * reorder text shows up instead of working), and very long text is cut.
 */
export const displayText = (
  text: string,
  max: number,
): { readonly text: string; readonly cut: boolean } => {
  const cleaned = text.replace(BIDI_AND_CONTROL, "�")
  const chars = Array.from(cleaned)
  return chars.length > max
    ? { text: `${chars.slice(0, max).join("")}…`, cut: true }
    : { text: cleaned, cut: false }
}

const formatExpiry = (expiresAt: number): string => {
  try {
    return new Date(expiresAt).toLocaleTimeString(undefined, {
      hour: "2-digit",
      minute: "2-digit",
    })
  } catch {
    return "soon"
  }
}

// ---------------------------------------------------------------------------
// The component

const empty = Redacted.make("")

const blankValues = (session: IntakeSession): Record<string, Redacted.Redacted<string>> =>
  Object.fromEntries(session.fields.map((field) => [field.name, empty]))

const FieldInput = Html.ref("IntakeForm.field", "input")
const Outcome = Html.ref("IntakeForm.outcome", "h2")
const NoticeText = Html.ref("IntakeForm.notice", "p")

/** Terminal: the values are dropped and the form is replaced by a result. */
const terminal = (model: IntakeFormModel, phase: Phase): IntakeFormModel => ({
  ...model,
  values: Object.fromEntries(Object.keys(model.values).map((name) => [name, empty])),
  revealed: [],
  phase,
  notice: null,
})

const focusOutcome = HtmlCommand.focus(Outcome, () => Component.noop)
const focusNotice = HtmlCommand.focus(NoticeText, () => Component.noop)

const withoutRejection = (rejected: FieldProblems, field: string): FieldProblems =>
  Object.fromEntries(Object.entries(rejected).filter(([name]) => name !== field))

export const IntakeForm = Html.component({
  name: "IntakeForm",
  props: IntakeSession,
  model: IntakeFormModel,
  message: IntakeFormMessage,
  events: IntakeFormEvents,
}).make({
  init: ($) => ({
    values: blankValues($.props),
    revealed: [],
    touched: [],
    attempted: false,
    rejected: {},
    phase: "editing" as const,
    notice: null,
  }),
  update: {
    ChangedField: ($, { field, value }) =>
      $.model.phase !== "editing" || !Object.hasOwn($.model.values, field)
        ? $.model
        : {
            ...$.model,
            values: { ...$.model.values, [field]: value },
            rejected: withoutRejection($.model.rejected, field),
          },
    LeftField: ($, { field }) =>
      $.model.touched.includes(field) || !Object.hasOwn($.model.values, field)
        ? $.model
        : { ...$.model, touched: [...$.model.touched, field] },
    ToggledReveal: ($, { field }) =>
      $.model.phase !== "editing"
        ? $.model
        : {
            ...$.model,
            revealed: $.model.revealed.includes(field)
              ? $.model.revealed.filter((name) => name !== field)
              : [...$.model.revealed, field],
          },
    SubmittedForm: ($) => {
      if ($.model.phase !== "editing") return $.model
      const attempted = { ...$.model, attempted: true, notice: null }
      const invalid = $.props.fields.some(
        (field) =>
          attempted.rejected[field.name] !== undefined ||
          checkField(field.sensitive, attempted.values[field.name] ?? empty) !== undefined,
      )
      if (invalid) return attempted
      return $.set({ ...attempted, phase: "submitting", revealed: [] }).run(
        SubmitSecret.make({ fields: { ...attempted.values } }),
      )
    },
    Submitted: ($, { outcome }) => {
      if ($.model.phase !== "submitting") return $.model
      switch (outcome._tag) {
        case "Stored":
          return $.set(terminal($.model, "stored"))
            .emit(IntakeFormEvents.Stored())
            .run(focusOutcome)
        case "Gone":
          return $.set(terminal($.model, "gone")).run(focusOutcome)
        case "Exists":
          return $.set(terminal($.model, "exists")).run(focusOutcome)
        case "Rejected": {
          const known = Object.fromEntries(
            Object.entries(outcome.fields).filter(([name]) => Object.hasOwn($.model.values, name)),
          )
          return $.set({
            ...$.model,
            phase: "editing",
            rejected: known,
            notice: "rejected",
          }).run(focusNotice)
        }
        case "Unavailable":
          return $.set({ ...$.model, phase: "editing", notice: "unavailable" }).run(focusNotice)
        case "Failed":
          return $.set({ ...$.model, phase: "editing", notice: "failed" }).run(focusNotice)
      }
    },
    ClickedCancel: ($) =>
      $.model.phase !== "editing"
        ? $.model
        : $.set(terminal($.model, "cancelled"))
            .emit(IntakeFormEvents.Cancelled())
            .run(focusOutcome),
    ReachedExpiry: ($) =>
      $.model.phase !== "editing" ? $.model : $.set(terminal($.model, "expired")).run(focusOutcome),
    HidPage: ($) =>
      $.model.phase === "editing" || $.model.phase === "submitting"
        ? { ...$.model, values: blankValues($.props), revealed: [] }
        : $.model,
  },
  subscriptions: ($) => [
    // Fires once at the expiry time. Keyed on it, so new props restart it.
    $.model.phase === "editing" &&
      Subscription.make("expiry", [$.props.expiresAt], ([expiresAt]) =>
        Stream.fromEffect(
          Effect.gen(function* () {
            const now = yield* Effect.clockWith((clock) => clock.currentTimeMillis)
            yield* Effect.sleep(Math.max(0, expiresAt - now))
            return IntakeFormMessage.ReachedExpiry()
          }),
        ),
      ),
  ],
  view: (h, model) => {
    const session = h.props
    const name = displayText(session.name, 64).text
    const reason = displayText(session.reason, MAX_REASON_DISPLAY)

    const header = h.header
      .class("intake-header")
      .children(
        h.p.class("eyebrow").children("secrets · new secret"),
        h.h1
          .attr("id", h.id("title"))
          .children(
            "Store ",
            h.bdi.class("secret-name").children(name),
            " in your password manager",
          ),
        h.p
          .class("lede")
          .children(
            "What you type here goes straight to your password manager. The AI agent never sees it.",
          ),
      )

    const reasonBlock = h.section
      .class("reason")
      .attr("aria-labelledby", h.id("reason-label"))
      .children(
        h.h2.attr("id", h.id("reason-label")).children("The agent's reason"),
        h.p
          .class("reason-note")
          .children("Written by the AI agent, not by secrets. It may be wrong or misleading."),
        h.blockquote
          .class("reason-text")
          .attr("dir", "auto")
          .children(reason.text === "" ? h.em("(no reason given)") : reason.text),
        reason.cut ? h.p.class("reason-note").children("(Shortened for display.)") : null,
      )

    const overwrite = session.overwrite
      ? h.div
          .class("callout callout-warning")
          .attr("id", h.id("overwrite"))
          .children(
            h.strong("This replaces an existing secret. "),
            "A secret named ",
            h.bdi.class("secret-name").children(name),
            " already exists in your password manager. Saving replaces its values.",
          )
      : null

    if (model.phase !== "editing" && model.phase !== "submitting") {
      return h.main
        .class("intake")
        .attr("aria-labelledby", h.id("title"))
        .children(header, outcomeView(h, model.phase, name))
    }

    const submitting = model.phase === "submitting"

    const field = (spec: { readonly name: string; readonly sensitive: boolean }) => {
      const id = h.id(`field-${spec.name}`)
      const problem = shownProblem(model, spec)
      const revealed = model.revealed.includes(spec.name)
      const value = model.values[spec.name] ?? empty
      const describedBy = [
        spec.sensitive ? h.id(`hint-${spec.name}`) : null,
        problem !== undefined ? h.id(`error-${spec.name}`) : null,
      ]
        .filter((x) => x !== null)
        .join(" ")
      return h.div
        .class("field")
        .key(spec.name)
        .children(
          h.div.class("field-head").children(
            h.label.attr("for", id).children(h.span.class("field-name").children(spec.name)),
            h.span
              .class(spec.sensitive ? "badge badge-secret" : "badge")
              .attr("aria-hidden", "true")
              .children(spec.sensitive ? "secret" : "not secret"),
          ),
          h.div.class("input-row").children(
            h.input
              .ref(FieldInput.at(spec.name))
              .attrs({
                id,
                type: spec.sensitive && !revealed ? "password" : "text",
                autocomplete: spec.sensitive ? "new-password" : "off",
                spellcheck: "false",
                autocapitalize: "off",
                autocorrect: "off",
                "data-1p-ignore": "",
                "data-lpignore": "true",
                required: "",
                "aria-required": "true",
                "aria-invalid": problem !== undefined ? "true" : undefined,
                "aria-describedby": describedBy === "" ? undefined : describedBy,
              })
              .value(Redacted.value(value))
              .disabled(submitting)
              .on("input", ({ value }) =>
                IntakeFormMessage.ChangedField({ field: spec.name, value: Redacted.make(value) }),
              )
              .on("blur", IntakeFormMessage.LeftField({ field: spec.name }))
              // Enter submits. Not through the form's `submit` event: see the
              // note on the form below.
              .on(
                "keydown",
                ({ key, composing }) =>
                  key === "Enter" && !composing ? IntakeFormMessage.SubmittedForm() : undefined,
                { preventDefault: true },
              ),
            spec.sensitive
              ? h.button
                  .class("reveal")
                  .attrs({
                    type: "button",
                    "aria-controls": id,
                    "aria-pressed": revealed ? "true" : "false",
                  })
                  .disabled(submitting)
                  .on("click", IntakeFormMessage.ToggledReveal({ field: spec.name }))
                  .children(
                    revealed ? "Hide" : "Show",
                    h.span.class("visually-hidden").children(` ${spec.name}`),
                  )
              : null,
          ),
          spec.sensitive
            ? h.p
                .class("hint")
                .attr("id", h.id(`hint-${spec.name}`))
                .children(`At least ${MIN_SENSITIVE_LENGTH} characters.`)
            : null,
          problem !== undefined
            ? h.p
                .class("error")
                .attr("id", h.id(`error-${spec.name}`))
                .children(problemText(problem, spec.sensitive))
            : null,
        )
    }

    const notice =
      model.notice === null
        ? null
        : h.p
            .ref(NoticeText)
            .class("callout callout-error")
            .attrs({ role: "alert", tabindex: "-1" })
            .children(noticeText(model.notice))

    return h.main
      .class("intake")
      .attr("aria-labelledby", h.id("title"))
      .children(
        header,
        reasonBlock,
        overwrite,
        h.form
          .class("intake-form")
          .attrs({
            novalidate: "",
            "aria-labelledby": h.id("title"),
            "aria-busy": submitting ? "true" : "false",
          })
          // A sandboxed iframe without `allow-forms` (MCP Apps hosts only have
          // to grant `allow-scripts allow-same-origin`) blocks form submission
          // before `submit` fires, so the button and Enter send the message
          // themselves. The handler stays for any submission that does fire.
          .on("submit", IntakeFormMessage.SubmittedForm())
          .children(
            ...session.fields.map(field),
            notice,
            h.p
              .class("meta")
              .children(
                `This request expires at ${formatExpiry(session.expiresAt)}. `,
                "Nothing is stored until you choose ",
                h.strong(session.overwrite ? "Replace secret" : "Store secret"),
                ".",
              ),
            h.div.class("actions").children(
              h.button
                .class("primary")
                .attrs({
                  type: "button",
                  "aria-describedby": session.overwrite ? h.id("overwrite") : undefined,
                })
                .disabled(submitting)
                .on("click", IntakeFormMessage.SubmittedForm())
                .children(
                  submitting ? "Storing…" : session.overwrite ? "Replace secret" : "Store secret",
                ),
              h.button
                .class("secondary")
                .attr("type", "button")
                .disabled(submitting)
                .on("click", IntakeFormMessage.ClickedCancel())
                .children("Cancel"),
            ),
          ),
        h.p
          .class("visually-hidden")
          .attrs({ role: "status", "aria-live": "polite" })
          .children(submitting ? "Storing the secret…" : ""),
      )
  },
})

const noticeText = (notice: "unavailable" | "failed" | "rejected"): string => {
  switch (notice) {
    case "unavailable":
      return "Your password manager couldn't take the secret right now (it may be locked). Nothing was stored. Unlock it and try again."
    case "failed":
      return "Couldn't reach secrets. Nothing was stored. Try again."
    case "rejected":
      return "Some values weren't accepted. Nothing was stored. Fix the fields marked below."
  }
}

const outcomeView = (
  h: Html.H<IntakeFormMessage>,
  phase: Exclude<Phase, "editing" | "submitting">,
  name: string,
) => {
  const copy = outcomeCopy(phase)
  return h.section
    .class(`outcome outcome-${copy.tone}`)
    .attrs({ role: copy.tone === "success" ? "status" : "alert" })
    .children(
      h.h2.ref(Outcome).attr("tabindex", "-1").children(copy.title),
      h.p.children(copy.before, h.bdi.class("secret-name").children(name), copy.after),
      h.p.class("close-hint").children("You can close this page."),
    )
}

const outcomeCopy = (
  phase: Exclude<Phase, "editing" | "submitting">,
): {
  readonly tone: "success" | "error" | "neutral"
  readonly title: string
  readonly before: string
  readonly after: string
} => {
  switch (phase) {
    case "stored":
      return {
        tone: "success",
        title: "Stored",
        before: "",
        after: " is now in your password manager. The agent can use it, but never see it.",
      }
    case "gone":
      return {
        tone: "error",
        title: "This request is no longer valid",
        before: "The request to store ",
        after:
          " has expired or was already used. Nothing was stored. Ask the agent to make a new request.",
      }
    case "exists":
      return {
        tone: "error",
        title: "A secret with this name already exists",
        before: "Nothing was changed: ",
        after: " is already in your password manager, and this request didn't ask to replace it.",
      }
    case "expired":
      return {
        tone: "neutral",
        title: "This request has expired",
        before: "Nothing was stored for ",
        after: ". Ask the agent to make a new request.",
      }
    case "cancelled":
      return {
        tone: "neutral",
        title: "Cancelled",
        before: "Nothing was stored for ",
        after: ".",
      }
  }
}

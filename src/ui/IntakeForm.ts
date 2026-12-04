/**
 * The intake form: the one component both hosts mount (the localhost page and
 * the MCP App). Hosts differ only in the props they decode and in the Layer
 * they provide for `SubmitSecret` and `CancelSecret` (see `hostLayer`).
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
 * - After a final outcome (stored, gone, exists, expired, cancelled, not
 *   running) and on `HidPage` (hosts send it on `pagehide`: the page is
 *   being unloaded or put in the back/forward cache), the values are dropped
 *   from the Model, which empties the inputs (they are controlled). Switching
 *   to another tab or app (`visibilitychange`) keeps them: the user may be
 *   copying a value from their password manager.
 *
 * Sensitivity (S5): the agent names the fields, the user decides which are
 * secret. Every field starts secret (masked, at least 8 characters); the
 * user can untick "Secret" for a value such as a username, which makes it a
 * plain text field that may be short. The choice is submitted with the value.
 *
 * Hostile text: `name`, field names and `reason` are rendered as text nodes
 * only, after `displayText` replaces control and bidi-override characters,
 * inside elements that isolate their direction.
 */
import { Effect, Layer, Redacted, Schema, Stream } from "effect"
import { Command, Component, Subscription, UiSchema } from "effect/ui"
import { Html, HtmlCommand } from "effect/ui/html"
import { hasUnsafeText } from "../domain/unicode.ts"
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
  "cancelling",
  "stored",
  "gone",
  "exists",
  "expired",
  "cancelled",
  "notRunning",
])
export type Phase = typeof Phase.Type
type FinalPhase = Exclude<Phase, "editing" | "submitting" | "cancelling">

/** A retryable problem shown above the actions while still editing. */
const Notice = Schema.NullOr(Schema.Literals(["unavailable", "unconfirmed", "rejected"]))
type Notice = Exclude<typeof Notice.Type, null>

export const IntakeFormMessage = UiSchema.TaggedEnum({
  ChangedField: { field: Schema.String, value: Secret },
  LeftField: { field: Schema.String },
  ToggledReveal: { field: Schema.String },
  ToggledSecret: { field: Schema.String },
  SubmittedForm: {},
  Submitted: { outcome: SubmitOutcomeSchema },
  ClickedCancel: {},
  FinishedCancel: {},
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
  /** The user's choice per field; every field starts `true` (S5). */
  secret: Schema.Record(Schema.String, Schema.Boolean),
  revealed: Schema.Array(Schema.String),
  touched: Schema.Array(Schema.String),
  attempted: Schema.Boolean,
  rejected: FieldProblems,
  phase: Phase,
  notice: Notice,
  /** An earlier submit was sent without a trustworthy answer: it may have stored. */
  uncertain: Schema.Boolean,
})
export type IntakeFormModel = typeof IntakeFormModel.Type

/** One field as submitted: the value and the user's sensitivity choice. */
export const SubmitField = Schema.Struct({ value: Secret, sensitive: Schema.Boolean })
export type SubmitFields = Readonly<
  Record<string, { readonly value: Redacted.Redacted<string>; readonly sensitive: boolean }>
>

/**
 * Sends the values to wherever this host stores them. The args are
 * `Redacted` so the log and a Story see `<redacted>`.
 */
export class SubmitSecret extends Command.Service<SubmitSecret>()("secrets/SubmitSecret", {
  args: { fields: Schema.Record(Schema.String, SubmitField) },
  success: IntakeFormMessage,
}) {}

/** Ends the session on the server when the user cancels. */
export class CancelSecret extends Command.Service<CancelSecret>()("secrets/CancelSecret", {
  args: { by: Schema.Literal("user") },
  success: IntakeFormMessage,
}) {}

export type SubmitSecretFn = (fields: SubmitFields) => Effect.Effect<SubmitOutcome>
export type CancelSecretFn = () => Effect.Effect<void>

const unconfirmed = SubmitOutcomeSchema.cases.Unconfirmed.make({})

/**
 * A host's Layer for both Commands. `submit` reports the outcome; a failure
 * or defect becomes `Unconfirmed` (the values may have left the page).
 * `cancel` may do anything; the form shows "Cancelled" once it finishes.
 */
export const hostLayer = (host: {
  readonly submit: SubmitSecretFn
  readonly cancel: CancelSecretFn
}): Layer.Layer<SubmitSecret | CancelSecret> =>
  Layer.mergeAll(
    SubmitSecret.toLayer(
      Effect.succeed(({ fields }: { readonly fields: SubmitFields }) =>
        host.submit(fields).pipe(
          Effect.catchCause(() => Effect.succeed(unconfirmed)),
          Effect.map((outcome) => IntakeFormMessage.Submitted({ outcome })),
        ),
      ),
    ),
    CancelSecret.toLayer(
      Effect.succeed(() =>
        host.cancel().pipe(
          Effect.catchCause(() => Effect.void),
          Effect.as(IntakeFormMessage.FinishedCancel()),
        ),
      ),
    ),
  )

// ---------------------------------------------------------------------------
// Validation (S5, S9 mirrored client-side; the server is authoritative)

/** Length in code points, so a value is never shorter than the server counts it. */
export const codePointLength = (value: string): number => {
  let length = 0
  for (const _ of value) length++
  return length
}

/** The client-side check for one field: `undefined` when it passes. */
export const checkField = (
  secret: boolean,
  value: Redacted.Redacted<string>,
): FieldProblem | undefined => {
  const raw = Redacted.value(value)
  if (raw.length === 0) return "required"
  // S9: the same check as the server (`src/domain/unicode.ts`).
  if (hasUnsafeText(raw)) return "invalid_characters"
  if (secret && codePointLength(raw) < MIN_SENSITIVE_LENGTH) return "too_short"
  return undefined
}

const problemText = (problem: FieldProblem): string => {
  switch (problem) {
    case "required":
      return "Enter a value."
    case "too_short":
      return `Use at least ${MIN_SENSITIVE_LENGTH} characters: shorter secrets can't be masked safely. If this value isn't secret (a username, say), untick Secret.`
    case "too_long":
      return "This value is too long."
    case "invalid_characters":
      return "This value contains a character that can't be stored safely (a null character or a broken Unicode character). Remove it and try again."
    case "unexpected":
      return "This field wasn't expected. Ask the agent to start a new request."
  }
}

const isSecret = (model: IntakeFormModel, field: string): boolean => model.secret[field] !== false

/** The problem a field shows now: a server rejection, else a client check once shown. */
const shownProblem = (model: IntakeFormModel, field: string): FieldProblem | undefined => {
  const rejected = model.rejected[field]
  if (rejected !== undefined) return rejected
  if (!model.attempted && !model.touched.includes(field)) return undefined
  return checkField(isSecret(model, field), model.values[field] ?? empty)
}

// ---------------------------------------------------------------------------
// Display of hostile text

const BIDI_AND_CONTROL =
  // oxlint-disable-next-line eslint/no-control-regex -- matching them is the point
  /[\u0000-\u0008\u000B-\u001F\u007F-\u009F\u061C\u200E\u200F\u202A-\u202E\u2066-\u2069\uFEFF]/g

const REPLACEMENT = "\uFFFD"
const ELLIPSIS = "\u2026"

/**
 * Makes agent-written text safe to show as text: control, bidi embedding,
 * override and isolate characters become U+FFFD (visible, so an attempt to
 * reorder text shows up instead of working), and very long text is cut.
 */
export const displayText = (
  text: string,
  max: number,
): { readonly text: string; readonly cut: boolean } => {
  const cleaned = text.replace(BIDI_AND_CONTROL, REPLACEMENT)
  const chars = Array.from(cleaned)
  return chars.length > max
    ? { text: `${chars.slice(0, max).join("")}${ELLIPSIS}`, cut: true }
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
  Object.fromEntries(session.fields.map((field) => [field, empty]))

const FieldInput = Html.ref("IntakeForm.field", "input")
const Outcome = Html.ref("IntakeForm.outcome", "h2")
const NoticeText = Html.ref("IntakeForm.notice", "p")

/** Final: the values are dropped and the form is replaced by a result. */
const final = (model: IntakeFormModel, phase: FinalPhase): IntakeFormModel => ({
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
    secret: Object.fromEntries($.props.fields.map((field) => [field, true])),
    revealed: [],
    touched: [],
    attempted: false,
    rejected: {},
    phase: "editing" as const,
    notice: null,
    uncertain: false,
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
      $.model.phase !== "editing" || !isSecret($.model, field)
        ? $.model
        : {
            ...$.model,
            revealed: $.model.revealed.includes(field)
              ? $.model.revealed.filter((name) => name !== field)
              : [...$.model.revealed, field],
          },
    ToggledSecret: ($, { field }) =>
      $.model.phase !== "editing" || !Object.hasOwn($.model.secret, field)
        ? $.model
        : {
            ...$.model,
            secret: { ...$.model.secret, [field]: !isSecret($.model, field) },
            revealed: $.model.revealed.filter((name) => name !== field),
            rejected: withoutRejection($.model.rejected, field),
          },
    SubmittedForm: ($) => {
      if ($.model.phase !== "editing") return $.model
      const attempted = { ...$.model, attempted: true, notice: null }
      const invalid = $.props.fields.some(
        (field) =>
          attempted.rejected[field] !== undefined ||
          checkField(isSecret(attempted, field), attempted.values[field] ?? empty) !== undefined,
      )
      if (invalid) return attempted
      const fields = Object.fromEntries(
        $.props.fields.map((field) => [
          field,
          { value: attempted.values[field] ?? empty, sensitive: isSecret(attempted, field) },
        ]),
      )
      return $.set({ ...attempted, phase: "submitting", revealed: [] }).run(
        SubmitSecret.make({ fields }),
      )
    },
    Submitted: ($, { outcome }) => {
      if ($.model.phase !== "submitting") return $.model
      switch (outcome._tag) {
        case "Stored":
          return $.set(final($.model, "stored")).emit(IntakeFormEvents.Stored()).run(focusOutcome)
        case "Gone":
          return $.set(final($.model, "gone")).run(focusOutcome)
        case "Exists":
          return $.set(final($.model, "exists")).run(focusOutcome)
        case "NotRunning":
          return $.set(final($.model, "notRunning")).run(focusOutcome)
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
        case "Unconfirmed":
          return $.set({
            ...$.model,
            phase: "editing",
            notice: "unconfirmed",
            uncertain: true,
          }).run(focusNotice)
      }
    },
    ClickedCancel: ($) =>
      $.model.phase !== "editing"
        ? $.model
        : $.set({ ...final($.model, "cancelled"), phase: "cancelling" }).run(
            CancelSecret.make({ by: "user" }),
          ),
    FinishedCancel: ($) =>
      $.model.phase !== "cancelling"
        ? $.model
        : $.set(final($.model, "cancelled")).emit(IntakeFormEvents.Cancelled()).run(focusOutcome),
    ReachedExpiry: ($) =>
      $.model.phase !== "editing" ? $.model : $.set(final($.model, "expired")).run(focusOutcome),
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
        h.p.class("eyebrow").children("secrets \u00B7 new secret"),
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
            "What you type here goes straight to your password manager. The AI agent is never given it.",
          ),
      )

    const reasonBlock = h.section
      .class("reason")
      .attr("aria-labelledby", h.id("reason-label"))
      .children(
        h.h2.attr("id", h.id("reason-label")).children("The agent's reason"),
        h.p
          .class("reason-note")
          .children(
            "Written by the AI agent, not by secrets. It may be wrong or misleading. Don't untick Secret, or type anything other than what this form asks for, because it says so.",
          ),
        h.blockquote
          .class("reason-text")
          .attr("dir", "auto")
          .children(reason.text === "" ? h.em("(no reason given)") : reason.text),
        reason.cut ? h.p.class("reason-note").children("(Shortened for display.)") : null,
      )

    const removed = session.removedFields ?? []
    const overwrite = session.overwrite
      ? h.div
          .class("callout callout-warning")
          .attr("id", h.id("overwrite"))
          .children(
            h.strong("This replaces an existing secret. "),
            "A secret named ",
            h.bdi.class("secret-name").children(name),
            " already exists in your password manager. Saving replaces the whole item: " +
              "afterwards it holds only the fields in this form. ",
            removed.length === 0
              ? "Every other field on the item is removed (none are known from its metadata, " +
                  "which can be incomplete). "
              : `It removes ${removed.length === 1 ? "this field" : "these fields"}: `,
            ...(removed.length === 0
              ? []
              : [
                  ...removed.flatMap((f, i) => {
                    const shown = h.bdi.class("field-name").children(f)
                    return i === 0 ? [shown] : [", ", shown]
                  }),
                  ", and any other field on the item that this form does not ask for (that " +
                    "list comes from the item's metadata and can be incomplete). ",
                ]),
            "1Password keeps the previous version in the item's history.",
          )
      : null

    if (model.phase !== "editing" && model.phase !== "submitting") {
      return h.main
        .class("intake")
        .attr("aria-labelledby", h.id("title"))
        .children(
          header,
          model.phase === "cancelling"
            ? h.p.attrs({ role: "status" }).children("Cancelling\u2026")
            : outcomeView(h, model, model.phase, name),
        )
    }

    const submitting = model.phase === "submitting"

    const field = (fieldName: string) => {
      const id = h.id(`field-${fieldName}`)
      const shownName = displayText(fieldName, 64).text
      const secret = isSecret(model, fieldName)
      const problem = shownProblem(model, fieldName)
      const revealed = secret && model.revealed.includes(fieldName)
      const value = model.values[fieldName] ?? empty
      const describedBy = [
        h.id(`hint-${fieldName}`),
        problem !== undefined ? h.id(`error-${fieldName}`) : null,
      ]
        .filter((x) => x !== null)
        .join(" ")
      return h.div
        .class(secret ? "field" : "field field-plain")
        .key(fieldName)
        .children(
          h.div.class("field-head").children(
            h.label.attr("for", id).children(h.span.class("field-name").children(shownName)),
            h.label
              .class(secret ? "secret-toggle badge badge-secret" : "secret-toggle badge")
              .children(
                h.input
                  .attrs({ type: "checkbox", "aria-describedby": h.id(`hint-${fieldName}`) })
                  .checked(secret)
                  .disabled(submitting)
                  .on("click", IntakeFormMessage.ToggledSecret({ field: fieldName })),
                " Secret",
                h.span.class("visually-hidden").children(` (${shownName})`),
              ),
          ),
          h.div.class("input-row").children(
            h.input
              .ref(FieldInput.at(fieldName))
              .attrs({
                id,
                type: secret && !revealed ? "password" : "text",
                autocomplete: secret ? "new-password" : "off",
                spellcheck: "false",
                autocapitalize: "off",
                autocorrect: "off",
                "data-1p-ignore": "",
                "data-lpignore": "true",
                required: "",
                "aria-required": "true",
                "aria-invalid": problem !== undefined ? "true" : undefined,
                "aria-describedby": describedBy,
              })
              .value(Redacted.value(value))
              .disabled(submitting)
              .on("input", ({ value: typed }) =>
                IntakeFormMessage.ChangedField({ field: fieldName, value: Redacted.make(typed) }),
              )
              .on("blur", IntakeFormMessage.LeftField({ field: fieldName }))
              // Enter submits. Not through the form's `submit` event: see the
              // note on the form below.
              .on(
                "keydown",
                ({ key, composing }) =>
                  key === "Enter" && !composing ? IntakeFormMessage.SubmittedForm() : undefined,
                { preventDefault: true },
              ),
            secret
              ? h.button
                  .class("reveal")
                  .attrs({
                    type: "button",
                    "aria-controls": id,
                    "aria-pressed": revealed ? "true" : "false",
                  })
                  .disabled(submitting)
                  .on("click", IntakeFormMessage.ToggledReveal({ field: fieldName }))
                  .children(
                    revealed ? "Hide" : "Show",
                    h.span.class("visually-hidden").children(` ${shownName}`),
                  )
              : null,
          ),
          h.p
            .class(secret ? "hint" : "hint hint-warning")
            .attr("id", h.id(`hint-${fieldName}`))
            .children(
              secret
                ? `Secret: hidden as you type and masked if a command prints it. At least ${MIN_SENSITIVE_LENGTH} characters.`
                : `Not secret: shown as you type. The agent is still never given it, but if a command prints it and it is shorter than ${MIN_SENSITIVE_LENGTH} characters, the agent can read it in the output. Only for values like a username.`,
            ),
          problem !== undefined
            ? h.p
                .class("error")
                .attr("id", h.id(`error-${fieldName}`))
                .children(problemText(problem))
            : null,
        )
    }

    const notice = model.notice === null ? null : noticeView(h, model.notice, name)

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
                "Nothing is sent until you choose ",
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
                  submitting
                    ? `Storing${ELLIPSIS}`
                    : session.overwrite
                      ? "Replace secret"
                      : "Store secret",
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
          .children(submitting ? `Storing the secret${ELLIPSIS}` : ""),
      )
  },
})

const secretName = (h: Html.H<IntakeFormMessage>, name: string) =>
  h.bdi.class("secret-name").children(name)

const noticeView = (h: Html.H<IntakeFormMessage>, notice: Notice, name: string) => {
  const p = h.p
    .ref(NoticeText)
    .class("callout callout-error")
    .attrs({ role: "alert", tabindex: "-1" })
  switch (notice) {
    case "unavailable":
      return p.children(
        "Your password manager couldn't take the secret right now (it may be locked). Nothing was stored. Unlock it and try again.",
      )
    case "unconfirmed":
      return p.children(
        "Your values were sent, but secrets didn't confirm whether they were stored. Check your password manager for ",
        secretName(h, name),
        " before trying again. Trying again is safe: if it was stored, this page will say the request is no longer valid.",
      )
    case "rejected":
      return p.children(
        "Some values weren't accepted. Nothing was stored. Fix the fields marked below.",
      )
  }
}

/** Shown instead of "Nothing was stored" when an earlier attempt may have stored. */
const uncertainNote = (h: Html.H<IntakeFormMessage>, name: string) =>
  h.p.children(
    "An earlier attempt from this page may have reached secrets: check your password manager for ",
    secretName(h, name),
    " before asking again.",
  )

const outcomeView = (
  h: Html.H<IntakeFormMessage>,
  model: IntakeFormModel,
  phase: FinalPhase,
  name: string,
) => {
  const n = secretName(h, name)
  const uncertain = model.uncertain
  const plain = Object.entries(model.secret)
    .filter(([, secret]) => !secret)
    .map(([field]) => displayText(field, 64).text)
  const tone =
    phase === "stored"
      ? "success"
      : phase === "cancelled" || phase === "expired"
        ? "neutral"
        : "error"
  const section = h.section
    .class(`outcome outcome-${tone}`)
    .attrs({ role: tone === "success" ? "status" : "alert" })
  const heading = (title: string) => h.h2.ref(Outcome).attr("tabindex", "-1").children(title)
  const close = h.p.class("close-hint").children("You can close this page.")
  switch (phase) {
    case "stored":
      return section.children(
        heading("Stored"),
        h.p.children(
          n,
          " is now in your password manager. The agent can use it without ever being given it.",
        ),
        plain.length === 0
          ? null
          : h.p.children(
              `You marked ${plain.join(", ")} as not secret: a value shorter than ${MIN_SENSITIVE_LENGTH} characters there can show up in command output the agent reads.`,
            ),
        close,
      )
    case "gone":
      return section.children(
        heading("This request is no longer valid"),
        h.p.children(
          "The request to store ",
          n,
          uncertain
            ? " has expired or was already used."
            : " has expired or was already used. Nothing from this page was stored. Ask the agent to make a new request.",
        ),
        uncertain ? uncertainNote(h, name) : null,
        close,
      )
    case "exists":
      return section.children(
        heading("A secret with this name already exists"),
        h.p.children(
          "Nothing was changed: ",
          n,
          " is already in your password manager, and this request didn't ask to replace it.",
        ),
        close,
      )
    case "expired":
      return section.children(
        heading("This request has expired"),
        uncertain
          ? uncertainNote(h, name)
          : h.p.children("Nothing was stored for ", n, ". Ask the agent to make a new request."),
        close,
      )
    case "cancelled":
      return section.children(
        heading("Cancelled"),
        uncertain ? uncertainNote(h, name) : h.p.children("Nothing was stored for ", n, "."),
        close,
      )
    case "notRunning":
      return section.children(
        heading("secrets is no longer running"),
        h.p.children(
          "This page checks that it is talking to the secrets tool before it sends anything, and the tool didn't answer. Nothing was sent. If the agent still needs ",
          n,
          ", ask it for a new link.",
        ),
        uncertain ? uncertainNote(h, name) : null,
        close,
      )
  }
}

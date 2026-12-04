/**
 * The intake form: the one component both hosts mount (the localhost page and
 * the MCP App). Browser code. This file holds its state transitions (`init`,
 * `update`, `subscriptions`), the two Commands it runs, and `hostLayer`, the
 * one thing a host provides. Hosts differ only in the props they decode and
 * in that Layer.
 *
 * The rest of the component is in `form/`: the Schemas and definition
 * (`model.ts`), the field checks (`checks.ts`), the display of agent text
 * (`text.ts`, I9) and the view (`view.ts`).
 *
 * Typed values (I9):
 *
 * - Every value is `Redacted` in the Model, in messages and in the Command's
 *   args. A value is unwrapped in exactly two places: to fill its own
 *   `<input>` (`form/view.ts`) and in the host's submit implementation
 *   (`browser/wire.ts`).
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
 */
import { Effect, Layer, Schema, Stream } from "effect"
import { Command, Component, Subscription } from "effect/ui"
import { HtmlCommand } from "effect/ui/html"
import { checkField } from "./form/checks.ts"
import {
  EMPTY_VALUE,
  type FinalPhase,
  IntakeFormDef,
  IntakeFormEvents,
  IntakeFormMessage,
  type IntakeFormModel,
  isSecret,
  NoticeText,
  OutcomeHeading,
  type Secret,
  SubmitField,
  type SubmitFields,
} from "./form/model.ts"
import { intakeFormView } from "./form/view.ts"
import { type FieldProblems, type IntakeFormProps, SubmitOutcome } from "./session.ts"

// ---------------------------------------------------------------------------
// Commands and the host's Layer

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

const unconfirmed = SubmitOutcome.cases.Unconfirmed.make({})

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
// Model helpers

const blankValues = (props: IntakeFormProps): Record<string, Secret> =>
  Object.fromEntries(props.fields.map((field) => [field, EMPTY_VALUE]))

/** Final: the values are dropped and the form is replaced by a result. */
const final = (model: IntakeFormModel, phase: FinalPhase): IntakeFormModel => ({
  ...model,
  values: Object.fromEntries(Object.keys(model.values).map((name) => [name, EMPTY_VALUE])),
  revealed: [],
  phase,
  notice: null,
})

const withoutRejection = (rejected: FieldProblems, field: string): FieldProblems =>
  Object.fromEntries(Object.entries(rejected).filter(([name]) => name !== field))

const focusOutcome = HtmlCommand.focus(OutcomeHeading, () => Component.noop)
const focusNotice = HtmlCommand.focus(NoticeText, () => Component.noop)

// ---------------------------------------------------------------------------
// The component

export const IntakeForm = IntakeFormDef.make({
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
          checkField(isSecret(attempted, field), attempted.values[field] ?? EMPTY_VALUE) !==
            undefined,
      )
      if (invalid) return attempted
      const fields = Object.fromEntries(
        $.props.fields.map((field) => [
          field,
          { value: attempted.values[field] ?? EMPTY_VALUE, sensitive: isSecret(attempted, field) },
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
  view: intakeFormView,
})

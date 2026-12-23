/**
 * The intake form's state transitions: `initialModel` and the pure `update`,
 * from a Model and a message to the next Model and the effects it asks for
 * (`FormEffect`: submit, cancel, focus, emit), which `store.ts` runs. No
 * React, no DOM, no I/O. Browser code.
 *
 * Typed values (I9):
 *
 * - Every value is `Redacted` in the Model, in messages and in the submit
 *   effect. A value is unwrapped to be written to its own `<input>` or
 *   `<textarea>` (`valueControl.tsx`), to count a multi-line value's lines
 *   (`viewState.ts`), to check it and put it in canonical form (`checks.ts`),
 *   and in the host's submit implementation (`../browser/wire.ts`). Nowhere
 *   is it shown while hidden.
 * - After a final outcome (stored, confirming, declined, failed, gone,
 *   exists, expired, cancelled, not running) and on `HidPage` (hosts send it
 *   on `pagehide`: the page is being unloaded or put in the back/forward
 *   cache), the values are dropped from the Model, and `../browser/mount.tsx`
 *   empties the text controls at once. Switching to another tab or app
 *   (`visibilitychange`) keeps them: the user may be copying a value from
 *   their password manager.
 *
 * Values of several lines (I9): a field starts as a single-line `<input>`,
 * which would drop a pasted value's line breaks without a word. So a paste
 * whose text has a line break before its end is taken by the view: the
 * field's value becomes the canonical form of the pasted text (LF line
 * endings, one final LF, `domain/lines.ts`), replacing what was there, and
 * the field becomes a multi-line field (`PastedLines`, the only message that
 * carries pasted text). While secret and hidden it shows only a summary row
 * ("Hidden value, N lines", Reveal, Clear) and no text control at all;
 * revealed, or not secret, a `<textarea>`. It stays multi-line while edited
 * until "Clear" empties it (`ClearedField`) and makes it one line again; the
 * submit sends the canonical value (a single-line one if it was edited down
 * to one line). A field in link mode stays one line: a paste of several
 * lines there is refused (`PastedLinesIntoReference`) until the field is
 * edited. Only a paste is checked: text dropped into a field is not.
 *
 * Sensitivity (S5): the agent names the fields, the user decides which are
 * secret. Every field starts secret (masked, at least 8 characters); the
 * user can untick "Secret" for a value such as a username, which makes it a
 * plain text field that may be short. The choice is submitted with the value.
 *
 * Links (L2), only when the props carry a link offer: when a field's text
 * starts with the offer's prefix, the user must choose "link" or "value";
 * nothing is preselected and submit is blocked until they do. Editing the
 * text so it no longer starts with the prefix drops the choice. A field is
 * sent as `{ reference }` only in link mode, never inferred from the text.
 * A reference is a typed value for I9: `Redacted`, cleared like the others.
 *
 * Where and for how long (I11), only when the props carry a `storage` offer
 * (`storage.ts`): the offer's default store and each default lifetime start
 * selected; the user may pick another offered store and, for a store that
 * expires, another listed lifetime; anything else is ignored. The submit
 * carries the choice. Linking follows the selected store: picking a store
 * that takes no links drops every link choice. The choice is not a typed
 * value and is kept on `HidPage`.
 */
import type { FieldProblems, IntakeFormProps, SubmitOutcome } from "../session.ts"
import { checkEntry, fieldMode, matchesLinkPrefix, submittedValue } from "./checks.ts"
import {
  EMPTY_VALUE,
  type FinalPhase,
  type FocusTarget,
  FormEffect,
  IntakeFormEvent,
  type IntakeFormMessage,
  type IntakeFormModel,
  isSecret,
  own,
  type Secret,
  type SubmitEntry,
  valueIn,
} from "./model.ts"
import {
  canChooseLifetime,
  canChooseStore,
  initialStorage,
  linkOfferFor,
  submitStorage,
} from "./storage.ts"

/** The next Model, and what else has to happen. */
export interface Next {
  readonly model: IntakeFormModel
  readonly effects: ReadonlyArray<FormEffect>
}

const next = (model: IntakeFormModel, ...effects: ReadonlyArray<FormEffect>): Next => ({
  model,
  effects,
})

const focus = (target: FocusTarget): FormEffect => FormEffect.Focus({ target })
const FOCUS_OUTCOME = focus({ on: "outcome" })
const FOCUS_NOTICE = focus({ on: "notice" })

const blankValues = (props: IntakeFormProps): Record<string, Secret> =>
  Object.fromEntries(props.fields.map((field) => [field, EMPTY_VALUE]))

export const initialModel = (props: IntakeFormProps): IntakeFormModel => ({
  values: blankValues(props),
  written: {},
  secret: Object.fromEntries(props.fields.map((field) => [field, true])),
  mode: {},
  revealed: [],
  touched: [],
  attempted: false,
  rejected: {},
  multiline: [],
  refusedPaste: [],
  announced: null,
  phase: "editing",
  notice: null,
  uncertain: false,
  ...initialStorage(props),
  storedUntil: null,
})

/** Final: the values are dropped and the form is replaced by a result. */
const final = (model: IntakeFormModel, phase: FinalPhase): IntakeFormModel => ({
  ...model,
  values: Object.fromEntries(Object.keys(model.values).map((name) => [name, EMPTY_VALUE])),
  revealed: [],
  multiline: [],
  refusedPaste: [],
  announced: null,
  phase,
  notice: null,
})

const without = <A>(record: Readonly<Record<string, A>>, field: string): Record<string, A> =>
  Object.fromEntries(Object.entries(record).filter(([name]) => name !== field))

const minus = (names: ReadonlyArray<string>, field: string): ReadonlyArray<string> =>
  names.filter((name) => name !== field)

/** L2: problems that only a link can cause, dropped when the store changes. */
const LINK_PROBLEMS: ReadonlyArray<string> = ["invalid_reference", "link_not_allowed"]

const withoutLinkProblems = (rejected: FieldProblems): FieldProblems =>
  Object.fromEntries(
    Object.entries(rejected).filter(([, problem]) => !LINK_PROBLEMS.includes(problem)),
  )

/** The fields that keep the form from being submitted, in the order they are drawn, and why. */
const problems = (props: IntakeFormProps, model: IntakeFormModel) => {
  const link = linkOfferFor(props, model)
  return props.fields.flatMap((field) => {
    const problem = own(model.rejected, field) ?? checkEntry(link, model, field)
    return problem === undefined ? [] : [{ field, problem }]
  })
}

/** The focus goes to what the user has to change: a control's name and its error are read out there. */
const focusProblem = ({ field, problem }: ReturnType<typeof problems>[number]): FormEffect =>
  focus({ on: problem === "undecided" ? "choice" : "field", field })

const submitted = (
  props: IntakeFormProps,
  model: IntakeFormModel,
  outcome: SubmitOutcome,
): Next => {
  switch (outcome._tag) {
    case "Stored": {
      // I2: an expiry the server reports, only for the store the user chose.
      const storedUntil =
        outcome.provider === undefined || outcome.provider === model.provider
          ? (outcome.storedUntil ?? null)
          : null
      return next(
        { ...final(model, "stored"), storedUntil },
        FormEffect.Emit({ event: IntakeFormEvent.Stored() }),
        FOCUS_OUTCOME,
      )
    }
    case "Gone":
      return next(final(model, "gone"), FOCUS_OUTCOME)
    case "Exists":
      return next(final(model, "exists"), FOCUS_OUTCOME)
    case "NotRunning":
      return next(final(model, "notRunning"), FOCUS_OUTCOME)
    case "Confirming":
      return next(
        final(model, "confirming"),
        FormEffect.Emit({ event: IntakeFormEvent.Confirming() }),
        FOCUS_OUTCOME,
      )
    case "Declined":
      return next(final(model, "declined"), FOCUS_OUTCOME)
    case "Failed":
      return next(final(model, "failed"), FOCUS_OUTCOME)
    case "Rejected": {
      const rejected = Object.fromEntries(
        Object.entries(outcome.fields).filter(([name]) => Object.hasOwn(model.values, name)),
      )
      const refused: IntakeFormModel = { ...model, phase: "editing", rejected, notice: "rejected" }
      // The notice is an alert, so it is announced wherever the focus goes.
      const first = problems(props, refused)[0]
      return next(refused, first === undefined ? FOCUS_NOTICE : focusProblem(first))
    }
    case "Unavailable":
      return next({ ...model, phase: "editing", notice: "unavailable" }, FOCUS_NOTICE)
    case "Unconfirmed":
      return next(
        { ...model, phase: "editing", notice: "unconfirmed", uncertain: true },
        FOCUS_NOTICE,
      )
  }
}

/** Taken in more phases than `editing`, or in another one. */
type LaterMessage = "Submitted" | "FinishedCancel" | "LeftField" | "HidPage"

/** Every other message: taken only while editing. */
const edited = (
  props: IntakeFormProps,
  model: IntakeFormModel,
  message: Exclude<IntakeFormMessage, { readonly _tag: LaterMessage }>,
): Next => {
  if ("field" in message && !Object.hasOwn(model.values, message.field)) return next(model)
  switch (message._tag) {
    case "ChangedField": {
      const { field, value } = message
      return next({
        ...model,
        values: { ...model.values, [field]: value },
        // L2: text that no longer starts with the prefix drops the choice.
        mode: matchesLinkPrefix(linkOfferFor(props, model), value)
          ? model.mode
          : without(model.mode, field),
        rejected: without(model.rejected, field),
        // I9: a multi-line field stays one while edited.
        refusedPaste: minus(model.refusedPaste, field),
        announced: null,
      })
    }
    case "PastedLines": {
      const { field, value } = message
      // I9: a reference is one line (the view never sends this for a field in link mode).
      if (fieldMode(linkOfferFor(props, model), model, field) === "link") return next(model)
      return next(
        {
          ...model,
          values: { ...model.values, [field]: value },
          mode: without(model.mode, field),
          rejected: without(model.rejected, field),
          multiline: model.multiline.includes(field)
            ? model.multiline
            : [...model.multiline, field],
          refusedPaste: minus(model.refusedPaste, field),
          // A pasted secret starts hidden: no text control holds it.
          revealed: minus(model.revealed, field),
          announced: { on: "pasted", field },
        },
        focus({ on: "field", field }),
      )
    }
    case "PastedLinesIntoReference":
      return model.refusedPaste.includes(message.field)
        ? next(model)
        : next({ ...model, refusedPaste: [...model.refusedPaste, message.field] })
    case "ClearedField": {
      const { field } = message
      return next(
        {
          ...model,
          values: { ...model.values, [field]: EMPTY_VALUE },
          mode: without(model.mode, field),
          rejected: without(model.rejected, field),
          multiline: minus(model.multiline, field),
          refusedPaste: minus(model.refusedPaste, field),
          revealed: minus(model.revealed, field),
          announced: null,
        },
        focus({ on: "field", field }),
      )
    }
    case "ToggledReveal": {
      const { field } = message
      if (!isSecret(model, field)) return next(model)
      return next({
        ...model,
        revealed: model.revealed.includes(field)
          ? minus(model.revealed, field)
          : [...model.revealed, field],
        announced: null,
      })
    }
    case "ToggledSecret": {
      const { field } = message
      return next({
        ...model,
        secret: { ...model.secret, [field]: !isSecret(model, field) },
        revealed: minus(model.revealed, field),
        rejected: without(model.rejected, field),
        announced: null,
      })
    }
    case "ChoseMode": {
      const { field, mode } = message
      if (!matchesLinkPrefix(linkOfferFor(props, model), valueIn(model, field))) {
        return next(model)
      }
      return next({
        ...model,
        mode: { ...model.mode, [field]: mode },
        revealed: minus(model.revealed, field),
        rejected: without(model.rejected, field),
        announced: null,
      })
    }
    case "ChoseStore": {
      if (!canChooseStore(props, message.provider)) return next(model)
      const chosen: IntakeFormModel = { ...model, provider: message.provider, announced: null }
      // L2: a store without links takes every link choice (and its rejections) away.
      return next(
        linkOfferFor(props, chosen) !== undefined
          ? chosen
          : { ...chosen, mode: {}, rejected: withoutLinkProblems(chosen.rejected) },
      )
    }
    case "ChoseLifetime":
      return model.provider === null || !canChooseLifetime(props, model, message.seconds)
        ? next(model)
        : next({
            ...model,
            lifetimes: { ...model.lifetimes, [model.provider]: message.seconds },
          })
    case "SubmittedForm": {
      const attempted: IntakeFormModel = { ...model, attempted: true, notice: null }
      const refusing = problems(props, attempted)
      if (refusing[0] !== undefined) {
        // Announced too: after Enter in the field, the focus is already there.
        const announced = { on: "refused", fields: refusing.length } as const
        return next({ ...attempted, announced }, focusProblem(refusing[0]))
      }
      const link = linkOfferFor(props, model)
      // L2: `{ reference }` only for a field the user put in link mode.
      const entry = (field: string): SubmitEntry =>
        fieldMode(link, attempted, field) === "link"
          ? { reference: valueIn(attempted, field) }
          : // I9: a multi-line field's value in canonical form.
            { value: submittedValue(attempted, field), sensitive: isSecret(attempted, field) }
      const fields = Object.fromEntries(props.fields.map((field) => [field, entry(field)]))
      const storage = submitStorage(props, model)
      return next(
        { ...attempted, phase: "submitting", revealed: [], announced: null },
        FormEffect.Submit(storage === undefined ? { fields } : { fields, storage }),
      )
    }
    case "ClickedCancel":
      return next({ ...final(model, "cancelled"), phase: "cancelling" }, FormEffect.Cancel())
    case "ReachedExpiry":
      return next(final(model, "expired"), FOCUS_OUTCOME)
  }
}

/**
 * `after` with `written` counted up for every field whose value `message`
 * changed, but for the one the user typed it into.
 */
const countWritten = (
  before: IntakeFormModel,
  after: IntakeFormModel,
  message: IntakeFormMessage,
): IntakeFormModel => {
  if (after.values === before.values) return after
  const typed = message._tag === "ChangedField" ? message.field : undefined
  const changed = Object.keys(after.values).filter(
    (field) => field !== typed && valueIn(after, field) !== valueIn(before, field),
  )
  if (changed.length === 0) return after
  const counts = changed.map((field) => [field, (own(before.written, field) ?? 0) + 1] as const)
  return { ...after, written: { ...before.written, ...Object.fromEntries(counts) } }
}

const step = (props: IntakeFormProps, model: IntakeFormModel, message: IntakeFormMessage): Next => {
  switch (message._tag) {
    case "Submitted":
      return model.phase === "submitting" ? submitted(props, model, message.outcome) : next(model)
    case "FinishedCancel":
      return model.phase === "cancelling"
        ? next(
            final(model, "cancelled"),
            FormEffect.Emit({ event: IntakeFormEvent.Cancelled() }),
            FOCUS_OUTCOME,
          )
        : next(model)
    case "LeftField":
      return model.touched.includes(message.field) || !Object.hasOwn(model.values, message.field)
        ? next(model)
        : next({ ...model, touched: [...model.touched, message.field] })
    case "HidPage":
      return model.phase === "editing" || model.phase === "submitting"
        ? // L2: the choices go with the text they were made for.
          next({
            ...model,
            values: blankValues(props),
            mode: {},
            revealed: [],
            multiline: [],
            refusedPaste: [],
            announced: null,
          })
        : next(model)
    default:
      return model.phase === "editing" ? edited(props, model, message) : next(model)
  }
}

/**
 * The next Model for `message`, and the effects it asks for. A message that
 * does not apply returns the same Model and no effect.
 */
export const update = (
  props: IntakeFormProps,
  model: IntakeFormModel,
  message: IntakeFormMessage,
): Next => {
  const { model: after, effects } = step(props, model, message)
  return { model: countWritten(model, after, message), effects }
}

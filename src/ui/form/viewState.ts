/**
 * What React is given to draw: everything the form shows, and no typed value,
 * not even as `Redacted` (I9). Pure. Browser code.
 *
 * React keeps what it is given: the props and the hook state of the current
 * render and of the one before it, for as long as the component is mounted.
 * With the Model in them, the values of an ended form would stay in memory
 * though the Model itself no longer has them. So the Model stays in
 * `store.ts`, and what a part of the view needs to know about a value is
 * worked out here: how its field is handled, its problem, its line count. The
 * text itself goes only from the store to its own control (`valueControl.tsx`).
 */
import { Redacted } from "effect"
import { lineCount } from "../../domain/lines.ts"
import type { IntakeFormProps } from "../session.ts"
import {
  type ClientProblem,
  type FieldMode,
  fieldMode,
  isMultilineField,
  shownProblem,
} from "./checks.ts"
import { type IntakeFormModel, isSecret, own, valueIn } from "./model.ts"
import { linkOfferFor } from "./storage.ts"
import { MULTILINE_TEXT, refusedText } from "./text.ts"

/** One field, as it is drawn. */
export interface FieldView {
  readonly name: string
  readonly mode: FieldMode
  /** I9: a multi-line field: a summary row while hidden, a textarea otherwise. */
  readonly multiline: boolean
  /** S5: whether it is hidden and checked as a secret. Never in link mode: a reference is no value. */
  readonly secret: boolean
  readonly revealed: boolean
  /** The value's line count; 1 for a single-line field. */
  readonly lines: number
  readonly problem: ClientProblem | undefined
  /** Changes when the control has to be given its text again: see `IntakeFormModel.written`. */
  readonly written: number
}

export interface ViewState extends Pick<
  IntakeFormModel,
  "phase" | "notice" | "uncertain" | "provider" | "lifetimes" | "storedUntil"
> {
  readonly fields: ReadonlyArray<FieldView>
  /** L1: whether what is submitted carries a link: the user then has a prompt to answer. */
  readonly linking: boolean
  /**
   * What the live region says. I9: after a paste of several lines the line
   * count only, after a refused submit how many fields have a problem.
   */
  readonly announcement: string
  /** S5: the fields the user marked as not secret and did not link. */
  readonly notSecret: ReadonlyArray<string>
}

const linesIn = (model: IntakeFormModel, field: string): number =>
  isMultilineField(model, field) ? lineCount(Redacted.value(valueIn(model, field))) : 1

const announcement = (model: IntakeFormModel): string => {
  const { announced } = model
  if (announced === null) return ""
  if (announced.on === "refused") return refusedText(announced.fields)
  const { field } = announced
  if (!isMultilineField(model, field)) return ""
  const lines = linesIn(model, field)
  return isSecret(model, field) && !model.revealed.includes(field)
    ? MULTILINE_TEXT.pastedHidden(lines)
    : MULTILINE_TEXT.pastedShown(lines)
}

export const viewState = (session: IntakeFormProps, model: IntakeFormModel): ViewState => {
  const { phase, notice, uncertain, provider, lifetimes, storedUntil } = model
  const link = linkOfferFor(session, model)
  const fields = session.fields.map((name): FieldView => {
    const mode = fieldMode(link, model, name)
    const secret = mode !== "link" && isSecret(model, name)
    return {
      name,
      mode,
      multiline: isMultilineField(model, name),
      secret,
      revealed: secret && model.revealed.includes(name),
      lines: linesIn(model, name),
      problem: shownProblem(link, model, name),
      written: own(model.written, name) ?? 0,
    }
  })
  return {
    phase,
    notice,
    uncertain,
    provider,
    lifetimes,
    storedUntil,
    fields,
    linking: phase === "submitting" && fields.some((field) => field.mode === "link"),
    announcement: announcement(model),
    notSecret: session.fields.filter(
      (name) => !isSecret(model, name) && own(model.mode, name) !== "link",
    ),
  }
}

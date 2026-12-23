/**
 * The intake form's vocabulary: its Model, the messages that change it, the
 * effects a change can ask for, and the events a host hears. Plain data and
 * types; no React, no DOM, no I/O. Browser code (bundled into both
 * documents).
 *
 * I9: every typed value is `Redacted` in the Model, in messages and in
 * effects, so printing or serializing any of them shows `<redacted>`. React
 * is given none of them: it draws a `ViewState` (`viewState.ts`), which has
 * no value in it.
 *
 * `update.ts` is the only code that turns one Model into the next, `store.ts`
 * holds the Model and runs the effects, `../IntakeForm.tsx` draws the view
 * state. A field's name may be `constructor`, so an object that has field
 * names as keys is read with `own`.
 */
import { Data, Redacted } from "effect"
import type { ProviderId } from "../../domain/storage.ts"
import type { FieldProblems, SubmitOutcome, SubmitStorage } from "../session.ts"

/** A typed value. */
export type Secret = Redacted.Redacted<string>

/** The value of an empty field. */
export const EMPTY_VALUE: Secret = Redacted.make("")

export type Phase =
  | "editing"
  | "submitting"
  | "cancelling"
  | "stored"
  | "gone"
  | "exists"
  | "expired"
  | "cancelled"
  | "notRunning"
  | "confirming"
  | "declined"
  | "failed"

/** A phase that replaces the form with a result; the values are gone by then. */
export type FinalPhase = Exclude<Phase, "editing" | "submitting" | "cancelling">

/** A retryable problem shown above the actions while still editing. */
export type Notice = "unavailable" | "unconfirmed" | "rejected"

/** L2: what the user says a text that starts with the link prefix is. */
export type LinkChoice = "value" | "link"

export type IntakeFormMessage = Data.TaggedEnum<{
  ChangedField: { readonly field: string; readonly value: Secret }
  /**
   * I9: text of several lines was pasted into a value field: `value` is its
   * canonical form (`domain/lines.ts`), which replaces the field's value and
   * makes it a multi-line field. The only message that carries pasted text.
   */
  PastedLines: { readonly field: string; readonly value: Secret }
  /**
   * I9: a paste of several lines into a field in link mode was refused (a
   * reference is one line). The message carries no text.
   */
  PastedLinesIntoReference: { readonly field: string }
  /** I9: "Clear": the field is emptied and is a single-line field again. */
  ClearedField: { readonly field: string }
  LeftField: { readonly field: string }
  ToggledReveal: { readonly field: string }
  ToggledSecret: { readonly field: string }
  ChoseMode: { readonly field: string; readonly mode: LinkChoice }
  /** I11: the user picked a store (taken only for an offered one). */
  ChoseStore: { readonly provider: ProviderId }
  /** I11: the user picked a lifetime (taken only for one the form lists). */
  ChoseLifetime: { readonly seconds: number }
  SubmittedForm: {}
  Submitted: { readonly outcome: SubmitOutcome }
  ClickedCancel: {}
  FinishedCancel: {}
  ReachedExpiry: {}
  HidPage: {}
}>
export const IntakeFormMessage = Data.taggedEnum<IntakeFormMessage>()

/** Reported to the host, which may tell the conversation (MCP App). */
export type IntakeFormEvent = Data.TaggedEnum<{
  Stored: {}
  Cancelled: {}
  /** A submit with a link was accepted; it is stored only if the user approves (L1). */
  Confirming: {}
}>
export const IntakeFormEvent = Data.taggedEnum<IntakeFormEvent>()

/** A change that assistive technology would not notice by itself. */
export type Announcement =
  /** I9: a paste of several lines into `field` was taken. */
  | { readonly on: "pasted"; readonly field: string }
  /** The form refused a submit: how many fields have a problem. */
  | { readonly on: "refused"; readonly fields: number }

export interface IntakeFormModel {
  readonly values: Readonly<Record<string, Secret>>
  /**
   * How often a field's value changed other than by typing in its own control
   * (a paste of several lines, "Clear", a final outcome, a hidden page): the
   * control then has to be given its text again, and only then, so it is never
   * overwritten with an older text than it has. Absent means never.
   */
  readonly written: Readonly<Record<string, number>>
  /** The user's choice per field; every field starts `true` (S5). */
  readonly secret: Readonly<Record<string, boolean>>
  /**
   * L2: the user's choice for a field whose text starts with the link prefix.
   * Absent means undecided: there is no default, and the entry is dropped as
   * soon as the text no longer starts with the prefix.
   */
  readonly mode: Readonly<Record<string, LinkChoice>>
  readonly revealed: ReadonlyArray<string>
  readonly touched: ReadonlyArray<string>
  readonly attempted: boolean
  readonly rejected: FieldProblems
  /**
   * I9: multi-line fields (a value of several lines was pasted): a summary
   * row while hidden, a textarea otherwise. A field stays one until cleared.
   */
  readonly multiline: ReadonlyArray<string>
  /** I9: link-mode fields whose last paste was refused for having several lines, until edited. */
  readonly refusedPaste: ReadonlyArray<string>
  /** What is announced to assistive technology, if anything, until the next edit. */
  readonly announced: Announcement | null
  readonly phase: Phase
  readonly notice: Notice | null
  /** An earlier submit was sent without a trustworthy answer: it may have stored. */
  readonly uncertain: boolean
  /** I11: the selected store; `null` exactly when the session offers no choice. */
  readonly provider: ProviderId | null
  /** I11: the selected lifetime (seconds) per expiring store; starts at each default. */
  readonly lifetimes: Readonly<Record<string, number>>
  /** I2: when a stored secret expires, if the server's result said (epoch ms). */
  readonly storedUntil: number | null
}

/** What `record` itself has for `field`, never what it inherits (`constructor`). */
export const own = <A>(record: Readonly<Record<string, A>>, field: string): A | undefined =>
  Object.hasOwn(record, field) ? record[field] : undefined

/** The value `field` has now. */
export const valueIn = (model: IntakeFormModel, field: string): Secret =>
  own(model.values, field) ?? EMPTY_VALUE

/** Whether the user keeps `field` secret (S5: the default). */
export const isSecret = (model: IntakeFormModel, field: string): boolean =>
  own(model.secret, field) !== false

/** I9: whether the Model holds any typed text. */
export const holdsValue = (model: IntakeFormModel): boolean =>
  Object.values(model.values).some((value) => Redacted.value(value) !== "")

/**
 * One field as submitted: the value and the user's sensitivity choice, or
 * (L2: only when the user chose "link") the reference. Both stay `Redacted`
 * (I9).
 */
export type SubmitEntry =
  | { readonly value: Secret; readonly sensitive: boolean }
  | { readonly reference: Secret }
export type SubmitFields = Readonly<Record<string, SubmitEntry>>

/** What the form moves the keyboard focus to after a change. */
export type FocusTarget =
  /** The result heading, when a final outcome replaces the form. */
  | { readonly on: "outcome" }
  /** The notice above the actions, when a problem appears that is no field's. */
  | { readonly on: "notice" }
  /**
   * The field's control, whichever it has now (I9): its single-line input;
   * for a value of several lines its summary row (which takes a paste) or,
   * revealed or not secret, its textarea. After such a paste, after "Clear",
   * and when a submit was refused because of the field.
   */
  | { readonly on: "field"; readonly field: string }
  /** L2: the first option of the field's link choice. Focusing it chooses nothing. */
  | { readonly on: "choice"; readonly field: string }

/** What a change asks for beside the next Model. Data only: `store.ts` runs it. */
export type FormEffect = Data.TaggedEnum<{
  /**
   * Sends the values to wherever the host stores them. `storage` (I11) is
   * the user's store and lifetime choice, present exactly when the session
   * offers one.
   */
  Submit: { readonly fields: SubmitFields; readonly storage?: SubmitStorage }
  /** Ends the session on the server: the user cancelled. */
  Cancel: {}
  Focus: { readonly target: FocusTarget }
  Emit: { readonly event: IntakeFormEvent }
}>
export const FormEffect = Data.taggedEnum<FormEffect>()

/**
 * The intake form's definition: its Schemas (Model, messages, events) and the
 * element refs `update` focuses. Browser code (bundled into both documents);
 * no DOM access, no I/O.
 *
 * I9: every typed value is `Redacted` in the Model and in messages, so the
 * message log and devtools show `<redacted>`. A `Redacted` in the Model also
 * keeps the whole state out of `history.state` and server page state (we use
 * neither).
 *
 * The component is written in pieces (Effect UI's `Def` pattern): `view.ts`
 * is typed against `IntakeFormDef`, and `../IntakeForm.ts` finishes it with
 * `init`, `update` and `subscriptions`.
 */
import { Redacted, Schema } from "effect"
import { UiSchema } from "effect/ui"
import { Html } from "effect/ui/html"
import { PROVIDER_IDS } from "../../domain/storage.ts"
import { FieldProblems, IntakeFormProps, SubmitOutcome } from "../session.ts"

/** I11: a store id, as the form's choice carries it. */
const ProviderIdSchema = Schema.Literals(PROVIDER_IDS)

/** A typed value. */
export const Secret = Schema.Redacted(Schema.String)
export type Secret = typeof Secret.Type

/** The value of an empty field. */
export const EMPTY_VALUE: Secret = Redacted.make("")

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
  "confirming",
  "declined",
  "failed",
])
export type Phase = typeof Phase.Type

/** A phase that replaces the form with a result; the values are gone by then. */
export type FinalPhase = Exclude<Phase, "editing" | "submitting" | "cancelling">

/** A retryable problem shown above the actions while still editing. */
const Notice = Schema.NullOr(Schema.Literals(["unavailable", "unconfirmed", "rejected"]))
export type Notice = Exclude<typeof Notice.Type, null>

export const IntakeFormMessage = UiSchema.TaggedEnum({
  ChangedField: { field: Schema.String, value: Secret },
  /**
   * I9: text of several lines was pasted into a value field: `value` is its
   * canonical form (`domain/lines.ts`), which replaces the field's value and
   * makes it a multi-line field. The only message that carries pasted text.
   */
  PastedLines: { field: Schema.String, value: Secret },
  /**
   * I9: a paste of several lines into a field in link mode was refused (a
   * reference is one line). The message carries no text.
   */
  PastedLinesIntoReference: { field: Schema.String },
  /** I9: "Clear": the field is emptied and is a single-line field again. */
  ClearedField: { field: Schema.String },
  LeftField: { field: Schema.String },
  ToggledReveal: { field: Schema.String },
  ToggledSecret: { field: Schema.String },
  ChoseMode: { field: Schema.String, mode: Schema.Literals(["value", "link"]) },
  /** I11: the user picked a store (taken only for an offered one). */
  ChoseStore: { provider: ProviderIdSchema },
  /** I11: the user picked a lifetime (taken only for one the form lists). */
  ChoseLifetime: { seconds: Schema.Int },
  SubmittedForm: {},
  Submitted: { outcome: SubmitOutcome },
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
  /** A submit with a link was accepted; it is stored only if the user approves (L1). */
  Confirming: {},
})
export type IntakeFormEvents = typeof IntakeFormEvents.Type

export const IntakeFormModel = Schema.Struct({
  values: Schema.Record(Schema.String, Secret),
  /** The user's choice per field; every field starts `true` (S5). */
  secret: Schema.Record(Schema.String, Schema.Boolean),
  /**
   * L2: the user's choice for a field whose text starts with the link prefix.
   * Absent means undecided: there is no default, and the entry is dropped as
   * soon as the text no longer starts with the prefix.
   */
  mode: Schema.Record(Schema.String, Schema.Literals(["value", "link"])),
  revealed: Schema.Array(Schema.String),
  touched: Schema.Array(Schema.String),
  attempted: Schema.Boolean,
  rejected: FieldProblems,
  /**
   * I9: multi-line fields (a value of several lines was pasted): a summary
   * row while hidden, a textarea otherwise. A field stays one until cleared.
   */
  multiline: Schema.Array(Schema.String),
  /** I9: link-mode fields whose last paste was refused for having several lines, until edited. */
  refusedPaste: Schema.Array(Schema.String),
  /** I9: the field whose paste of several lines is announced to assistive technology, if any. */
  announced: Schema.NullOr(Schema.String),
  phase: Phase,
  notice: Notice,
  /** An earlier submit was sent without a trustworthy answer: it may have stored. */
  uncertain: Schema.Boolean,
  /** I11: the selected store; `null` exactly when the session offers no choice. */
  provider: Schema.NullOr(ProviderIdSchema),
  /** I11: the selected lifetime (seconds) per expiring store; starts at each default. */
  lifetimes: Schema.Record(Schema.String, Schema.Int),
  /** I2: when a stored secret expires, if the server's result said (epoch ms). */
  storedUntil: Schema.NullOr(Schema.Finite),
})
export type IntakeFormModel = typeof IntakeFormModel.Type

/** Whether the user keeps `field` secret (S5: the default). */
export const isSecret = (model: IntakeFormModel, field: string): boolean =>
  model.secret[field] !== false

/**
 * One field as submitted: the value and the user's sensitivity choice, or
 * (L2: only when the user chose "link") the reference. Both stay `Redacted`
 * (I9).
 */
export const SubmitField = Schema.Union([
  Schema.Struct({ value: Secret, sensitive: Schema.Boolean }),
  Schema.Struct({ reference: Secret }),
])
export type SubmitEntry =
  | { readonly value: Redacted.Redacted<string>; readonly sensitive: boolean }
  | { readonly reference: Redacted.Redacted<string> }
export type SubmitFields = Readonly<Record<string, SubmitEntry>>

/** A field's single-line input, focused after "Clear". */
export const FieldInput = Html.ref("IntakeForm.field", "input")

/** I9: a hidden multi-line field's summary row (focusable, takes a paste), focused after a paste. */
export const FieldSummary = Html.ref("IntakeForm.summary", "div")

/** I9: a multi-line field's textarea (revealed, or not secret), focused after a paste. */
export const FieldArea = Html.ref("IntakeForm.area", "textarea")

/** The result heading, focused when a final outcome replaces the form. */
export const OutcomeHeading = Html.ref("IntakeForm.outcome", "h2")

/** The notice above the actions, focused when a retryable problem appears. */
export const NoticeText = Html.ref("IntakeForm.notice", "p")

export const IntakeFormDef = Html.component({
  name: "IntakeForm",
  props: IntakeFormProps,
  model: IntakeFormModel,
  message: IntakeFormMessage,
  events: IntakeFormEvents,
})

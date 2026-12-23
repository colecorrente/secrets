/**
 * What every part of the form is given, and the pieces they share. Browser
 * code; pure functions of their props.
 */
import { cn } from "cn"
import type { IntakeFormProps } from "../session.ts"
import type { FocusTarget, IntakeFormMessage } from "./model.ts"
import type { StorageState } from "./storage.ts"
import { displayText, MAX_LOCATION_DISPLAY } from "./text.ts"
import type { ViewState } from "./viewState.ts"

export interface PartProps {
  readonly session: IntakeFormProps
  readonly view: ViewState
  readonly send: (message: IntakeFormMessage) => void
}

/**
 * Every element id in the form. A field's are built from its position, never
 * from its name (I9: nothing the agent wrote is in an id or a radio's group).
 */
export const IDS = {
  title: "intake-title",
  reason: "intake-reason",
  overwrite: "intake-overwrite",
  store: "intake-store",
  lifetime: "intake-lifetime",
  storeNote: "intake-store-note",
  notice: "intake-notice",
  outcome: "intake-outcome",
} as const

export const fieldIds = (session: IntakeFormProps, field: string) => {
  const base = `intake-field-${session.fields.indexOf(field)}`
  return {
    /** The field's control: its input, its summary row or its textarea. */
    control: base,
    label: `${base}-label`,
    hint: `${base}-hint`,
    lines: `${base}-lines`,
    summary: `${base}-summary`,
    error: `${base}-error`,
    mode: `${base}-mode`,
    /** The link choice's first option. */
    choice: `${base}-choice`,
  } as const
}

/** The id of the element a focus request points at. */
export const focusId = (session: IntakeFormProps, target: FocusTarget): string => {
  switch (target.on) {
    case "outcome":
      return IDS.outcome
    case "notice":
      return IDS.notice
    case "field":
      return fieldIds(session, target.field).control
    case "choice":
      return fieldIds(session, target.field).choice
  }
}

/** `name` must already have been through `displayName`. */
export const SecretName = ({ name, className }: { name: string; className?: string }) => (
  <bdi
    className={cn(
      "secret-name rounded-sm bg-foreground/7 box-decoration-clone px-1 py-px font-mono",
      className,
    )}
    dir="ltr"
  >
    {name}
  </bdi>
)

/** Text for assistive technology only. */
export const ForScreenReaders = ({ children }: { children: React.ReactNode }) => (
  <span className="sr-only">{children}</span>
)

/** I11: whether the session offers a store choice and the local store is selected. */
export const localSelected = (session: IntakeFormProps, state: StorageState): boolean =>
  session.storage !== undefined && state.provider === "local"

/** The offer's location (a vault name), as shown; empty when there is none. */
export const shownLocation = (location: string | undefined): string =>
  displayText(location ?? "", MAX_LOCATION_DISPLAY).text

export const StoreLocation = ({ vault }: { vault: string }) => (
  <bdi className="font-medium">{vault}</bdi>
)

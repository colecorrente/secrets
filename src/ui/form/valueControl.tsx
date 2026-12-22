/// <reference lib="dom" />
/**
 * The two text controls a typed value goes through: a single-line `<input>`
 * and a `<textarea>`. Browser code.
 *
 * I9: both are uncontrolled. React writes a controlled input's `value` into
 * the DOM as an attribute (a textarea's as its text), where a selector, a
 * copy of the markup or anything that reads the page's HTML would find it,
 * and keeps it in the element's props. So React is given no `value` and no
 * `defaultValue`, and no `Redacted` one either (it keeps the last render's
 * props, `viewState.ts`): these components are told the field's name, read its
 * value from the store in a layout effect, write it to the element's `.value`
 * property and keep nothing. What the user types becomes a `Redacted` in the
 * event handler itself. No attribute, text node, prop or state ever holds it.
 *
 * What the user types is already in the control, so the text is written only
 * when the control appears, when the value changed in another way
 * (`written`), and when the control is disabled or enabled (what reached it
 * meanwhile is not in the Model). Never because something else was drawn: a
 * password manager may fill several fields first and only then tell the page
 * of each. And only when it differs, so the caret and an input method's
 * composition stay as they are.
 *
 * A control that goes away is emptied first: a detached element must not keep
 * a value.
 */
import { Redacted } from "effect"
import { useLayoutEffect, useRef } from "react"
import { Input } from "../components/ui/input.tsx"
import { Textarea } from "../components/ui/textarea.tsx"
import type { Secret } from "./model.ts"

/** What makes a control controlled, or hands its raw text on: not taken. */
type Withheld = "value" | "defaultValue" | "onInput" | "onChange" | "children" | "ref"

/** Reads a field's value where it is held (`IntakeStore.readValue`). */
export type ReadValue = (field: string) => Secret

interface ValueProps {
  readonly field: string
  readonly readValue: ReadValue
  /** `FieldView.written`: another number means another text. */
  readonly written: number
  /** The control's whole text after an edit. */
  readonly onEdit: (value: Secret) => void
}

/** Gives the control the field's text when it does not have it from the user. */
const useSecretText = <E extends HTMLInputElement | HTMLTextAreaElement>(
  { field, readValue, written }: Omit<ValueProps, "onEdit">,
  disabled: boolean | undefined,
) => {
  const ref = useRef<E>(null)
  useLayoutEffect(() => {
    const control = ref.current
    const text = Redacted.value(readValue(field))
    if (control !== null && control.value !== text) control.value = text
    // oxlint-disable-next-line react/exhaustive-effect-dependencies -- `written` and `disabled` say when to write, not what
  }, [field, readValue, written, disabled])
  useLayoutEffect(() => {
    const control = ref.current
    return () => {
      if (control !== null) control.value = ""
    }
  }, [])
  return ref
}

/** Told to browsers and password managers: a value here is not theirs to check, fix or offer to save. */
const KEEP_OUT = {
  spellCheck: false,
  autoCapitalize: "off",
  autoCorrect: "off",
  "data-1p-ignore": "",
  "data-lpignore": "true",
} as const

export const ValueInput = ({
  field,
  readValue,
  written,
  onEdit,
  ...props
}: Omit<React.ComponentProps<"input">, Withheld> & ValueProps) => {
  const ref = useSecretText<HTMLInputElement>({ field, readValue, written }, props.disabled)
  return (
    <Input
      {...KEEP_OUT}
      {...props}
      ref={ref}
      onInput={(event) => onEdit(Redacted.make(event.currentTarget.value))}
    />
  )
}

export const ValueTextarea = ({
  field,
  readValue,
  written,
  onEdit,
  ...props
}: Omit<React.ComponentProps<"textarea">, Withheld> & ValueProps) => {
  const ref = useSecretText<HTMLTextAreaElement>({ field, readValue, written }, props.disabled)
  return (
    <Textarea
      {...KEEP_OUT}
      {...props}
      ref={ref}
      onInput={(event) => onEdit(Redacted.make(event.currentTarget.value))}
    />
  )
}

/// <reference lib="dom" />
/**
 * One field of the form: its name, the "Secret" checkbox, the control for its
 * value with its buttons, the link choice, the hint and the problem. Browser
 * code.
 *
 * - I9: no value is here: the field is drawn from its `FieldView`, and the
 *   text gets to the page only through `valueControl.tsx`, which reads it from
 *   the store and writes it to its own control. What the user types or pastes
 *   goes to the store as it comes. Controls carry no `name` attribute, so a
 *   browser form payload holds nothing (only the link choice's radios have
 *   one, for grouping: their values are `link` and `value`).
 * - I9: a paste with a line break before its end is taken here: into a value
 *   field its canonical form replaces the field's value (`PastedLines`); into
 *   a field in link mode it is cancelled and only the field's name is sent on
 *   (`PastedLinesIntoReference`). Any other paste is the browser's own.
 * - I9: a multi-line field, while secret and hidden, is a focusable summary
 *   row with no text control and no part of the value in the DOM (only its
 *   line count), Show and Clear; revealed or not secret, a monospace
 *   `<textarea>` (no wrapping, Enter is a line break, never a submit). The
 *   summary row takes a paste as a replacement of the value; in the textarea
 *   a paste is the browser's own (inserted at the caret).
 * - S5: each field has a "Secret" checkbox; a secret field is a password
 *   input with show/hide, a plain one says what being shown means.
 * - L2: with a link offer, a field whose text starts with its prefix gets a
 *   required radio group ("link" or "value", nothing preselected). In link
 *   mode the Secret checkbox and show/hide are gone and the input is plain
 *   text, so the user can check the reference; it is still shown only in its
 *   own input (I9). The offer's label and example go through `text.ts`.
 */
import { cn } from "cn"
import { Redacted } from "effect"
import { EyeIcon, EyeOffIcon, LinkIcon, XIcon } from "lucide-react"
import { MIN_SENSITIVE_LENGTH } from "../../domain/limits.ts"
import { canonicalValue, isMultiline } from "../../domain/lines.ts"
import { Badge } from "../components/ui/badge.tsx"
import { Button } from "../components/ui/button.tsx"
import { Checkbox } from "../components/ui/checkbox.tsx"
import {
  Field,
  FieldDescription,
  FieldError,
  FieldLabel,
  FieldLegend,
  FieldSet,
} from "../components/ui/field.tsx"
import { Label } from "../components/ui/label.tsx"
import { RadioGroup, RadioGroupItem } from "../components/ui/radio-group.tsx"
import { type FieldMode, problemText } from "./checks.ts"
import { IntakeFormMessage, type LinkChoice, type Secret } from "./model.ts"
import { fieldIds, ForScreenReaders, type PartProps } from "./parts.tsx"
import {
  displayName,
  displayText,
  LINK_TEXT,
  MAX_LINK_EXAMPLE_DISPLAY,
  MAX_LINK_LABEL_DISPLAY,
  MULTILINE_TEXT,
} from "./text.ts"
import { type ReadValue, ValueInput, ValueTextarea } from "./valueControl.tsx"
import type { FieldView } from "./viewState.ts"

/** The most rows a multi-line field's textarea shows; it scrolls beyond. */
const MAX_TEXTAREA_ROWS = 12

/** A hint under a field: the same distance from what is above it, with or without an error below. */
const HINT = "hint nth-last-2:mt-0"

/** The pasted text, or "" when the browser gives none. */
const clipboardText = (event: React.ClipboardEvent): string => {
  try {
    return event.clipboardData.getData("text/plain")
  } catch {
    return ""
  }
}

/**
 * I9: pasted text as a message: its canonical form for a value field, a
 * refusal for a field in link mode (a reference is one line). The clipboard
 * text is looked at here and nowhere else.
 */
const pastedLines = (field: string, mode: FieldMode, text: string): IntakeFormMessage =>
  mode === "link"
    ? IntakeFormMessage.PastedLinesIntoReference({ field })
    : IntakeFormMessage.PastedLines({ field, value: Redacted.make(canonicalValue(text)) })

/**
 * L2: the required choice for a field whose text starts with the link prefix.
 * Native radios with a shared `name`, so arrow keys move between them and Tab
 * stops once; nothing is checked until the user picks.
 */
const ModeChoice = ({
  session,
  send,
  field,
  mode,
  invalid,
  submitting,
}: Pick<PartProps, "session" | "send"> & {
  readonly field: string
  readonly mode: FieldMode
  readonly invalid: boolean
  readonly submitting: boolean
}) => {
  const ids = fieldIds(session, field)
  const shownName = displayName(field)
  const label = displayText(session.link?.label ?? "", MAX_LINK_LABEL_DISPLAY).text
  const undecided = mode === "undecided" && invalid
  const option = (choice: LinkChoice, text: string, id?: string) => (
    <Label className="cursor-pointer font-normal">
      <RadioGroupItem
        id={id}
        name={ids.mode}
        value={choice}
        required
        checked={mode === choice}
        aria-describedby={undecided ? ids.error : undefined}
        aria-invalid={undecided ? true : undefined}
        disabled={submitting}
        onChange={(event) => {
          if (event.currentTarget.checked)
            send(IntakeFormMessage.ChoseMode({ field, mode: choice }))
        }}
      />
      <span>
        {text}
        <ForScreenReaders> ({shownName})</ForScreenReaders>
      </span>
    </Label>
  )
  return (
    <div
      className={cn(
        "rounded-md border p-2.5",
        mode === "undecided" && "border-warning/60 bg-warning/10",
      )}
    >
      <FieldSet
        aria-describedby={invalid && !undecided ? ids.error : undefined}
        aria-invalid={undecided ? true : undefined}
      >
        <FieldLegend variant="label">
          {LINK_TEXT.legendStart}
          <bdi>{label}</bdi>
          {LINK_TEXT.legendEnd}
          <ForScreenReaders> ({shownName})</ForScreenReaders>
        </FieldLegend>
        <RadioGroup className="gap-2">
          {option("link", LINK_TEXT.chooseLink, ids.choice)}
          {option("value", LINK_TEXT.chooseValue)}
        </RadioGroup>
      </FieldSet>
    </div>
  )
}

const FieldHint = ({
  session,
  mode,
  secret,
}: Pick<PartProps, "session"> & { readonly mode: FieldMode; readonly secret: boolean }) => {
  if (mode === "undecided") return LINK_TEXT.undecidedHint
  if (mode === "link") {
    const example = displayText(session.link?.example ?? "", MAX_LINK_EXAMPLE_DISPLAY).text
    return (
      <>
        {LINK_TEXT.linkHint}
        {example !== "" && (
          <>
            {" "}
            {LINK_TEXT.example}
            <code className="font-mono text-foreground">{example}</code>
          </>
        )}
      </>
    )
  }
  return secret
    ? `Secret: hidden as you type and masked if a command prints it. At least ${MIN_SENSITIVE_LENGTH} characters.`
    : `Not secret: shown as you type. The agent is still never given it, but if a command prints it and it is shorter than ${MIN_SENSITIVE_LENGTH} characters, the agent can read it in the output. Only for values like a username.`
}

export const FormField = ({
  session,
  send,
  readValue,
  view,
  submitting,
}: Pick<PartProps, "session" | "send"> & {
  readonly readValue: ReadValue
  readonly view: FieldView
  readonly submitting: boolean
}) => {
  // A linked field is always sensitive server-side (S5); the form has
  // nothing to mask, since a reference is not a value.
  const { name: field, mode, multiline: multi, secret, revealed, lines, problem } = view
  const ids = fieldIds(session, field)
  const shownName = displayName(field)
  const linked = mode === "link"
  // I9: hidden, a multi-line value has no text control and is nowhere in
  // the DOM: only its line count is shown.
  const summarized = multi && secret && !revealed
  const invalid = problem !== undefined

  /** Takes a paste of text that `takes` says is not the browser's to insert. */
  const pasteHandler = (takes: (text: string) => boolean) => (event: React.ClipboardEvent) => {
    const text = clipboardText(event)
    if (!takes(text)) return
    event.preventDefault()
    send(pastedLines(field, mode, text))
  }
  const described = {
    "aria-describedby": [ids.hint, multi ? ids.lines : "", invalid ? ids.error : ""]
      .filter((id) => id !== "")
      .join(" "),
    "aria-invalid": invalid ? true : undefined,
  }
  const editable = {
    ...described,
    id: ids.control,
    required: true,
    "aria-required": true,
    disabled: submitting,
    field,
    readValue,
    written: view.written,
    onEdit: (text: Secret) => send(IntakeFormMessage.ChangedField({ field, value: text })),
    onBlur: () => send(IntakeFormMessage.LeftField({ field })),
  }

  return (
    <Field role={undefined} className="field">
      <div className="flex items-start gap-3">
        <FieldLabel
          id={ids.label}
          htmlFor={summarized ? undefined : ids.control}
          className="min-w-0 font-mono wrap-anywhere"
        >
          {shownName}
        </FieldLabel>
        {linked ? (
          <Badge variant="outline" className="ml-auto">
            <LinkIcon />
            {LINK_TEXT.badge}
          </Badge>
        ) : (
          <Label className="ml-auto cursor-pointer gap-1.5">
            <Checkbox
              aria-describedby={ids.hint}
              checked={secret}
              disabled={submitting}
              onChange={() => send(IntakeFormMessage.ToggledSecret({ field }))}
            />
            <span>
              Secret
              <ForScreenReaders> ({shownName})</ForScreenReaders>
            </span>
          </Label>
        )}
      </div>
      <div className={cn("flex gap-1.5", multi && "flex-wrap items-start")}>
        {!multi ? (
          <ValueInput
            {...editable}
            type={secret && !revealed ? "password" : "text"}
            autoComplete={secret ? "new-password" : "off"}
            className="font-mono"
            // I9: text of several lines replaces the value (or, for a
            // reference, is refused); never stored with its line breaks dropped.
            onPaste={pasteHandler(isMultiline)}
            // Enter submits. Not through the form's `submit` event: see
            // `../IntakeForm.tsx`.
            onKeyDown={(event) => {
              if (event.key !== "Enter" || event.nativeEvent.isComposing) return
              event.preventDefault()
              send(IntakeFormMessage.SubmittedForm())
            }}
          />
        ) : summarized ? (
          // It holds no text, so any pasted text replaces the value; the field stays multi-line.
          // oxlint-disable-next-line jsx-a11y/no-noninteractive-element-interactions -- it takes a paste, and the keyboard reaches it (tabIndex)
          <div
            {...described}
            id={ids.control}
            className="multiline-summary"
            // oxlint-disable-next-line jsx-a11y/prefer-tag-over-role -- a fieldset's content is controls; this holds text
            role="group"
            tabIndex={submitting ? undefined : 0}
            aria-labelledby={`${ids.label} ${ids.summary}`}
            onBlur={editable.onBlur}
            onPaste={pasteHandler((text) => text !== "")}
          >
            <span id={ids.summary}>{MULTILINE_TEXT.hidden(lines)}</span>
          </div>
        ) : (
          // No paste handler: the value is visible and being edited here, so a
          // paste is the browser's own (inserted at the caret).
          <ValueTextarea
            {...editable}
            rows={Math.min(Math.max(lines, 1), MAX_TEXTAREA_ROWS)}
            wrap="off"
            autoComplete="off"
            className="field-sizing-fixed min-h-7 min-w-0 grow basis-56 resize-y overflow-auto font-mono whitespace-pre"
          />
        )}
        {secret && (
          <Button
            variant="outline"
            aria-controls={ids.control}
            aria-pressed={revealed}
            disabled={submitting}
            onClick={() => send(IntakeFormMessage.ToggledReveal({ field }))}
          >
            {revealed ? (
              <EyeOffIcon data-icon="inline-start" />
            ) : (
              <EyeIcon data-icon="inline-start" />
            )}
            {revealed ? "Hide" : "Show"}
            <ForScreenReaders> {shownName}</ForScreenReaders>
          </Button>
        )}
        {multi && (
          <Button
            variant="outline"
            aria-controls={ids.control}
            disabled={submitting}
            onClick={() => send(IntakeFormMessage.ClearedField({ field }))}
          >
            <XIcon data-icon="inline-start" />
            {MULTILINE_TEXT.clear}
            <ForScreenReaders> {shownName}</ForScreenReaders>
          </Button>
        )}
      </div>
      {mode !== "plain" && (
        <ModeChoice
          session={session}
          send={send}
          field={field}
          mode={mode}
          invalid={invalid}
          submitting={submitting}
        />
      )}
      <FieldDescription
        id={ids.hint}
        className={cn(HINT, mode === "plain" && !secret && "text-warning-text")}
      >
        <FieldHint session={session} mode={mode} secret={secret} />
      </FieldDescription>
      {multi && (
        <FieldDescription id={ids.lines} className={HINT}>
          {MULTILINE_TEXT.hint}
        </FieldDescription>
      )}
      {invalid && (
        <FieldError role={undefined} id={ids.error} className="error font-medium">
          {problemText(problem)}
        </FieldError>
      )}
    </Field>
  )
}

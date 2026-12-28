/// <reference lib="dom" />
/**
 * The intake form: the one component both hosts mount (the localhost page and
 * the MCP App). Browser code. Hosts differ only in the session they decode
 * and in the `IntakeHost` they give the store (`form/store.ts`).
 *
 * `IntakeForm` reads a store and moves the focus when it asks for it;
 * `IntakeFormView` draws a `ViewState`: header, the agent's reason, the
 * overwrite warning, the fields, the storage choice, the actions, the notice,
 * or the final outcome. What the form does is not here: `form/update.ts` decides
 * every change, and its header describes how typed values, secrecy, links and
 * the storage choice behave.
 *
 * - I9: agent-supplied text (the name, field names, the reason) goes through
 *   `form/text.ts` and is only ever a text child, never markup, a class, an
 *   id or an attribute that acts. Typed values are in no prop, no state and no
 *   markup: `readValue` is handed on to the text controls, which call it
 *   themselves (`form/valueControl.tsx`).
 * - Submit is the button's `click` and Enter in a field, never only the
 *   form's `submit` event: a sandboxed iframe without `allow-forms` (MCP Apps
 *   hosts only have to grant `allow-scripts allow-same-origin`) blocks form
 *   submission before `submit` fires. The `submit` handler stays for any
 *   submission that does fire.
 */
import { useLayoutEffect, useSyncExternalStore } from "react"
import { Button } from "./components/ui/button.tsx"
import { FieldGroup } from "./components/ui/field.tsx"
import { FormField } from "./form/fields.tsx"
import { IntakeFormMessage } from "./form/model.ts"
import { LinkPending, OverwriteWarning, RetryNotice } from "./form/notices.tsx"
import { focusId, IDS, type PartProps, SecretName } from "./form/parts.tsx"
import { Result } from "./form/result.tsx"
import { StorageChoice } from "./form/storageChoice.tsx"
import type { IntakeStore } from "./form/store.ts"
import {
  displayName,
  displayText,
  ELLIPSIS,
  formatExpiry,
  LINK_TEXT,
  MAX_REASON_DISPLAY,
  STORE_TEXT,
} from "./form/text.ts"
import type { ReadValue } from "./form/valueControl.tsx"

const Header = ({ session, name }: Pick<PartProps, "session"> & { readonly name: string }) => (
  <header className="flex flex-col gap-1.5">
    <p className="text-muted-foreground">{"secrets \u00B7 new secret"}</p>
    <h1 id={IDS.title} className="text-base/snug font-semibold text-balance">
      {STORE_TEXT.titleStart}
      <SecretName name={name} />
      {session.storage === undefined && " in your password manager"}
    </h1>
    <p className="text-muted-foreground">
      {session.storage === undefined
        ? "What you type here goes straight to your password manager. The AI agent is never given it."
        : STORE_TEXT.lede}
    </p>
  </header>
)

const Reason = ({ session }: Pick<PartProps, "session">) => {
  const reason = displayText(session.reason, MAX_REASON_DISPLAY)
  return (
    <section className="flex flex-col gap-1.5" aria-labelledby={IDS.reason}>
      <h2 id={IDS.reason} className="font-medium">
        The agent's reason
      </h2>
      <p className="text-muted-foreground">
        Written by the AI agent, not by secrets. It may be wrong or misleading. Don't untick Secret,
        or type anything other than what this form asks for, because it says so.
      </p>
      <blockquote dir="auto" className="reason-text">
        {reason.text === "" ? <em>(no reason given)</em> : reason.text}
      </blockquote>
      {reason.cut && <p className="text-muted-foreground">(Shortened for display.)</p>}
    </section>
  )
}

/**
 * For the buttons under the fields: a mouse press leaves the focus where it
 * is. If it left a field, that field's problem would be drawn and push the
 * button from under the pointer before the release: no click, and no answer.
 */
const keepFocus = (event: React.MouseEvent) => event.preventDefault()

type FormProps = PartProps & { readonly readValue: ReadValue }

/** Editing and submitting: the reason, the warning, the form and what the live region says. */
const Editor = ({
  session,
  view,
  send,
  readValue,
  name,
}: FormProps & { readonly name: string }) => {
  const submitting = view.phase === "submitting"
  const { linking } = view
  const action = session.overwrite ? "Replace secret" : "Store secret"
  return (
    <>
      <Reason session={session} />
      {session.overwrite && <OverwriteWarning session={session} view={view} name={name} />}
      <form
        noValidate
        // I9: the browser keeps no text of any control in it.
        autoComplete="off"
        aria-labelledby={IDS.title}
        aria-busy={submitting}
        onSubmit={(event) => {
          event.preventDefault()
          send(IntakeFormMessage.SubmittedForm())
        }}
      >
        <FieldGroup className="gap-5">
          {view.fields.map((field) => (
            <FormField
              key={field.name}
              session={session}
              send={send}
              readValue={readValue}
              view={field}
              submitting={submitting}
            />
          ))}
          <StorageChoice session={session} view={view} send={send} submitting={submitting} />
          {view.notice !== null && (
            <RetryNotice session={session} view={view} name={name} notice={view.notice} />
          )}
          {linking && <LinkPending />}
          <div className="flex flex-col gap-3">
            <p className="text-muted-foreground">
              {`This request expires at ${formatExpiry(session.expiresAt)}. `}
              Nothing is sent until you choose <strong>{action}</strong>.
            </p>
            <div className="flex flex-wrap gap-2">
              <Button
                size="lg"
                aria-describedby={session.overwrite ? IDS.overwrite : undefined}
                disabled={submitting}
                onMouseDown={keepFocus}
                onClick={() => send(IntakeFormMessage.SubmittedForm())}
              >
                {linking ? LINK_TEXT.pendingButton : submitting ? `Storing${ELLIPSIS}` : action}
              </Button>
              <Button
                variant="outline"
                size="lg"
                disabled={submitting}
                onMouseDown={keepFocus}
                onClick={() => send(IntakeFormMessage.ClickedCancel())}
              >
                Cancel
              </Button>
            </div>
          </div>
        </FieldGroup>
      </form>
      {/* oxlint-disable-next-line jsx-a11y/prefer-tag-over-role -- a live region of text, not the output of a calculation */}
      <p className="sr-only" role="status" aria-live="polite">
        {linking
          ? LINK_TEXT.pending
          : submitting
            ? `Storing the secret${ELLIPSIS}`
            : view.announcement}
      </p>
    </>
  )
}

/** While editing or submitting: the form. Otherwise: "Cancelling..." or the outcome. */
export const IntakeFormView = ({
  session,
  view,
  send,
  readValue,
  inChat,
}: FormProps & { readonly inChat: boolean }) => {
  const name = displayName(session.name)
  return (
    <main className="intake" aria-labelledby={IDS.title}>
      <Header session={session} name={name} />
      {view.phase === "editing" || view.phase === "submitting" ? (
        <Editor session={session} view={view} send={send} readValue={readValue} name={name} />
      ) : view.phase === "cancelling" ? (
        // oxlint-disable-next-line jsx-a11y/prefer-tag-over-role -- a message, not the output of a calculation
        <p role="status">{`Cancelling${ELLIPSIS}`}</p>
      ) : (
        <Result session={session} view={view} name={name} phase={view.phase} inChat={inChat} />
      )}
    </main>
  )
}

export const IntakeForm = ({ store }: { readonly store: IntakeStore }) => {
  const { view, focus } = useSyncExternalStore(store.subscribe, store.getState)
  // Runs after the controls' own layout effects, so the target is drawn and filled.
  useLayoutEffect(() => {
    if (focus !== null) document.getElementById(focusId(store.session, focus))?.focus()
  }, [store, focus])
  const { session, inChat, send, readValue } = store
  return (
    <IntakeFormView
      session={session}
      view={view}
      send={send}
      readValue={readValue}
      inChat={inChat}
    />
  )
}

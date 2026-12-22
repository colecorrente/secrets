/// <reference lib="dom" />
/**
 * Mounts the intake form in a browser document. Browser code, shared by both
 * entries; they differ only in the session they decode and in their
 * `IntakeHost`.
 *
 * I9: typed values are dropped on `pagehide` (unload, or entering the
 * back/forward cache), not on `visibilitychange`: switching to the password
 * manager to copy a value must not wipe the form.
 *
 * I9: whenever the Model holds no typed text (a final outcome, a cancel,
 * `pagehide`), the text controls are emptied here at once, in the same call:
 * React may only get to draw the change later, or not at all when the page
 * is going away.
 */
import { createRoot } from "react-dom/client"
import { type IntakeFormEvent, IntakeFormMessage } from "../form/model.ts"
import { type IntakeHost, makeIntakeStore } from "../form/store.ts"
import { IntakeForm } from "../IntakeForm.tsx"
import type { IntakeFormProps } from "../session.ts"

export interface MountedIntake {
  /** Drops typed values from the Model and the text controls (unload, teardown). */
  readonly clear: () => void
}

/** Empties every text control in `container` directly. */
const clearControls = (container: Element): void => {
  const controls = container.querySelectorAll<HTMLInputElement | HTMLTextAreaElement>(
    'input:not([type="checkbox"], [type="radio"]), textarea',
  )
  for (const control of controls) control.value = ""
}

export const mountIntake = (options: {
  readonly container: Element
  readonly session: IntakeFormProps
  readonly host: IntakeHost
  readonly onEmit?: (event: IntakeFormEvent) => void
}): MountedIntake => {
  const { container, ...rest } = options
  const store = makeIntakeStore(rest)
  store.subscribe(() => {
    if (!store.holdsValue()) clearControls(container)
  })
  // React replaces the container's content: the shell's placeholder goes.
  createRoot(container).render(<IntakeForm store={store} />)
  const clear = () => {
    store.send(IntakeFormMessage.HidPage())
    clearControls(container)
  }
  window.addEventListener("pagehide", clear)
  return { clear }
}

/** Replaces `container`'s content with a plain message (no React involved). */
export const showStatic = (container: Element, title: string, body: string): void => {
  const doc = container.ownerDocument
  const main = doc.createElement("main")
  main.className = "intake"
  const section = doc.createElement("section")
  section.className = "outcome outcome-neutral"
  section.setAttribute("role", "status")
  const h2 = doc.createElement("h2")
  h2.textContent = title
  const p = doc.createElement("p")
  p.textContent = body
  section.append(h2, p)
  main.append(section)
  container.replaceChildren(main)
}

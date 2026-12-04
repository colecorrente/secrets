/// <reference lib="dom" />
/**
 * Mounts the intake form in a browser document. Browser code, shared by both
 * entries; they differ only in the session they decode and the host Layer
 * (`hostLayer`).
 *
 * I9: typed values are dropped on `pagehide` (unload, or entering the
 * back/forward cache), not on `visibilitychange`: switching to the password
 * manager to copy a value must not wipe the form.
 */
import { Effect, type Layer, Scope } from "effect"
import { Component } from "effect/ui"
import { BrowserHost } from "effect/ui/html"
import { type IntakeFormEvents, IntakeFormMessage } from "../form/model.ts"
import { type CancelSecret, IntakeForm, type SubmitSecret } from "../IntakeForm.ts"
import type { IntakeFormProps } from "../session.ts"

export interface MountedIntake {
  /** Drops typed values from the Model and the inputs (unload, teardown). */
  readonly clear: () => void
}

/** Empties every input in `container` directly, for when the runtime may not get to run. */
const clearInputs = (container: Element) => {
  for (const input of Array.from(container.querySelectorAll("input"))) input.value = ""
}

export const mountIntake = (options: {
  readonly container: Element
  readonly session: IntakeFormProps
  readonly host: Layer.Layer<SubmitSecret | CancelSecret>
  readonly onEmit?: (event: IntakeFormEvents) => void
}): Promise<MountedIntake> => {
  // Effect UI appends to the container; drop the shell's placeholder first.
  options.container.replaceChildren()
  const scope = Effect.runSync(Scope.make())
  const component = IntakeForm.pipe(Component.provide(options.host))
  return Effect.runPromise(
    BrowserHost.mountEffect(component, options.session, options.container, {
      // The shell owns <title>; the form never writes the document head.
      head: false,
      ...(options.onEmit === undefined ? {} : { onEmit: options.onEmit }),
    }).pipe(Effect.provideService(Scope.Scope, scope)),
  ).then((root) => {
    const clear = () => {
      root.send(IntakeFormMessage.HidPage())
      clearInputs(options.container)
    }
    window.addEventListener("pagehide", clear)
    return { clear }
  })
}

/** Replaces `container`'s content with a plain message (no Effect UI involved). */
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

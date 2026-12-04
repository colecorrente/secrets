/// <reference lib="dom" />
/**
 * Mounts the intake form in a browser document. Shared by both entries; they
 * differ only in the session they decode and the `SubmitSecret` Layer.
 */
import { Effect, type Layer, Scope } from "effect"
import { Component } from "effect/ui"
import { BrowserHost } from "effect/ui/html"
import {
  IntakeForm,
  type IntakeFormEvents,
  IntakeFormMessage,
  type SubmitSecret,
} from "../IntakeForm.ts"
import type { IntakeSession } from "../session.ts"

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
  readonly session: IntakeSession
  readonly submit: Layer.Layer<SubmitSecret>
  readonly onEmit?: (event: IntakeFormEvents) => void
}): Promise<MountedIntake> => {
  // Effect UI appends to the container; drop the shell's placeholder first.
  options.container.replaceChildren()
  const scope = Effect.runSync(Scope.make())
  const component = IntakeForm.pipe(Component.provide(options.submit))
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

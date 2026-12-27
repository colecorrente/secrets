/**
 * Runs the intake form: holds the Model, applies `update` to each message and
 * runs the effects it returns. Browser code, but no React and no DOM: the
 * view reads it with `useSyncExternalStore`, and `../browser/mount.tsx`
 * subscribes to empty the text controls (I9).
 *
 * I9: the Model is held here and nowhere else, in one variable. The view gets
 * a `ViewState`, which has no value in it, and `readValue`, which each text
 * control calls for its own text. So once the Model drops the values, nothing
 * holds them but a submit that is still under way.
 *
 * What a host provides is `IntakeHost`: how to submit and how to cancel, as
 * Effects. Whatever goes wrong in them, the form gets an answer it can show
 * honestly: a submit that fails, throws or is interrupted is `Unconfirmed`
 * (the values may have left the page), and a cancel counts as finished.
 */
import { Clock, Effect, Fiber } from "effect"
import { type IntakeFormProps, SubmitOutcome, type SubmitStorage } from "../session.ts"
import {
  type FocusTarget,
  type FormEffect,
  holdsValue,
  type IntakeFormEvent,
  IntakeFormMessage,
  type IntakeFormModel,
  type Secret,
  type SubmitFields,
  valueIn,
} from "./model.ts"
import { initialModel, update } from "./update.ts"
import { type ViewState, viewState } from "./viewState.ts"

/** What a host does for the form. */
export interface IntakeHost {
  /** Whether the form is part of the chat, not a page of its own next to the client. */
  readonly inChat: boolean
  /**
   * Sends the values to wherever this host stores them and reports the
   * outcome. `storage` (I11) is present exactly when the session offers it.
   */
  readonly submit: (fields: SubmitFields, storage?: SubmitStorage) => Effect.Effect<SubmitOutcome>
  /** Ends the session on the server. The form shows "Cancelled" once it finishes. */
  readonly cancel: () => Effect.Effect<void>
}

/** What React may keep: no typed value is in it. */
export interface FormState {
  readonly view: ViewState
  /**
   * Where the last request to move the focus pointed, if there was one: a new
   * object for each request, so the view can tell two in a row apart.
   */
  readonly focus: FocusTarget | null
}

export interface IntakeStore {
  readonly session: IntakeFormProps
  readonly inChat: boolean
  readonly getState: () => FormState
  /** Calls `listener` after every change; returns the function that stops it. */
  readonly subscribe: (listener: () => void) => () => void
  readonly send: (message: IntakeFormMessage) => void
  /** I9: the value `field` has now. For its own control, which must not keep it. */
  readonly readValue: (field: string) => Secret
  /** I9: whether any typed text is held. */
  readonly holdsValue: () => boolean
}

const UNCONFIRMED = SubmitOutcome.cases.Unconfirmed.make({})

/**
 * I9: the engine keeps the text of the last successful match (`RegExp.input`),
 * and the checks match values. Matching something else takes its place.
 */
const forgetLastMatch = (): void => void /^$/.test("")

export const makeIntakeStore = (options: {
  readonly session: IntakeFormProps
  readonly host: IntakeHost
  readonly onEmit?: (event: IntakeFormEvent) => void
}): IntakeStore => {
  const { session, host, onEmit } = options
  const listeners = new Set<() => void>()
  let model: IntakeFormModel = initialModel(session)
  let state: FormState = { view: viewState(session, model), focus: null }
  let expiry: Fiber.Fiber<void> | undefined

  const run = (effect: FormEffect): void => {
    switch (effect._tag) {
      case "Submit": {
        const { fields, storage } = effect
        Effect.runFork(
          Effect.suspend(() => host.submit(fields, storage)).pipe(
            Effect.catchCause(() => Effect.succeed(UNCONFIRMED)),
            Effect.map((outcome) => send(IntakeFormMessage.Submitted({ outcome }))),
          ),
        )
        return
      }
      case "Cancel":
        Effect.runFork(
          Effect.suspend(() => host.cancel()).pipe(
            Effect.catchCause(() => Effect.void),
            Effect.map(() => send(IntakeFormMessage.FinishedCancel())),
          ),
        )
        return
      case "Emit":
        onEmit?.(effect.event)
        return
      case "Focus":
        // Part of the state: only the view can move the focus, once it has drawn the target.
        return
    }
  }

  /** Waits for the session's expiry while the user is editing, and only then. */
  const watchExpiry = (): void => {
    const editing = model.phase === "editing"
    if (editing && expiry === undefined) {
      expiry = Effect.runFork(
        Effect.gen(function* () {
          const now = yield* Clock.currentTimeMillis
          yield* Effect.sleep(Math.max(0, session.expiresAt - now))
          expiry = undefined
          send(IntakeFormMessage.ReachedExpiry())
        }),
      )
    } else if (!editing && expiry !== undefined) {
      const waiting = expiry
      expiry = undefined
      Effect.runFork(Fiber.interrupt(waiting))
    }
  }

  const send = (message: IntakeFormMessage): void => {
    const { model: next, effects } = update(session, model, message)
    if (next === model && effects.length === 0) return
    model = next
    const focus = effects.findLast((effect) => effect._tag === "Focus")
    state = {
      view: viewState(session, model),
      focus: focus === undefined ? state.focus : { ...focus.target },
    }
    if (!holdsValue(model)) forgetLastMatch()
    watchExpiry()
    for (const listener of listeners) listener()
    for (const effect of effects) run(effect)
  }

  watchExpiry()
  return {
    session,
    inChat: host.inChat,
    getState: () => state,
    subscribe: (listener) => {
      listeners.add(listener)
      return () => void listeners.delete(listener)
    },
    send,
    readValue: (field) => valueIn(model, field),
    holdsValue: () => holdsValue(model),
  }
}

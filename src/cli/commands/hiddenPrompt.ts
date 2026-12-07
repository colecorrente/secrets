/**
 * T9: the hidden prompt `secrets add` reads a value with.
 *
 * `Prompt.Hidden` from `effect/cli` shows no characters, but it redraws its
 * line on every key, so the number of redraws in the terminal's output is
 * the length of the value. This prompt writes its line once and then
 * nothing until Enter, whatever is typed: the output does not depend on the
 * value at all. It runs on the same `Terminal` (raw mode, no echo, restored
 * when the prompt ends, also on Ctrl-C, Ctrl-D and Esc, which end it with
 * `QuitError`).
 *
 * Keys: printable input is appended; Backspace removes the last character;
 * Ctrl-U clears; Enter submits. Everything else marks the value invalid
 * rather than being dropped silently, so what is stored is exactly what was
 * typed or nothing: a key that carries no text (an arrow key, F1, and the
 * pieces the terminal layer splits an escape sequence into, such as the
 * `ESC ]` that starts `ESC ] 0 ; ... BEL`), any other Ctrl key (a pasted
 * BEL or 0x02), a Meta (Alt or ESC-prefixed) key, and text with a control
 * character in it (a pasted tab). Ctrl-U clears that mark with the value. A
 * value `check` refuses is cleared and its fixed message shown (never the
 * value); the user types it again.
 */
import { Effect, Option, Redacted } from "effect"
import { Prompt } from "effect/cli"

interface State {
  readonly value: string
  /** Input with a control character was typed since the last clear. */
  readonly invalid: boolean
  /** What this frame prints (the prompt line, an error), then nothing. */
  readonly say: string
}

export const CONTROL_TEXT =
  "The value contained a control character (an arrow key, a tab, an escape sequence). Type it again, or press Ctrl-C to cancel."

// oxlint-disable-next-line no-control-regex -- detecting control characters is the point
const CONTROL = /[\u0000-\u001f\u007f]/

const line = (message: string) => `? ${message} > `

/**
 * A hidden prompt for one value. `check` returns fixed text for a value it
 * refuses (shown under the prompt), or `undefined`.
 */
export const hiddenValue = (options: {
  readonly message: string
  readonly label: string
  readonly check: (value: string) => string | undefined
}): Prompt.Prompt<Redacted.Redacted<string>> => {
  const next = (state: State): Prompt.Action<State, Redacted.Redacted<string>> =>
    ({ _tag: "NextFrame", state }) as Prompt.Action<State, Redacted.Redacted<string>>
  const retry = (text: string) =>
    next({ value: "", invalid: false, say: `\r\n  ${text}\r\n${line(options.message)}` })
  return Prompt.Custom<State, Redacted.Redacted<string>>(
    { value: "", invalid: false, say: line(options.message) },
    {
      render: (_state, action) =>
        Effect.succeed(
          action._tag === "Submit" ? "\r\n" : action._tag === "NextFrame" ? action.state.say : "",
        ),
      clear: () => Effect.succeed(""),
      process: (input, state) => {
        const quiet = { ...state, say: "" }
        const key = input.key
        if (key.name === "return" || key.name === "enter") {
          if (state.invalid) return Effect.succeed(retry(CONTROL_TEXT))
          const problem = options.check(state.value)
          if (problem !== undefined) return Effect.succeed(retry(problem))
          return Effect.succeed({
            _tag: "Submit",
            value: Redacted.make(state.value, { label: options.label }),
          } as Prompt.Action<State, Redacted.Redacted<string>>)
        }
        if (key.ctrl && key.name === "u")
          return Effect.succeed(next({ ...quiet, value: "", invalid: false }))
        if (key.name === "backspace" && !key.ctrl && !key.meta) {
          const chars = Array.from(state.value)
          chars.pop()
          return Effect.succeed(next({ ...quiet, value: chars.join("") }))
        }
        const text = Option.getOrElse(input.input, () => "")
        // Only plain text is part of a value; anything else marks it invalid.
        if (text === "" || key.ctrl || key.meta || CONTROL.test(text)) {
          return Effect.succeed(next({ ...quiet, invalid: true }))
        }
        return Effect.succeed(next({ ...quiet, value: state.value + text }))
      },
    },
  )
}

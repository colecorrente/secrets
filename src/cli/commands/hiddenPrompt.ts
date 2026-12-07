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
 *
 * A value of more than one line (a pasted private key). A pasted line break
 * reaches the prompt as Enter (CR or LF), the same key as a typed Enter, so
 * on every Enter the prompt first waits `LineBreakWindow` (250 ms) and then
 * takes everything that reached it after that Enter (`readHidden` watches
 * the queue the prompt reads from). Only more line breaks (a pasted
 * `CR LF`, a trailing empty line): they are dropped, and the Enter counts.
 * Anything else: the value had more than one line, and the prompt ends with
 * `MoreThanOneLine` without a value, whatever the first line was (also when
 * it was invalid or refused), so no part of the paste is stored and no later
 * line becomes the answer to the next prompt. The rest of the paste is
 * dropped unread by anything. What the prompt writes is the same as for a
 * value (its line, then a line break).
 *
 * Limits of that check, which is about timing, not content:
 * - A line that reaches the terminal more than 250 ms after the line break
 *   before it (a paste split by a slow connection) is not seen: the value is
 *   then the lines that arrived in time, and what comes later is read by the
 *   next prompt, or, after the last one, discarded at exit (`startup.ts`).
 * - Keys typed within 250 ms after Enter count as more lines too: the value
 *   is refused, and nothing is stored.
 * - Multi-line values cannot be stored from the command line at all (the
 *   form refuses them too, for now).
 */
import { type Cause, Context, Duration, Effect, Option, Queue, Redacted, Terminal } from "effect"
import { Prompt } from "effect/cli"

interface State {
  readonly value: string
  /** Input with a control character was typed since the last clear. */
  readonly invalid: boolean
  /** What this frame prints (the prompt line, an error), then nothing. */
  readonly say: string
}

/** How a hidden prompt ended, short of being quit. */
export type HiddenAnswer =
  | { readonly _tag: "Value"; readonly value: Redacted.Redacted<string> }
  /** More input followed a line break: the value had more than one line. */
  | { readonly _tag: "MoreThanOneLine" }
  /** Ctrl-C, Ctrl-D or Esc followed the line break (and nothing else did). */
  | { readonly _tag: "Quit" }

/** What reached the prompt after a line break, by kind only (never its text). */
export type AfterLineBreak = "nothing" | "more" | "quit"

export const CONTROL_TEXT =
  "The value contained a control character (an arrow key, a tab, an escape sequence). Type it again, or press Ctrl-C to cancel."

// oxlint-disable-next-line no-control-regex -- detecting control characters is the point
const CONTROL = /[\u0000-\u001f\u007f]/

const line = (message: string) => `? ${message} > `

const isLineBreak = (input: Terminal.UserInput) =>
  (input.key.name === "return" || input.key.name === "enter") && !input.key.ctrl && !input.key.meta

const isQuit = (input: Terminal.UserInput) =>
  input.key.name === "escape" ||
  (input.key.ctrl && (input.key.name === "c" || input.key.name === "d"))

/**
 * What the keys that came after a line break mean: only line breaks (or
 * none) is `nothing`; any other key or text is `more`; otherwise a quit key
 * is `quit`.
 */
export const afterLineBreak = (keys: ReadonlyArray<Terminal.UserInput>): AfterLineBreak => {
  const rest = keys.filter((k) => !isLineBreak(k))
  if (rest.length === 0) return "nothing"
  return rest.every(isQuit) ? "quit" : "more"
}

/**
 * How long a prompt waits after a line break for the rest of a paste. Tests
 * set it to zero (keys they script for one prompt arrive together).
 */
export const LineBreakWindow = Context.Reference<Duration.Duration>("secrets/cli/LineBreakWindow", {
  defaultValue: () => Duration.millis(250),
})

/**
 * A hidden prompt for one value. `check` returns fixed text for a value it
 * refuses (shown under the prompt), or `undefined`. `afterEnter` runs on
 * every Enter, before anything else, and says what followed it.
 */
export const hiddenValue = (options: {
  readonly message: string
  readonly label: string
  readonly check: (value: string) => string | undefined
  readonly afterEnter: Effect.Effect<AfterLineBreak>
}): Prompt.Prompt<HiddenAnswer> => {
  type Next = Prompt.Action<State, HiddenAnswer>
  const next = (state: State): Next => ({ _tag: "NextFrame", state }) as Next
  const submit = (value: HiddenAnswer): Next => ({ _tag: "Submit", value }) as Next
  const retry = (text: string) =>
    next({ value: "", invalid: false, say: `\r\n  ${text}\r\n${line(options.message)}` })
  return Prompt.Custom<State, HiddenAnswer>(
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
          return Effect.map(options.afterEnter, (after) => {
            if (after === "more") return submit({ _tag: "MoreThanOneLine" })
            if (after === "quit") return submit({ _tag: "Quit" })
            if (state.invalid) return retry(CONTROL_TEXT)
            const problem = options.check(state.value)
            if (problem !== undefined) return retry(problem)
            return submit({
              _tag: "Value",
              value: Redacted.make(state.value, { label: options.label }),
            })
          })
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

/**
 * Run `hiddenValue` on the `Terminal`, watching the queue of keys it reads:
 * on Enter, after `LineBreakWindow`, the keys queued behind the Enter are
 * taken off the queue (never read by anything else, never shown) and only
 * their kind is kept. Fails with `QuitError` like any prompt.
 */
export const readHidden = (options: {
  readonly message: string
  readonly label: string
  readonly check: (value: string) => string | undefined
}) =>
  Effect.gen(function* () {
    const terminal = yield* Terminal.Terminal
    const window = yield* LineBreakWindow
    let current: Queue.Dequeue<Terminal.UserInput, Cause.Done> | undefined
    const watched = Terminal.make({
      columns: terminal.columns,
      rows: terminal.rows,
      size: terminal.size,
      readLine: terminal.readLine,
      display: terminal.display,
      readInput: Effect.map(terminal.readInput, (queue) => {
        current = queue
        return queue
      }),
    })
    const afterEnter = Effect.gen(function* () {
      if (Duration.isGreaterThan(window, Duration.zero)) yield* Effect.sleep(window)
      if (current === undefined) return "nothing" as const
      return afterLineBreak(yield* Queue.clear(current))
    })
    return yield* Prompt.run(hiddenValue({ ...options, afterEnter })).pipe(
      Effect.provideService(Terminal.Terminal, watched),
    )
  })

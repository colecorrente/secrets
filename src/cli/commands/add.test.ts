import { NodeServices } from "@effect/platform-node"
import { describe, expect, it } from "@effect/vitest"
import {
  type Cause,
  Duration,
  Effect,
  Exit,
  Layer,
  Option,
  Queue,
  Redacted,
  Result,
  Terminal,
} from "effect"
import { Prompt } from "effect/cli"
import { makeCanary } from "../../../test/support/canary.ts"
import { secretName } from "../../../test/support/provider-contract.ts"
import { resolveOne } from "../../../test/support/resolve.ts"
import { ProviderUnavailable } from "../../domain/errors.ts"
import { LOCAL_EXPIRY_POLICY } from "../../domain/storage.ts"
import * as InMemory from "../../provider/InMemory.ts"
import * as Registry from "../../provider/Registry.ts"
import {
  addSecret,
  CANCELLED_TEXT,
  MORE_THAN_ONE_LINE_TEXT,
  MULTILINE_VALUE_TEXT,
  parseAddArgs,
} from "./add.ts"
import {
  afterLineBreak,
  CONTROL_TEXT,
  hiddenValue,
  LineBreakWindow,
  type PromptAnswer,
  readHidden,
} from "./hiddenPrompt.ts"
import { removeSecret } from "./remove.ts"
import { CommandFailed, CommandIo, NOT_INTERACTIVE_TEXT, requireTerminal } from "./shared.ts"
import { valueProblem } from "./text.ts"

// ---------------------------------------------------------------------------
// A scripted terminal: each prompt (one `readInput`) gets the next batch of keys.
// ---------------------------------------------------------------------------

type Key = Terminal.UserInput

const key = (name: string, input?: string, ctrl = false): Key => ({
  input: Option.fromUndefinedOr(input),
  key: { name, ctrl, meta: false, shift: false },
})
const typed = (text: string): Array<Key> => Array.from(text, (c) => key(c.toLowerCase(), c))
const ENTER = key("return", "\r")
const LF = key("enter", "\n")
const BACKSPACE = key("backspace", "\x7f")
const CTRL_U = key("u", "\x15", true)
const CTRL_C = key("c", "\x03", true)
const CTRL_D = key("d", "\x04", true)
const ESC = key("escape", "\x1b")
const TAB = key("tab", "\t")
const UP = key("up")

/** Like the real terminal layer: input ends on Ctrl-C, Ctrl-D or Esc (after that key). */
const isQuitKey = (k: Key) =>
  k.key.name === "escape" || (k.key.ctrl && (k.key.name === "c" || k.key.name === "d"))

/** Keys for one prompt, then (like the real terminal) the input ends on a quit key. */
const scriptedTerminal = (batches: Array<ReadonlyArray<Key>>) => {
  const display: Array<string> = []
  const terminal = Terminal.make({
    columns: Effect.succeed(80),
    rows: Effect.succeed(24),
    size: Effect.flatMap(Queue.make<Terminal.Size, never>(), (q) => Effect.succeed(q)) as never,
    readInput: Effect.gen(function* () {
      const queue = yield* Queue.make<Key, Cause.Done>()
      const batch = batches.shift() ?? []
      for (const k of batch) {
        Queue.offerUnsafe(queue, k)
        if (isQuitKey(k)) break
      }
      if (batch.length === 0 || batch.some(isQuitKey)) Queue.endUnsafe(queue)
      return queue
    }),
    readLine: Effect.fail(new Terminal.QuitError({})),
    display: (text) => Effect.sync(() => void display.push(text)),
  })
  return { layer: Layer.succeed(Terminal.Terminal, terminal), display, left: () => batches.length }
}

const recordingIo = (onDiscard: () => void = () => {}) => {
  const out: Array<string> = []
  const err: Array<string> = []
  return {
    out,
    err,
    layer: Layer.succeed(
      CommandIo,
      CommandIo.of({
        out: (line) => Effect.sync(() => void out.push(line)),
        err: (line) => Effect.sync(() => void err.push(line)),
        interactive: () => true,
        discardTypeAhead: () => Effect.sync(onDiscard),
        holdQuietTerminal: () => Effect.void,
      }),
    ),
  }
}

const withTerminal =
  (term: ReturnType<typeof scriptedTerminal>, io = recordingIo()) =>
  <A, E, R>(effect: Effect.Effect<A, E, R>) =>
    effect.pipe(
      // Keys scripted for one prompt arrive together: no need to wait for more.
      Effect.provideService(LineBreakWindow, Duration.zero),
      Effect.provide(Layer.mergeAll(term.layer, io.layer)),
      Effect.provide(NodeServices.layer),
    )

/** A registry over an expiring in-memory "local" store and a 1Password stand-in. */
const registryWith = (
  local: ReadonlyArray<InMemory.SeedSecret>,
  onepassword: ReadonlyArray<InMemory.SeedSecret> = [],
) =>
  Effect.gen(function* () {
    const l = yield* InMemory.make(local, { expiry: LOCAL_EXPIRY_POLICY })
    const o = yield* InMemory.make(onepassword)
    return yield* Registry.make([l, o], { defaultProvider: "local", reservedEnv: [] })
  })

/** The value a hidden prompt returned, if it returned one. */
const valueOf = (exit: Exit.Exit<PromptAnswer, unknown>) =>
  Exit.isSuccess(exit) && exit.value._tag === "Value" ? Redacted.value(exit.value.value) : undefined

const failureOf = <A>(exit: Exit.Exit<A, unknown>) =>
  Exit.isFailure(exit)
    ? (exit.cause.reasons.find((r) => r._tag === "Fail") as { error: unknown } | undefined)?.error
    : undefined

// ---------------------------------------------------------------------------

describe("secrets add: arguments", () => {
  const parse = (
    name: string,
    field: ReadonlyArray<string> = [],
    ttl?: string,
    multiline?: boolean,
  ) =>
    parseAddArgs(
      {
        name,
        field,
        ttl: Option.fromUndefinedOr(ttl),
        multiline: Option.fromUndefinedOr(multiline),
      },
      LOCAL_EXPIRY_POLICY,
    )

  it("T9: NAME, repeated --field (default value), --ttl (default the configured lifetime) and --multiline", () => {
    expect(parse("NPM_TOKEN")).toEqual(
      Result.succeed({
        name: "NPM_TOKEN",
        fields: ["value"],
        ttlSeconds: 86_400,
        multiline: false,
      }),
    )
    expect(parse("db", ["user", "password"], "30m")).toEqual(
      Result.succeed({
        name: "db",
        fields: ["user", "password"],
        ttlSeconds: 1800,
        multiline: false,
      }),
    )
    expect(Result.getOrThrow(parse("PEM", [], undefined, true)).multiline).toBe(true)
    // effect/cli reads `--multiline=false` (or no, 0, off) as false: a value given to the flag.
    expect(parse("PEM", [], undefined, false)).toEqual(
      Result.fail({ text: MULTILINE_VALUE_TEXT, code: 64 }),
    )
    expect(Result.getOrThrow(parse("A", [], "8h")).ttlSeconds).toBe(28_800)
    expect(Result.getOrThrow(parse("A", [], "1m")).ttlSeconds).toBe(60)
    expect(Result.getOrThrow(parse("A", [], "7d")).ttlSeconds).toBe(604_800)
    expect(Result.getOrThrow(parse("A", [], "168h")).ttlSeconds).toBe(604_800)
  })

  it("T9 T4: a lifetime outside 1 minute..7 days, or not in the grammar, is refused (64) without quoting it", () => {
    for (const ttl of [
      "8d",
      "169h",
      "10081m",
      "0m",
      "59s",
      "1",
      "1.5h",
      "01h",
      " 1h",
      "1H",
      "-1d",
      "1d ",
    ]) {
      const r = parse("A", [], ttl)
      expect(Result.isFailure(r), ttl).toBe(true)
      if (Result.isFailure(r)) {
        expect(r.failure.code).toBe(64)
        // One of two fixed texts, whatever was typed.
        expect([
          "--ttl must be a whole number followed by m, h or d (for example 30m, 8h or 1d)",
          "--ttl must be between 1 min and 7 days",
        ]).toContain(r.failure.text)
      }
    }
  })

  it("T9 P2: an invalid name or field, a repeated field or too many fields is refused (64) without quoting it", () => {
    const value = makeCanary()
    for (const r of [
      parse(value),
      parse("A", [value]),
      parse("A", ["Bad"]),
      parse("A", ["a", "a"]),
      parse(
        "A",
        Array.from({ length: 17 }, (_, i) => `f${i}`),
      ),
      parse("-rf"),
    ]) {
      expect(Result.isFailure(r)).toBe(true)
      if (Result.isFailure(r)) {
        expect(r.failure.code).toBe(64)
        expect(r.failure.text).not.toContain(value)
      }
    }
  })

  it("S5 S9: a typed value is refused when empty, a short secret, with NUL or a lone surrogate, or over 16 KiB; the text never quotes it", () => {
    const short = "cnry+ab"
    for (const [value, sensitive] of [
      ["", true],
      [short, true],
      ["cnry+abcdefgh\u0000", false],
      ["cnry+abcdefgh\uD800", true],
      ["x".repeat(16_385), false],
    ] as const) {
      const problem = valueProblem(value, sensitive)
      expect(problem).toBeDefined()
      if (value !== "") expect(problem).not.toContain(value)
    }
    expect(valueProblem(short, false)).toBeUndefined()
    expect(valueProblem("cnry+abc", true)).toBeUndefined()
    // Eight code points, sixteen code units: long enough.
    expect(valueProblem("\u{1F511}".repeat(8), true)).toBeUndefined()
  })

  it.effect("T9: stdin and stdout must both be terminals (64)", () =>
    Effect.gen(function* () {
      const exit = yield* Effect.exit(requireTerminal)
      expect(failureOf(exit)).toEqual(new CommandFailed({ text: NOT_INTERACTIVE_TEXT, code: 64 }))
    }).pipe(
      Effect.provide(
        Layer.succeed(
          CommandIo,
          CommandIo.of({
            out: () => Effect.void,
            err: () => Effect.void,
            interactive: () => false,
            discardTypeAhead: () => Effect.void,
            holdQuietTerminal: () => Effect.void,
          }),
        ),
      ),
    ),
  )
})

describe("secrets add: the hidden prompt", () => {
  /**
   * The prompt alone, as if every Enter were typed on its own (nothing
   * follows it): how it edits, refuses and writes.
   */
  const ask = (keys: Array<ReadonlyArray<Key>>, check = (v: string) => valueProblem(v, true)) => {
    const term = scriptedTerminal(keys)
    return Effect.gen(function* () {
      const exit = yield* Effect.exit(
        Prompt.run(
          hiddenValue({
            message: "Value for NPM",
            label: "NPM",
            check,
            afterEnter: Effect.succeed("nothing"),
          }),
        ),
      )
      return { exit, display: term.display.join("") }
    }).pipe(withTerminal(term))
  }

  it.effect(
    "T9: what the prompt writes does not depend on the value: never the value, never its length",
    () =>
      Effect.gen(function* () {
        const short = makeCanary()
        const long = makeCanary(`${"x".repeat(40)}`)
        const a = yield* ask([[...typed(short), ENTER]])
        const b = yield* ask([[...typed(long), ENTER]])
        expect(a.display).toBe(b.display)
        expect(a.display).not.toContain(short)
        expect(b.display).not.toContain(long)
        expect(valueOf(a.exit)).toBe(short)
        expect(valueOf(b.exit)).toBe(long)
        // A Redacted with the secret's label: printing it shows no value.
        expect(
          Exit.isSuccess(a.exit) && a.exit.value._tag === "Value" && String(a.exit.value.value),
        ).toBe("<redacted:NPM>")
      }),
  )

  it.effect(
    "T9 S5: Backspace and Ctrl-U edit; a refused value is cleared and asked for again with fixed text",
    () =>
      Effect.gen(function* () {
        const value = makeCanary()
        const r = yield* ask([
          [
            ...typed("short"),
            ENTER,
            ...typed("garbage"),
            CTRL_U,
            ...typed(`${value}z`),
            BACKSPACE,
            ENTER,
          ],
        ])
        expect(valueOf(r.exit)).toBe(value)
        expect(r.display).toContain("at least 8 characters")
        expect(r.display).not.toContain(value)
        expect(r.display).not.toContain("short")
      }),
  )

  it.effect(
    "T9: an arrow key or a control character in the value is refused, never silently dropped",
    () =>
      Effect.gen(function* () {
        const value = makeCanary()
        const r = yield* ask([
          [
            ...typed("cnry+abc"),
            UP,
            ...typed("defgh"),
            ENTER,
            ...typed("cnry+abc\tdefgh"),
            ENTER,
            ...typed(value),
            ENTER,
          ],
        ])
        expect(r.display.split(CONTROL_TEXT)).toHaveLength(3)
        expect(valueOf(r.exit)).toBe(value)
      }),
  )

  it.effect(
    "T9: every piece of an escape sequence, any other Ctrl key and any Meta key marks the value invalid; nothing is stored altered",
    () =>
      Effect.gen(function* () {
        const value = makeCanary()
        // How the terminal layer splits them (checked under Bun): `ESC ]` is a
        // Meta key with no name and no text, BEL is Ctrl-G, 0x02 is Ctrl-B,
        // `ESC b` is Meta-B with no text, `ESC [ 2 J` a key with no text.
        const ESC_BRACKET: Key = {
          input: Option.none(),
          key: { name: "", ctrl: false, meta: true, shift: false },
        }
        const META_B: Key = {
          input: Option.none(),
          key: { name: "b", ctrl: false, meta: true, shift: false },
        }
        const META_TEXT: Key = {
          input: Option.some("x"),
          key: { name: "x", ctrl: false, meta: true, shift: false },
        }
        const BEL = key("g", "\x07", true)
        const CTRL_B = key("b", "\x02", true)
        const CLEAR = key("undefined")
        const hostile: Array<ReadonlyArray<Key>> = [
          [ESC_BRACKET, ...typed(`0;${value}`), BEL],
          [...typed(value.slice(0, 10)), CTRL_B, ...typed(value.slice(10))],
          [...typed(value), BEL],
          [...typed(value), META_B],
          [...typed(value), META_TEXT],
          [...typed(value), CLEAR],
        ]
        const r = yield* ask([
          [...hostile.flatMap((keys) => [...keys, ENTER]), ...typed(value), ENTER],
        ])
        expect(r.display.split(CONTROL_TEXT)).toHaveLength(hostile.length + 1)
        expect(valueOf(r.exit)).toBe(value)
        expect(r.display).not.toContain(value)
      }),
  )

  it.effect(
    "T9: Ctrl-U clears an invalid value, so what is typed after it is stored as typed",
    () =>
      Effect.gen(function* () {
        const value = makeCanary()
        const r = yield* ask([
          [...typed("abc"), key("g", "\x07", true), CTRL_U, ...typed(value), ENTER],
        ])
        expect(valueOf(r.exit)).toBe(value)
        expect(r.display).not.toContain(CONTROL_TEXT)
      }),
  )

  it.effect("T9: Ctrl-C quits the prompt with QuitError and returns nothing", () =>
    Effect.gen(function* () {
      const value = makeCanary()
      const r = yield* ask([[...typed(value), CTRL_C]])
      expect(Exit.isFailure(r.exit)).toBe(true)
      expect(Terminal.isQuitError(failureOf(r.exit))).toBe(true)
      expect(r.display).not.toContain(value)
    }),
  )
})

describe("secrets add: a value of more than one line", () => {
  /** `readHidden` on the scripted terminal: keys in one batch arrive together, like a paste. */
  const read = (keys: ReadonlyArray<Key>) => {
    const term = scriptedTerminal([keys])
    return Effect.gen(function* () {
      const exit = yield* Effect.exit(
        readHidden({ message: "Value for PEM", label: "PEM", check: (v) => valueProblem(v, true) }),
      )
      return { exit, display: term.display.join("") }
    }).pipe(withTerminal(term))
  }
  const lines = () => [makeCanary(), `y${makeCanary()}`, `y${makeCanary()}`]
  const paste = (pasted: ReadonlyArray<string>, eol: ReadonlyArray<Key>) =>
    pasted.flatMap((l) => [...typed(l), ...eol])

  it("T9: what follows a line break counts by kind: line breaks are nothing, a quit key alone is quit, anything else is more", () => {
    expect(afterLineBreak([])).toBe("nothing")
    expect(afterLineBreak([LF])).toBe("nothing")
    expect(afterLineBreak([ENTER, LF, ENTER])).toBe("nothing")
    expect(afterLineBreak([key("a", "a")])).toBe("more")
    expect(afterLineBreak([LF, ...typed("abc"), ENTER])).toBe("more")
    expect(afterLineBreak([UP])).toBe("more")
    expect(afterLineBreak([key("u", "\x15", true)])).toBe("more")
    expect(afterLineBreak([CTRL_C])).toBe("quit")
    expect(afterLineBreak([LF, key("d", "\x04", true)])).toBe("quit")
    expect(afterLineBreak([CTRL_C, key("a", "a")])).toBe("more")
  })

  it.effect(
    "T9: a pasted value of three lines (CR, LF or CR LF) ends the prompt without a value; what it writes is what it writes for a value",
    () =>
      Effect.gen(function* () {
        const single = yield* read([...typed(makeCanary()), ENTER])
        for (const eol of [[ENTER], [LF], [ENTER, LF]]) {
          const pasted = lines()
          const r = yield* read(paste(pasted, eol))
          expect(Exit.isSuccess(r.exit) && r.exit.value).toEqual({ _tag: "MoreThanOneLine" })
          expect(r.display).toBe(single.display)
          for (const l of pasted) expect(r.display).not.toContain(l)
        }
      }),
  )

  it.effect(
    "T9: a first line the prompt would refuse (too short, a control character) does not let the second line through",
    () =>
      Effect.gen(function* () {
        for (const first of [typed("short"), [...typed("cnry+abcdef"), UP]]) {
          const r = yield* read([...first, ENTER, ...typed(makeCanary()), ENTER])
          expect(Exit.isSuccess(r.exit) && r.exit.value).toEqual({ _tag: "MoreThanOneLine" })
          expect(r.display).not.toContain("at least 8 characters")
          expect(r.display).not.toContain(CONTROL_TEXT)
        }
      }),
  )

  it.effect(
    "T9: one value followed by line breaks only (a trailing CR LF, an empty line) is the value; Enter then Ctrl-C quits",
    () =>
      Effect.gen(function* () {
        for (const tail of [[], [LF], [ENTER, LF], [ENTER, ENTER]]) {
          const value = makeCanary()
          const r = yield* read([...typed(value), ENTER, ...tail])
          expect(valueOf(r.exit)).toBe(value)
        }
        const quit = yield* read([...typed(makeCanary()), ENTER, CTRL_C])
        expect(Exit.isSuccess(quit.exit) && quit.exit.value).toEqual({ _tag: "Quit" })
      }),
  )

  it.live(
    "T9: a line arriving within the window after a line break is seen, one arriving after it is not (the documented timing limit)",
    () =>
      Effect.gen(function* () {
        const run = (delayMs: number) =>
          Effect.gen(function* () {
            const queue = yield* Queue.make<Key, Cause.Done>()
            const term = Terminal.make({
              columns: Effect.succeed(80),
              rows: Effect.succeed(24),
              size: Effect.flatMap(Queue.make<Terminal.Size, never>(), (q) =>
                Effect.succeed(q),
              ) as never,
              readInput: Effect.succeed(queue),
              readLine: Effect.fail(new Terminal.QuitError({})),
              display: () => Effect.void,
            })
            for (const k of [...typed(makeCanary()), ENTER]) Queue.offerUnsafe(queue, k)
            yield* Effect.forkChild(
              Effect.sleep(Duration.millis(delayMs)).pipe(
                Effect.andThen(
                  Effect.sync(() => {
                    for (const k of [...typed(makeCanary()), ENTER]) Queue.offerUnsafe(queue, k)
                  }),
                ),
              ),
            )
            const answer = yield* readHidden({
              message: "Value for PEM",
              label: "PEM",
              check: () => undefined,
            }).pipe(
              Effect.provideService(LineBreakWindow, Duration.millis(200)),
              Effect.provideService(Terminal.Terminal, term),
            )
            return answer._tag
          }).pipe(Effect.scoped, Effect.provide(NodeServices.layer))
        expect(yield* run(20)).toBe("MoreThanOneLine")
        expect(yield* run(600)).toBe("Value")
      }),
  )
})

describe("secrets add --multiline: the multi-line prompt", () => {
  const MESSAGE = "Value for PEM (several lines; typing is not shown; finish with Ctrl-D)"
  /** `readHidden` in multi-line mode; each batch is one run of the prompt (the terminal ends its input at Ctrl-D). */
  const read = (
    batches: Array<ReadonlyArray<Key>>,
    check: (v: string) => string | undefined = (v) => valueProblem(v, true),
  ) => {
    const term = scriptedTerminal(batches)
    return Effect.gen(function* () {
      const exit = yield* Effect.exit(
        readHidden({ message: MESSAGE, label: "PEM", check, multiline: true }),
      )
      return { exit, display: term.display.join(""), left: term.left() }
    }).pipe(withTerminal(term))
  }
  const lines = () => [makeCanary(), makeCanary(), makeCanary()]

  it.effect(
    "T9: Enter (CR, LF, or a CR LF once) adds a line break, Ctrl-D ends the value, and it is stored canonical: LF line endings, one final LF",
    () =>
      Effect.gen(function* () {
        for (const eol of [[ENTER], [LF], [ENTER, LF]]) {
          const l = lines()
          const keys = [...l.flatMap((x) => [...typed(x), ...eol]), ...eol, ...eol, CTRL_D]
          const r = yield* read([keys])
          expect(valueOf(r.exit)).toBe(`${l.join("\n")}\n`)
        }
        // No final line break typed: one is added. Inner blank lines and spaces stay.
        const l = lines()
        const r = yield* read([[...typed(` ${l[0]}`), ENTER, ENTER, ...typed(`${l[1]} `), CTRL_D]])
        expect(valueOf(r.exit)).toBe(` ${l[0]}\n\n${l[1]} \n`)
      }),
  )

  it.effect(
    "T9: a tab is text in a multi-line value; Backspace removes the last character, a line break too; Ctrl-U clears",
    () =>
      Effect.gen(function* () {
        const l = lines()
        const r = yield* read([
          [
            ...typed("garbage"),
            ENTER,
            CTRL_U,
            ...typed(l[0]!),
            TAB,
            ...typed(l[1]!),
            ENTER,
            ENTER,
            BACKSPACE,
            ...typed(`${l[2]}x`),
            BACKSPACE,
            CTRL_D,
          ],
        ])
        expect(valueOf(r.exit)).toBe(`${l[0]}\t${l[1]}\n${l[2]}\n`)
      }),
  )

  it.effect(
    "T9: a multi-line value that turns out single-line is stored as a single-line value (no line break at all)",
    () =>
      Effect.gen(function* () {
        const value = makeCanary()
        const r = yield* read([[...typed(value), ENTER, ENTER, CTRL_D]])
        expect(valueOf(r.exit)).toBe(value)
        const joined = yield* read([
          [...typed(value.slice(0, 10)), ENTER, BACKSPACE, ...typed(value.slice(10)), CTRL_D],
        ])
        expect(valueOf(joined.exit)).toBe(value)
      }),
  )

  it.effect(
    "T9: what the multi-line prompt writes does not depend on the value, not even on its number of lines: the prompt line once, then one line break",
    () =>
      Effect.gen(function* () {
        const two = lines().slice(0, 2)
        const many = [...lines(), ...lines()]
        const a = yield* read([[...two.flatMap((x) => [...typed(x), ENTER]), CTRL_D]])
        const b = yield* read([[...many.flatMap((x) => [...typed(x), LF]), TAB, CTRL_D]])
        expect(a.display).toBe(b.display)
        expect(a.display.split(`? ${MESSAGE} > `)).toHaveLength(2)
        for (const x of [...two, ...many]) expect(a.display + b.display).not.toContain(x)
        // The prompt line, then the line break at Ctrl-D (and the cursor shown again).
        expect(a.display.startsWith(`? ${MESSAGE} > \r\n`)).toBe(true)
      }),
  )

  it.effect(
    "T9: the value is checked in canonical form; a control key or a refused value is reported at Ctrl-D with fixed text and the value starts again",
    () =>
      Effect.gen(function* () {
        const seen: Array<string> = []
        const l = lines()
        const r = yield* read(
          [
            [...typed(l[0]!), UP, ENTER, ...typed(l[1]!), CTRL_D],
            [...typed("ab"), ENTER, ...typed("c"), CTRL_D],
            [CTRL_D],
            [...typed(l[0]!), ENTER, LF, ...typed(l[1]!), ENTER, LF, CTRL_D],
          ],
          (v) => {
            seen.push(v)
            return valueProblem(v, true)
          },
        )
        expect(valueOf(r.exit)).toBe(`${l[0]}\n${l[1]}\n`)
        expect(r.left).toBe(0)
        expect(seen).toEqual(["ab\nc\n", "", `${l[0]}\n${l[1]}\n`])
        expect(r.display.split(CONTROL_TEXT)).toHaveLength(2)
        expect(r.display).toContain("at least 8 characters")
        expect(r.display).toContain("Type a value, or press Ctrl-C to cancel.")
        expect(r.display.split(`? ${MESSAGE} > `)).toHaveLength(5)
        for (const x of l) expect(r.display).not.toContain(x)
      }),
  )

  it.effect("T9: Ctrl-C and Esc cancel the multi-line prompt; nothing is returned", () =>
    Effect.gen(function* () {
      for (const quit of [CTRL_C, ESC]) {
        const l = lines()
        const r = yield* read([[...typed(l[0]!), ENTER, ...typed(l[1]!), quit]])
        expect(Exit.isSuccess(r.exit) && r.exit.value).toEqual({ _tag: "Quit" })
        for (const x of l) expect(r.display).not.toContain(x)
      }
    }),
  )

  it.live(
    "T9: the line-break timing check does not apply to a multi-line prompt: Enter never waits",
    () =>
      Effect.gen(function* () {
        const term = scriptedTerminal([
          [...typed(makeCanary()), ENTER, ...typed(makeCanary()), CTRL_D],
        ])
        const started = Date.now()
        const answer = yield* readHidden({
          message: MESSAGE,
          label: "PEM",
          check: () => undefined,
          multiline: true,
        }).pipe(
          Effect.provideService(LineBreakWindow, Duration.seconds(30)),
          Effect.provide(Layer.mergeAll(term.layer, recordingIo().layer)),
          Effect.provide(NodeServices.layer),
        )
        expect(answer._tag).toBe("Value")
        expect(Date.now() - started).toBeLessThan(5000)
      }),
  )
})

describe("secrets add and remove: the flow", () => {
  const NAME = secretName("NPM_TOKEN")

  it.effect(
    "T9: add stores the typed value through the registry in the local store with the chosen lifetime, and prints name, fields and expiry only",
    () =>
      Effect.gen(function* () {
        const user = "builder"
        const password = makeCanary()
        const registry = yield* registryWith([])
        const io = recordingIo()
        // user: not secret; password: secret (the default).
        const term2 = scriptedTerminal([
          [key("n", "n")],
          [...typed(user), ENTER],
          [ENTER],
          [...typed(password), ENTER],
        ])
        yield* addSecret(registry, {
          name: NAME,
          fields: ["user", "password"] as never,
          ttlSeconds: 3600,
        }).pipe(withTerminal(term2, io))
        expect(term2.left()).toBe(0)
        const listed = yield* registry.list
        expect(listed).toHaveLength(1)
        expect(listed[0]?.provider).toBe("local")
        expect(listed[0]?.fields.map((f) => [f.name, f.sensitive])).toEqual([
          ["password", true],
          ["user", false],
        ])
        const resolved = yield* resolveOne(registry, { name: NAME, field: "password" } as never, {
          link: null,
          provider: "local",
          revision: listed[0]?.revision ?? null,
        })
        expect(Redacted.value(resolved.value)).toBe(password)
        expect(io.out).toHaveLength(1)
        expect(io.out[0]).toMatch(
          /^Stored NPM_TOKEN \(fields user, password\) in the local store until \d{4}-\d\d-\d\d \d\d:\d\d UTC \(in 1 hour\)\.$/,
        )
        const everything = [...io.out, ...io.err, term2.display.join("")].join("\n")
        expect(everything).not.toContain(password)
        expect(everything).not.toContain(String(password.length))
      }),
  )

  it.effect(
    "T9: input typed ahead is discarded once, after the name check and before the first prompt is shown",
    () =>
      Effect.gen(function* () {
        for (const local of [[], [{ name: NAME, fields: { value: makeCanary() } }]]) {
          const registry = yield* registryWith(local)
          const term = scriptedTerminal([[CTRL_C]])
          const discards: Array<number> = []
          const io = recordingIo(() => discards.push(term.display.length))
          yield* Effect.exit(
            addSecret(registry, { name: NAME, fields: ["value"] as never, ttlSeconds: 3600 }).pipe(
              withTerminal(term, io),
            ),
          )
          expect(discards).toEqual([0])
          expect(term.display.length).toBeGreaterThan(0)
        }
      }),
  )

  it.effect(
    "P5 T9: a name the other store holds, in any case, is refused before any value is asked for",
    () =>
      Effect.gen(function* () {
        const registry = yield* registryWith(
          [],
          [{ name: secretName("npm_token"), fields: { value: makeCanary() } }],
        )
        const term = scriptedTerminal([])
        const exit = yield* Effect.exit(
          addSecret(registry, { name: NAME, fields: ["value"] as never, ttlSeconds: 3600 }).pipe(
            withTerminal(term),
          ),
        )
        const failure = failureOf(exit) as CommandFailed
        expect(failure.code).toBe(1)
        expect(failure.text).toContain("npm_token is already in 1Password")
        expect(term.display).toEqual([])
        expect((yield* registry.list).map((s) => s.provider)).toEqual(["onepassword"])
      }),
  )

  it.effect(
    "P5 T9: while 1Password cannot be read, add refuses before any value is asked for, or after it if that is when it happens; the text says why and that nothing was stored",
    () =>
      Effect.gen(function* () {
        const text =
          "1Password could not be read, so secrets cannot tell whether it has a secret of the " +
          "same name, and a name in two stores is never used. 1Password unavailable " +
          "(not-signed-in): fixed. Fix that, or leave " +
          "onepassword out of SECRETS_PROVIDERS. Nothing was stored"
        for (const readable of [0, 1]) {
          const local = yield* InMemory.make([], { expiry: LOCAL_EXPIRY_POLICY })
          const op = yield* InMemory.make()
          let lists = 0
          const locked = Effect.suspend(() =>
            lists++ < readable
              ? op.list
              : Effect.fail(new ProviderUnavailable({ reason: "not-signed-in", detail: "fixed" })),
          )
          const registry = yield* Registry.make([local, { ...op, list: locked }], {
            defaultProvider: "local",
            reservedEnv: [],
          })
          const term = scriptedTerminal([[ENTER], [...typed(makeCanary()), ENTER]])
          const io = recordingIo()
          const exit = yield* Effect.exit(
            addSecret(registry, { name: NAME, fields: ["value"] as never, ttlSeconds: 3600 }).pipe(
              withTerminal(term, io),
            ),
          )
          expect(failureOf(exit)).toEqual(new CommandFailed({ text, code: 1 }))
          expect(term.left()).toBe(readable === 0 ? 2 : 0)
          expect(io.out).toEqual([])
          expect(yield* local.list).toEqual([])
        }
      }),
  )

  it.effect("I6 T9: replacing a local secret needs a confirmation whose default is No", () =>
    Effect.gen(function* () {
      const old = makeCanary()
      const registry = yield* registryWith([{ name: NAME, fields: { value: old } }])
      const before = (yield* registry.list)[0]?.revision
      const declined = yield* Effect.exit(
        addSecret(registry, { name: NAME, fields: ["value"] as never, ttlSeconds: 3600 }).pipe(
          withTerminal(scriptedTerminal([[ENTER]])),
        ),
      )
      expect(failureOf(declined)).toEqual(
        new CommandFailed({ text: "nothing was changed", code: 1 }),
      )
      expect((yield* registry.list)[0]?.revision).toBe(before)

      const replacement = makeCanary()
      yield* addSecret(registry, { name: NAME, fields: ["value"] as never, ttlSeconds: 7200 }).pipe(
        withTerminal(scriptedTerminal([[key("y", "y")], [ENTER], [...typed(replacement), ENTER]])),
      )
      const after = (yield* registry.list)[0]
      expect(after?.revision).not.toBe(before)
      const resolved = yield* resolveOne(registry, { name: NAME, field: "value" } as never, {
        link: null,
        provider: "local",
        revision: after?.revision ?? null,
      })
      expect(Redacted.value(resolved.value)).toBe(replacement)
    }),
  )

  it.effect(
    "T9: a pasted value of more than one line is refused (1) with fixed text; nothing is stored, no later field is asked for, and an existing entry is untouched",
    () =>
      Effect.gen(function* () {
        const pasted = [makeCanary(), `y${makeCanary()}`, `y${makeCanary()}`]
        const keys = pasted.flatMap((l) => [...typed(l), ENTER])
        const registry = yield* registryWith([])
        const io = recordingIo()
        const term = scriptedTerminal([[ENTER], keys, [ENTER], [...typed(makeCanary()), ENTER]])
        const exit = yield* Effect.exit(
          addSecret(registry, { name: NAME, fields: ["a", "b"] as never, ttlSeconds: 3600 }).pipe(
            withTerminal(term, io),
          ),
        )
        expect(failureOf(exit)).toEqual(
          new CommandFailed({ text: MORE_THAN_ONE_LINE_TEXT, code: 1 }),
        )
        expect(yield* registry.list).toEqual([])
        // The prompts for field b were never shown.
        expect(term.left()).toBe(2)
        expect(term.display.join("")).not.toContain(`${NAME}.b`)
        expect(io.out).toEqual([])

        const old = makeCanary()
        const existing = yield* registryWith([{ name: NAME, fields: { value: old } }])
        const before = (yield* existing.list)[0]?.revision
        const replaced = yield* Effect.exit(
          addSecret(existing, { name: NAME, fields: ["value"] as never, ttlSeconds: 3600 }).pipe(
            withTerminal(scriptedTerminal([[key("y", "y")], [ENTER], keys])),
          ),
        )
        expect((failureOf(replaced) as CommandFailed).text).toBe(MORE_THAN_ONE_LINE_TEXT)
        const after = (yield* existing.list)[0]
        expect(after?.revision).toBe(before)
        const resolved = yield* resolveOne(existing, { name: NAME, field: "value" } as never, {
          link: null,
          provider: "local",
          revision: after?.revision ?? null,
        })
        expect(Redacted.value(resolved.value)).toBe(old)
      }),
  )

  it.effect(
    "T9: add --multiline stores each field's value in canonical form, asks every field with the multi-line prompt, and prints the same success line (never a line count)",
    () =>
      Effect.gen(function* () {
        const pem = [makeCanary(), makeCanary(), makeCanary()]
        const user = makeCanary()
        const registry = yield* registryWith([])
        const io = recordingIo()
        const term = scriptedTerminal([
          [key("n", "n")],
          [...typed(user), CTRL_D],
          [ENTER],
          [...pem.flatMap((l) => [...typed(l), ENTER, LF]), CTRL_D],
        ])
        yield* addSecret(registry, {
          name: NAME,
          fields: ["user", "key"] as never,
          ttlSeconds: 3600,
          multiline: true,
        }).pipe(withTerminal(term, io))
        expect(term.left()).toBe(0)
        const listed = (yield* registry.list)[0]
        const read = (field: string) =>
          resolveOne(registry, { name: NAME, field } as never, {
            link: null,
            provider: "local",
            revision: listed?.revision ?? null,
          })
        expect(Redacted.value((yield* read("key")).value)).toBe(`${pem.join("\n")}\n`)
        expect(Redacted.value((yield* read("user")).value)).toBe(user)
        expect(io.out).toHaveLength(1)
        expect(io.out[0]).toMatch(
          /^Stored NPM_TOKEN \(fields user, key\) in the local store until \d{4}-\d\d-\d\d \d\d:\d\d UTC \(in 1 hour\)\.$/,
        )
        const display = term.display.join("")
        expect(display).toContain(
          "? Value for NPM_TOKEN.key (several lines; typing is not shown; finish with Ctrl-D) > ",
        )
        expect(display).toContain(
          "? Value for NPM_TOKEN.user (several lines; typing is not shown; finish with Ctrl-D) > ",
        )
        const everything = [...io.out, ...io.err, display].join("\n")
        for (const x of [...pem, user]) expect(everything).not.toContain(x)
      }),
  )

  it("T9: the refusal of a value of more than one line is fixed text that names --multiline, never the user's NAME", () => {
    expect(MORE_THAN_ONE_LINE_TEXT).toBe(
      "the value had more than one line, so nothing was stored; to store a value of several lines use: secrets add NAME --multiline",
    )
  })

  it.effect("T9: Ctrl-C at the value prompt stores nothing (exit 130)", () =>
    Effect.gen(function* () {
      const value = makeCanary()
      const registry = yield* registryWith([])
      const io = recordingIo()
      const exit = yield* Effect.exit(
        addSecret(registry, { name: NAME, fields: ["value"] as never, ttlSeconds: 3600 }).pipe(
          withTerminal(scriptedTerminal([[ENTER], [...typed(value), CTRL_C]]), io),
        ),
      )
      expect(failureOf(exit)).toEqual(new CommandFailed({ text: CANCELLED_TEXT, code: 130 }))
      expect(yield* registry.list).toEqual([])
      expect(io.out).toEqual([])
    }),
  )

  it.effect(
    "T9: remove asks first (default No), removes only from the local store, and says when the name is not there",
    () =>
      Effect.gen(function* () {
        const registry = yield* registryWith(
          [{ name: NAME, fields: { value: makeCanary() } }],
          [{ name: secretName("OTHER"), fields: { value: makeCanary() } }],
        )
        const declined = yield* Effect.exit(
          removeSecret(registry, NAME).pipe(withTerminal(scriptedTerminal([[ENTER]]))),
        )
        expect(failureOf(declined)).toEqual(
          new CommandFailed({ text: "nothing was removed", code: 1 }),
        )
        expect(yield* registry.list).toHaveLength(2)

        const io = recordingIo()
        yield* removeSecret(registry, NAME).pipe(
          withTerminal(scriptedTerminal([[key("y", "y")]]), io),
        )
        expect(io.out).toEqual(["Removed NPM_TOKEN from the local store."])
        expect((yield* registry.list).map((s) => s.name)).toEqual(["OTHER"])

        const other = yield* Effect.exit(
          removeSecret(registry, secretName("OTHER")).pipe(withTerminal(scriptedTerminal([]))),
        )
        expect((failureOf(other) as CommandFailed).code).toBe(1)
        expect((failureOf(other) as CommandFailed).text).toContain("is not in the local store")
        expect((yield* registry.list).map((s) => s.name)).toEqual(["OTHER"])
      }),
  )
})

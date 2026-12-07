import { NodeServices } from "@effect/platform-node"
import { describe, expect, it } from "@effect/vitest"
import { type Cause, Effect, Exit, Layer, Option, Queue, Redacted, Result, Terminal } from "effect"
import { Prompt } from "effect/cli"
import { makeCanary } from "../../../test/support/canary.ts"
import { secretName } from "../../../test/support/provider-contract.ts"
import { LOCAL_EXPIRY_POLICY } from "../../domain/storage.ts"
import * as InMemory from "../../provider/InMemory.ts"
import * as Registry from "../../provider/Registry.ts"
import { addSecret, CANCELLED_TEXT, parseAddArgs } from "./add.ts"
import { CONTROL_TEXT, hiddenValue } from "./hiddenPrompt.ts"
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
const BACKSPACE = key("backspace", "\x7f")
const CTRL_U = key("u", "\x15", true)
const CTRL_C = key("c", "\x03", true)
const UP = key("up")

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
        if (k.key.ctrl && (k.key.name === "c" || k.key.name === "d")) break
      }
      if (batch.length === 0 || batch.some((k) => k.key.ctrl && k.key.name === "c")) {
        Queue.endUnsafe(queue)
      }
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
      }),
    ),
  }
}

const withTerminal =
  (term: ReturnType<typeof scriptedTerminal>, io = recordingIo()) =>
  <A, E, R>(effect: Effect.Effect<A, E, R>) =>
    effect.pipe(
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

const failureOf = <A>(exit: Exit.Exit<A, unknown>) =>
  Exit.isFailure(exit)
    ? (exit.cause.reasons.find((r) => r._tag === "Fail") as { error: unknown } | undefined)?.error
    : undefined

// ---------------------------------------------------------------------------

describe("secrets add: arguments", () => {
  const parse = (name: string, field: ReadonlyArray<string> = [], ttl?: string) =>
    parseAddArgs({ name, field, ttl: Option.fromUndefinedOr(ttl) }, LOCAL_EXPIRY_POLICY)

  it("T9: NAME, repeated --field (default value) and --ttl (default the configured lifetime)", () => {
    expect(parse("NPM_TOKEN")).toEqual(
      Result.succeed({ name: "NPM_TOKEN", fields: ["value"], ttlSeconds: 86_400 }),
    )
    expect(parse("db", ["user", "password"], "30m")).toEqual(
      Result.succeed({ name: "db", fields: ["user", "password"], ttlSeconds: 1800 }),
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
          }),
        ),
      ),
    ),
  )
})

describe("secrets add: the hidden prompt", () => {
  const ask = (keys: Array<ReadonlyArray<Key>>, check = (v: string) => valueProblem(v, true)) => {
    const term = scriptedTerminal(keys)
    return Effect.gen(function* () {
      const exit = yield* Effect.exit(
        Prompt.run(hiddenValue({ message: "Value for NPM", label: "NPM", check })),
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
        expect(Exit.isSuccess(a.exit) && Redacted.value(a.exit.value)).toBe(short)
        expect(Exit.isSuccess(b.exit) && Redacted.value(b.exit.value)).toBe(long)
        // A Redacted with the secret's label: printing it shows no value.
        expect(Exit.isSuccess(a.exit) && String(a.exit.value)).toBe("<redacted:NPM>")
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
        expect(Exit.isSuccess(r.exit) && Redacted.value(r.exit.value)).toBe(value)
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
        expect(Exit.isSuccess(r.exit) && Redacted.value(r.exit.value)).toBe(value)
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
        expect(Exit.isSuccess(r.exit) && Redacted.value(r.exit.value)).toBe(value)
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
        expect(Exit.isSuccess(r.exit) && Redacted.value(r.exit.value)).toBe(value)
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
        const resolved = yield* registry.resolve({ name: NAME, field: "password" } as never, {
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
      const resolved = yield* registry.resolve({ name: NAME, field: "value" } as never, {
        link: null,
        provider: "local",
        revision: after?.revision ?? null,
      })
      expect(Redacted.value(resolved.value)).toBe(replacement)
    }),
  )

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

/**
 * The store that runs the form: what a host's answers and failures become,
 * the expiry, and that nothing it handles shows a typed value when printed.
 */
import { inspect } from "node:util"
import { Effect, Redacted } from "effect"
import { afterEach, describe, expect, it, vi } from "vitest"
import { makeCanary } from "../../../test/support/canary.ts"
import { scanForLeaks } from "../../../test/support/leak-scanner.ts"
import {
  asValue,
  CANCEL,
  changed,
  HIDE,
  linkable,
  localOnly,
  pasted,
  SUBMIT,
  token,
} from "../../../test/support/ui/form.ts"
import { SubmitOutcome } from "../session.ts"
import type { IntakeFormEvent, SubmitFields } from "./model.ts"
import { type IntakeHost, makeIntakeStore } from "./store.ts"

const { cases } = SubmitOutcome
const STORED = cases.Stored.make({})

/** A store for `session`; `events` is what it told the host page, in order. */
const start = (host: Partial<IntakeHost> = {}, session = token) => {
  const events: Array<IntakeFormEvent["_tag"]> = []
  const store = makeIntakeStore({
    session,
    host: {
      inChat: false,
      submit: () => Effect.succeed(STORED),
      cancel: () => Effect.void,
      ...host,
    },
    onEmit: (event) => events.push(event._tag),
  })
  const held = () => session.fields.map((field) => Redacted.value(store.readValue(field)))
  return { store, events, held, phase: () => store.getState().view.phase }
}
const settled = (phase: () => string, expected: string) =>
  vi.waitFor(() => expect(phase()).toBe(expected))

afterEach(() => vi.useRealTimers())

describe("a submit", () => {
  it("I2/I11: gives the host the fields and the storage choice once, and shows its answer", async () => {
    const canary = makeCanary()
    const calls: Array<Parameters<IntakeHost["submit"]>> = []
    const { store, events, phase } = start(
      {
        submit: (...args) => {
          calls.push(args)
          return Effect.succeed(STORED)
        },
      },
      localOnly,
    )
    store.send(changed("value", canary))
    store.send(SUBMIT)
    store.send(SUBMIT)
    await settled(phase, "stored")
    expect(calls).toHaveLength(1)
    const [fields, storage] = calls[0]!
    expect(Redacted.value(asValue(fields.value).value)).toBe(canary)
    expect(storage).toEqual({ provider: "local", ttlSeconds: 86_400 })
    expect(events).toEqual(["Stored"])
    expect(store.getState().focus).toEqual({ on: "outcome" })
  })

  for (const [what, submit] of [
    ["dies", () => Effect.die(new Error("boom"))],
    ["is interrupted", () => Effect.interrupt],
    [
      "throws",
      () => {
        throw new Error("boom")
      },
    ],
  ] as const satisfies ReadonlyArray<readonly [string, IntakeHost["submit"]]>) {
    it(`I10: a submit that ${what} is unconfirmed: never stored, never "nothing was stored"`, async () => {
      const canary = makeCanary()
      const { store, events, held, phase } = start({ submit })
      store.send(changed("value", canary))
      store.send(SUBMIT)
      await settled(phase, "editing")
      const { view, focus } = store.getState()
      expect(view).toMatchObject({ notice: "unconfirmed", uncertain: true })
      expect(held()).toEqual([canary])
      expect(store.holdsValue()).toBe(true)
      expect(focus).toEqual({ on: "notice" })
      expect(events).toEqual([])
    })
  }
})

describe("a cancel", () => {
  for (const [what, cancel] of [
    ["finishes", () => Effect.void],
    ["dies", () => Effect.die(new Error("boom"))],
    [
      "throws",
      () => {
        throw new Error("boom")
      },
    ],
  ] as const satisfies ReadonlyArray<readonly [string, IntakeHost["cancel"]]>) {
    it(`I1/I2: a cancel that ${what} ends the form, with its values cleared at once`, async () => {
      const { store, events, held, phase } = start({ cancel })
      store.send(changed("value", makeCanary()))
      store.send(CANCEL)
      expect(held()).toEqual([""])
      expect(store.holdsValue()).toBe(false)
      await settled(phase, "cancelled")
      expect(events).toEqual(["Cancelled"])
    })
  }
})

describe("the expiry", () => {
  const minutes = (n: number) => n * 60_000
  const fakeTime = () => vi.useFakeTimers({ toFake: ["setTimeout", "clearTimeout", "Date"] })

  it("I1: the form ends at the session's expiry, and its values are cleared", async () => {
    fakeTime()
    const { store, held, phase } = start({}, { ...token, expiresAt: Date.now() + minutes(10) })
    store.send(changed("value", makeCanary()))
    await vi.advanceTimersByTimeAsync(minutes(10) - 1)
    expect(phase()).toBe("editing")
    await vi.advanceTimersByTimeAsync(1)
    expect(phase()).toBe("expired")
    expect(held()).toEqual([""])
  })

  it("I1: it does not cut off a submit that is running, but a retry after it has ended", async () => {
    fakeTime()
    let answer: (outcome: SubmitOutcome) => void = () => {}
    const { store, held, phase } = start(
      {
        submit: () =>
          Effect.promise(() => new Promise<SubmitOutcome>((resolve) => void (answer = resolve))),
      },
      { ...token, expiresAt: Date.now() + minutes(10) },
    )
    store.send(changed("value", makeCanary()))
    store.send(SUBMIT)
    await vi.advanceTimersByTimeAsync(minutes(11))
    expect(phase()).toBe("submitting")
    answer(cases.Unavailable.make({}))
    await settled(phase, "expired")
    expect(held()).toEqual([""])
  })

  it("I1: a finished form stays finished, and holds no timer", async () => {
    fakeTime()
    const { store, phase } = start({}, { ...token, expiresAt: Date.now() + minutes(10) })
    expect(vi.getTimerCount()).toBe(1)
    store.send(CANCEL)
    await vi.advanceTimersByTimeAsync(0)
    expect(phase()).toBe("cancelled")
    expect(vi.getTimerCount()).toBe(0)
    await vi.advanceTimersByTimeAsync(minutes(20))
    expect(phase()).toBe("cancelled")
  })
})

describe("what the store handles", () => {
  it("I2: typed values are absent from every message and state, however they are printed", async () => {
    const canary = makeCanary()
    const seen: Array<unknown> = []
    const sent: Array<SubmitFields> = []
    const { store, phase } = start({
      submit: (fields) =>
        Effect.sync(() => {
          sent.push(fields)
          return STORED
        }),
    })
    store.subscribe(() => seen.push(store.getState()))
    for (const message of [
      changed("value", makeCanary()),
      pasted("value", `${makeCanary()}\n${makeCanary()}\n`),
      changed("value", canary),
      SUBMIT,
    ]) {
      seen.push(message)
      store.send(message)
    }
    await settled(phase, "stored")
    expect(Redacted.value(asValue(sent[0]!.value).value)).toBe(canary)
    seen.push(sent, store)
    expect(seen.length).toBeGreaterThan(8)
    const json = JSON.stringify(seen)
    expect(json).toContain("<redacted>")
    for (const text of [json, inspect(seen, { depth: 12 }), seen.map(String).join("\n")]) {
      expect(scanForLeaks(text)).toEqual([])
    }
  })

  it("I9: listeners hear of a hidden page at once, with the values already gone", () => {
    const { store, held } = start()
    store.send(changed("value", makeCanary()))
    const heard: Array<unknown> = []
    const stop = store.subscribe(() => heard.push([store.holdsValue(), ...held()]))
    store.send(HIDE)
    expect(heard).toEqual([[false, ""]])
    stop()
    store.send(changed("value", "more"))
    expect(heard).toHaveLength(1)
  })

  it("I9: the engine's record of the last match (RegExp.input) holds no value once the form holds none", () => {
    for (const last of [HIDE, CANCEL]) {
      const canary = makeCanary()
      const { store } = start({}, linkable)
      store.send(changed("value", ` op://Private/${canary}/password `))
      // Control: the form's own checks match the value, and the engine keeps it.
      expect(RegExp.input).toContain(canary)
      store.send(last)
      expect(RegExp.input).toBe("")
    }
  })

  it("I9: each request to move the focus is new, also when it points at the same place", () => {
    const { store } = start()
    store.send(pasted("value", "a\nb\n"))
    const first = store.getState().focus
    store.send(changed("value", "a\nb\nc\n"))
    expect(store.getState().focus).toBe(first)
    store.send(pasted("value", "a\nb\n"))
    expect(store.getState().focus).toEqual(first)
    expect(store.getState().focus).not.toBe(first)
  })
})

import { describe, expect, it } from "@effect/vitest"
import { Effect } from "effect"
import { LOCAL_EXPIRY_POLICY } from "../../domain/storage.ts"
import { BUSY_ELSEWHERE_TEXT, makeGuards } from "../../guard/Exclusive.ts"
import * as InMemory from "../../provider/InMemory.ts"
import * as Registry from "../../provider/Registry.ts"
import { sweepFirst } from "./shared.ts"
import { WAITING_TEXT, watchLock } from "./waiting.ts"

/** A lock whose attempts end as told, and a clock that is set by hand. */
const watched = () => {
  const state = { result: "busy" as "acquired" | "busy" | "error", now: 0, notices: 0 }
  const lock = watchLock(
    { tryLock: () => state.result, unlock: () => {} },
    () => void state.notices++,
    () => state.now,
  )
  const tryAt = (now: number, result: typeof state.result) => {
    Object.assign(state, { now, result })
    expect(lock.tryLock()).toBe(result)
    return state.notices
  }
  return { lock, tryAt }
}

describe("a store command that waits for the per-user lock", () => {
  it("T9: a wait is announced once, after a second, and each later wait again", () => {
    const { tryAt } = watched()
    expect(tryAt(0, "acquired")).toBe(0)
    expect(tryAt(5000, "busy")).toBe(0)
    expect(tryAt(5999, "busy")).toBe(0)
    expect(tryAt(6000, "busy")).toBe(1)
    expect(tryAt(60_000, "busy")).toBe(1)
    expect(tryAt(60_050, "acquired")).toBe(1)
    expect(tryAt(70_000, "busy")).toBe(1)
    expect(tryAt(71_000, "busy")).toBe(2)
  })

  it("T9: the announcement is one line of printable text", () => {
    expect(WAITING_TEXT).toMatch(/^[\x20-\x7e]+$/)
  })

  const registryOver = (tryLock: () => "acquired" | "busy") =>
    Effect.gen(function* () {
      let sweeps = 0
      const lock = watchLock({ tryLock, unlock: () => {} }, () => {})
      const guards = yield* makeGuards({
        lock,
        clear: () => Promise.resolve({ ok: true }),
        lockWaitMs: 20,
      })
      const store = yield* InMemory.make([], { expiry: LOCAL_EXPIRY_POLICY })
      const sweep = Effect.sync(() => void sweeps++)
      const registry = yield* Registry.make([guards.provider({ ...store, sweep })], {
        defaultProvider: "local",
        reservedEnv: [],
      })
      return { lock, registry, sweeps: () => sweeps }
    })

  it.live("X6 T9: a command ends when the sweep's wait was in vain, instead of waiting again", () =>
    Effect.gen(function* () {
      const { lock, registry, sweeps } = yield* registryOver(() => "busy")
      const failure = yield* Effect.flip(sweepFirst(registry, lock))
      expect(failure).toMatchObject({ text: BUSY_ELSEWHERE_TEXT, code: 1 })
      expect(sweeps()).toBe(0)
    }),
  )

  it.live("X6 T9: a wait that ends in time does not stop the command", () =>
    Effect.gen(function* () {
      const results = ["busy", "acquired"] as const
      let attempts = 0
      const { lock, registry, sweeps } = yield* registryOver(
        () => results[attempts++] ?? "acquired",
      )
      yield* sweepFirst(registry, lock)
      expect(sweeps()).toBe(1)
    }),
  )
})

import { describe, expect, it } from "@effect/vitest"
import { Effect } from "effect"
import { TestClock } from "effect/testing"
import { CallBudget, makeCallBudget, withinBudget } from "./callBudget.ts"
import { CALL_BUDGET_SECONDS } from "./limits.ts"

const WHOLE = CALL_BUDGET_SECONDS * 1000

describe("the time of a tool call", () => {
  it.effect("C6 X6: it runs down whatever the call waits for, ends at 0 and can start anew", () =>
    Effect.gen(function* () {
      const budget = yield* makeCallBudget
      expect(yield* budget.left).toBe(WHOLE)
      yield* TestClock.adjust("10 seconds")
      expect(yield* budget.left).toBe(WHOLE - 10_000)
      yield* TestClock.adjust(`${CALL_BUDGET_SECONDS} seconds`)
      expect(yield* budget.left).toBe(0)
      yield* budget.restart
      expect(yield* budget.left).toBe(WHOLE)
    }),
  )

  it.effect("C6 X6: a wait is as long as it may be, or as what the call has left", () =>
    Effect.gen(function* () {
      expect(yield* withinBudget(100_000), "outside a call").toBe(100_000)
      const budget = yield* makeCallBudget
      const inCall = (ms: number) =>
        withinBudget(ms).pipe(Effect.provideService(CallBudget, budget))
      yield* TestClock.adjust("10 seconds")
      expect(yield* inCall(100_000)).toBe(WHOLE - 10_000)
      expect(yield* inCall(5000)).toBe(5000)
    }),
  )
})

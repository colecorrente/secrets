/**
 * The time one tool call has until the user is asked or the call is refused
 * (C6, X6).
 *
 * Common clients give a request 60 seconds and then drop it without reading
 * what comes later: the official SDKs do by default. On the way to the user a
 * call can wait for its turn, for the lock and for a store, one after the
 * other, so none of these waits has a time of its own to spend: each ends when
 * the call's budget is used up, if not before, with its own fixed text.
 *
 * `mcp/bridge.ts` gives every call its budget. The user's time is not counted:
 * the budget starts anew with each answer, for what is left to do before the
 * command starts. Outside a tool call (a submit of the localhost form, a sweep,
 * the store commands) there is none, and each wait has its own limit only.
 *
 * A budget refuses, and never cuts off what has begun to change something: a
 * store of a secret and an approved command have their own limits.
 */
import { Clock, Context, Effect } from "effect"
import { CALL_BUDGET_SECONDS } from "./limits.ts"

export interface CallBudgetService {
  /** What is left, in milliseconds: never negative, `Infinity` outside a call. */
  readonly left: Effect.Effect<number>
  readonly restart: Effect.Effect<void>
}

/** Outside a tool call: no wait is cut short. */
export const NO_BUDGET: CallBudgetService = {
  left: Effect.succeed(Number.POSITIVE_INFINITY),
  restart: Effect.void,
}

/** The budget of the call this fiber serves. */
export const CallBudget = Context.Reference<CallBudgetService>("secrets/domain/CallBudget", {
  defaultValue: () => NO_BUDGET,
})

/** A budget that starts now. Not the calendar's time, which can be set back meanwhile. */
export const makeCallBudget: Effect.Effect<CallBudgetService> = Effect.gen(function* () {
  const nowMs = Effect.map(Clock.monotonicTimeNanos, (ns) => Number(ns / 1_000_000n))
  let end = 0
  const restart = Effect.map(nowMs, (now) => {
    end = now + CALL_BUDGET_SECONDS * 1000
  })
  yield* restart
  return { left: Effect.map(nowMs, (now) => Math.max(0, end - now)), restart }
})

/** At most `ms`, and at most what the call has left. */
export const withinBudget = (ms: number): Effect.Effect<number> =>
  Effect.gen(function* () {
    const budget = yield* CallBudget
    return Math.min(ms, yield* budget.left)
  })

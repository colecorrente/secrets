/**
 * C1/I8: one elicitation round trip, classified, for both modes. `Approval`
 * (form mode) is tested on top of this in `Approval.test.ts`.
 */
import { describe, expect, it } from "@effect/vitest"
import { Effect, Fiber } from "effect"
import { McpSchema } from "effect/ai"
import { TestClock } from "effect/testing"
import { elicit } from "./elicit.ts"

type Elicit = McpSchema.McpReverseClient["elicit"]

const session = (send: Elicit): McpSchema.McpServerClient["Service"] =>
  ({
    clientId: 1,
    getClient: Effect.succeed({
      listRoots: () => Effect.die("unused"),
      createMessage: () => Effect.die("unused"),
      elicit: send,
    }),
  }) as unknown as McpSchema.McpServerClient["Service"]

const urlRequest = new McpSchema.ElicitRequestURLParams({
  mode: "url",
  message: "Open the page",
  elicitationId: "e1",
  url: "http://127.0.0.1:1/x",
})

describe("elicit", () => {
  it.effect("C1: a reply is returned as sent, and the request reaches the client unchanged", () =>
    Effect.gen(function* () {
      const sent: Array<unknown> = []
      const send: Elicit = (request) => {
        sent.push(request)
        return Effect.succeed({ action: "decline" } as McpSchema.ElicitResult)
      }
      expect(yield* elicit(session(send), urlRequest, "1 minute")).toEqual({
        _tag: "Replied",
        reply: { action: "decline" },
      })
      expect(sent).toEqual([urlRequest])
    }),
  )

  it.effect("C1 I8: failures are classified without carrying the error", () =>
    Effect.gen(function* () {
      const unsupported: Elicit = () =>
        Effect.fail(
          new McpSchema.McpReverseOperationUnsupported({
            operation: "elicitation/create",
            protocolVersion: "2025-11-25",
            reason: "no",
          }),
        )
      expect(yield* elicit(session(unsupported), urlRequest, "1 minute")).toEqual({
        _tag: "Unsupported",
      })
      const failing: Elicit = () =>
        Effect.fail(
          new McpSchema.McpReverseOperationError({ operation: "elicitation/create", cause: "x" }),
        )
      expect(yield* elicit(session(failing), urlRequest, "1 minute")).toEqual({ _tag: "Failed" })
      const dying: Elicit = () => Effect.die(new Error("boom"))
      expect(yield* elicit(session(dying), urlRequest, "1 minute")).toEqual({ _tag: "Failed" })
    }),
  )

  it.effect("C1: no reply within the timeout is TimedOut and the request is interrupted", () =>
    Effect.gen(function* () {
      let interrupted = false
      const never: Elicit = () =>
        Effect.never.pipe(Effect.onInterrupt(() => Effect.sync(() => (interrupted = true))))
      const fiber = yield* Effect.forkChild(elicit(session(never), urlRequest, "10 seconds"))
      yield* TestClock.adjust("11 seconds")
      expect(yield* Fiber.join(fiber)).toEqual({ _tag: "TimedOut" })
      expect(interrupted).toBe(true)
    }),
  )
})

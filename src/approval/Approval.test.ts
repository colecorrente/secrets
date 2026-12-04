/**
 * C1/C5/I8: the approval service against a fake MCP session. The e2e suite
 * (test/e2e/run-approval.test.ts) covers the same outcomes over a real
 * transport.
 */
import { describe, expect, it } from "@effect/vitest"
import { Effect, Fiber, Layer, Logger, References } from "effect"
import { McpSchema } from "effect/ai"
import { TestClock } from "effect/testing"
import {
  type ApprovalDecision,
  approvalSchema,
  approvalSchemaFor,
  decide,
  make,
  OVERWRITE_APPROVAL,
} from "./Approval.ts"

type Elicit = McpSchema.McpReverseClient["elicit"]

const session = (
  elicit: Elicit,
  capabilities: unknown = { elicitation: { form: {} } },
): McpSchema.McpServerClient["Service"] =>
  ({
    clientId: 1,
    protocolVersion: "2025-11-25",
    clientCapabilities: capabilities,
    clientInfo: { name: "fake", version: "0" },
    initializePayload: {},
    getClient: Effect.succeed({
      listRoots: () => Effect.die("unused"),
      createMessage: () => Effect.die("unused"),
      elicit,
    }),
  }) as unknown as McpSchema.McpServerClient["Service"]

const ask = (elicit: Elicit, capabilities?: unknown) =>
  make({ timeout: "1 minute" })
    .ask("Run it?")
    .pipe(Effect.provideService(McpSchema.McpServerClient, session(elicit, capabilities)))

const reply =
  (r: unknown): Elicit =>
  () =>
    Effect.succeed(r as McpSchema.ElicitResult)

const no = (reason: string): ApprovalDecision => ({ approved: false, reason }) as ApprovalDecision

describe("Approval", () => {
  it.effect("C1: only accept with exactly { approve: true } approves", () =>
    Effect.gen(function* () {
      expect(yield* ask(reply({ action: "accept", content: { approve: true } }))).toEqual({
        approved: true,
      })
      const cases: ReadonlyArray<readonly [unknown, string]> = [
        [{ action: "decline" }, "declined"],
        [{ action: "cancel" }, "cancelled"],
        [{ action: "accept", content: { approve: false } }, "not-confirmed"],
        [{ action: "accept" }, "invalid-reply"],
        [{ action: "accept", content: {} }, "invalid-reply"],
        [{ action: "accept", content: { approve: "true" } }, "invalid-reply"],
        [{ action: "accept", content: { approve: 1 } }, "invalid-reply"],
        [{ action: "accept", content: { approve: true, other: "x" } }, "invalid-reply"],
        [{ action: "accept", content: { Approve: true } }, "invalid-reply"],
        [{ action: "accept", content: [true] }, "invalid-reply"],
        [{ action: "ok" }, "invalid-reply"],
        [null, "failed"],
        ["accept", "failed"],
      ]
      for (const [r, reason] of cases) {
        expect(yield* ask(reply(r)), JSON.stringify(r)).toEqual(no(reason))
      }
    }),
  )

  it.effect("C1: a client without form elicitation is never asked", () =>
    Effect.gen(function* () {
      let calls = 0
      const elicit: Elicit = () => {
        calls++
        return Effect.succeed({ action: "accept", content: { approve: true } } as never)
      }
      expect(yield* ask(elicit, {})).toEqual(no("unsupported"))
      expect(yield* ask(elicit, { elicitation: { url: {} } })).toEqual(no("unsupported"))
      expect(calls).toBe(0)
      // `elicitation: {}` means form mode (spec back-compat).
      expect(yield* ask(elicit, { elicitation: {} })).toEqual({ approved: true })
      expect(calls).toBe(1)
    }),
  )

  it.effect("C1: errors, unsupported and defects from the client are 'not approved'", () =>
    Effect.gen(function* () {
      const unsupported: Elicit = () =>
        Effect.fail(
          new McpSchema.McpReverseOperationUnsupported({
            operation: "elicitation/create",
            protocolVersion: "2025-11-25",
            reason: "no",
          }),
        )
      expect(yield* ask(unsupported)).toEqual(no("unsupported"))
      const failing: Elicit = () =>
        Effect.fail(
          new McpSchema.McpReverseOperationError({ operation: "elicitation/create", cause: "x" }),
        )
      expect(yield* ask(failing)).toEqual(no("failed"))
      expect(yield* ask(() => Effect.die(new Error("boom")))).toEqual(no("failed"))
      expect(
        yield* ask(() => {
          throw new Error("sync throw")
        }),
      ).toEqual(no("failed"))
    }),
  )

  it.effect("C1: no reply within the timeout is 'timed-out' and the request is interrupted", () =>
    Effect.gen(function* () {
      let interrupted = false
      const never: Elicit = () =>
        Effect.never.pipe(Effect.onInterrupt(() => Effect.sync(() => (interrupted = true))))
      const fiber = yield* Effect.forkChild(ask(never))
      yield* TestClock.adjust("59 seconds")
      expect(fiber.pollUnsafe()).toBeUndefined()
      yield* TestClock.adjust("2 seconds")
      expect(yield* Fiber.join(fiber)).toEqual(no("timed-out"))
      expect(interrupted).toBe(true)
    }),
  )

  it.effect("C5 I8: every call asks again; nothing the client sent is logged", () =>
    Effect.gen(function* () {
      const logs: Array<unknown> = []
      const logger = Logger.make((o) => {
        logs.push(o.message)
      })
      let calls = 0
      const elicit: Elicit = () => {
        calls++
        return Effect.succeed({
          action: "accept",
          content: { approve: { nested: "REPLY_CONTENT" } },
        } as never)
      }
      for (let i = 0; i < 3; i++) {
        expect(yield* ask(elicit).pipe(Effect.provide(Logger.layer([logger])))).toEqual(
          no("invalid-reply"),
        )
      }
      expect(calls).toBe(3)
      expect(JSON.stringify(logs)).not.toContain("REPLY_CONTENT")
    }).pipe(Effect.provide(Layer.succeed(References.MinimumLogLevel, "All"))),
  )

  it("the form asks for one boolean, required, defaulting to false", () => {
    expect(approvalSchema.required).toEqual(["approve"])
    expect(approvalSchema.properties.approve.default).toBe(false)
    expect(decide({ action: "accept", content: { approve: true } })).toEqual({ approved: true })
  })

  it.effect(
    "I6/I8: the overwrite kind changes only the label; same boolean, same default, same rules",
    () =>
      Effect.gen(function* () {
        const sent: Array<unknown> = []
        const elicit: Elicit = (request) => {
          sent.push(request)
          return Effect.succeed({ action: "accept", content: { approve: false } } as never)
        }
        const decision = yield* make({ timeout: "1 minute" })
          .ask("Replace it?", OVERWRITE_APPROVAL)
          .pipe(Effect.provideService(McpSchema.McpServerClient, session(elicit)))
        expect(decision).toEqual(no("not-confirmed"))
        const schema = (sent[0] as { requestedSchema: unknown }).requestedSchema
        expect(schema).toEqual(approvalSchemaFor(OVERWRITE_APPROVAL))
        const overwrite = approvalSchemaFor(OVERWRITE_APPROVAL)
        expect(Object.keys(overwrite.properties)).toEqual(["approve"])
        expect(overwrite.properties.approve.type).toBe("boolean")
        expect(overwrite.properties.approve.default).toBe(false)
        expect(overwrite.required).toEqual(["approve"])
        expect(overwrite.properties.approve.title).not.toBe(approvalSchema.properties.approve.title)
      }),
  )
})

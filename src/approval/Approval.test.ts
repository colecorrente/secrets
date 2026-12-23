/**
 * C1/C5/C6/I8: the approval service against a fake MCP session. The e2e suite
 * (test/e2e/run-approval.test.ts) covers the same outcomes over a real
 * transport.
 */
import { describe, expect, it } from "@effect/vitest"
import { Deferred, Effect, Exit, Fiber, Layer, Logger, References } from "effect"
import { McpSchema } from "effect/ai"
import { TestClock } from "effect/testing"
import { APPROVAL_GATE_WAIT_SECONDS } from "../domain/limits.ts"
import {
  ApprovalBusy,
  type ApprovalConfig,
  type ApprovalDecision,
  approvalSchemaFor,
  decide,
  make,
  OVERWRITE_APPROVAL,
  RUN_APPROVAL,
} from "./Approval.ts"
import { LINK_APPROVAL } from "./kinds.ts"
import { type ApprovalPrompt, MAX_NOTE_CHARS, MAX_PROMPT_CHARS } from "./layout.ts"

type Elicit = McpSchema.McpReverseClient["elicit"]

const prompt = (message: string, note = "note"): ApprovalPrompt => ({ message, note })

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
  make({ timeout: "1 minute", cleared: NOTHING_LEFT })
    .ask(prompt("Run it?"))
    .pipe(Effect.provideService(McpSchema.McpServerClient, session(elicit, capabilities)))

const reply =
  (r: unknown): Elicit =>
  () =>
    Effect.succeed(r as McpSchema.ElicitResult)

/** C6: nothing an earlier command started is still alive. */
const NOTHING_LEFT = Effect.succeed(true)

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

  it("C1 I8: the form asks for one boolean, required, defaulting to false", () => {
    expect(approvalSchemaFor(RUN_APPROVAL, "What the user reads.")).toEqual({
      type: "object",
      properties: {
        approve: {
          type: "boolean",
          title: "Run this command",
          description: "What the user reads.",
          default: false,
        },
      },
      required: ["approve"],
    })
    expect(decide({ action: "accept", content: { approve: true } })).toEqual({ approved: true })
  })

  it.effect(
    "I6 I8 C3: the client gets the message and the note as rendered; the overwrite kind changes only the label",
    () =>
      Effect.gen(function* () {
        const sent: Array<unknown> = []
        const elicit: Elicit = (request) => {
          sent.push(request)
          return Effect.succeed({ action: "accept", content: { approve: false } } as never)
        }
        const decision = yield* make({ timeout: "1 minute", cleared: NOTHING_LEFT })
          .ask(prompt("Replace it?", "What is replaced."), OVERWRITE_APPROVAL)
          .pipe(Effect.provideService(McpSchema.McpServerClient, session(elicit)))
        expect(decision).toEqual(no("not-confirmed"))
        expect(sent).toHaveLength(1)
        expect(sent[0]).toMatchObject({ mode: "form", message: "Replace it?" })
        const run = approvalSchemaFor(RUN_APPROVAL, "What is replaced.")
        const { requestedSchema } = sent[0] as { requestedSchema: unknown }
        expect(requestedSchema).toEqual({
          ...run,
          properties: { approve: { ...run.properties.approve, title: "Replace this secret" } },
        })
      }),
  )
})

describe("the approval gate (C6)", () => {
  /** A client whose every prompt stays open until the test answers it, in order. */
  const client = () => {
    const shown: Array<string> = []
    const answers: Array<Deferred.Deferred<McpSchema.ElicitResult>> = []
    let open = 0
    let mostOpen = 0
    const elicit: Elicit = (request) =>
      Effect.gen(function* () {
        shown.push((request as { message: string }).message)
        mostOpen = Math.max(mostOpen, ++open)
        const answer = yield* Deferred.make<McpSchema.ElicitResult>()
        answers.push(answer)
        return yield* Deferred.await(answer)
      }).pipe(Effect.ensuring(Effect.sync(() => open--)))
    const answer = (i: number, approve: boolean) =>
      Deferred.succeed(
        answers[i] as Deferred.Deferred<McpSchema.ElicitResult>,
        {
          action: "accept",
          content: { approve },
        } as never,
      )
    return { shown, answer, mostOpen: () => mostOpen, elicit }
  }

  const as =
    (elicit: Elicit) =>
    <A, E>(effect: Effect.Effect<A, E, McpSchema.McpServerClient>) =>
      effect.pipe(Effect.provideService(McpSchema.McpServerClient, session(elicit)))

  /** Let every forked fiber run as far as it can without time passing. */
  const settle = TestClock.adjust(0)

  const APPROVED: ApprovalDecision = { approved: true }
  const WAIT = `${APPROVAL_GATE_WAIT_SECONDS} seconds` as const

  it.effect("C6: one prompt of any kind is open at a time, first come, first served", () =>
    Effect.gen(function* () {
      const user = client()
      const approval = make({ cleared: NOTHING_LEFT })
      const call = as(user.elicit)
      const run = yield* Effect.forkChild(call(approval.ask(prompt("run"))))
      yield* settle
      const overwrite = yield* Effect.forkChild(
        call(approval.ask(prompt("overwrite"), OVERWRITE_APPROVAL)),
      )
      yield* settle
      const link = yield* Effect.forkChild(call(approval.ask(prompt("link"), LINK_APPROVAL)))
      yield* settle
      expect(user.shown).toEqual(["run"])
      yield* user.answer(0, true)
      expect(yield* Fiber.join(run)).toEqual(APPROVED)
      yield* settle
      expect(user.shown).toEqual(["run", "overwrite"])
      yield* user.answer(1, false)
      expect(yield* Fiber.join(overwrite)).toEqual(no("not-confirmed"))
      yield* settle
      expect(user.shown).toEqual(["run", "overwrite", "link"])
      yield* user.answer(2, true)
      expect(yield* Fiber.join(link)).toEqual(APPROVED)
      expect(user.mostOpen()).toBe(1)
    }),
  )

  it.effect(
    "C6: no prompt opens while a caller of `exclusively` still works, after its own prompt was approved",
    () =>
      Effect.gen(function* () {
        const user = client()
        const approval = make({ cleared: NOTHING_LEFT })
        const call = as(user.elicit)
        const commandGone = yield* Deferred.make<void>()
        const run = yield* Effect.forkChild(
          call(
            approval.exclusively((askHere) =>
              Effect.gen(function* () {
                const decision = yield* askHere(prompt("run"))
                yield* Deferred.await(commandGone)
                return decision
              }),
            ),
          ),
        )
        yield* settle
        yield* user.answer(0, true)
        const next = yield* Effect.forkChild(call(approval.ask(prompt("next"))))
        yield* TestClock.adjust("59 seconds")
        expect(user.shown).toEqual(["run"])
        yield* Deferred.succeed(commandGone, undefined)
        expect(yield* Fiber.join(run)).toEqual(APPROVED)
        yield* settle
        expect(user.shown).toEqual(["run", "next"])
        yield* user.answer(1, true)
        expect(yield* Fiber.join(next)).toEqual(APPROVED)
      }),
  )

  it.effect("C6: waiting for the gate is bounded and ends with nobody asked and nothing done", () =>
    Effect.gen(function* () {
      const user = client()
      const approval = make({ cleared: NOTHING_LEFT })
      const call = as(user.elicit)
      const first = yield* Effect.forkChild(call(approval.ask(prompt("first"))))
      yield* settle
      let bodies = 0
      const asked = yield* Effect.forkChild(call(approval.ask(prompt("second"))))
      const body = yield* Effect.forkChild(
        Effect.flip(approval.exclusively(() => Effect.sync(() => bodies++))),
      )
      yield* TestClock.adjust(`${APPROVAL_GATE_WAIT_SECONDS - 1} seconds`)
      expect(asked.pollUnsafe()).toBeUndefined()
      yield* TestClock.adjust("1 second")
      expect(yield* Fiber.join(asked)).toEqual(no("busy"))
      const busy = yield* Fiber.join(body)
      expect(busy).toBeInstanceOf(ApprovalBusy)
      expect(busy.message).toBe(
        "Another approval is waiting for the user's answer, or a command is still running in this server. This request waited 60 seconds for it, and the user was not asked. Try again when it has finished",
      )
      expect(bodies).toBe(0)
      // The first prompt is untouched, and nothing asks later.
      yield* user.answer(0, true)
      expect(yield* Fiber.join(first)).toEqual(APPROVED)
      yield* TestClock.adjust(WAIT)
      expect(user.shown).toEqual(["first"])
    }),
  )

  it.effect(
    "C6: an interrupted caller leaves the queue, never asks, and the next one is served",
    () =>
      Effect.gen(function* () {
        const user = client()
        const approval = make({ cleared: NOTHING_LEFT })
        const call = as(user.elicit)
        const first = yield* Effect.forkChild(call(approval.ask(prompt("first"))))
        yield* settle
        const cancelled = yield* Effect.forkChild(call(approval.ask(prompt("cancelled"))))
        yield* settle
        const third = yield* Effect.forkChild(call(approval.ask(prompt("third"))))
        yield* settle
        yield* Fiber.interrupt(cancelled)
        yield* user.answer(0, false)
        yield* Fiber.join(first)
        yield* settle
        expect(user.shown).toEqual(["first", "third"])
        yield* user.answer(1, true)
        expect(yield* Fiber.join(third)).toEqual(APPROVED)
      }),
  )

  it.effect(
    "C6: the gate is released on success, failure, defect and interruption, after the caller's own finalizers",
    () =>
      Effect.gen(function* () {
        const user = client()
        const approval = make({ cleared: NOTHING_LEFT })
        const call = as(user.elicit)
        const events: Array<string> = []
        const cleanup = Effect.sync(() => events.push("cleaned up"))
        const holders: ReadonlyArray<readonly [string, Effect.Effect<unknown, unknown>, boolean]> =
          [
            ["success", approval.exclusively(() => Effect.ensuring(Effect.void, cleanup)), false],
            [
              "failure",
              approval.exclusively(() => Effect.ensuring(Effect.fail("no"), cleanup)),
              false,
            ],
            [
              "defect",
              approval.exclusively(() => Effect.ensuring(Effect.die("no"), cleanup)),
              false,
            ],
            [
              "interrupted",
              approval.exclusively(() => Effect.ensuring(Effect.never, cleanup)),
              true,
            ],
          ]
        for (const [i, [what, holder, interrupt]] of holders.entries()) {
          events.length = 0
          const held = yield* Effect.forkChild(Effect.exit(holder))
          const next = yield* Effect.forkChild(
            call(
              approval.exclusively((askHere) =>
                Effect.suspend(() => (events.push("next"), askHere(prompt("p")))),
              ),
            ),
          )
          yield* settle
          if (interrupt) yield* Fiber.interrupt(held)
          yield* settle
          expect(events, what).toEqual(["cleaned up", "next"])
          expect(user.shown, what).toHaveLength(i + 1)
          yield* user.answer(i, true)
          expect(yield* Fiber.join(next), what).toEqual(APPROVED)
        }
      }),
  )

  it.effect(
    "C6: interrupting the caller whose prompt is open withdraws it and frees the gate",
    () =>
      Effect.gen(function* () {
        const user = client()
        const approval = make({ cleared: NOTHING_LEFT })
        const call = as(user.elicit)
        const first = yield* Effect.forkChild(call(approval.ask(prompt("first"))))
        yield* settle
        const next = yield* Effect.forkChild(call(approval.ask(prompt("next"))))
        yield* settle
        expect(user.shown).toEqual(["first"])
        expect(Exit.isSuccess(yield* Effect.exit(Fiber.interrupt(first)))).toBe(true)
        yield* settle
        expect(user.shown).toEqual(["first", "next"])
        expect(user.mostOpen()).toBe(1)
        yield* user.answer(1, true)
        expect(yield* Fiber.join(next)).toEqual(APPROVED)
      }),
  )

  const never = (config: ApprovalConfig, shown: ApprovalPrompt) =>
    Effect.gen(function* () {
      const user = client()
      const decision = yield* as(user.elicit)(make(config).ask(shown))
      expect(user.shown).toEqual([])
      return decision
    })

  it.effect("C6: while something an earlier command started may be alive, nobody is asked", () =>
    Effect.gen(function* () {
      expect(yield* never({ cleared: Effect.succeed(false) }, prompt("run"))).toEqual(
        no("leftovers"),
      )
      // Looked at for every prompt, not once.
      let clear = false
      const approval = make({ cleared: Effect.sync(() => clear) })
      const approve = reply({ action: "accept", content: { approve: true } })
      expect(yield* as(approve)(approval.ask(prompt("run")))).toEqual(no("leftovers"))
      clear = true
      expect(yield* as(approve)(approval.ask(prompt("run")))).toEqual(APPROVED)
    }),
  )

  it.effect(
    "C3: a prompt of any kind whose message or note is over its limit is not shown, and not cut",
    () =>
      Effect.gen(function* () {
        const message = "x".repeat(MAX_PROMPT_CHARS)
        const note = "x".repeat(MAX_NOTE_CHARS)
        for (const over of [prompt(`${message}x`, note), prompt(message, `${note}x`)]) {
          expect(yield* never({ cleared: NOTHING_LEFT }, over)).toEqual(no("too-long"))
        }
        const approve = reply({ action: "accept", content: { approve: true } })
        expect(
          yield* as(approve)(make({ cleared: NOTHING_LEFT }).ask(prompt(message, note))),
        ).toEqual(APPROVED)
      }),
  )
})

/**
 * C7 in-process: the bridge between tool handlers and MCP 2026-07-28, with
 * Effect's own in-memory client and `TestClock`. What a hostile client can do
 * over the wire is in test/redteam/mcp/requeststate.redteam.test.ts.
 */
import { describe, expect, it } from "@effect/vitest"
import { Context, Deferred, Duration, Effect, Exit, Fiber, Layer, Scope } from "effect"
import { McpProtocol, McpSchema, McpServer, McpTest } from "effect/ai"
import { TestClock } from "effect/testing"
import {
  type ElicitOutcome,
  type ElicitRequest,
  NOBODY,
  UserChannel,
  type UserChannelService,
} from "../approval/UserChannel.ts"
import { MAX_OPEN_QUESTIONS } from "../domain/limits.ts"
import { type Bridge, makeBridge, QUESTION_KEY } from "./bridge.ts"
import { ANOTHER_CALL, QUESTION_CLOSED } from "./errors.ts"

type Work = (input: Record<string, unknown>) => Effect.Effect<string>

const FORM: ElicitRequest = {
  mode: "form",
  message: "May I?",
  requestedSchema: { type: "object", properties: { approve: { type: "boolean" } } },
}
const URL_REQUEST: ElicitRequest = {
  mode: "url",
  message: "Open it",
  url: "http://127.0.0.1:1/s/x",
  elicitationId: "id-1",
}

const FORM_CLIENT = { elicitation: { form: {} } }

/** Ask through the channel of the running call. */
const ask = (request: ElicitRequest = FORM, timeout: Duration.Input = "10 minutes") =>
  Effect.flatMap(UserChannel, (channel) => channel.elicit(request, timeout))

const told = (outcome: ElicitOutcome) =>
  outcome._tag === "Replied" ? JSON.stringify(outcome.reply) : outcome._tag

const ACCEPT = { action: "accept", content: { approve: true } } as const
const DECLINE = { action: "decline" } as const
const answers = (answer: McpSchema.McpInputResponse) => ({ [QUESTION_KEY]: answer })

/** A client of a server whose tools are `tools`, all through one bridge. */
const connect = (
  bridge: Bridge,
  tools: Readonly<Record<string, Work>>,
  capabilities: object = FORM_CLIENT,
  protocolVersion: "2026-07-28" | "2025-11-25" = "2026-07-28",
) => {
  const registrations = Layer.effectDiscard(
    Effect.gen(function* () {
      const registry = bridge.registry(yield* McpServer.McpServer)
      const handled = (work: Work) => (input: unknown) =>
        Effect.map(
          work(input as Record<string, unknown>),
          (text) => new McpSchema.CallToolResult({ content: [{ type: "text", text }] }),
        )
      const toolOf = (name: string) => new McpSchema.Tool({ name, inputSchema: { type: "object" } })
      for (const [name, work] of Object.entries(tools)) {
        if (name.startsWith("sourced")) {
          yield* registry.addToolSource({
            owns: (called) => called === name,
            list: Effect.succeed([toolOf(name)]),
            call: (_, input) => handled(work)(input),
          })
        } else {
          yield* registry.addTool({
            tool: toolOf(name),
            annotations: Context.empty(),
            handle: handled(work),
          })
        }
      }
    }),
  )
  return McpTest.makeClient(registrations, {
    protocols: [bridge.protocol, McpProtocol.v2025_11_25],
    protocolVersion,
    clientCapabilities: new McpSchema.ClientCapabilities(capabilities),
  })
}

type Client = Effect.Success<ReturnType<typeof connect>>

interface Retry {
  readonly requestState?: string
  readonly inputResponses?: Readonly<Record<string, McpSchema.McpInputResponse>>
}

/** What a call ended with: its text, or the question. */
type Ended =
  | { readonly text: string }
  | { readonly handle: string; readonly requests: McpSchema.InputRequired["inputRequests"] }

const call = (
  client: Client,
  name: string,
  args: Record<string, unknown> = {},
  retry: Retry = {},
): Effect.Effect<Ended> =>
  client.callTool({ name, arguments: args, ...retry }).pipe(
    Effect.map((result): Ended => {
      const [content] = result.content
      return { text: content?.type === "text" ? content.text : "" }
    }),
    Effect.catch((error) =>
      Effect.succeed<Ended>(
        error instanceof McpSchema.InputRequired
          ? { handle: error.requestState ?? "", requests: error.inputRequests }
          : { text: `error: ${error.message}` },
      ),
    ),
  )

/**
 * The tool `act` as the server calls it, with no client or transport between:
 * a call is one effect here, whose end can be watched.
 */
const direct = (bridge: Bridge, work: Work) =>
  Effect.gen(function* () {
    type Registry = Parameters<Bridge["registry"]>[0]
    let handle: Parameters<Registry["addTool"]>[0]["handle"] | undefined
    const registry = bridge.registry({
      addTool: (options) => Effect.sync(() => void (handle = options.handle)),
    } as Registry)
    yield* registry.addTool({
      tool: new McpSchema.Tool({ name: "act", inputSchema: { type: "object" } }),
      annotations: Context.empty(),
      handle: (input: unknown) =>
        Effect.map(
          work(input as Record<string, unknown>),
          (text) => new McpSchema.CallToolResult({ content: [{ type: "text", text }] }),
        ),
    })
    return (input: Record<string, unknown>, retry: Retry = {}) =>
      Effect.suspend(() => (handle as NonNullable<typeof handle>)(input)).pipe(
        Effect.provideService(
          McpSchema.McpRequestContext,
          McpSchema.McpRequestContext.of({
            clientId: 0,
            protocolVersion: "2026-07-28",
            clientCapabilities: new McpSchema.ClientCapabilities(FORM_CLIENT),
            clientInfo: undefined,
            requestMetadata: undefined,
            ...retry,
          }),
        ),
      )
  })

const handleOf = (ended: Ended): string => {
  if (!("handle" in ended)) throw new Error(`no question, but: ${ended.text}`)
  return ended.handle
}

/** Let fibers that are ready run. */
const settle = Effect.gen(function* () {
  for (let i = 0; i < 50; i++) yield* Effect.yieldNow
})

/** A bridge, one client, and the tool `act`: it counts its starts and ends, and asks once. */
const setup = Effect.gen(function* () {
  const bridge = yield* makeBridge
  const seen = { starts: 0, stopped: 0, went: [] as Array<string> }
  const act: Work = (input) =>
    Effect.gen(function* () {
      seen.starts++
      const outcome = yield* ask()
      seen.went.push(`${JSON.stringify(input)} ${told(outcome)}`)
      return told(outcome)
    }).pipe(Effect.onInterrupt(() => Effect.sync(() => void seen.stopped++)))
  const other: Work = () => Effect.succeed("other ran")
  const client = yield* connect(bridge, { act, other })
  return { bridge, client, seen }
})

describe("bridge", () => {
  it.effect("C7: a question ends the call, and the same call with the answer gets the result", () =>
    Effect.gen(function* () {
      const { client, seen } = yield* setup
      const asked = yield* call(client, "act", { a: 1 })
      expect(asked).toEqual({
        handle: expect.stringMatching(/^[A-Za-z0-9_-]{43}$/),
        requests: { [QUESTION_KEY]: { method: "elicitation/create", params: FORM } },
      })
      expect(
        yield* call(
          client,
          "act",
          { a: 1 },
          { requestState: handleOf(asked), inputResponses: answers(ACCEPT) },
        ),
      ).toEqual({ text: JSON.stringify(ACCEPT) })
      expect(seen).toEqual({
        starts: 1,
        stopped: 0,
        went: [`{"a":1} ${JSON.stringify(ACCEPT)}`],
      })
    }),
  )

  it.effect("C7: a tool from a source asks, is answered and spends its handle like any other", () =>
    Effect.gen(function* () {
      const bridge = yield* makeBridge
      const client = yield* connect(bridge, {
        sourced: () => Effect.map(ask(), told),
        other: () => Effect.succeed("other ran"),
      })
      const asked = handleOf(yield* call(client, "sourced"))
      const answer = { requestState: asked, inputResponses: answers(ACCEPT) }
      expect(yield* call(client, "sourced", {}, answer)).toEqual({ text: JSON.stringify(ACCEPT) })
      expect(yield* call(client, "sourced", {}, answer)).toEqual({ text: QUESTION_CLOSED })
      // The answer to another tool's question, and one with other arguments.
      for (const [name, args] of [
        ["other", {}],
        ["sourced", { a: 1 }],
      ] as const) {
        const handle = handleOf(yield* call(client, "sourced"))
        const stolen = { requestState: handle, inputResponses: answers(ACCEPT) }
        expect(yield* call(client, name, args, stolen)).toEqual({ text: ANOTHER_CALL })
        expect(yield* call(client, "sourced", {}, stolen)).toEqual({ text: QUESTION_CLOSED })
      }
    }),
  )

  it.effect("C7: a URL question has no elicitationId, which this revision does not know", () =>
    Effect.gen(function* () {
      const bridge = yield* makeBridge
      const client = yield* connect(
        bridge,
        { link: () => Effect.map(ask(URL_REQUEST), told) },
        { elicitation: { url: {} } },
      )
      const asked = yield* call(client, "link")
      expect(asked).toMatchObject({
        requests: {
          [QUESTION_KEY]: {
            method: "elicitation/create",
            params: { mode: "url", message: URL_REQUEST.message, url: "http://127.0.0.1:1/s/x" },
          },
        },
      })
      expect(JSON.stringify(asked)).not.toContain("elicitationId")
    }),
  )

  it.effect("C7: each question of one call has its own handle, and the first one is spent", () =>
    Effect.gen(function* () {
      const bridge = yield* makeBridge
      const client = yield* connect(bridge, {
        twice: () =>
          Effect.gen(function* () {
            const first = told(yield* ask())
            return `${first} ${told(yield* ask())}`
          }),
      })
      const first = handleOf(yield* call(client, "twice"))
      const second = handleOf(
        yield* call(client, "twice", {}, { requestState: first, inputResponses: answers(DECLINE) }),
      )
      expect(second).not.toBe(first)
      expect(
        yield* call(client, "twice", {}, { requestState: first, inputResponses: answers(ACCEPT) }),
      ).toEqual({ text: QUESTION_CLOSED })
      expect(
        yield* call(client, "twice", {}, { requestState: second, inputResponses: answers(ACCEPT) }),
      ).toEqual({ text: `${JSON.stringify(DECLINE)} ${JSON.stringify(ACCEPT)}` })
    }),
  )

  it.effect("C7 C5: a spent handle does nothing and asks nobody", () =>
    Effect.gen(function* () {
      const { client, seen } = yield* setup
      const retry = {
        requestState: handleOf(yield* call(client, "act")),
        inputResponses: answers(ACCEPT),
      }
      yield* call(client, "act", {}, retry)
      expect(yield* call(client, "act", {}, retry)).toEqual({ text: QUESTION_CLOSED })
      expect(yield* call(client, "other", {}, retry)).toEqual({ text: QUESTION_CLOSED })
      expect(seen.starts).toBe(1)
      expect(seen.went).toHaveLength(1)
    }),
  )

  it.effect("C7: of two calls at once with one handle, one goes on", () =>
    Effect.gen(function* () {
      const { client, seen } = yield* setup
      const retry = {
        requestState: handleOf(yield* call(client, "act")),
        inputResponses: answers(ACCEPT),
      }
      const ended = yield* Effect.all(
        Array.from({ length: 5 }, () => call(client, "act", {}, retry)),
        { concurrency: "unbounded" },
      )
      const texts = ended.map((e) => ("text" in e ? e.text : "a question")).toSorted()
      expect(texts).toEqual(
        [JSON.stringify(ACCEPT), ...Array.from({ length: 4 }, () => QUESTION_CLOSED)].toSorted(),
      )
      expect(seen.went).toHaveLength(1)
    }),
  )

  it.effect("C7: a handle nobody was given is not open, and nothing starts", () =>
    Effect.gen(function* () {
      const { client, seen } = yield* setup
      const open = handleOf(yield* call(client, "act"))
      const near = `${open.slice(0, -1)}${open.endsWith("A") ? "B" : "A"}`
      for (const requestState of ["", "x", "A".repeat(43), near, `${open} `, `${open}=`]) {
        expect(
          yield* call(client, "act", {}, { requestState, inputResponses: answers(ACCEPT) }),
          requestState,
        ).toEqual({ text: QUESTION_CLOSED })
      }
      expect(seen).toMatchObject({ starts: 1, went: [] })
    }),
  )

  const elsewhere: ReadonlyArray<readonly [string, string, Record<string, unknown>]> = [
    ["other arguments", "act", { a: 2 }],
    ["more arguments", "act", { a: 1, b: 1 }],
    ["another tool", "other", { a: 1 }],
  ]
  for (const [what, tool, args] of elsewhere) {
    it.effect(`C7 C4: an answer with ${what} stops the work; the right call comes too late`, () =>
      Effect.gen(function* () {
        const { client, seen } = yield* setup
        const retry = {
          requestState: handleOf(yield* call(client, "act", { a: 1 })),
          inputResponses: answers(ACCEPT),
        }
        expect(yield* call(client, tool, args, retry)).toEqual({ text: ANOTHER_CALL })
        expect(seen).toEqual({ starts: 1, stopped: 1, went: [] })
        expect(yield* call(client, "act", { a: 1 }, retry)).toEqual({ text: QUESTION_CLOSED })
        expect(seen).toEqual({ starts: 1, stopped: 1, went: [] })
      }),
    )
  }

  it.effect("C7 X5: a refused answer gets its text only when the work it stopped has ended", () =>
    Effect.gen(function* () {
      const bridge = yield* makeBridge
      const ended = yield* Deferred.make<void>()
      const client = yield* connect(bridge, {
        act: () => Effect.map(ask(), told).pipe(Effect.onInterrupt(() => Deferred.await(ended))),
      })
      const requestState = handleOf(yield* call(client, "act", { a: 1 }))
      const refused = yield* Effect.forkChild(
        call(client, "act", { a: 2 }, { requestState, inputResponses: answers(ACCEPT) }),
      )
      yield* settle
      expect(refused.pollUnsafe()).toBeUndefined()
      yield* Deferred.succeed(ended, undefined)
      expect(yield* Fiber.join(refused)).toEqual({ text: ANOTHER_CALL })
    }),
  )

  it.effect("C7 C4: a handle is no good for another call's question, and both end unanswered", () =>
    Effect.gen(function* () {
      const { client, seen } = yield* setup
      const one = handleOf(yield* call(client, "act", { a: 1 }))
      const two = handleOf(yield* call(client, "act", { a: 2 }))
      const accept = (args: object, requestState: string) =>
        call(client, "act", { ...args }, { requestState, inputResponses: answers(ACCEPT) })
      expect(yield* accept({ a: 1 }, two)).toEqual({ text: ANOTHER_CALL })
      expect(yield* accept({ a: 2 }, one)).toEqual({ text: ANOTHER_CALL })
      expect(seen).toEqual({ starts: 2, stopped: 2, went: [] })
    }),
  )

  it.effect(
    "C7: the same arguments in another order are the same call, and what goes on is what was first sent",
    () =>
      Effect.gen(function* () {
        const { client, seen } = yield* setup
        const requestState = handleOf(yield* call(client, "act", { a: 1, b: { c: 2, d: 3 } }))
        yield* call(
          client,
          "act",
          { b: { d: 3, c: 2 }, a: 1 },
          { requestState, inputResponses: answers(ACCEPT) },
        )
        expect(seen.went).toEqual([`{"a":1,"b":{"c":2,"d":3}} ${JSON.stringify(ACCEPT)}`])
      }),
  )

  it.effect("C7: an answer without a handle is ignored, and the user is asked", () =>
    Effect.gen(function* () {
      const { client, seen } = yield* setup
      const asked = yield* call(client, "act", {}, { inputResponses: answers(ACCEPT) })
      expect(handleOf(asked)).toMatch(/^[A-Za-z0-9_-]{43}$/)
      expect(seen.went).toEqual([])
    }),
  )

  it.effect(
    "C7: no answer to our question is asked again under a new handle, within the same time limit",
    () =>
      Effect.gen(function* () {
        const bridge = yield* makeBridge
        const ends: Array<string> = []
        const client = yield* connect(bridge, {
          act: () =>
            Effect.tap(Effect.map(ask(FORM, "60 seconds"), told), (end) =>
              Effect.sync(() => ends.push(end)),
            ),
        })
        const first = handleOf(yield* call(client, "act"))
        yield* TestClock.adjust("40 seconds")
        const second = handleOf(
          yield* call(
            client,
            "act",
            {},
            { requestState: first, inputResponses: { constructor: ACCEPT, Question: ACCEPT } },
          ),
        )
        expect(second).not.toBe(first)
        expect(handleOf(yield* call(client, "act", {}, { requestState: second }))).not.toBe(second)
        expect(ends).toEqual([])
        yield* TestClock.adjust("19 seconds")
        expect(ends).toEqual([])
        yield* TestClock.adjust("1 second")
        expect(ends).toEqual(["TimedOut"])
      }),
  )

  it.effect(
    "C7 C1: with no call in flight the time limit still ends the work, and the handle with it",
    () =>
      Effect.gen(function* () {
        const bridge = yield* makeBridge
        let released = 0
        const ends: Array<string> = []
        const client = yield* connect(bridge, {
          act: () =>
            Effect.scoped(
              Effect.gen(function* () {
                yield* Effect.addFinalizer(() => Effect.sync(() => void released++))
                const end = told(yield* ask(FORM, "10 minutes"))
                ends.push(end)
                return end
              }),
            ),
        })
        const requestState = handleOf(yield* call(client, "act"))
        yield* TestClock.adjust("599 seconds")
        expect([ends, released]).toEqual([[], 0])
        yield* TestClock.adjust("1 second")
        expect([ends, released]).toEqual([["TimedOut"], 1])
        expect(
          yield* call(client, "act", {}, { requestState, inputResponses: answers(ACCEPT) }),
        ).toEqual({ text: QUESTION_CLOSED })
        expect(ends).toEqual(["TimedOut"])
      }),
  )

  it.effect("C6 C7: an open question can be taken back; one whose call is in flight cannot", () =>
    Effect.gen(function* () {
      const bridge = yield* makeBridge
      const channels: Array<UserChannelService> = []
      const busy = yield* Deferred.make<void>()
      const ends: Array<string> = []
      const client = yield* connect(bridge, {
        act: () =>
          Effect.gen(function* () {
            channels.push(yield* UserChannel)
            ends.push(told(yield* ask()))
            yield* Deferred.await(busy)
            return "done"
          }),
      })
      const requestState = handleOf(yield* call(client, "act"))
      const running = yield* Effect.forkChild(
        call(client, "act", {}, { requestState, inputResponses: answers(DECLINE) }),
      )
      yield* settle
      const [first = NOBODY] = channels
      expect(yield* first.withdraw).toBe(false)
      yield* Deferred.succeed(busy, undefined)
      expect(yield* Fiber.join(running)).toEqual({ text: "done" })

      const second = handleOf(yield* call(client, "act"))
      const [, open = NOBODY] = channels
      expect(yield* open.withdraw).toBe(true)
      expect(yield* open.withdraw).toBe(false)
      yield* settle
      expect(ends).toEqual([JSON.stringify(DECLINE), "Withdrawn"])
      expect(
        yield* call(client, "act", {}, { requestState: second, inputResponses: answers(ACCEPT) }),
      ).toEqual({ text: QUESTION_CLOSED })
    }),
  )

  it.effect(
    "C7 X5: cancelling the call in flight, the first or a later one, stops the work and runs its finalizers",
    () =>
      Effect.gen(function* () {
        const bridge = yield* makeBridge
        const log: Array<string> = []
        const client = yield* connect(bridge, {
          act: (input) =>
            Effect.gen(function* () {
              if (input.ask === true) log.push(told(yield* ask()))
              log.push("working")
              return yield* Effect.never
            }).pipe(
              Effect.onInterrupt(() =>
                Effect.gen(function* () {
                  yield* Effect.yieldNow
                  log.push("stopped")
                }),
              ),
            ),
        })
        const first = yield* Effect.forkChild(call(client, "act", { ask: false }))
        yield* settle
        expect(log).toEqual(["working"])
        yield* Fiber.interrupt(first)
        yield* settle
        expect(log).toEqual(["working", "stopped"])

        log.length = 0
        const requestState = handleOf(yield* call(client, "act", { ask: true }))
        const later = yield* Effect.forkChild(
          call(client, "act", { ask: true }, { requestState, inputResponses: answers(DECLINE) }),
        )
        yield* settle
        yield* Fiber.interrupt(later)
        yield* settle
        expect(log).toEqual([JSON.stringify(DECLINE), "working", "stopped"])
      }),
  )

  it.effect(
    "C7 X5: a cancelled call, the first or a later one, ends only when the work it stopped has ended",
    () =>
      Effect.gen(function* () {
        const bridge = yield* makeBridge
        const log: Array<string> = []
        const ended = yield* Deferred.make<void>()
        const serve = yield* direct(bridge, (input) =>
          Effect.gen(function* () {
            if (input.ask === true) yield* ask()
            log.push("working")
            return yield* Effect.never
          }).pipe(Effect.onInterrupt(() => Deferred.await(ended))),
        )
        const first = yield* Effect.forkChild(serve({ ask: false }))
        const { requestState = "" } = (yield* serve({ ask: true })) as McpSchema.InputRequired
        const later = yield* Effect.forkChild(
          serve({ ask: true }, { requestState, inputResponses: answers(ACCEPT) }),
        )
        yield* settle
        expect(log).toEqual(["working", "working"])
        const cancelled = [first, later]
        for (const fiber of cancelled) fiber.interruptUnsafe()
        yield* settle
        expect(cancelled.map((fiber) => fiber.pollUnsafe())).toEqual([undefined, undefined])
        yield* Deferred.succeed(ended, undefined)
        for (const fiber of cancelled) yield* Fiber.await(fiber)
      }),
  )

  it.effect("C7: arguments too deeply nested to compare are never the same call", () =>
    Effect.gen(function* () {
      const bridge = yield* makeBridge
      const log: Array<string> = []
      const serve = yield* direct(bridge, () =>
        Effect.map(ask(), (outcome) => {
          log.push(told(outcome))
          return "ran"
        }),
      )
      let nested: Record<string, unknown> = {}
      for (let i = 0; i < 200_000; i++) nested = { nested }
      const { requestState = "" } = (yield* serve(nested)) as McpSchema.InputRequired
      const again = yield* serve(nested, { requestState, inputResponses: answers(ACCEPT) })
      expect((again as McpSchema.CallToolResult).content).toMatchObject([{ text: ANOTHER_CALL }])
      expect(log).toEqual([])
    }),
  )

  it.effect(
    "C7 X5: the end of the server stops the work that waits for an answer, and the work that runs",
    () =>
      Effect.gen(function* () {
        const scope = yield* Scope.make()
        const bridge = yield* makeBridge.pipe(Effect.provideService(Scope.Scope, scope))
        const log: Array<string> = []
        const client = yield* connect(bridge, {
          act: (input) =>
            (input.ask === true ? Effect.map(ask(), told) : Effect.never).pipe(
              Effect.onInterrupt(() => Effect.sync(() => log.push(`stopped ${String(input.ask)}`))),
            ),
        })
        const requestState = handleOf(yield* call(client, "act", { ask: true }))
        yield* Effect.forkChild(call(client, "act", { ask: false }))
        yield* settle
        yield* Scope.close(scope, Exit.void)
        expect(log.toSorted()).toEqual(["stopped false", "stopped true"])
        expect(
          yield* call(
            client,
            "act",
            { ask: true },
            { requestState, inputResponses: answers(ACCEPT) },
          ),
        ).toEqual({ text: QUESTION_CLOSED })
      }),
  )

  it.effect("C7: another server's handle is not open here, as after a restart", () =>
    Effect.gen(function* () {
      const before = yield* setup
      const after = yield* setup
      const requestState = handleOf(yield* call(before.client, "act"))
      expect(
        yield* call(after.client, "act", {}, { requestState, inputResponses: answers(ACCEPT) }),
      ).toEqual({ text: QUESTION_CLOSED })
      expect(after.seen.starts).toBe(0)
    }),
  )

  it.effect(`C7: at most ${MAX_OPEN_QUESTIONS} questions are open; one that ends makes room`, () =>
    Effect.gen(function* () {
      const { client } = yield* setup
      const handles: Array<string> = []
      for (let i = 0; i < MAX_OPEN_QUESTIONS; i++)
        handles.push(handleOf(yield* call(client, "act")))
      expect(yield* call(client, "act")).toEqual({ text: "TooMany" })
      const [requestState = ""] = handles
      yield* call(client, "act", {}, { requestState, inputResponses: answers(DECLINE) })
      expect(handleOf(yield* call(client, "act"))).not.toBe("")
      expect(yield* call(client, "act")).toEqual({ text: "TooMany" })
    }),
  )

  it.effect("C7: what the client can show is read from the call in flight, each time", () =>
    Effect.gen(function* () {
      const bridge = yield* makeBridge
      const modes = ["form", "url"] as const
      const tools = {
        act: (input: Record<string, unknown>) =>
          Effect.gen(function* () {
            const channel = yield* UserChannel
            const ends: Array<string> = []
            for (const mode of [input.first, ...modes]) {
              ends.push(told(yield* ask(mode === "url" ? URL_REQUEST : FORM)))
              ends.push(JSON.stringify(yield* channel.capabilities))
            }
            return ends.join(" ")
          }),
      }
      const both = yield* connect(bridge, tools, { elicitation: { form: {}, url: {} } })
      const none = yield* connect(bridge, tools, {})
      const requestState = handleOf(yield* call(both, "act", { first: "form" }))
      // The call that brings the answer cannot show another question.
      expect(
        yield* call(
          none,
          "act",
          { first: "form" },
          { requestState, inputResponses: answers(DECLINE) },
        ),
      ).toEqual({ text: `${JSON.stringify(DECLINE)} {} Unsupported {} Unsupported {}` })
    }),
  )

  const shows: ReadonlyArray<readonly [string, object, boolean, boolean]> = [
    ["nothing", {}, false, false],
    ["elicitation {}", { elicitation: {} }, true, false],
    ["form", { elicitation: { form: {} } }, true, false],
    ["url", { elicitation: { url: {} } }, false, true],
    ["both", { elicitation: { form: {}, url: {} } }, true, true],
  ]
  for (const [what, capabilities, form, url] of shows) {
    it.effect(`C1 C7: a client that declares ${what} is asked only what it can show`, () =>
      Effect.gen(function* () {
        const bridge = yield* makeBridge
        const client = yield* connect(
          bridge,
          {
            form: () => Effect.map(ask(FORM), told),
            url: () => Effect.map(ask(URL_REQUEST), told),
          },
          capabilities,
        )
        const asked = (ended: Ended) => ("handle" in ended ? "asked" : ended.text)
        expect(asked(yield* call(client, "form"))).toBe(form ? "asked" : "Unsupported")
        expect(asked(yield* call(client, "url"))).toBe(url ? "asked" : "Unsupported")
      }),
    )
  }

  it.effect(
    "C7: a call that never reaches a handler spends the handle it names, and stops the work",
    () =>
      Effect.gen(function* () {
        const { bridge, client, seen } = yield* setup
        const requestState = handleOf(yield* call(client, "act"))
        const retry = { requestState, inputResponses: answers(ACCEPT) }
        expect(yield* call(client, "no-such-tool", {}, retry)).toMatchObject({
          text: expect.stringMatching(/^error: /),
        })
        yield* settle
        expect(seen.stopped).toBe(1)
        expect(yield* call(client, "act", {}, retry)).toEqual({ text: QUESTION_CLOSED })

        // An answer that is not one is refused by the protocol layer, which has this codec.
        const next = handleOf(yield* call(client, "act"))
        const toolCall = bridge.protocol.clientRpcs.requests.get("tools/call")
        if (toolCall === undefined) throw new Error("no tools/call")
        const refused = yield* Effect.exit(
          bridge.protocol.payloadCodecs(toolCall as never).decode({
            name: "act",
            arguments: {},
            requestState: next,
            inputResponses: { [QUESTION_KEY]: "accept" },
          }),
        )
        expect(Exit.isFailure(refused)).toBe(true)
        yield* settle
        expect(seen).toMatchObject({ stopped: 2, went: [] })
        expect(
          yield* call(client, "act", {}, { requestState: next, inputResponses: answers(ACCEPT) }),
        ).toEqual({ text: QUESTION_CLOSED })
      }),
  )

  it.effect("C7: with a session the server asks by itself: no question ends the call", () =>
    Effect.gen(function* () {
      const bridge = yield* makeBridge
      const tools = {
        act: () =>
          Effect.gen(function* () {
            const { capabilities } = yield* UserChannel
            return `${told(yield* ask())} ${JSON.stringify(yield* capabilities)}`
          }),
      }
      const client = yield* connect(bridge, tools, FORM_CLIENT, "2025-11-25")
      // Effect's in-memory client says that it does not know the request.
      expect(yield* call(client, "act")).toEqual({
        text: `Unsupported ${JSON.stringify(FORM_CLIENT)}`,
      })
    }),
  )
})

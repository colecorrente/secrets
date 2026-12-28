/**
 * Questions in MCP 2026-07-28 (C7), and the `UserChannel` and the time budget
 * of every tool call.
 *
 * That revision has no session and no requests from the server. A call that
 * needs an answer ends with the question (`InputRequired`) and an opaque
 * `requestState`; the client asks the user and sends the same call again,
 * under a new id, with the answer and that `requestState`.
 *
 * The handlers know nothing of this. Each runs in a fiber of its own (its
 * work), which the server's scope owns and not the call that started it:
 *
 * ```
 * call 1   ->  work starts ... asks          <-  InputRequired, handle H1
 *              (suspended: gate held, everything frozen in memory)
 * call 2, H1 + answer  ->  work goes on ...  <-  the result, or the next
 *                                                question with handle H2
 * ```
 *
 * So there is one path to an approval in every revision, and what runs is
 * what was frozen when the question was asked: of the second call only the
 * answer is read. The rules of C7:
 *
 * - `requestState` is a handle: 256 random bits, one per question, no data.
 *   Questions are kept by its SHA-256, as intake keeps its tokens. The handle
 *   itself is in the result that carries the question and nowhere else.
 * - The first request that names a handle spends it, whatever else that
 *   request says. It must be the same call as before: same tool, same
 *   arguments (`digest.ts`). If not, or if the client's answer cannot be read,
 *   or it is a request of another method, the work is stopped. A request that
 *   Effect refuses before it reads the payload (no valid metadata of this
 *   revision, a method it does not know) never gets here: it changes nothing.
 * - A handle that is not open gets a fixed text. Nothing starts and nobody is
 *   asked. An answer without a handle is ignored, and the user is asked.
 * - An answer to another question than ours is none: ours is asked again,
 *   under a new handle and within the same time limit.
 * - Capabilities come with every call. A question needs the call that is in
 *   flight now to allow it.
 * - The question ends with its time limit, with the work, when it is
 *   withdrawn (C6) and with the server.
 *
 * Interrupting the call in flight (`notifications/cancelled`, stdin's end)
 * interrupts the work and waits for its finalizers, so a running command's
 * group is killed and the gate released, as when the handler ran in the
 * call's own fiber. Closing the server's scope does the same for work that no
 * call waits for. A cancellation that crosses a question on the wire names a
 * call that has ended, so it changes nothing.
 *
 * Every change of state is one synchronous step, so two calls that name one
 * handle cannot both find it open.
 */
import { Deferred, Effect, type Exit, Fiber, Option, Scope } from "effect"
import { McpProtocol, McpSchema, type McpServer } from "effect/ai"
import { sessionChannel } from "../approval/elicit.ts"
import {
  type ElicitOutcome,
  type ElicitRequest,
  NOBODY,
  UserChannel,
  type UserChannelService,
} from "../approval/UserChannel.ts"
import { CallBudget, makeCallBudget } from "../domain/callBudget.ts"
import { isPlainObject } from "../domain/guards.ts"
import { MAX_OPEN_QUESTIONS } from "../domain/limits.ts"
import { digestsEqual, digestToken, makeToken } from "../intake/token.ts"
import { callDigest } from "./digest.ts"
import { ANOTHER_CALL, QUESTION_CLOSED } from "./errors.ts"

type Registry = McpServer.McpServer["Service"]
type Handle = Parameters<Registry["addTool"]>[0]["handle"]
type Result = Effect.Success<ReturnType<Handle>>
type Failure = Effect.Error<ReturnType<Handle>>
type RequestContext = McpSchema.McpRequestContext["Service"]

/** The revision whose calls end with the question. */
const STATELESS = McpProtocol.v2026_07_28.protocolVersion

/** The key our question has among `inputRequests`, and its answer among `inputResponses`. */
export const QUESTION_KEY = "question"

/** A call of the client that waits for what the work does next. */
interface Call {
  readonly capabilities: McpSchema.ClientCapabilities
  readonly next: Deferred.Deferred<Result, Failure>
}

/** What one tool call started, across the calls that bring its answers. */
interface Work {
  /** The tool and arguments of the call that started it; `undefined` matches no call. */
  readonly digest: Uint8Array | undefined
  /** The call in flight; none while a question is open, and none once the client was told. */
  call: Call | undefined
  question: Question | undefined
  fiber: Fiber.Fiber<Result, Failure> | undefined
}

/** An open question. */
interface Question {
  readonly digest: Uint8Array
  readonly work: Work
  readonly answer: Deferred.Deferred<Answer>
}

type Answer =
  | Extract<ElicitOutcome, { readonly _tag: "Replied" | "Withdrawn" }>
  /** The second call brought no answer to this question. */
  | { readonly _tag: "Missing" }

export interface Bridge {
  /** The registry through which every tool gets the `UserChannel` of the call it serves. */
  readonly registry: (server: Registry) => Registry
  /** The adapter of 2026-07-28; a request it decodes, or refuses to, spends the handle it names also if no tool gets it. */
  readonly protocol: typeof McpProtocol.v2026_07_28
}

const textResult = (text: string): Result =>
  new McpSchema.CallToolResult({ content: [{ type: "text", text }], isError: true })

/** The client of `call` shows this kind of question. What Effect would refuse is refused here first. */
const allows = (capabilities: McpSchema.ClientCapabilities, request: ElicitRequest): boolean => {
  const modes: unknown = capabilities.elicitation
  if (!isPlainObject(modes)) return false
  return request.mode === "url"
    ? modes.url !== undefined
    : modes.form !== undefined || Object.keys(modes).length === 0
}

/** The question as 2026-07-28 has it: without the `elicitationId` it dropped. */
const inputRequired = (request: ElicitRequest, handle: string) =>
  new McpSchema.InputRequired({
    inputRequests: {
      [QUESTION_KEY]: {
        method: "elicitation/create",
        params:
          request.mode === "url"
            ? { mode: "url", message: request.message, url: request.url }
            : { mode: "form", message: request.message, requestedSchema: request.requestedSchema },
      },
    },
    requestState: handle,
  })

/** Our answer among those a call brought. Untrusted; other keys are ignored. */
const ownAnswer = (responses: RequestContext["inputResponses"]): Answer =>
  responses !== undefined && Object.hasOwn(responses, QUESTION_KEY)
    ? { _tag: "Replied", reply: responses[QUESTION_KEY] }
    : { _tag: "Missing" }

/**
 * One tool call as its handler sees it: its way to the user, and its time
 * until the user is asked (`domain/callBudget.ts`), which starts anew with
 * each answer.
 */
const serve = <A, E, R>(handled: Effect.Effect<A, E, R>, channel: UserChannelService) =>
  Effect.gen(function* () {
    const budget = yield* makeCallBudget
    return yield* handled.pipe(
      Effect.provideService(CallBudget, budget),
      Effect.provideService(UserChannel, {
        ...channel,
        elicit: (request, timeout) =>
          Effect.ensuring(channel.elicit(request, timeout), budget.restart),
      }),
    )
  })

export const makeBridge: Effect.Effect<Bridge, never, Scope.Scope> = Effect.gen(function* () {
  const scope = yield* Effect.scope
  /** Which names are tools, by registration and by source. */
  const tools: Array<(name: string) => boolean> = []
  /** By the hex SHA-256 of the handle. */
  const open = new Map<string, Question>()

  const close = (question: Question) => {
    open.delete(Buffer.from(question.digest).toString("hex"))
    if (question.work.question === question) question.work.question = undefined
  }

  /** Spend a handle: the question it opened, if it is still open. */
  const spend = (handle: unknown): Question | undefined => {
    const digest = digestToken(handle)
    const question = open.get(digest.toString("hex"))
    if (question === undefined || !digestsEqual(question.digest, digest)) return undefined
    close(question)
    return question
  }

  /** End the call in flight with a question, and leave the work suspended. */
  const pose = (work: Work, request: ElicitRequest, handle: string): Question | ElicitOutcome => {
    const call = work.call
    if (call === undefined || work.question !== undefined) return { _tag: "Failed" }
    if (!allows(call.capabilities, request)) return { _tag: "Unsupported" }
    if (open.size >= MAX_OPEN_QUESTIONS) return { _tag: "TooMany" }
    const result = inputRequired(request, handle)
    const digest = digestToken(handle)
    const question: Question = { digest, work, answer: Deferred.makeUnsafe() }
    open.set(digest.toString("hex"), question)
    work.question = question
    work.call = undefined
    Deferred.doneUnsafe(call.next, Effect.succeed(result))
    return question
  }

  const channelOf = (work: Work): UserChannelService => ({
    capabilities: Effect.sync(() => work.call?.capabilities ?? {}),
    elicit: (request, timeout) =>
      Effect.gen(function* () {
        while (true) {
          const handle = yield* makeToken
          const posed = yield* Effect.sync(() => pose(work, request, handle))
          if ("_tag" in posed) return posed
          const answer = yield* Deferred.await(posed.answer)
          if (answer._tag !== "Missing") return answer
        }
      }).pipe(
        Effect.timeoutOption(timeout),
        Effect.map(Option.getOrElse((): ElicitOutcome => ({ _tag: "TimedOut" }))),
        Effect.ensuring(
          Effect.sync(() => {
            if (work.question !== undefined) close(work.question)
          }),
        ),
        // Nothing from the client can escape as a cause (I8).
        Effect.catchDefect(() => Effect.succeed<ElicitOutcome>({ _tag: "Failed" })),
      ),
    completed: () => Effect.void,
    withdraw: Effect.sync(() => {
      const question = work.question
      if (question === undefined) return false
      close(question)
      return Deferred.doneUnsafe(question.answer, Effect.succeed({ _tag: "Withdrawn" }))
    }),
  })

  /** Stop the work and wait for its finalizers. */
  const stop = (work: Work) =>
    Effect.suspend(() => (work.fiber === undefined ? Effect.void : Fiber.interrupt(work.fiber)))

  const newCall = (request: RequestContext): Call => ({
    capabilities: request.clientCapabilities,
    next: Deferred.makeUnsafe(),
  })

  /** Wait for the work's next question or its result. Interrupting the call stops the work. */
  const await_ = (work: Work, call: Call) =>
    Deferred.await(call.next).pipe(
      Effect.interruptible,
      Effect.onInterrupt(() => stop(work)),
    )

  const start = (tool: string, handle: Handle, input: unknown, request: RequestContext) =>
    Effect.gen(function* () {
      const call = newCall(request)
      const work: Work = {
        digest: callDigest(tool, input),
        call,
        question: undefined,
        fiber: undefined,
      }
      const fiber = yield* serve(handle(input), channelOf(work)).pipe(
        Effect.scoped,
        Effect.forkIn(scope),
      )
      work.fiber = fiber
      // The result goes to the call in flight. With none (the question ended
      // without an answer) nobody hears of it.
      fiber.addObserver((exit: Exit.Exit<Result, Failure>) => {
        const waiting = work.call
        work.call = undefined
        if (waiting !== undefined) Deferred.doneUnsafe(waiting.next, exit)
      })
      return yield* await_(work, call)
    }).pipe(Effect.uninterruptible)

  const goOn = (tool: string, input: unknown, request: RequestContext) =>
    Effect.suspend(() => {
      const question = spend(request.requestState)
      if (question === undefined) return Effect.succeed(textResult(QUESTION_CLOSED))
      const { work } = question
      const digest = callDigest(tool, input)
      if (digest === undefined || work.digest === undefined || !digestsEqual(work.digest, digest)) {
        return Effect.as(stop(work), textResult(ANOTHER_CALL))
      }
      const call = newCall(request)
      work.call = call
      Deferred.doneUnsafe(question.answer, Effect.succeed(ownAnswer(request.inputResponses)))
      return await_(work, call)
    }).pipe(Effect.uninterruptible)

  /** A request that reaches no tool: it spends the handle it names all the same, and stops the work. */
  const stopNamed = (payload: unknown) =>
    Effect.sync(() => {
      if (!isPlainObject(payload) || typeof payload.requestState !== "string") return
      spend(payload.requestState)?.work.fiber?.interruptUnsafe()
    })

  const registry = (server: Registry): Registry => {
    /** `inner`, the handler of `tool`, for the calls of every revision. */
    const carry =
      (tool: string, inner: Handle): Handle =>
      (input) =>
        Effect.gen(function* () {
          const request = yield* McpSchema.McpRequestContext
          if (request.protocolVersion === STATELESS) {
            return yield* request.requestState === undefined
              ? start(tool, inner, input, request)
              : goOn(tool, input, request)
          }
          const session = yield* Effect.serviceOption(McpSchema.McpServerClient)
          const channel = Option.match(session, {
            onNone: () => NOBODY,
            onSome: (client) =>
              sessionChannel(client, (elicitationId) =>
                server.notifyElicitationComplete({ clientId: client.clientId, elicitationId }),
              ),
          })
          return yield* serve(inner(input), channel)
        })
    return {
      ...server,
      addTool: (options) => {
        const { name } = options.tool
        tools.push((called) => called === name)
        return server.addTool({ ...options, handle: carry(name, options.handle) })
      },
      addToolSource: (options) => {
        tools.push(options.owns ?? (() => true))
        const call = (name: string): Handle =>
          carry(name, (input) =>
            options
              .call(name, input)
              .pipe(
                Effect.catchTag("NoSuchElementError", () =>
                  Effect.fail(new McpSchema.InvalidParams({ message: `Tool '${name}' not found` })),
                ),
              ),
          )
        return server.addToolSource({ ...options, call: (name, input) => call(name)(input) })
      },
    }
  }

  const adapter = McpProtocol.v2026_07_28
  const protocol: typeof adapter = {
    ...adapter,
    payloadCodecs: (rpc) => {
      const codecs = adapter.payloadCodecs(rpc)
      // The server puts a prefix of its own before the method's name.
      const isCall = rpc._tag.endsWith("tools/call")
      const reachesTool = (payload: unknown) =>
        isCall &&
        isPlainObject(payload) &&
        typeof payload.name === "string" &&
        tools.some((has) => has(payload.name as string))
      return {
        ...codecs,
        decode: (payload) =>
          codecs.decode(payload).pipe(
            Effect.tapError(() => stopNamed(payload)),
            Effect.tap(() => (reachesTool(payload) ? Effect.void : stopNamed(payload))),
          ),
      }
    },
  }

  return { registry, protocol }
})

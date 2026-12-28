/**
 * How long a tool call waits, as the official MCP clients see it (C6, X6):
 * the whole server in this process, with the real gate, guard, bridge and
 * 1Password provider, and a client of either generation with its default
 * options, so with its own time limit for a request. Time is Vitest's: both
 * sides sleep on the same fake timers.
 */

import { DEFAULT_REQUEST_TIMEOUT_MSEC } from "@modelcontextprotocol/sdk/shared/protocol.js"
import type { JSONRPCMessage } from "@modelcontextprotocol/sdk/types.js"
import { Clock, Effect, Fiber, FileSystem, Layer, Queue, Sink, Stdio, Stream } from "effect"
import { ChildProcessSpawner } from "effect/process"
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest"
import {
  type E2EClient,
  makeClient,
  SESSION_PROTOCOL,
  STATELESS_PROTOCOL,
  type TestProtocol,
} from "../../test/support/e2e/client.ts"
import type { RecordingStdioTransport } from "../../test/support/e2e/transport.ts"
import { makeFakeSink } from "../../test/support/intake/fakes.ts"
import * as Approval from "../approval/Approval.ts"
import {
  APPROVAL_GATE_WAIT_SECONDS,
  APPROVAL_KEPT_SECONDS,
  APPROVAL_TAKEOVER_SECONDS,
  CALL_BUDGET_SECONDS,
} from "../domain/limits.ts"
import { BUSY_ELSEWHERE_TEXT, makeGuards } from "../guard/Exclusive.ts"
import { IntakeServer } from "../intake/IntakeServer.ts"
import * as IntakeSessions from "../intake/IntakeSessions.ts"
import * as OnePassword from "../provider/onepassword/OnePassword.ts"
import { UNAVAILABLE_TEXT } from "../provider/onepassword/unavailable.ts"
import * as Registry from "../provider/Registry.ts"
import { Runner, type RunResult } from "../runner/Runner.ts"
import { layerStdio } from "./server.ts"

const CLIENT_LIMIT_SECONDS = DEFAULT_REQUEST_TIMEOUT_MSEC / 1000

const clock: Clock.Clock = {
  currentTimeMillisUnsafe: () => Date.now(),
  currentTimeMillis: Effect.sync(() => Date.now()),
  currentTimeNanosUnsafe: () => BigInt(Date.now()) * 1_000_000n,
  currentTimeNanos: Effect.sync(() => BigInt(Date.now()) * 1_000_000n),
  monotonicTimeNanosUnsafe: () => BigInt(Date.now()) * 1_000_000n,
  monotonicTimeNanos: Effect.sync(() => BigInt(Date.now()) * 1_000_000n),
  sleep: (duration) => Clock.Clock.defaultValue().sleep(duration),
}

/** The machine: every directory exists, and `op` never answers. */
const os = Layer.mergeAll(
  FileSystem.layerNoop({
    stat: () => Effect.succeed({ type: "Directory" } as FileSystem.File.Info),
  }),
  Layer.succeed(
    ChildProcessSpawner.ChildProcessSpawner,
    ChildProcessSpawner.make(() => Effect.never),
  ),
)

const DONE: RunResult = {
  exitCode: 0,
  signal: null,
  stdout: "ran\n",
  stderr: "",
  timedOut: false,
  truncated: false,
  invalidUtf8: false,
  backgroundStopped: false,
  unmasked: [],
}

/** Answers a prompt: `never` is a user who is still reading, or a client that dropped it. */
type Answer = "approve" | "decline" | "never"

interface World {
  readonly client: E2EClient
  /** The commands the user was asked about, in order. */
  readonly asked: Array<string>
  /** The next answers; without one, `never`. */
  readonly answers: Array<Answer>
  /** Another process of the user holds the per-user lock. */
  lockedElsewhere: boolean
  /** The command that is running does not end. */
  commandHangs: boolean
  /** Commands that were stopped while they ran. */
  readonly stopped: Array<number>
  readonly answerOpen: (answer: "approve" | "decline") => void
  readonly close: () => Promise<void>
}

const start = async (protocol: TestProtocol): Promise<World> => {
  const waiting: Array<(reply: { action: "accept" | "decline"; content?: object }) => void> = []
  const reply = (answer: "approve" | "decline") =>
    answer === "approve"
      ? ({ action: "accept", content: { approve: true } } as const)
      : ({ action: "decline" } as const)

  const input = Effect.runSync(Queue.unbounded<Uint8Array>())
  let toClient: (line: string) => void = () => {}
  const stdio = Layer.succeed(
    Stdio.Stdio,
    Stdio.make({
      args: Effect.succeed([]),
      stdin: Stream.fromQueue(input),
      stdout: () =>
        Sink.forEach((chunk: string | Uint8Array) =>
          Effect.sync(() =>
            toClient(typeof chunk === "string" ? chunk : Buffer.from(chunk).toString("utf8")),
          ),
        ),
      stderr: () => Sink.drain,
    }),
  )

  const world = { lockedElsewhere: false, commandHangs: false, stopped: [] as Array<number> }
  const services = Layer.unwrap(
    Effect.gen(function* () {
      const guards = yield* makeGuards({
        lock: {
          tryLock: () => (world.lockedElsewhere ? "busy" : "acquired"),
          unlock: () => {},
        },
        clear: async () => ({ ok: true }),
      })
      const op = yield* OnePassword.make({ vault: "Agents" })
      const registry = yield* Registry.make([guards.provider(op)], {
        defaultProvider: "onepassword",
        reservedEnv: [],
      })
      const runner = guards.runner(
        Runner.of({
          run: () =>
            Effect.suspend(() => (world.commandHangs ? Effect.never : Effect.succeed(DONE))).pipe(
              Effect.onInterrupt(() => Effect.sync(() => world.stopped.push(Date.now()))),
            ),
        }),
      )
      return Layer.mergeAll(
        Layer.succeed(Registry.SecretRegistry, registry),
        Layer.succeed(Runner, runner),
        Approval.layer({ cleared: guards.cleared }),
        IntakeSessions.layer.pipe(Layer.provide(makeFakeSink().layer)),
        Layer.succeed(
          IntakeServer,
          IntakeServer.of({
            urlFor: () => Effect.die("unused"),
            status: Effect.succeed({ running: false }),
          }),
        ),
      )
    }),
  )
  const server = Effect.runFork(
    Layer.launch(
      layerStdio({ passEnv: [], defaultCwd: () => "/work", parentEnv: () => ({}) }).pipe(
        Layer.provide(services),
        Layer.provide(stdio),
        Layer.provide(os),
      ),
    ).pipe(Effect.scoped, Effect.provideService(Clock.Clock, clock)),
  )

  let rest = ""
  const transport = {
    onmessage: undefined as ((message: JSONRPCMessage) => void) | undefined,
    start: async () => {
      toClient = (text) => {
        const lines = (rest + text).split("\n")
        rest = lines.pop() ?? ""
        for (const line of lines) if (line !== "") transport.onmessage?.(JSON.parse(line))
      }
    },
    send: async (message: JSONRPCMessage) => {
      Queue.offerUnsafe(input, Buffer.from(`${JSON.stringify(message)}\n`))
    },
    close: async () => {},
  }
  const asked: Array<string> = []
  const answers: Array<Answer> = []
  const client = makeClient({
    protocol,
    capabilities: { elicitation: { form: {} } },
    transport: transport as unknown as RecordingStdioTransport,
    onQuestion: (params) => {
      asked.push(/"echo" "(\w+)"/.exec(params.message)?.[1] ?? params.message)
      const answer = answers.shift() ?? "never"
      return answer === "never"
        ? new Promise((resolve) => waiting.push(resolve as never))
        : Promise.resolve(reply(answer) as never)
    },
  })
  await client.connect()
  return Object.assign(world, {
    client,
    asked,
    answers,
    answerOpen: (answer: "approve" | "decline") => waiting.shift()?.(reply(answer)),
    close: async () => {
      await client.close()
      await Effect.runPromise(Fiber.interrupt(server))
    },
  })
}

/** Lets what has arrived be handled, without time passing. */
const settle = async () => {
  for (let i = 0; i < 20; i++) await new Promise((r) => setImmediate(r))
}

/** Lets `seconds` pass, for the client and the server alike. */
const pass = async (seconds: number) => {
  for (let i = 0; i < seconds * 2; i++) {
    await vi.advanceTimersByTimeAsync(500)
    await settle()
  }
}

/** A call with the client's default options, and when (in seconds) it ended with what. */
const call = (world: World, name: string, args: object, options?: object) => {
  const began = Date.now()
  const ended: { after?: number; text?: string } = {}
  void world.client
    .callTool({ name, arguments: args as Record<string, unknown> }, undefined, options)
    .then(
      (result) => {
        const [content] = result.content as ReadonlyArray<{ text?: string }>
        ended.text = content?.text ?? ""
      },
      (error: Error) => {
        ended.text = `the client gave up: ${error.message}`
      },
    )
    .finally(() => {
      ended.after = (Date.now() - began) / 1000
    })
  return ended
}
const run = (world: World, word: string, more: object = {}, options?: object) =>
  call(world, "run", { command: ["echo", word], ...more }, options)

/** For a call that is only in the way of the one under test. */
const PATIENT = { timeout: 3_600_000 }

describe.each([SESSION_PROTOCOL, STATELESS_PROTOCOL] as const)(
  "a call and the official client's own time limit (MCP %s)",
  (protocol) => {
    let world: World
    beforeEach(async () => {
      vi.useFakeTimers({ toFake: ["setTimeout", "clearTimeout", "Date"] })
      world = await start(protocol)
    })
    afterEach(async () => {
      vi.useRealTimers()
      await world.close()
    })

    it("C6: a call that waits for a running command is refused, with the reason, before the client gives up", async () => {
      world.commandHangs = true
      world.answers.push("approve")
      run(world, "first", {}, PATIENT)
      await pass(1)
      const second = run(world, "second")
      await pass(CLIENT_LIMIT_SECONDS)
      expect(second.text).toContain(Approval.NOT_ASKED_TEXT.busy)
      expect(second.after).toBeLessThanOrEqual(APPROVAL_GATE_WAIT_SECONDS + 1)
      expect(world.asked).toEqual(["first"])
    })

    it("X6: a call that waits for another process's lock is refused, with the reason, before the client gives up: before the user is asked, and after the answer", async () => {
      world.lockedElsewhere = true
      world.answers.push("approve")
      for (const waiting of [() => call(world, "secrets_list", {}), () => run(world, "approved")]) {
        const ended = waiting()
        await pass(CLIENT_LIMIT_SECONDS)
        expect(ended.text).toContain(BUSY_ELSEWHERE_TEXT)
        expect(ended.after).toBeLessThanOrEqual(CALL_BUDGET_SECONDS + 1)
      }
      expect(world.asked).toEqual(["approved"])
    })

    it("C6 X6: a turn that comes late, then the lock, then a 1Password that does not answer: all of it ends before the client gives up", async () => {
      run(world, "first", {}, PATIENT)
      await pass(1)
      const last = run(world, "last", { env: { TOKEN: "SOME_SECRET" } })
      await pass(APPROVAL_GATE_WAIT_SECONDS - 5)
      world.lockedElsewhere = true
      world.answerOpen("decline")
      await pass(8)
      world.lockedElsewhere = false
      await pass(CLIENT_LIMIT_SECONDS)
      expect(last.text).toContain(UNAVAILABLE_TEXT["timed-out"])
      expect(last.after).toBeLessThanOrEqual(CALL_BUDGET_SECONDS + 1)
      expect(world.asked).toEqual(["first"])
    })

    it("C6: the time the user takes is not counted: after a late answer the command still waits for its turn, and runs", async () => {
      const ended = run(world, "late")
      await pass(CALL_BUDGET_SECONDS + 3)
      world.lockedElsewhere = true
      world.answerOpen("approve")
      await pass(6)
      expect(ended.text).toBeUndefined()
      world.lockedElsewhere = false
      await pass(1)
      expect(ended.text).toContain('"exitCode":0')
    })

    it("X5: an approved command that outlasts the client's limit is stopped when the client gives up; with a session the limit runs while the user reads, too", async () => {
      world.commandHangs = true
      const began = Date.now()
      const ended = run(world, "long")
      await pass(20)
      world.answerOpen("approve")
      await pass(CLIENT_LIMIT_SECONDS - 21)
      expect(world.stopped).toEqual([])
      expect(ended.text).toBeUndefined()
      await pass(22)
      expect(ended.text).toContain("the client gave up")
      const after = CLIENT_LIMIT_SECONDS + (protocol === STATELESS_PROTOCOL ? 20 : 0)
      expect(world.stopped.map((at) => Math.round((at - began) / 1000))).toEqual([after])
    })

    // With a session the prompt goes with the call that was interrupted.
    it.runIf(protocol === STATELESS_PROTOCOL)(
      "C6 C7: after a prompt that its client dropped, the next call is asked in time, and so is the one after it",
      async () => {
        const interrupted = new AbortController()
        run(world, "dropped", {}, { signal: interrupted.signal })
        await pass(3)
        interrupted.abort()
        for (const word of ["second", "third"]) {
          world.answers.push("approve")
          const next = run(world, word)
          await pass(APPROVAL_GATE_WAIT_SECONDS + APPROVAL_TAKEOVER_SECONDS)
          expect(next.text).toContain('"exitCode":0')
          expect(world.asked.at(-1)).toBe(word)
        }
      },
    )
  },
)

it("C6: a request whose turn comes last still has time to read what its prompt shows, and a prompt is kept for less than a turn", () => {
  expect(APPROVAL_GATE_WAIT_SECONDS + APPROVAL_TAKEOVER_SECONDS).toBeLessThan(CALL_BUDGET_SECONDS)
  expect(APPROVAL_KEPT_SECONDS).toBeLessThan(APPROVAL_GATE_WAIT_SECONDS)
  // Ending `op` and the sweep after it come on top of the budget: up to 4 seconds.
  expect(CALL_BUDGET_SECONDS + 5).toBeLessThan(CLIENT_LIMIT_SECONDS)
})

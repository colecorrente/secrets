import { describe, expect, it } from "@effect/vitest"
import { Cause, Effect, Exit, Layer, Runtime } from "effect"
import { makeCanary } from "../../test/support/canary.ts"
import { scanForLeaks } from "../../test/support/leak-scanner.ts"
import { storeUnavailable } from "../provider/local/LocalStore.ts"
import { CommandIo } from "./commands/shared.ts"
import {
  reportEnd,
  SERVER_INTERNAL_TEXT,
  ServerEnded,
  Shutdown,
  StdoutNotGuarded,
} from "./serverEnd.ts"

/** `reportEnd` around `program`, with stderr recorded: what it printed and how it ended. */
const end = (program: Effect.Effect<unknown, unknown>) =>
  Effect.gen(function* () {
    const err: Array<string> = []
    const io = Layer.succeed(
      CommandIo,
      CommandIo.of({
        out: () => Effect.die("stdout is not written"),
        err: (line) => Effect.sync(() => void err.push(line)),
        interactive: () => false,
        discardTypeAhead: () => Effect.void,
        holdQuietTerminal: () => Effect.void,
      }),
    )
    const exit = yield* Effect.exit(reportEnd(program).pipe(Effect.provide(io)))
    return { err, exit }
  })

const endedWith = (exit: Exit.Exit<unknown, unknown>) => {
  expect(Exit.isFailure(exit)).toBe(true)
  if (!Exit.isFailure(exit)) return undefined
  const failure = exit.cause.reasons.find(Cause.isFailReason)?.error
  expect(failure).toBeInstanceOf(ServerEnded)
  return failure as ServerEnded
}

describe("how secrets mcp ends (reportEnd)", () => {
  it.effect(
    "S1: a defect whose message holds a value prints only `secrets: internal error; shutting down` and exits 70, marked as already reported",
    () =>
      Effect.gen(function* () {
        const canary = makeCanary()
        for (const program of [
          Effect.die(new Error(`boom ${canary}`)),
          Effect.sync(() => {
            throw new TypeError(`cannot read ${canary}`)
          }),
          Effect.die(canary),
          // A failure reportEnd does not know is not trusted either.
          Effect.fail(new Error(canary)),
          Effect.fail({ message: canary }),
        ]) {
          const { err, exit } = yield* end(program)
          expect(err).toEqual([`secrets: ${SERVER_INTERNAL_TEXT}`])
          const ended = endedWith(exit)
          expect(ended?.code).toBe(70)
          expect(ended?.[Runtime.errorExitCode]).toBe(70)
          // The runtime must not print it again, with a stack.
          expect(ended?.[Runtime.errorReported]).toBe(false)
          expect(scanForLeaks(err.join("\n"))).toEqual([])
          expect(scanForLeaks(String(ended?.message))).toEqual([])
        }
      }),
  )

  it.effect(
    "S1: a refusal to start prints its own fixed text and exits 78; SIGHUP says so; an interruption is left to the runtime",
    () =>
      Effect.gen(function* () {
        const unavailable = storeUnavailable()
        for (const error of [unavailable, new StdoutNotGuarded()]) {
          const { err, exit } = yield* end(Effect.fail(error))
          expect(err).toEqual([`secrets: ${error.message}`])
          expect(endedWith(exit)?.code).toBe(78)
        }
        const hup = yield* end(Effect.fail(new Shutdown({ reason: "SIGHUP", code: 129 })))
        expect(hup.err).toEqual(["secrets: received SIGHUP; shutting down"])
        expect(endedWith(hup.exit)?.code).toBe(129)
        const term = yield* end(Effect.fail(new Shutdown({ reason: "SIGTERM", code: 143 })))
        expect(term.err).toEqual([])
        expect(endedWith(term.exit)?.code).toBe(143)
        const interrupted = yield* end(Effect.interrupt)
        expect(interrupted.err).toEqual([])
        expect(
          Exit.isFailure(interrupted.exit) && Cause.hasInterruptsOnly(interrupted.exit.cause),
        ).toBe(true)
      }),
  )
})

/**
 * How `secrets mcp` ends on a failure (S1): `reportEnd`, and the failures
 * `main.ts` raises (`Shutdown`, `StdoutNotGuarded`). Kept apart from
 * `main.ts`, which runs the command line when it is loaded, so that tests can
 * run `reportEnd` in-process. No side effects.
 */
import { Cause, Effect, Runtime, Schema } from "effect"
import { ProviderUnavailable } from "../domain/errors.ts"
import { InvalidPassEnv } from "../domain/passEnv.ts"
import { InvalidLinkVaults } from "../provider/onepassword/linkVaults.ts"
import { CommandIo } from "./commands/shared.ts"
import { EXIT_CONFIG, EXIT_SOFTWARE } from "./commands/text.ts"
import { InvalidConfigValue, InvalidProviders } from "./config.ts"

/** The server stopped because of a signal or an internal error. Fixed text only. */
export class Shutdown extends Schema.TaggedError<Shutdown>()("Shutdown", {
  reason: Schema.String,
  code: Schema.Number,
}) {
  override readonly [Runtime.errorExitCode]: number = this.code
  override get message(): string {
    return `shutting down: ${this.reason}`
  }
}

/** The stdout guard is not in place: refuse to serve (fail closed). */
export class StdoutNotGuarded extends Schema.TaggedError<StdoutNotGuarded>()(
  "StdoutNotGuarded",
  {},
) {
  override readonly [Runtime.errorExitCode]: number = EXIT_CONFIG
  override get message(): string {
    return "refusing to start: stdout is not reserved for the protocol"
  }
}

/** `secrets mcp` ended with a failure already printed as one line of fixed text. */
export class ServerEnded extends Schema.TaggedError<ServerEnded>()("ServerEnded", {
  code: Schema.Number,
}) {
  override readonly [Runtime.errorExitCode]: number = this.code
  // Printed by `reportEnd`; the runtime must not print it again (with a stack).
  override readonly [Runtime.errorReported]: boolean = false
}

export const SERVER_INTERNAL_TEXT = "internal error; shutting down"

/**
 * S1: how `secrets mcp` ends on a failure: one line `secrets: <fixed text>`
 * on stderr, never the runtime's report (a stack trace, source paths) and
 * never an error's own message unless that message is fixed text.
 *
 * - A refusal to start (`InvalidConfigValue`, `InvalidProviders`,
 *   `InvalidPassEnv`, `InvalidLinkVaults`, `StdoutNotGuarded`): its fixed
 *   text, exit 78 (EX_CONFIG).
 * - A store that cannot be opened (`ProviderUnavailable` while the server is
 *   built; the local store's directory is not private, T1): the text the
 *   store commands print for it, exit 78, like every other start-up refusal
 *   for an unsafe environment (`startup.ts`: the lock directory, hardening).
 * - `Shutdown`: `startup.ts` already printed why, except for SIGHUP.
 * - Anything else (a defect, or a failure not listed here): fixed text
 *   only, exit 70.
 * - An interruption (SIGINT, SIGTERM): left to the runtime, exit 130.
 */
export const reportEnd = <A, R>(program: Effect.Effect<A, unknown, R>) =>
  program.pipe(
    Effect.catchCause((cause) =>
      Effect.gen(function* () {
        if (Cause.hasInterruptsOnly(cause)) return yield* Effect.failCause(cause)
        const error = cause.reasons.find(Cause.isFailReason)?.error
        const io = yield* CommandIo
        if (error instanceof Shutdown) {
          if (error.reason === "SIGHUP") yield* io.err("secrets: received SIGHUP; shutting down")
          return yield* new ServerEnded({ code: error.code })
        }
        const refusal =
          error instanceof InvalidConfigValue ||
          error instanceof InvalidProviders ||
          error instanceof InvalidPassEnv ||
          error instanceof InvalidLinkVaults ||
          error instanceof StdoutNotGuarded ||
          error instanceof ProviderUnavailable
            ? { text: error.message, code: EXIT_CONFIG }
            : { text: SERVER_INTERNAL_TEXT, code: EXIT_SOFTWARE }
        yield* io.err(`secrets: ${refusal.text}`)
        return yield* new ServerEnded({ code: refusal.code })
      }),
    ),
  )

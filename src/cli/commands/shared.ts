/**
 * What `secrets add`, `list` and `remove` share (T9, X6): the failure type
 * and how it is reported, the terminal check, the settings, and the secret
 * registry they work through.
 *
 * - Settings come from `resolveSettings`, exactly as for `secrets mcp`, and
 *   fail with the same exit-78 texts. `add` and `remove` then need the local
 *   store to be enabled; `list` lists whichever stores are.
 * - The registry is the server's (`guarded` in `cli/layers.ts`): one guard
 *   with the per-user lock that `startup.ts` opened, so every store call of a
 *   command waits for any running command or store call of every `secrets`
 *   server of the user, and the reverse (X6). The lock is held for each
 *   store call only, never while the user types.
 * - Every failure is printed here as `secrets: <fixed text>` on stderr and
 *   then ends the program with its exit code, without the runtime's own
 *   report. A defect (a bug) prints fixed text only: its message or stack
 *   could quote anything, a typed value included (S1, T9).
 */
import { isatty } from "node:tty"
import { Cause, Context, Effect, Layer, Runtime, Schema, type Scope, Terminal } from "effect"
import { BUSY_ELSEWHERE_TEXT } from "../../guard/Exclusive.ts"
import { discardTerminalInput, keepTerminalSignals } from "../../process/terminal.ts"
import { userLock } from "../../process/userLock.ts"
import * as Registry from "../../provider/Registry.ts"
import { readConfig, resolveSettings, type ServerSettings } from "../config.ts"
import { guarded } from "../layers.ts"
import { EXIT_CONFIG, EXIT_FAILURE, EXIT_SOFTWARE, EXIT_USAGE, type Refusal } from "./text.ts"
import { WAITING_TEXT, type WatchedLock, watchLock } from "./waiting.ts"

/** A command ended without doing what it was asked: fixed text, already printed. */
export class CommandFailed extends Schema.TaggedError<CommandFailed>()("CommandFailed", {
  text: Schema.String,
  code: Schema.Number,
}) {
  override readonly [Runtime.errorExitCode]: number = this.code
  // Printed by `runCommand` before failing; the runtime must not print it again.
  override readonly [Runtime.errorReported]: boolean = false
  override get message(): string {
    return this.text
  }
}

export const fail = (refusal: Refusal) => Effect.fail(new CommandFailed(refusal))

/** Where the commands print, and whether they run on a terminal. Tests provide their own. */
export interface CommandIoService {
  /** One line on stdout. */
  readonly out: (line: string) => Effect.Effect<void>
  /** One line on stderr. */
  readonly err: (line: string) => Effect.Effect<void>
  /** T9: stdin and stdout are both terminals. */
  readonly interactive: () => boolean
  /**
   * T9: discard what was typed ahead of the first prompt and not read yet
   * (`process/terminal.ts`).
   */
  readonly discardTypeAhead: () => Effect.Effect<void>
  /**
   * T9: after the last prompt, until the scope closes: keep the terminal in
   * raw mode with its input read (nothing typed or pasted is echoed, or
   * answers anything), with Ctrl-C a signal again (`process/terminal.ts`).
   */
  readonly holdQuietTerminal: () => Effect.Effect<void, never, Scope.Scope | Terminal.Terminal>
}

export class CommandIo extends Context.Service<CommandIo, CommandIoService>()(
  "secrets/cli/CommandIo",
) {}

const writeLine = (stream: NodeJS.WriteStream, line: string) =>
  Effect.callback<void>((resume) => {
    // Resolved once handed to the OS, so a following exit cannot cut it off.
    stream.write(`${line}\n`, () => resume(Effect.void))
  })

/** The process's stdout and stderr; `interactive` checks descriptors 0 and 1 themselves. */
export const commandIoLive: Layer.Layer<CommandIo> = Layer.succeed(
  CommandIo,
  CommandIo.of({
    out: (line) => writeLine(process.stdout, line),
    err: (line) => writeLine(process.stderr, line),
    interactive: () => isatty(0) && isatty(1),
    discardTypeAhead: () => Effect.sync(() => void discardTerminalInput()),
    // A reader of its own: the platform's terminal keeps raw mode while one is open.
    holdQuietTerminal: () =>
      Effect.gen(function* () {
        const terminal = yield* Terminal.Terminal
        yield* terminal.readInput
        keepTerminalSignals()
      }),
  }),
)

export const INTERNAL_TEXT = "internal error; nothing was changed"

/**
 * Run a command: every failure is printed as fixed text on stderr and ends
 * the program with its code. A `CommandFailed` prints its text; anything
 * else (a defect) prints `INTERNAL_TEXT` and exits 70. An interruption
 * (SIGINT or SIGTERM outside a prompt) is left to the runtime: exit 130,
 * nothing printed.
 */
export const runCommand = <R>(
  program: Effect.Effect<void, CommandFailed, R>,
): Effect.Effect<void, CommandFailed, R | CommandIo> =>
  program.pipe(
    Effect.catchCause((cause) =>
      Effect.gen(function* () {
        if (Cause.hasInterruptsOnly(cause)) return yield* Effect.failCause(cause)
        const failure = cause.reasons.find(Cause.isFailReason)?.error
        const refusal =
          failure instanceof CommandFailed
            ? { text: failure.text, code: failure.code }
            : { text: INTERNAL_TEXT, code: EXIT_SOFTWARE }
        const io = yield* CommandIo
        yield* io.err(`secrets: ${refusal.text}`)
        return yield* fail(refusal)
      }),
    ),
  )

export const NOT_INTERACTIVE_TEXT =
  "this command reads its answers only from a terminal: stdin and stdout must both be a " +
  "terminal (values are never taken from arguments, the environment or a pipe). Nothing was changed"

/** T9: refuse (exit 64) unless stdin and stdout are terminals. */
export const requireTerminal = Effect.gen(function* () {
  const io = yield* CommandIo
  if (!io.interactive()) return yield* fail({ text: NOT_INTERACTIVE_TEXT, code: EXIT_USAGE })
})

export const LOCAL_NOT_ENABLED_TEXT =
  "the local store is not enabled (SECRETS_PROVIDERS does not include local); " +
  "secrets add and remove work only while it is"

/**
 * The server's settings (`resolveSettings`, same refusals, exit 78), with
 * whichever stores are enabled (`secrets list`). A variable of the wrong
 * type is fixed text too.
 */
export const loadSettings: Effect.Effect<ServerSettings, CommandFailed> = Effect.gen(function* () {
  const config = yield* Effect.mapError(readConfig, (error) => ({
    text: error.message,
    code: EXIT_CONFIG,
  }))
  return yield* Effect.mapError(resolveSettings(config), (error) => ({
    text: error.message,
    code: EXIT_CONFIG,
  }))
}).pipe(Effect.mapError((refusal) => new CommandFailed(refusal)))

/** `loadSettings`, refusing (exit 78) unless the local store is enabled (`secrets add`, `remove`). */
export const loadLocalSettings: Effect.Effect<ServerSettings, CommandFailed> = Effect.flatMap(
  loadSettings,
  (settings) =>
    settings.providers.includes("local")
      ? Effect.succeed(settings)
      : fail({ text: LOCAL_NOT_ENABLED_TEXT, code: EXIT_CONFIG }),
)

export const NO_LOCK_TEXT =
  "the per-user lock is not open, so this command could overlap a command run by a secrets server"

/**
 * A provider or store error as the commands report it: its own text, which
 * is fixed text plus validated names, never a value (S6).
 */
export const providerFailure = (error: { readonly message: string }): CommandFailed =>
  new CommandFailed({ text: error.message, code: EXIT_FAILURE })

/**
 * T3, T4: every store's sweep, before anything else. If it was given up
 * because another process kept the lock all the while, the command ends here:
 * its next call would wait just as long again.
 */
export const sweepFirst = (registry: Registry.SecretRegistryService, lock: WatchedLock) =>
  Effect.andThen(
    registry.sweep,
    Effect.suspend(() =>
      lock.wasBusy() ? fail({ text: BUSY_ELSEWHERE_TEXT, code: EXIT_FAILURE }) : Effect.void,
    ),
  )

/**
 * Run `use` with the secret registry over `settings`' stores, guarded by the
 * per-user lock (X6). Refuses (exit 78) without the lock: never in-process
 * only. A store that cannot be opened is a provider failure (exit 1).
 *
 * T3, T4: every store's sweep runs once first (expired entries, a crash's
 * temporary files), under the lock like every store call, as a server does
 * at start. A failed sweep is logged by the registry with fixed text and
 * does not fail the command, unless the lock was never free (`sweepFirst`).
 * A wait for the lock is announced on stderr (`waiting.ts`).
 */
export const withRegistry = <A, R>(
  settings: ServerSettings,
  use: (registry: Registry.SecretRegistryService) => Effect.Effect<A, CommandFailed, R>,
) =>
  Effect.gen(function* () {
    const io = yield* CommandIo
    const opened = userLock()
    if (opened === undefined) return yield* fail({ text: NO_LOCK_TEXT, code: EXIT_CONFIG })
    const lock = watchLock(opened, () => Effect.runFork(io.err(`secrets: ${WAITING_TEXT}`)))
    return yield* Effect.gen(function* () {
      const registry = yield* Registry.SecretRegistry
      yield* sweepFirst(registry, lock)
      return yield* use(registry)
    }).pipe(Effect.provide(guarded(settings, lock)))
  }).pipe(
    Effect.mapError((error) => (error instanceof CommandFailed ? error : providerFailure(error))),
  )

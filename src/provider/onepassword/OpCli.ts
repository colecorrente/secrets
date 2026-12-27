/**
 * Runs the 1Password CLI (`op`).
 *
 * - argv is built by the caller from validated identifiers only; values never
 *   go in argv (S6). Input, when a command needs it, is a `Redacted` that
 *   reaches `op` through a real pipe (`PIPED`). Stdin is otherwise closed.
 * - stdout is returned to the caller for parsing. stderr is only classified
 *   into a fixed category and then dropped: it can contain values (S6).
 * - stdout and stderr are capped while they stream (32 MiB / 64 KiB): going
 *   over either kills `op` and fails with `output-too-large`.
 * - The child inherits this process's environment, since `op` needs its own
 *   session/service-account variables, with `OP_ENV` on top.
 * - `op` leaves a background process in a session of its own (`op daemon`),
 *   also with `OP_CACHE=false`, which keeps the environment `op` was given.
 *   The descendant sweep kills it (src/process/reaper.ts), on Linux only.
 * - `op` runs in a process group and session of its own: on scope release the
 *   whole group gets SIGTERM, then SIGKILL while any member remains.
 */
import { Effect, Redacted, Stream } from "effect"
import { ChildProcess, ChildProcessSpawner } from "effect/process"
import { isOnePasswordVariable } from "./env.ts"

export type OpFailureKind =
  | "not-installed"
  | "too-old"
  | "not-signed-in"
  | "app-unreachable"
  | "not-approved"
  | "invalid-token"
  | "timed-out"
  | "unconfirmed"
  | "vault-not-found"
  | "item-not-found"
  | "output-too-large"
  | "unexpected-output"
  | "other-vault"
  | "failed"

/** An `op` invocation failed. Carries no stdout/stderr text (S6). */
export class OpFailure {
  readonly _tag = "OpFailure"
  readonly kind: OpFailureKind
  readonly exitCode: number | undefined
  constructor(kind: OpFailureKind, exitCode?: number) {
    this.kind = kind
    this.exitCode = exitCode
  }
}

export interface OpRunOptions {
  /**
   * What `op` is to store, piped to its stdin: all of it, or none that `op`
   * could take for all. Once `op` was started with it, only `op`'s own exit
   * status says that nothing was stored; without one the failure is
   * `unconfirmed`.
   */
  readonly stdin?: Redacted.Redacted<string>
  /**
   * Drain stdout without keeping it. For commands whose output may echo values
   * we just wrote (`item create`/`item edit`): nothing is parsed or buffered.
   */
  readonly discardStdout?: boolean
}

/**
 * Set for every `op` call, over the inherited environment: nothing cached, no
 * debug output on stderr, and no archived item in a listing, whatever the
 * user set for their own use of `op`.
 */
export const OP_ENV: Readonly<Record<string, string>> = {
  OP_CACHE: "false",
  OP_DEBUG: "false",
  OP_INCLUDE_ARCHIVE: "false",
}

/**
 * `OP_ENV`, without the caller's `OP_*` variables that are set to nothing. They
 * count as not set (P6), but `op` takes an empty `OP_CONNECT_HOST` beside an
 * empty `OP_CONNECT_TOKEN` for a Connect server.
 */
const opEnv = (): Readonly<Record<string, string | undefined>> => ({
  ...Object.fromEntries(
    Object.keys(process.env)
      .filter((name) => process.env[name] === "" && isOnePasswordVariable(name))
      .map((name) => [name, undefined]),
  ),
  ...OP_ENV,
})

/**
 * Gives `op` its input through a pipe. `op` reads a template from a FIFO only;
 * a child's stdin from Node and Bun is a socket, in which it finds no data, and
 * `op item edit` is reported to change nothing then and to exit 0.
 *
 * The script is constant: `op` and its arguments are positional parameters,
 * and the input goes through `cat` alone, so neither is ever shell text. `op`
 * would take the end of a pipe that `cat` left too early for the end of the
 * input. So where `cat` fails, the `echo` finds out why, with the pipe still
 * open: it fails too when `op` has ended without reading everything, and then
 * `op`'s own exit status stands; otherwise the process group (`op`'s own, also
 * an `op` that is still to be started) is killed at once.
 */
const PIPED = '{ cat || { echo && kill -9 0; }; } | "$0" "$@"'

/** What a shell exits with when there is no such command. */
const SHELL_NOT_FOUND = 127
/** Above this, a shell reports the signal that ended its command. */
const SHELL_SIGNALLED = 128

const MAX_STDOUT = 32 * 1024 * 1024
const MAX_STDERR = 64 * 1024
const KILL_GRACE = "1 second"

class TooLarge {
  readonly _tag = "TooLarge"
}

/**
 * Collect a stream up to `cap` bytes. The cap is checked on every chunk: the
 * first chunk that would go over it fails with `TooLarge`, which ends the
 * run's scope and so kills `op` (nothing more is read or kept).
 */
const collect = (stream: Stream.Stream<Uint8Array, unknown>, cap: number) =>
  Effect.suspend(() => {
    const chunks: Array<Uint8Array> = []
    let size = 0
    return Stream.runForEach(stream, (chunk: Uint8Array) => {
      size += chunk.byteLength
      if (size > cap) return Effect.fail(new TooLarge())
      chunks.push(chunk)
      return Effect.void
    }).pipe(Effect.map(() => Buffer.concat(chunks)))
  })

/**
 * What `op` says on stderr, by the first pattern that matches. The order
 * counts: the text for "no account" names the desktop app and service accounts
 * as ways to sign in, and the app's refusals may follow "connecting to desktop
 * app". Which texts were seen from a real `op`: docs/design.md 7.4.
 */
const STDERR: ReadonlyArray<readonly [RegExp, OpFailureKind]> = [
  [/no accounts configured|not currently signed in|account is not signed in/i, "not-signed-in"],
  [/authorization (?:prompt dismissed|timeout)/i, "not-approved"],
  [/connecting to desktop app/i, "app-unreachable"],
  [/DecodeSACredentials/, "invalid-token"],
  [/isn't a vault in this account|more than one vault matches/i, "vault-not-found"],
  [/isn't an item/i, "item-not-found"],
]

/** Classify `op` stderr into a fixed category. The text itself is discarded (S6). */
export const classifyStderr = (stderr: string): OpFailureKind =>
  STDERR.find(([pattern]) => pattern.test(stderr))?.[1] ?? "failed"

/**
 * The oldest `op` that is used (I6, L1). Before it, `op item edit --tags` adds
 * to the tags of an item instead of replacing them, so that a link the user
 * replaced would stay. (A template on stdin takes `item edit` 2.23.0.)
 */
export const MIN_OP_VERSION = "2.33.0"

/** Whether `op --version` printed `MIN_OP_VERSION` or later. A beta comes before its release. */
export const isSupportedVersion = (printed: string): boolean => {
  const found = /^(\d{1,4})\.(\d{1,4})\.(\d{1,4})(-beta\.\d{1,4})?\s*$/.exec(printed)
  if (found === null) return false
  const least = MIN_OP_VERSION.split(".").map(Number)
  const parts = found.slice(1, 4).map(Number)
  const differs = parts.findIndex((part, i) => part !== least[i])
  return differs === -1
    ? found[4] === undefined
    : (parts[differs] as number) > (least[differs] as number)
}

/** Runs `command`, resolved through PATH, for as long as the caller waits. */
export const makeOpCli = (command: string) =>
  Effect.gen(function* () {
    const spawner = yield* ChildProcessSpawner.ChildProcessSpawner

    const run = (args: ReadonlyArray<string>, options: OpRunOptions = {}) =>
      Effect.gen(function* () {
        const input = options.stdin
        const spawnOptions = {
          extendEnv: true,
          env: opEnv(),
          stdout: "pipe",
          stderr: "pipe",
          // A process group of its own, which `PIPED` and the release kill. On
          // scope release (cap exceeded, interruption) it gets
          // SIGTERM, then SIGKILL: release never waits on a stuck child.
          detached: true,
          killSignal: "SIGTERM",
          forceKillAfter: KILL_GRACE,
        } as const
        const handle = yield* spawner
          .spawn(
            // Without input there is no shell in between, so that this process
            // is `op`'s direct parent: the 1Password app ties an approval to
            // the process that called `op`.
            input === undefined
              ? ChildProcess.make(command, args, { ...spawnOptions, stdin: "ignore" })
              : ChildProcess.make("/bin/sh", ["-c", PIPED, command, ...args], {
                  ...spawnOptions,
                  stdin: Stream.make(new TextEncoder().encode(Redacted.value(input))),
                }),
          )
          .pipe(
            Effect.mapError((e) =>
              e.reason._tag === "NotFound" && input === undefined
                ? new OpFailure("not-installed")
                : new OpFailure("failed"),
            ),
          )
        const [stdout, stderr, exitCode] = yield* Effect.all(
          [
            options.discardStdout === true
              ? Stream.runDrain(handle.stdout).pipe(Effect.as(Buffer.alloc(0)))
              : collect(handle.stdout, MAX_STDOUT),
            collect(handle.stderr, MAX_STDERR),
            handle.exitCode,
          ],
          { concurrency: "unbounded" },
        ).pipe(
          Effect.mapError((e) =>
            input !== undefined
              ? new OpFailure("unconfirmed")
              : new OpFailure(e instanceof TooLarge ? "output-too-large" : "failed"),
          ),
        )
        if (input !== undefined && exitCode > SHELL_SIGNALLED) {
          return yield* Effect.fail(new OpFailure("unconfirmed"))
        }
        if (input !== undefined && exitCode === SHELL_NOT_FOUND) {
          return yield* Effect.fail(new OpFailure("not-installed"))
        }
        if (exitCode !== 0) {
          return yield* Effect.fail(
            new OpFailure(classifyStderr(stderr.toString("utf8")), exitCode),
          )
        }
        return stdout.toString("utf8")
      }).pipe(Effect.scoped)

    return { run }
  })

export type OpCli = Effect.Success<ReturnType<typeof makeOpCli>>

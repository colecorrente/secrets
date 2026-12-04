/**
 * Runs the 1Password CLI (`op`).
 *
 * - argv is built by the caller from validated identifiers only; values never
 *   go in argv (S6). Input, when a command needs it, is a `Redacted` written
 *   to stdin. Stdin is otherwise closed.
 * - stdout is returned to the caller for parsing. stderr is only classified
 *   into a fixed category and then dropped: it can contain values (S6).
 * - stdout and stderr are capped while they stream (32 MiB / 64 KiB): going
 *   over either kills `op` and fails with `output-too-large`.
 * - The child inherits this process's environment, since `op` needs its own
 *   session/service-account variables, with `OP_CACHE=false` on top: by
 *   default `op` starts a background cache daemon on UNIX-like systems
 *   (1Password CLI reference, "Caching"; `--cache`, `OP_CACHE`) that would
 *   outlive the call holding what `op` holds. Anything `op` still leaves
 *   behind is killed by the descendant sweep (src/process/reaper.ts).
 * - `op` leads its own process group and session (the spawner's default,
 *   `detached`): on scope release the whole group gets SIGTERM, then SIGKILL
 *   while any member remains.
 */
import { Effect, Redacted, Stream } from "effect"
import { ChildProcess, ChildProcessSpawner } from "effect/process"

export type OpFailureKind =
  | "not-installed"
  | "not-signed-in"
  | "vault-not-found"
  | "item-not-found"
  | "field-not-found"
  | "timed-out"
  | "output-too-large"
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
  /** Written to the child's stdin, then stdin is closed. */
  readonly stdin?: Redacted.Redacted<string>
  /**
   * Drain stdout without keeping it. For commands whose output may echo values
   * we just wrote (`item create`/`item edit`): nothing is parsed or buffered.
   */
  readonly discardStdout?: boolean
}

export interface OpCliConfig {
  /** Executable to run; resolved through PATH. */
  readonly command: string
  readonly timeout: number
}

/** Set for every `op` call, over the inherited environment. */
export const OP_ENV: Readonly<Record<string, string>> = { OP_CACHE: "false" }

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
 * Classify `op` stderr into a fixed category. The text itself is discarded.
 * Patterns follow the real CLI's messages (and the fake's copies of them).
 */
export const classifyStderr = (stderr: string): OpFailureKind => {
  if (/not currently signed in|account is not signed in|no accounts configured/i.test(stderr)) {
    return "not-signed-in"
  }
  if (/isn't a vault in this account/i.test(stderr)) return "vault-not-found"
  if (/isn't an item/i.test(stderr)) return "item-not-found"
  if (/isn't a field/i.test(stderr)) return "field-not-found"
  return "failed"
}

export const makeOpCli = (config: OpCliConfig) =>
  Effect.gen(function* () {
    const spawner = yield* ChildProcessSpawner.ChildProcessSpawner

    const run = (args: ReadonlyArray<string>, options: OpRunOptions = {}) =>
      Effect.gen(function* () {
        const input = options.stdin
        const handle = yield* spawner
          .spawn(
            ChildProcess.make(config.command, args, {
              extendEnv: true,
              env: OP_ENV,
              stdin:
                input === undefined
                  ? "ignore"
                  : Stream.make(new TextEncoder().encode(Redacted.value(input))),
              stdout: "pipe",
              stderr: "pipe",
              // On scope release (cap exceeded, timeout, interruption) `op` gets
              // SIGTERM, then SIGKILL: release never waits on a stuck child.
              killSignal: "SIGTERM",
              forceKillAfter: KILL_GRACE,
            }),
          )
          .pipe(
            Effect.mapError((e) =>
              e.reason._tag === "NotFound"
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
            e instanceof TooLarge ? new OpFailure("output-too-large") : new OpFailure("failed"),
          ),
        )
        if (exitCode !== 0) {
          return yield* Effect.fail(
            new OpFailure(classifyStderr(stderr.toString("utf8")), exitCode),
          )
        }
        return stdout.toString("utf8")
      }).pipe(
        Effect.scoped,
        Effect.timeoutOrElse({
          duration: config.timeout,
          orElse: () => Effect.fail(new OpFailure("timed-out")),
        }),
      )

    return { run }
  })

export type OpCli = Effect.Success<ReturnType<typeof makeOpCli>>

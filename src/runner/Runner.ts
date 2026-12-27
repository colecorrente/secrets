/**
 * Runner: spawn an approved argv with secrets injected as env vars, and
 * return its output masked and capped (X1-X5, X7, S2-S5).
 *
 * - X1: argv is spawned directly (`shell: false`); no shell string is built.
 * - X2: secret values reach the child only through its environment. They stay
 *   `Redacted` until the platform spawner unwraps them for the child.
 * - X3, X7: the environment is minimal: the default allowlist and the
 *   user's extra pass-through names that are set in the parent, minus the
 *   provider's denylist, plus the injections (`env.ts`), passed with
 *   `extendEnv: false`. Nothing else of the server's environment reaches the
 *   child.
 * - X4: injected names are `EnvVarName`s, re-checked at runtime.
 * - X5: stdin is `/dev/null`; the child leads its own process group
 *   (`detached`), and on timeout, on interruption of the run, or when the
 *   leader exits, the whole group gets SIGTERM, then SIGKILL after
 *   `killGrace`. A timeout and an output cap are always enforced.
 * - S4: each output stream is masked, then capped (`output.ts`).
 *
 * A run is: validate the request and the injections, plan masking (S5),
 * check the working directory, build the environment, spawn, collect the
 * output, classify the result. Non-zero exits and deaths by signal are
 * results, not errors. Errors are fixed-text tagged errors (`errors.ts`).
 */
import {
  Context,
  Duration,
  Effect,
  Fiber,
  FileSystem,
  Layer,
  Option,
  type PlatformError,
  Redacted,
  Result,
  Stream,
} from "effect"
import { ChildProcess, ChildProcessSpawner } from "effect/process"
import { isEnvVarNameSyntax, matchesEnvNamePattern } from "../domain/env.ts"
import { RUNNER_OUTPUT_CEILING_BYTES, RUNNER_TIMEOUT_CEILING_SECONDS } from "../domain/limits.ts"
import { type EnvVarName, parseEnvVarName } from "../domain/names.ts"
import { hasLoneSurrogate, hasUnsafeText } from "../domain/unicode.ts"
import { buildChildEnv } from "./env.ts"
import {
  CommandNotFound,
  CommandPermissionDenied,
  InvalidRunRequest,
  InvalidWorkingDirectory,
  type RunError,
  SpawnFailed,
} from "./errors.ts"
import { OutputCollector } from "./output.ts"
import { planMasking } from "./policy.ts"

/** What the user approved. The runner copies it on entry and never re-reads it. */
export interface RunRequest {
  /** argv; `command[0]` is the executable (resolved through the child's PATH). */
  readonly command: ReadonlyArray<string>
  /** Absolute working directory; the server's own when absent. */
  readonly cwd?: string | undefined
  readonly timeoutSeconds: number
  /** Cap per output stream, applied after masking. */
  readonly maxOutputBytes: number
}

export interface Injection {
  readonly env: EnvVarName
  /** Printed in mask tokens: `[secret:LABEL]`. */
  readonly label: string
  readonly value: Redacted.Redacted<string>
  /** S5: sensitive values shorter than `MIN_SENSITIVE_LENGTH` refuse the run. */
  readonly sensitive: boolean
}

export interface RunOptions {
  /** The provider's env names/patterns (X3): removed from the child's env, refused as injection targets. */
  readonly childEnvDenylist: ReadonlyArray<string>
  /**
   * X7: exact names passed from the parent's environment on top of
   * `DEFAULT_PASS_ENV` (the user's `SECRETS_PASS_ENV`, as shown in the
   * prompt). Default none.
   */
  readonly passEnv?: ReadonlyArray<string> | undefined
}

export interface RunResult {
  /** Exit code, or null when the process died by a signal (or its status was lost). */
  readonly exitCode: number | null
  /** Signal name (`SIGTERM`, `SIGKILL`, ...) when the process died by a signal. */
  readonly signal: string | null
  /** Masked, capped, UTF-8 (see `invalidUtf8`). */
  readonly stdout: string
  readonly stderr: string
  readonly timedOut: boolean
  /** Either stream hit `maxOutputBytes`. */
  readonly truncated: boolean
  /** Either stream had invalid UTF-8, which was replaced with U+FFFD. */
  readonly invalidUtf8: boolean
  /**
   * Something the command had started still ran when the command ended, and
   * was stopped (X5). Never which: names and arguments of processes are not
   * the agent's to know.
   */
  readonly backgroundStopped: boolean
  /** Labels of non-sensitive values shorter than `MIN_SENSITIVE_LENGTH`, injected without masking (S5). */
  readonly unmasked: ReadonlyArray<string>
}

export interface RunnerService {
  readonly run: (
    request: RunRequest,
    injections: ReadonlyArray<Injection>,
    options: RunOptions,
  ) => Effect.Effect<RunResult, RunError>
}

export class Runner extends Context.Service<Runner, RunnerService>()("secrets/runner/Runner") {}

export interface RunnerConfig {
  /** The environment children inherit from (default: `process.env`, read per run). */
  readonly parentEnv?: () => Readonly<Record<string, string | undefined>>
  /** Time between SIGTERM and SIGKILL for the process group (default 2 seconds). */
  readonly killGrace?: Duration.Input
  /**
   * After the leader exits, how long to wait for its output pipes to close.
   * A background process still holding them is then killed with the group
   * (default 500 ms).
   */
  readonly drainGrace?: Duration.Input
  /**
   * Whether something a command started still runs after the command (the
   * leader of this process group) has ended. Only for the result; stopping it
   * does not depend on the answer. Default: never known.
   */
  readonly isLeftRunning?: (pgid: number) => boolean
}

/** Time for the last processes of a command to end by themselves before they count as left running. */
const LEFT_RUNNING_AGAIN = "50 millis"

// --- Validation (pure) -------------------------------------------------------

interface ValidRequest {
  readonly argv: readonly [string, ...Array<string>]
  readonly cwd: string | undefined
  readonly timeout: Duration.Duration
  readonly maxOutputBytes: number
}

const invalid = (reason: InvalidRunRequest["reason"]) =>
  Result.fail(new InvalidRunRequest({ reason }))

const isAbsolute = (p: string) => p.startsWith("/") || /^[A-Za-z]:[\\/]/.test(p)

/**
 * Copy and check the request. The caller (`approval/request.ts`) has already
 * applied the agent-facing limits; these are the runner's own sanity bounds
 * (`RUNNER_*_CEILING_*`), so a caller bug cannot spawn something nonsensical.
 * Checked in this order: argv, cwd, timeout, output cap.
 */
const validateRequest = (request: RunRequest): Result.Result<ValidRequest, InvalidRunRequest> => {
  const command: unknown = request.command
  if (!Array.isArray(command) || command.length === 0) return invalid("empty-command")
  const argv: Array<string> = []
  for (const arg of command as ReadonlyArray<unknown>) {
    if (typeof arg !== "string" || hasUnsafeText(arg)) return invalid("invalid-argument")
    argv.push(arg)
  }
  const [file, ...args] = argv
  if (file === undefined || file.length === 0) return invalid("empty-command")
  const cwd: unknown = request.cwd
  if (cwd !== undefined && (typeof cwd !== "string" || hasUnsafeText(cwd) || !isAbsolute(cwd))) {
    return invalid("invalid-cwd")
  }
  const t = request.timeoutSeconds
  if (
    typeof t !== "number" ||
    !Number.isFinite(t) ||
    t <= 0 ||
    t > RUNNER_TIMEOUT_CEILING_SECONDS
  ) {
    return invalid("invalid-timeout")
  }
  const max = request.maxOutputBytes
  if (!Number.isSafeInteger(max) || max <= 0 || max > RUNNER_OUTPUT_CEILING_BYTES) {
    return invalid("invalid-max-output")
  }
  return Result.succeed({
    argv: [file, ...args],
    cwd: cwd as string | undefined,
    timeout: Duration.millis(Math.ceil(t * 1000)),
    maxOutputBytes: max,
  })
}

/**
 * Copy and check each injection: X4 name, not a name the provider reserves (X3),
 * unique, and a value the child would see unchanged (S9).
 */
const validateInjections = (
  injections: ReadonlyArray<Injection>,
  denylist: ReadonlyArray<string>,
): Result.Result<ReadonlyArray<Injection>, InvalidRunRequest> => {
  const seen = new Set<string>()
  const out: Array<Injection> = []
  for (const injection of injections) {
    // X4 again at runtime: the brand is only a compile-time promise.
    if (Result.isFailure(parseEnvVarName(injection.env))) return invalid("invalid-env-name")
    if (matchesEnvNamePattern(denylist, injection.env)) return invalid("denied-env-name")
    if (seen.has(injection.env)) return invalid("duplicate-env-name")
    seen.add(injection.env)
    if (!Redacted.isRedacted(injection.value)) return invalid("invalid-argument")
    const value: unknown = Redacted.value(injection.value)
    if (typeof value !== "string") return invalid("invalid-argument")
    // S9: a NUL truncates the variable; a lone surrogate becomes U+FFFD. Either
    // way the child would see something the masker is not looking for. Two
    // checks rather than `hasUnsafeText`, because each has its own reason.
    if (value.includes("\u0000")) return invalid("nul-in-value")
    if (hasLoneSurrogate(value)) return invalid("lone-surrogate-in-value")
    out.push({ ...injection })
  }
  return Result.succeed(out)
}

/**
 * Copy and check the pass-through names (X7). They come from the server's
 * configuration, already parsed; checked again so a bad name can never
 * become an env key.
 */
const validatePassEnv = (
  passEnv: ReadonlyArray<string> | undefined,
): Result.Result<ReadonlyArray<string>, InvalidRunRequest> => {
  const names = [...(passEnv ?? [])]
  return names.every(isEnvVarNameSyntax) ? Result.succeed(names) : invalid("invalid-env-name")
}

// --- Spawning ----------------------------------------------------------------

/** X1, X2, X5: argv without a shell, the given env only, no stdin, own process group. */
const childCommand = (
  request: ValidRequest,
  env: Record<string, string | Redacted.Redacted<string>>,
  killGrace: Duration.Duration,
): ChildProcess.Command =>
  ChildProcess.make(request.argv[0], request.argv.slice(1), {
    cwd: request.cwd,
    env,
    extendEnv: false,
    shell: false,
    detached: true,
    stdin: "ignore",
    stdout: "pipe",
    stderr: "pipe",
    killSignal: "SIGTERM",
    forceKillAfter: killGrace,
  })

/** Platform errors carry the command line in their message: map to fixed text. */
const mapSpawnError = (error: PlatformError.PlatformError): RunError => {
  switch (error.reason._tag) {
    case "NotFound":
      return new CommandNotFound({})
    case "PermissionDenied":
      return new CommandPermissionDenied({})
    case "BadArgument":
      return new InvalidRunRequest({ reason: "invalid-argument" })
    default:
      return new SpawnFailed({})
  }
}

interface Collectors {
  readonly stdout: OutputCollector
  readonly stderr: OutputCollector
}

/** Feed one output stream into its collector until it ends. */
const pump = (stream: Stream.Stream<Uint8Array, unknown>, into: OutputCollector) =>
  Stream.runForEach(stream, (chunk) => Effect.sync(() => into.push(chunk))).pipe(Effect.ignore)

interface Execution {
  readonly exit: Result.Result<ChildProcessSpawner.ExitStatus, unknown>
  readonly timedOut: boolean
  readonly backgroundStopped: boolean
}

// --- Result ------------------------------------------------------------------

/** Turn the exit status and the collected streams into the caller's result. */
const toRunResult = (
  { exit, timedOut, backgroundStopped }: Execution,
  collectors: Collectors,
  unmasked: ReadonlyArray<string>,
): RunResult => {
  const stdout = collectors.stdout.end()
  const stderr = collectors.stderr.end()
  const status = Result.isSuccess(exit) ? exit.success : undefined
  return {
    exitCode: status?._tag === "Exited" ? status.code : null,
    signal: status?._tag === "Signaled" ? status.signal : null,
    stdout: stdout.text,
    stderr: stderr.text,
    timedOut,
    truncated: stdout.truncated || stderr.truncated,
    invalidUtf8: stdout.invalidUtf8 || stderr.invalidUtf8,
    backgroundStopped,
    unmasked,
  }
}

// --- Service -----------------------------------------------------------------

export const make = (
  config: RunnerConfig = {},
): Effect.Effect<
  RunnerService,
  never,
  ChildProcessSpawner.ChildProcessSpawner | FileSystem.FileSystem
> =>
  Effect.gen(function* () {
    const spawner = yield* ChildProcessSpawner.ChildProcessSpawner
    const fs = yield* FileSystem.FileSystem
    const parentEnv = config.parentEnv ?? (() => process.env)
    const killGrace = Duration.fromInputUnsafe(config.killGrace ?? "2 seconds")
    const drainGrace = Duration.fromInputUnsafe(config.drainGrace ?? "500 millis")
    const isLeftRunning = config.isLeftRunning ?? (() => false)

    /**
     * The working directory exists and is a directory, checked right before
     * the spawn (fixed-text `InvalidWorkingDirectory`). The `run` tool checks
     * the same before its prompt (`requireWorkingDirectory` in
     * `mcp/run.ts`); this one is the runner's own guarantee to every caller,
     * and catches a directory removed while the prompt was open.
     */
    const checkCwdAtSpawn = (cwd: string) =>
      fs.stat(cwd).pipe(
        Effect.mapError((e) =>
          e.reason._tag === "NotFound"
            ? new InvalidWorkingDirectory({ reason: "not-found" })
            : new InvalidWorkingDirectory({ reason: "not-accessible" }),
        ),
        Effect.flatMap((info) =>
          info.type === "Directory"
            ? Effect.void
            : Effect.fail(new InvalidWorkingDirectory({ reason: "not-a-directory" })),
        ),
      )

    /**
     * Spawn, pump both streams into the collectors, and wait for the exit
     * (then at most `drainGrace` for the pipes to close) or the timeout,
     * which kills the group. Closing the scope kills whatever of the group
     * is left (X5).
     */
    const execute = (
      command: ChildProcess.Command,
      timeout: Duration.Duration,
      collectors: Collectors,
    ): Effect.Effect<Execution, RunError> =>
      Effect.gen(function* () {
        const handle = yield* spawner.spawn(command).pipe(Effect.mapError(mapSpawnError))
        const pumps = [
          yield* Effect.forkScoped(pump(handle.stdout, collectors.stdout)),
          yield* Effect.forkScoped(pump(handle.stderr, collectors.stderr)),
        ]
        const drained = Fiber.joinAll(pumps).pipe(Effect.timeoutOption(drainGrace))
        const status = Effect.gen(function* () {
          const s = yield* Effect.result(handle.exitStatus)
          yield* drained
          return s
        })

        const finished = yield* status.pipe(Effect.timeoutOption(timeout))
        let timedOut = false
        let backgroundStopped = false
        let exit: Result.Result<ChildProcessSpawner.ExitStatus, unknown>
        if (Option.isSome(finished)) {
          exit = finished.value
          // Before the scope closes, which stops it.
          if (isLeftRunning(handle.pid)) {
            yield* Effect.sleep(LEFT_RUNNING_AGAIN)
            backgroundStopped = isLeftRunning(handle.pid)
          }
        } else {
          timedOut = true
          // Kills the whole group: SIGTERM, then SIGKILL after killGrace.
          yield* Effect.ignore(handle.kill({ killSignal: "SIGTERM", forceKillAfter: killGrace }))
          exit = yield* Effect.result(handle.exitStatus)
          yield* drained
        }
        yield* Fiber.interruptAll(pumps)
        return { exit, timedOut, backgroundStopped }
      }).pipe(Effect.scoped)

    const run: RunnerService["run"] = (request, injections, options) =>
      Effect.gen(function* () {
        const valid = yield* Effect.fromResult(validateRequest(request))
        const denylist = [...options.childEnvDenylist]
        const checked = yield* Effect.fromResult(validateInjections(injections, denylist))
        const { masker, unmasked } = yield* Effect.fromResult(planMasking(checked))
        if (valid.cwd !== undefined) yield* checkCwdAtSpawn(valid.cwd)
        const passEnv = yield* Effect.fromResult(validatePassEnv(options.passEnv))
        const env = buildChildEnv(parentEnv(), denylist, checked, passEnv)
        const collectors: Collectors = {
          stdout: new OutputCollector(masker, valid.maxOutputBytes),
          stderr: new OutputCollector(masker, valid.maxOutputBytes),
        }
        const execution = yield* execute(
          childCommand(valid, env, killGrace),
          valid.timeout,
          collectors,
        )
        return toRunResult(execution, collectors, unmasked)
      })

    return Runner.of({ run })
  })

/** Uses `ChildProcessSpawner` and `FileSystem` from the platform layer (Bun in the binary). */
export const layer = (
  config: RunnerConfig = {},
): Layer.Layer<Runner, never, ChildProcessSpawner.ChildProcessSpawner | FileSystem.FileSystem> =>
  Layer.effect(Runner, make(config))

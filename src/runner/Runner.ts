/**
 * Runner: spawn an approved argv with secrets injected as env vars, and
 * return its output masked and capped (X1-X5, S2-S5).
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
 * Non-zero exits and deaths by signal are results, not errors. Errors are
 * fixed-text tagged errors (`errors.ts`).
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
import { type EnvVarName, parseEnvVarName } from "../domain/names.ts"
import { hasLoneSurrogate } from "../domain/unicode.ts"
import { buildChildEnv, isPassEnvName, matchesEnvNamePattern } from "./env.ts"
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
  /** S5: sensitive values shorter than 8 characters refuse the run. */
  readonly sensitive: boolean
}

export interface RunOptions {
  /** Provider credential env names/patterns removed from the child's env (X3). */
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
  /** Labels of non-sensitive values shorter than 8 characters, injected without masking (S5). */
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
}

export const MAX_TIMEOUT_SECONDS = 86_400
export const MAX_OUTPUT_BYTES = 64 * 1024 * 1024

interface ValidRequest {
  readonly argv: readonly [string, ...Array<string>]
  readonly cwd: string | undefined
  readonly timeout: Duration.Duration
  readonly maxOutputBytes: number
}

const isAbsolute = (p: string) => p.startsWith("/") || /^[A-Za-z]:[\\/]/.test(p)

const validateRequest = (request: RunRequest): Result.Result<ValidRequest, InvalidRunRequest> => {
  const fail = (reason: InvalidRunRequest["reason"]) =>
    Result.fail(new InvalidRunRequest({ reason }))
  const command: unknown = request.command
  if (!Array.isArray(command) || command.length === 0) return fail("empty-command")
  const argv: Array<string> = []
  for (const arg of command as ReadonlyArray<unknown>) {
    if (typeof arg !== "string" || arg.includes("\u0000") || hasLoneSurrogate(arg)) {
      return fail("invalid-argument")
    }
    argv.push(arg)
  }
  const [file, ...args] = argv
  if (file === undefined || file.length === 0) return fail("empty-command")
  const cwd: unknown = request.cwd
  if (
    cwd !== undefined &&
    (typeof cwd !== "string" || cwd.includes("\u0000") || hasLoneSurrogate(cwd) || !isAbsolute(cwd))
  ) {
    return fail("invalid-cwd")
  }
  const t = request.timeoutSeconds
  if (typeof t !== "number" || !Number.isFinite(t) || t <= 0 || t > MAX_TIMEOUT_SECONDS) {
    return fail("invalid-timeout")
  }
  const max = request.maxOutputBytes
  if (!Number.isSafeInteger(max) || max <= 0 || max > MAX_OUTPUT_BYTES) {
    return fail("invalid-max-output")
  }
  return Result.succeed({
    argv: [file, ...args],
    cwd: cwd as string | undefined,
    timeout: Duration.millis(Math.ceil(t * 1000)),
    maxOutputBytes: max,
  })
}

const validateInjections = (
  injections: ReadonlyArray<Injection>,
  denylist: ReadonlyArray<string>,
): Result.Result<ReadonlyArray<Injection>, InvalidRunRequest> => {
  const fail = (reason: InvalidRunRequest["reason"]) =>
    Result.fail(new InvalidRunRequest({ reason }))
  const seen = new Set<string>()
  const out: Array<Injection> = []
  for (const injection of injections) {
    // X4 again at runtime: the brand is only a compile-time promise.
    if (Result.isFailure(parseEnvVarName(injection.env))) return fail("invalid-env-name")
    if (matchesEnvNamePattern(denylist, injection.env)) return fail("denied-env-name")
    if (seen.has(injection.env)) return fail("duplicate-env-name")
    seen.add(injection.env)
    if (!Redacted.isRedacted(injection.value)) return fail("invalid-argument")
    const value: unknown = Redacted.value(injection.value)
    if (typeof value !== "string") return fail("invalid-argument")
    // S9: a NUL truncates the variable; a lone surrogate becomes U+FFFD. Either
    // way the child would see something the masker is not looking for.
    if (value.includes("\u0000")) return fail("nul-in-value")
    if (hasLoneSurrogate(value)) return fail("lone-surrogate-in-value")
    out.push({ ...injection })
  }
  return Result.succeed(out)
}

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

    const checkCwd = (cwd: string) =>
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

    const execute = (
      command: ChildProcess.Command,
      request: ValidRequest,
      collectors: { readonly stdout: OutputCollector; readonly stderr: OutputCollector },
    ) =>
      Effect.gen(function* () {
        const handle = yield* spawner.spawn(command).pipe(Effect.mapError(mapSpawnError))
        const pump = (stream: Stream.Stream<Uint8Array, unknown>, into: OutputCollector) =>
          Stream.runForEach(stream, (chunk) => Effect.sync(() => into.push(chunk))).pipe(
            Effect.ignore,
          )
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

        const finished = yield* status.pipe(Effect.timeoutOption(request.timeout))
        let timedOut = false
        let exit: Result.Result<ChildProcessSpawner.ExitStatus, unknown>
        if (Option.isSome(finished)) {
          exit = finished.value
        } else {
          timedOut = true
          // Kills the whole group: SIGTERM, then SIGKILL after killGrace.
          yield* Effect.ignore(handle.kill({ killSignal: "SIGTERM", forceKillAfter: killGrace }))
          exit = yield* Effect.result(handle.exitStatus)
          yield* drained
        }
        yield* Fiber.interruptAll(pumps)
        return { exit, timedOut }
      }).pipe(Effect.scoped)

    const run: RunnerService["run"] = (request, injections, options) =>
      Effect.gen(function* () {
        const valid = validateRequest(request)
        if (Result.isFailure(valid)) return yield* Effect.fail(valid.failure)
        const req = valid.success
        const denylist = [...options.childEnvDenylist]
        const checked = validateInjections(injections, denylist)
        if (Result.isFailure(checked)) return yield* Effect.fail(checked.failure)
        const plan = planMasking(checked.success)
        if (Result.isFailure(plan)) return yield* Effect.fail(plan.failure)
        const { masker, unmasked } = plan.success
        if (req.cwd !== undefined) yield* checkCwd(req.cwd)

        const passEnv = [...(options.passEnv ?? [])]
        if (passEnv.some((n) => !isPassEnvName(n))) {
          return yield* new InvalidRunRequest({ reason: "invalid-env-name" })
        }
        const env = buildChildEnv(parentEnv(), denylist, checked.success, passEnv)
        const command = ChildProcess.make(req.argv[0], req.argv.slice(1), {
          cwd: req.cwd,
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
        const collectors = {
          stdout: new OutputCollector(masker, req.maxOutputBytes),
          stderr: new OutputCollector(masker, req.maxOutputBytes),
        }
        const { exit, timedOut } = yield* execute(command, req, collectors)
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
          unmasked,
        } satisfies RunResult
      })

    return Runner.of({ run })
  })

/** Uses `ChildProcessSpawner` and `FileSystem` from the platform layer (Bun in the binary). */
export const layer: Layer.Layer<
  Runner,
  never,
  ChildProcessSpawner.ChildProcessSpawner | FileSystem.FileSystem
> = Layer.effect(Runner, make())

export const layerWith = (
  config: RunnerConfig,
): Layer.Layer<Runner, never, ChildProcessSpawner.ChildProcessSpawner | FileSystem.FileSystem> =>
  Layer.effect(Runner, make(config))

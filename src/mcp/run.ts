/**
 * The `run` tool: run a command with secrets injected as environment
 * variables, after the user approved that exact request.
 *
 * Order of operations (each step fails closed with fixed text):
 *
 * 1. Validate and freeze the request (`freezeRunRequest`, C3/C4): domain
 *    types, limits, and the prompt rendered from the frozen values.
 * 2. Check the working directory and that every referenced secret exists,
 *    with metadata-only provider calls (S8, C2).
 * 3. Ask the user (C1). No caching (C5).
 * 4. Resolve exactly the referenced secrets, once each (C2).
 * 5. Refuse values with NUL or unpaired surrogates (S9).
 * 6. `Runner.run`: masking plan (S5), minimal env without provider
 *    credentials (X3, X7), spawn without a shell (X1), timeout and
 *    process-group kill (X5), mask then cap (S2-S4).
 *
 * X7: the user's `SECRETS_PASS_ENV` is parsed when the handler is built; an
 * invalid value or a provider credential name stops the server from
 * starting. Which of those names are set is read per request, frozen into
 * the request and shown in the prompt; the runner passes exactly those.
 *
 * Every error is a `SecretsToolError` whose message is fixed text plus
 * validated names. Provider and runner errors already follow that rule.
 * Interruption (an MCP `notifications/cancelled` for this call) propagates:
 * before step 6 nothing has run; during it the runner's scope kills the
 * process group.
 */
import { Effect, FileSystem, Redacted, Result, Schema } from "effect"
import { McpSchema, Tool } from "effect/ai"
import { Approval, type NotApprovedReason } from "../approval/Approval.ts"
import {
  DEFAULT_TIMEOUT_SECONDS,
  type EnvBinding,
  type FrozenRunRequest,
  freezeRunRequest,
  hasUnsafeText,
  MAX_ARGS,
  MAX_ENV,
  MAX_TIMEOUT_SECONDS,
  type RunInput,
} from "../approval/request.ts"
import { SecretProvider } from "../provider/SecretProvider.ts"
import { parsePassEnv, presentPassEnv } from "../runner/env.ts"
import { type Injection, Runner } from "../runner/Runner.ts"
import { SecretsToolError } from "./errors.ts"

/** Output kept per stream (stdout, stderr), after masking. Sized for a model's context. */
export const MAX_OUTPUT_BYTES = 16 * 1024

export const RunParameters = Schema.Struct({
  command: Schema.Array(Schema.String).annotate({
    description:
      `argv: the executable, then each argument (at most ${MAX_ARGS}). Run directly, without a ` +
      'shell. For shell features use ["sh", "-c", "script"] and refer to variables as "$NAME".',
  }),
  env: Schema.optional(Schema.Record(Schema.String, Schema.String)).annotate({
    description:
      `Environment variables to set from secrets, at most ${MAX_ENV}: ` +
      '{ "ENV_NAME": "SECRET" } or { "ENV_NAME": "SECRET.field" }. SECRET alone means its ' +
      "`value` field (or the item's primary secret). Names come from secrets_list.",
  }),
  cwd: Schema.optional(Schema.String).annotate({
    description: "Absolute working directory. Default: the server's working directory.",
  }),
  timeoutSeconds: Schema.optional(Schema.Number).annotate({
    description: `Whole seconds before the command is killed. Default ${DEFAULT_TIMEOUT_SECONDS}, max ${MAX_TIMEOUT_SECONDS}.`,
  }),
})

export const InjectedSecret = Schema.Struct({
  env: Schema.String,
  secret: Schema.String,
  /** false: a non-sensitive value shorter than 8 characters, injected and printed unmasked (S5). */
  masked: Schema.Boolean,
})

export const RunOutput = Schema.Struct({
  exitCode: Schema.NullOr(Schema.Number),
  signal: Schema.NullOr(Schema.String),
  timedOut: Schema.Boolean,
  truncated: Schema.Boolean,
  invalidUtf8: Schema.Boolean,
  stdout: Schema.String,
  stderr: Schema.String,
  secrets: Schema.Array(InjectedSecret),
  notes: Schema.Array(Schema.String),
})
export type RunOutput = typeof RunOutput.Type

export const Run = Tool.make("run", {
  description:
    "Run a command with secrets injected as environment variables. The user sees the exact " +
    "command, working directory, variables and timeout and must approve every call; nothing " +
    "runs otherwise. You never see the secret values: in stdout/stderr every occurrence of an " +
    "injected value (raw, base64, hex, URL- or JSON-encoded) is replaced by [secret:NAME]. " +
    `Output is capped at ${MAX_OUTPUT_BYTES} bytes per stream (\`truncated\`). The command runs ` +
    "without a shell, with stdin closed, in its own process group, which is killed on timeout " +
    "or cancellation. It gets a minimal environment: the injected secrets, PATH, HOME, USER, " +
    "LOGNAME, SHELL, TMPDIR, TERM, TZ and locale variables, plus any variables the user chose to " +
    "pass through; nothing else of the server's environment. If a command needs another " +
    "variable, tell the user: only they can allow it. Check names with secrets_list first.",
  parameters: RunParameters,
  success: RunOutput,
  failure: SecretsToolError,
  dependencies: [McpSchema.McpServerClient],
})
  .annotate(Tool.Readonly, false)
  .annotate(Tool.Destructive, true)
  .annotate(Tool.Idempotent, false)
  .annotate(Tool.OpenWorld, true)

const NOT_APPROVED: Record<NotApprovedReason, string> = {
  unsupported:
    "This MCP client cannot show approval prompts (form elicitation), so commands with secrets cannot run here",
  declined: "The user declined",
  cancelled: "The user dismissed the approval prompt",
  "not-confirmed": "The user did not confirm the approval",
  "invalid-reply": "The approval reply was not a clear yes",
  "timed-out": "The user did not answer the approval prompt in time",
  failed: "The approval prompt failed",
}

const toolError = (message: string) => new SecretsToolError({ message })

export interface RunToolConfig {
  /** The working directory used when the agent gives none (default: the server's). */
  readonly defaultCwd?: () => string
  /**
   * X7: the user's `SECRETS_PASS_ENV` as written (comma-separated names).
   * Parsed and validated when the handler is built. Default: none.
   */
  readonly passEnv?: string | undefined
  /** Where pass-through names are looked up for the prompt (default `process.env`). */
  readonly parentEnv?: () => Readonly<Record<string, string | undefined>>
}

/** The handler, separated from MCP for unit tests. */
export const makeRunHandler = (config: RunToolConfig = {}) =>
  Effect.gen(function* () {
    const provider = yield* SecretProvider
    const approval = yield* Approval
    const runner = yield* Runner
    const fs = yield* FileSystem.FileSystem
    const defaultCwd = config.defaultCwd ?? (() => process.cwd())
    const parentEnv = config.parentEnv ?? (() => process.env)
    const parsedPassEnv = parsePassEnv(config.passEnv ?? "", provider.childEnvDenylist)
    if (Result.isFailure(parsedPassEnv)) return yield* parsedPassEnv.failure
    const passEnv = parsedPassEnv.success

    const checkCwd = (cwd: string) =>
      fs.stat(cwd).pipe(
        Effect.mapError(() =>
          toolError("The working directory does not exist or cannot be accessed. Nothing was run."),
        ),
        Effect.flatMap((info) =>
          info.type === "Directory"
            ? Effect.void
            : Effect.fail(toolError("The working directory is not a directory. Nothing was run.")),
        ),
      )

    /** S8/C2: one metadata-only listing; no value is read. */
    const checkExists = (bindings: ReadonlyArray<EnvBinding>) =>
      Effect.gen(function* () {
        if (bindings.length === 0) return
        const listed = yield* provider.list.pipe(
          Effect.mapError((e) => toolError(`${e.message}. Nothing was run.`)),
        )
        const names = new Set<string>(listed.map((s) => s.name))
        for (const b of bindings) {
          if (!names.has(b.ref.name)) {
            return yield* toolError(
              `Secret ${b.ref.name} was not found (see secrets_list). Nothing was run.`,
            )
          }
        }
      })

    /** C2: resolve each distinct reference once, only after approval. S9 on each value. */
    const resolveAll = (bindings: ReadonlyArray<EnvBinding>) =>
      Effect.gen(function* () {
        const resolved = new Map<string, { value: Redacted.Redacted<string>; sensitive: boolean }>()
        for (const b of bindings) {
          if (resolved.has(b.label)) continue
          const field = yield* provider
            .resolve(b.ref)
            .pipe(Effect.mapError((e) => toolError(`${e.message}. Nothing was run.`)))
          const value: unknown = Redacted.isRedacted(field.value)
            ? Redacted.value(field.value)
            : undefined
          if (typeof value !== "string" || typeof field.sensitive !== "boolean") {
            return yield* toolError(`Secret ${b.label} could not be read. Nothing was run.`)
          }
          if (hasUnsafeText(value)) {
            return yield* toolError(
              `Secret ${b.label} cannot be passed in an environment variable: its value contains a ` +
                "NUL character or an unpaired UTF-16 surrogate. Nothing was run.",
            )
          }
          resolved.set(b.label, { value: field.value, sensitive: field.sensitive })
        }
        return bindings.map((b): Injection => {
          const r = resolved.get(b.label) as {
            value: Redacted.Redacted<string>
            sensitive: boolean
          }
          return { env: b.env, label: b.label, value: r.value, sensitive: r.sensitive }
        })
      })

    const execute = (request: FrozenRunRequest, injections: ReadonlyArray<Injection>) =>
      runner
        .run(
          {
            command: request.command,
            cwd: request.cwd,
            timeoutSeconds: request.timeoutSeconds,
            maxOutputBytes: MAX_OUTPUT_BYTES,
          },
          injections,
          { childEnvDenylist: provider.childEnvDenylist, passEnv: request.passEnv },
        )
        .pipe(Effect.mapError((e) => toolError(e.message)))

    return (input: RunInput) =>
      Effect.gen(function* () {
        const frozen = freezeRunRequest(input, {
          defaultCwd: defaultCwd(),
          providerEnvDenylist: provider.childEnvDenylist,
          passEnv: presentPassEnv(parentEnv(), passEnv, provider.childEnvDenylist),
        })
        if (Result.isFailure(frozen)) return yield* toolError(frozen.failure.message)
        const request = frozen.success

        yield* checkCwd(request.cwd)
        yield* checkExists(request.env)

        const decision = yield* approval.ask(request.prompt)
        if (!decision.approved) {
          yield* Effect.logInfo("run not approved", { reason: decision.reason })
          return yield* toolError(`${NOT_APPROVED[decision.reason]}. Nothing was run.`)
        }

        const injections = yield* resolveAll(request.env)
        const result = yield* execute(request, injections)

        const unmasked = new Set(result.unmasked)
        const notes: Array<string> = []
        if (request.env.length > 0) {
          notes.push(
            "Each occurrence of an injected secret value in stdout/stderr was replaced by [secret:NAME].",
          )
        }
        if (unmasked.size > 0) {
          notes.push(
            `Not masked (non-sensitive and shorter than 8 characters): ${[...unmasked].join(", ")}.`,
          )
        }
        if (result.timedOut) {
          notes.push(
            `The command was killed after ${request.timeoutSeconds} seconds (timedOut); output is partial.`,
          )
        }
        if (result.truncated) {
          notes.push(`Output was cut at ${MAX_OUTPUT_BYTES} bytes per stream (truncated).`)
        }
        if (result.invalidUtf8) {
          notes.push("Output had invalid UTF-8, shown as U+FFFD.")
        }
        return {
          exitCode: result.exitCode,
          signal: result.signal,
          timedOut: result.timedOut,
          truncated: result.truncated,
          invalidUtf8: result.invalidUtf8,
          stdout: result.stdout,
          stderr: result.stderr,
          secrets: request.env.map((b) => ({
            env: b.env,
            secret: b.label,
            masked: !unmasked.has(b.label),
          })),
          notes,
        } satisfies RunOutput
      })
  })

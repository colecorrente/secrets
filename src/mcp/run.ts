/**
 * The `run` tool: run a command with secrets injected as environment
 * variables, after the user approved that exact request.
 *
 * The handler (`makeRunHandler`) is these steps, in this order; each fails
 * closed with fixed text and nothing runs:
 *
 * 1. `check`: validate the input against the domain types and limits
 *    (`checkRunRequest`).
 * 2. `requireWorkingDirectory`: the working directory exists.
 * 3. `listBindings`: every referenced secret exists, and whether each bound
 *    field is a link and what it reads, and which store holds it, by one
 *    metadata-only listing of the registry (S8, C2). A bound field whose
 *    stored link is invalid refuses here (L3).
 * 4. `freeze`: freeze the request with those states and render the
 *    prompt from the frozen values (`freezeRunRequest`, C3/C4).
 * 5. `approve`: ask the user (C1). No caching (C5).
 * 6. `resolveAll`: resolve exactly the referenced secrets, once each (C2),
 *    from the store frozen with the request only, passing the link state the
 *    prompt showed, which `resolve` refuses to deviate from (C4:
 *    `SecretChanged`); refuse values with NUL or unpaired surrogates (S9).
 * 7. `execute`: `Runner.run`: masking plan (S5), minimal env without the
 *    provider's variables (X3, X7), spawn without a shell (X1), timeout and
 *    process-group kill (X5), mask then cap (S2-S4).
 * 8. The result, with `runNotes` saying what the agent should know about it.
 *
 * A link's reference appears only in the prompt (L3): never in the result,
 * an error or a log line. Errors name the secret and field.
 *
 * X7: the user's `SECRETS_PASS_ENV` arrives parsed (`cli/config.ts`). Which
 * of those names are set is read per request, frozen into the request and
 * shown in the prompt; the runner passes exactly those.
 *
 * Interruption (an MCP `notifications/cancelled` for this call) propagates:
 * before step 7 nothing has run; during it the runner's scope kills the
 * process group.
 */
import { Clock, Effect, FileSystem, Redacted, Result, Schema } from "effect"
import { McpSchema, Tool } from "effect/ai"
import { Approval, type NotApprovedReason } from "../approval/Approval.ts"
import {
  type BindingState,
  type CheckedBinding,
  type CheckedRunRequest,
  checkRunRequest,
  type EnvBinding,
  type FrozenRunRequest,
  freezeRunRequest,
  linkKey,
  MAX_ARGS,
  MAX_ENV,
  type RunInput,
} from "../approval/request.ts"
import { LinkFailed } from "../domain/errors.ts"
import {
  MIN_SENSITIVE_LENGTH,
  RUN_OUTPUT_MAX_BYTES,
  RUN_TIMEOUT_DEFAULT_SECONDS,
  RUN_TIMEOUT_MAX_SECONDS,
} from "../domain/limits.ts"
import { hasUnsafeText } from "../domain/unicode.ts"
import { SecretRegistry } from "../provider/Registry.ts"
import { presentPassEnv } from "../runner/env.ts"
import { type Injection, Runner, type RunResult } from "../runner/Runner.ts"
import { NOTHING_RUN, SecretsToolError, toolError, toToolError } from "./errors.ts"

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
    description: `Whole seconds before the command is killed. Default ${RUN_TIMEOUT_DEFAULT_SECONDS}, max ${RUN_TIMEOUT_MAX_SECONDS}.`,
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

/**
 * The variable list in this description is hand-written prose for the
 * agent; `./run.test.ts` ties it to `DEFAULT_PASS_ENV`. (The prompt's own text,
 * `MINIMAL_ENV_TEXT`, is worded for the user and is not reused here.)
 */
export const Run = Tool.make("run", {
  description:
    "Run a command with secrets injected as environment variables. The user sees the exact " +
    "command, working directory, variables and timeout and must approve every call; nothing " +
    "runs otherwise. You never see the secret values: in stdout/stderr every occurrence of an " +
    "injected value (raw, base64, hex, URL- or JSON-encoded) is replaced by [secret:NAME]. " +
    `Output is capped at ${RUN_OUTPUT_MAX_BYTES} bytes per stream (\`truncated\`). The command runs ` +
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

/** What the composition layer (`cli/layers.ts`) decides for the tool. */
export interface RunToolConfig {
  /** X7: the user's `SECRETS_PASS_ENV`, already parsed and validated. */
  readonly passEnv: ReadonlyArray<string>
  /** The working directory used when the agent gives none (read per request). */
  readonly defaultCwd: () => string
  /** Where pass-through names are looked up for the prompt (read per request). */
  readonly parentEnv: () => Readonly<Record<string, string | undefined>>
}

/** Step 8: what the agent should know about the result, in a fixed order. */
export const runNotes = (request: FrozenRunRequest, result: RunResult): ReadonlyArray<string> => {
  const notes: Array<string> = []
  if (request.env.length > 0) {
    notes.push(
      "Each occurrence of an injected secret value in stdout/stderr was replaced by [secret:NAME].",
    )
  }
  if (result.unmasked.length > 0) {
    notes.push(
      `Not masked (non-sensitive and shorter than ${MIN_SENSITIVE_LENGTH} characters): ${[...new Set(result.unmasked)].join(", ")}.`,
    )
  }
  if (result.timedOut) {
    notes.push(
      `The command was killed after ${request.timeoutSeconds} seconds (timedOut); output is partial.`,
    )
  }
  if (result.truncated) {
    notes.push(`Output was cut at ${RUN_OUTPUT_MAX_BYTES} bytes per stream (truncated).`)
  }
  if (result.invalidUtf8) {
    notes.push("Output had invalid UTF-8, shown as U+FFFD.")
  }
  return notes
}

/** The handler, separated from MCP for unit tests. */
export const makeRunHandler = (config: RunToolConfig) =>
  Effect.gen(function* () {
    const secrets = yield* SecretRegistry
    const approval = yield* Approval
    const runner = yield* Runner
    const fs = yield* FileSystem.FileSystem

    /** Step 1: the agent's input, validated and copied. */
    const check = (input: RunInput) => {
      const checked = checkRunRequest(input, {
        defaultCwd: config.defaultCwd(),
        providerEnvDenylist: secrets.childEnvDenylist,
        passEnv: presentPassEnv(config.parentEnv(), config.passEnv, secrets.childEnvDenylist),
      })
      return Result.isFailure(checked)
        ? Effect.fail(toToolError(checked.failure))
        : Effect.succeed(checked.success)
    }

    /** Step 4 (C3, C4): frozen with the binding states, and the prompt rendered from it. */
    const freeze = (checked: CheckedRunRequest, states: ReadonlyMap<string, BindingState>) =>
      Effect.gen(function* () {
        const now = yield* Clock.currentTimeMillis
        const frozen = freezeRunRequest(checked, states, {
          now,
          localStoreEnabled: secrets.providers.some((p) => p.id === "local"),
        })
        return Result.isFailure(frozen)
          ? yield* Effect.fail(toToolError(frozen.failure))
          : frozen.success
      })

    /**
     * Step 2: checked before the prompt, so the user is never asked to approve
     * a run that cannot start. The runner checks again at spawn time with its
     * own errors (`checkCwdAtSpawn`), since the directory can go away while
     * the prompt is open; this check's text is the tool's.
     */
    const requireWorkingDirectory = (cwd: string) =>
      fs.stat(cwd).pipe(
        Effect.mapError(() =>
          toolError(`The working directory does not exist or cannot be accessed${NOTHING_RUN}`),
        ),
        Effect.flatMap((info) =>
          info.type === "Directory"
            ? Effect.void
            : Effect.fail(toolError(`The working directory is not a directory${NOTHING_RUN}`)),
        ),
      )

    /**
     * Step 3 (S8, C2, L3): one metadata-only listing; no value is read. Every
     * referenced secret must be listed. Returns, per bound field (`linkKey`),
     * the reference it links to or `null`, and the store that holds it, for
     * the prompt and for `resolve` (C4). A field listed as an invalid link
     * refuses the run before anyone is asked; the error names the secret and
     * field, never a reference. With two items of one name (P5) the first
     * listing decides what is shown, and `resolve` then fails on the
     * ambiguity. A state that cannot be told (an unknown store, an
     * unreadable expiry) is left out, so freezing refuses it.
     */
    const listBindings = (bindings: ReadonlyArray<CheckedBinding>) =>
      Effect.gen(function* () {
        const states = new Map<string, BindingState>()
        if (bindings.length === 0) return states
        const listed = yield* secrets.list.pipe(Effect.mapError((e) => toToolError(e, NOTHING_RUN)))
        for (const b of bindings) {
          const matches = listed.filter((s) => s.name === b.ref.name)
          if (matches.length === 0) {
            return yield* toolError(
              `Secret ${b.ref.name} was not found (see secrets_list)${NOTHING_RUN}`,
            )
          }
          const fields = matches.flatMap((s) => s.fields.filter((f) => f.name === b.ref.field))
          if (fields.some((f) => f.link !== undefined && !("reference" in f.link))) {
            const invalid = new LinkFailed({
              secret: b.ref.name,
              field: b.ref.field,
              reason: "invalid",
            })
            return yield* toToolError(invalid, NOTHING_RUN)
          }
          const link = fields[0]?.link
          const secret = matches[0] as (typeof matches)[number]
          const info = secrets.providers.find((p) => p.id === secret.provider)
          const expiresAt = secret.expiresAt === undefined ? null : Date.parse(secret.expiresAt)
          if (info === undefined || Number.isNaN(expiresAt)) continue
          states.set(linkKey(b.ref), {
            link: link !== undefined && "reference" in link ? link.reference : null,
            provider: secret.provider,
            storeLabel: info.label,
            location: info.location,
            revision: secret.revision ?? null,
            expiresAt,
          })
        }
        return states
      })

    /** Step 5 (C1, C5): the user approves this exact prompt, every time. */
    const approve = (request: FrozenRunRequest) =>
      Effect.gen(function* () {
        const decision = yield* approval.ask(request.prompt)
        if (!decision.approved) {
          yield* Effect.logInfo("run not approved", { reason: decision.reason })
          return yield* toolError(`${NOT_APPROVED[decision.reason]}${NOTHING_RUN}`)
        }
      })

    /**
     * Step 6 (C2, C4, S9): resolve each distinct reference once, only after
     * approval, from the store frozen with the request only, expecting
     * exactly the link state the prompt showed. A
     * different state (`SecretChanged`) or a link that cannot be followed
     * (`LinkFailed`) ends the call with the provider's fixed text, which
     * names the secret and field only.
     */
    const resolveAll = (bindings: ReadonlyArray<EnvBinding>) =>
      Effect.gen(function* () {
        const resolved = new Map<string, { value: Redacted.Redacted<string>; sensitive: boolean }>()
        for (const b of bindings) {
          if (resolved.has(b.label)) continue
          const field = yield* secrets
            .resolve(b.ref, { link: b.link, provider: b.provider })
            .pipe(Effect.mapError((e) => toToolError(e, NOTHING_RUN)))
          const value: unknown = Redacted.isRedacted(field.value)
            ? Redacted.value(field.value)
            : undefined
          if (typeof value !== "string" || typeof field.sensitive !== "boolean") {
            return yield* toolError(`Secret ${b.label} could not be read${NOTHING_RUN}`)
          }
          if (hasUnsafeText(value)) {
            return yield* toolError(
              `Secret ${b.label} cannot be passed in an environment variable: its value contains a ` +
                `NUL character or an unpaired UTF-16 surrogate${NOTHING_RUN}`,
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

    /** Step 7: the runner's errors already say that nothing (or what) ran. */
    const execute = (request: FrozenRunRequest, injections: ReadonlyArray<Injection>) =>
      runner
        .run(
          {
            command: request.command,
            cwd: request.cwd,
            timeoutSeconds: request.timeoutSeconds,
            maxOutputBytes: RUN_OUTPUT_MAX_BYTES,
          },
          injections,
          { childEnvDenylist: secrets.childEnvDenylist, passEnv: request.passEnv },
        )
        .pipe(Effect.mapError((e) => toToolError(e)))

    return (input: RunInput) =>
      Effect.gen(function* () {
        const checked = yield* check(input)
        yield* requireWorkingDirectory(checked.cwd)
        const states = yield* listBindings(checked.env)
        const request = yield* freeze(checked, states)
        yield* approve(request)
        const injections = yield* resolveAll(request.env)
        const result = yield* execute(request, injections)

        const unmasked = new Set(result.unmasked)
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
          notes: runNotes(request, result),
        } satisfies RunOutput
      })
  })

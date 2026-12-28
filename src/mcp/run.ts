/**
 * The `run` tool: run a command with secrets injected as environment
 * variables, after the user approved that exact request.
 *
 * The handler (`makeRunHandler`) is these steps, in this order; each fails
 * closed with fixed text and nothing runs. Steps 3 to 7 hold the approval
 * gate (C6, `Approval.exclusively`): no other prompt of this server opens
 * between this call's listing and the end of its command, and the call waits
 * for its turn, bounded, before it lists, so what the prompt says is current:
 *
 * 1. `check`: validate the raw input by hand, against the known arguments
 *    (C3), the domain types and the limits (`checkRunRequest`). Effect does
 *    not decode it: a `SchemaError` would quote it.
 * 2. `requireWorkingDirectory`: the working directory exists.
 * 3. `listBindings`: every referenced secret exists, and whether each bound
 *    field is a link and what it reads, which store holds it, its revision
 *    and its expiry, by one metadata-only listing of the registry (S8, C2).
 *    Refused here, before anyone is asked: a name held twice (P5), an
 *    unusable local entry (T2, T7), an invalid link (L3), a secret already
 *    expired (T4).
 * 4. `freeze`: freeze the request with those states and render the
 *    prompt from the frozen values (`freezeRunRequest`, C3/C4).
 * 5. `approve`: ask the user (C1). No caching (C5).
 * 6. `resolveAll`: resolve exactly the referenced secrets, all at once (C2),
 *    from the store frozen with the request only, passing the link state and
 *    revision the prompt was built from, which `resolve` refuses to deviate
 *    from (C4: `SecretChanged`; `SecretExpired` once the entry expired);
 *    refuse values with NUL or unpaired surrogates (S9).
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
 * process group. The gate is released after that.
 */
import { Clock, Effect, FileSystem, Redacted, Result, Schema } from "effect"
import { Tool } from "effect/ai"
import { Approval, type Ask, NOT_ASKED_TEXT, type NotApprovedReason } from "../approval/Approval.ts"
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
} from "../approval/request.ts"
import { LinkFailed, SecretExpired, SecretUnusable } from "../domain/errors.ts"
import {
  MIN_SENSITIVE_LENGTH,
  RUN_OUTPUT_MAX_BYTES,
  RUN_TIMEOUT_DEFAULT_SECONDS,
  RUN_TIMEOUT_MAX_SECONDS,
} from "../domain/limits.ts"
import type { SecretName } from "../domain/names.ts"
import type { ProviderId } from "../domain/storage.ts"
import { hasUnsafeText } from "../domain/unicode.ts"
import { type ListedSecret, SecretRegistry } from "../provider/Registry.ts"
import type { ResolvedField } from "../provider/SecretProvider.ts"
import { presentPassEnv } from "../runner/env.ts"
import { type Injection, Runner, type RunResult } from "../runner/Runner.ts"
import {
  adviceAfterNo,
  ambiguousText,
  BY_WHOM,
  NOTHING_RUN,
  SecretsToolError,
  toolError,
  toToolError,
} from "./errors.ts"

/** The arguments, for the schema that `tools/list` shows; `checkRunRequest` enforces them. */
const RunParameters = Schema.Struct({
  command: Schema.Array(Schema.String).annotate({
    description:
      `argv: the executable, then each argument (at most ${MAX_ARGS}). Run directly, without a ` +
      'shell. For shell features use ["sh", "-c", "script"] and refer to variables as "$NAME", ' +
      "but never in the arguments of a program the script starts: other programs can read those " +
      "while it runs.",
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
export const Run = Tool.dynamic("run", {
  description:
    "Run a command with secrets injected as environment variables. The user sees the exact " +
    "command, working directory, variables and timeout and must approve every call; nothing " +
    "runs otherwise. You never see the secret values: in stdout/stderr every occurrence of an " +
    "injected value (raw, base64, hex, URL- or JSON-encoded) is replaced by [secret:NAME]. " +
    `Output is capped at ${RUN_OUTPUT_MAX_BYTES} bytes per stream (\`truncated\`). On Linux the ` +
    "command cannot open /dev/stdout or /dev/stderr: use >&2, - or no redirect instead. It runs " +
    "without a shell, with stdin closed, in its own process group, which is killed on timeout " +
    "or cancellation; what it leaves running in the background is stopped when it ends. It gets " +
    "a minimal environment: the injected secrets, PATH, HOME, USER, " +
    "LOGNAME, SHELL, TMPDIR, TERM, TZ and locale variables, plus any variables the user chose to " +
    "pass through; nothing else of the server's environment. If a command needs another " +
    "variable, tell the user: only they can allow it. Check names with secrets_list first. " +
    "Make one call at a time: another waits until the user has answered and the command has " +
    "finished, and is refused after a while. A request too long to show the user in full is " +
    "refused: put a long script in a file the user can read.",
  // A raw JSON Schema, so the handler gets the arguments as they were sent; closed
  // (`additionalProperties: false`), since an unknown one is refused.
  parameters: Schema.toJsonSchemaDocument(RunParameters, { onExcessProperty: "error" }).schema,
  success: RunOutput,
  failure: SecretsToolError,
})
  .annotate(Tool.Readonly, false)
  .annotate(Tool.Destructive, true)
  .annotate(Tool.Idempotent, false)
  .annotate(Tool.OpenWorld, true)

const NOT_APPROVED: Record<NotApprovedReason, string> = {
  unsupported:
    "This MCP client cannot show approval prompts (form elicitation), so commands with secrets cannot run here",
  declined: `Declined, ${BY_WHOM}`,
  cancelled: `The approval prompt was dismissed, ${BY_WHOM}`,
  "not-confirmed": "The user did not confirm the approval",
  "invalid-reply": "The approval reply was not a clear yes",
  "timed-out": "The user did not answer the approval prompt in time",
  failed: "The approval prompt failed",
  // Nobody gets this text: a prompt is taken back only while no call waits for
  // its answer (`bridge.ts`). The reason goes to the log line below.
  withdrawn:
    "The user had not answered the approval prompt, and it was taken back for another request " +
    "that had waited its whole turn",
  ...NOT_ASKED_TEXT,
}

/** What the composition layer (`cli/layers.ts`) decides for the tool. */
export interface RunToolConfig {
  /** X7: the user's `SECRETS_PASS_ENV`, already parsed and validated. */
  readonly passEnv: ReadonlyArray<string>
  /** The working directory used when the agent gives none (read per request; throws when it is gone). */
  readonly defaultCwd: () => string
  /** Where pass-through names are looked up for the prompt (read per request). */
  readonly parentEnv: () => Readonly<Record<string, string | undefined>>
}

/** P5: names are compared across stores ignoring ASCII case only (as the registry does). */
const foldAscii = (name: string): string =>
  name.replace(/[A-Z]/g, (c) => String.fromCharCode(c.charCodeAt(0) + 32))

/** C4: the fixed text when what the listing said about a store cannot be used. */
export const unknownStoreText = (name: SecretName): string =>
  `Secret ${name} cannot be used: which store holds it, or when it expires, could not be ` +
  `determined${NOTHING_RUN}`

/** Without a `cwd`, and the server's own working directory is gone. */
export const NO_DEFAULT_CWD_TEXT =
  "The server's working directory, which is the default, does not exist any more or cannot be " +
  `accessed. Pass cwd, or ask the user to restart the client${NOTHING_RUN}`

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
  if (result.backgroundStopped) {
    notes.push(
      "What the command left running in the background was stopped when it ended, as after every " +
        "run. To use such a process, start it and use it in the same command.",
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

    /**
     * The working directory when the agent gives none, asked for only then:
     * the server's own may have been deleted while it runs (a worktree, a
     * temporary directory), and asking for it then throws.
     */
    const defaultCwd = (input: unknown) => {
      const given = (input as { readonly cwd?: unknown } | null | undefined)?.cwd ?? undefined
      return given === undefined
        ? Effect.try({ try: config.defaultCwd, catch: () => toolError(NO_DEFAULT_CWD_TEXT) })
        : Effect.succeed("/") // not used
    }

    /** Step 1: the agent's input, validated and copied. */
    const check = (input: unknown) =>
      Effect.flatMap(defaultCwd(input), (cwd) => {
        const checked = checkRunRequest(input, {
          defaultCwd: cwd,
          providerEnvDenylist: secrets.childEnvDenylist,
          passEnv: presentPassEnv(config.parentEnv(), config.passEnv, secrets.childEnvDenylist),
        })
        return Result.isFailure(checked)
          ? Effect.fail(toToolError(checked.failure))
          : Effect.succeed(checked.success)
      })

    /**
     * Step 4 (C3, C4): frozen with the binding states, and the prompt rendered
     * from it at `now`, with the local-store sentence while that store is
     * enabled.
     */
    const freeze = (
      checked: CheckedRunRequest,
      states: ReadonlyMap<string, BindingState>,
      now: number,
    ) => {
      const frozen = freezeRunRequest(checked, states, {
        now,
        localStoreEnabled: secrets.providers.some((p) => p.id === "local"),
      })
      return Result.isFailure(frozen)
        ? Effect.fail(toToolError(frozen.failure))
        : Effect.succeed(frozen.success)
    }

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
     * Step 3 (S8, C2, L3, P5, T4): one metadata-only listing of every enabled
     * store; no value is read. A store that cannot be listed refuses the run,
     * whichever store holds its secrets: nobody could tell whether that one
     * holds a name too (P5). Every referenced secret must be listed. Returns,
     * per bound field (`linkKey`), its link (or `null`), the store that holds
     * it, the entry's revision and expiry, for the prompt and for `resolve`
     * (C4).
     * Refused before anyone is asked, each with fixed text naming the secret
     * only:
     *
     * - P5: a name that two stores hold, ignoring ASCII case, or one store
     *   holds twice (`ambiguous`).
     * - T2, T7: a local entry that failed its checks (`unusable`).
     * - L3: a bound field listed as an invalid link (names the field too).
     * - C4: a store the registry does not know, an entry without a revision,
     *   or an expiry that disagrees with whether the store expires entries.
     * - T4: an entry that expired by `now` (the listing hides expired
     *   entries, so this is the moment between listing and now).
     */
    const listBindings = (bindings: ReadonlyArray<CheckedBinding>) =>
      Effect.gen(function* () {
        const states = new Map<string, BindingState>()
        if (bindings.length === 0) return { states, now: yield* Clock.currentTimeMillis }
        const listed = yield* secrets.list.pipe(Effect.mapError((e) => toToolError(e, NOTHING_RUN)))
        const now = yield* Clock.currentTimeMillis
        for (const b of bindings) {
          const name = b.ref.name
          const matches = listed.filter((s) => s.name === name)
          if (matches.length === 0) {
            return yield* toolError(`Secret ${name} was not found (see secrets_list)${NOTHING_RUN}`)
          }
          if (matches.some((s) => s.ambiguous)) {
            const holders = new Set<ProviderId>(
              listed.filter((s) => foldAscii(s.name) === foldAscii(name)).map((s) => s.provider),
            )
            const stores = secrets.providers.map((p) => p.id).filter((id) => holders.has(id))
            return yield* toolError(`${ambiguousText(name, stores)}${NOTHING_RUN}`)
          }
          if (matches.some((s) => s.unusable === true)) {
            return yield* toToolError(new SecretUnusable({ secret: name }), NOTHING_RUN)
          }
          const fields = matches.flatMap((s) => s.fields.filter((f) => f.name === b.ref.field))
          if (fields.some((f) => f.link !== undefined && !("reference" in f.link))) {
            const invalid = new LinkFailed({ secret: name, field: b.ref.field, reason: "invalid" })
            return yield* toToolError(invalid, NOTHING_RUN)
          }
          const link = fields[0]?.link
          const state = storeState(matches[0] as ListedSecret)
          if (state === undefined) return yield* toolError(unknownStoreText(name))
          if (state.expiresAt !== null && state.expiresAt <= now) {
            return yield* toToolError(new SecretExpired({ secret: name }), NOTHING_RUN)
          }
          states.set(linkKey(b.ref), {
            ...state,
            link: link !== undefined && "reference" in link ? link.reference : null,
          })
        }
        return { states, now }
      })

    /**
     * C3, C4: the store part of a listed secret's state, or `undefined` when
     * it cannot be trusted: a store that is not enabled, an expiry that does
     * not parse or is not there exactly when the store's entries expire, or
     * an entry without a revision.
     */
    const storeState = (secret: ListedSecret): Omit<BindingState, "link"> | undefined => {
      const info = secrets.providers.find((p) => p.id === secret.provider)
      if (info === undefined) return undefined
      const expiresAt = secret.expiresAt === undefined ? null : Date.parse(secret.expiresAt)
      const revision = secret.revision
      const expires = info.expiry !== undefined
      if (Number.isNaN(expiresAt) || expires !== (expiresAt !== null)) return undefined
      if (revision === undefined) return undefined
      return {
        provider: secret.provider,
        storeLabel: info.label,
        location: info.location,
        revision,
        expiresAt,
      }
    }

    /** Step 5 (C1, C5): the user approves this exact prompt, every time. */
    const approve = (ask: Ask, request: FrozenRunRequest) =>
      Effect.gen(function* () {
        const decision = yield* ask(request.prompt)
        if (!decision.approved) {
          yield* Effect.logInfo("run not approved", { reason: decision.reason })
          return yield* toolError(
            `${NOT_APPROVED[decision.reason]}${NOTHING_RUN}${adviceAfterNo(decision.reason)}`,
          )
        }
      })

    /**
     * Step 6 (C2, C4, S9): resolve the distinct references, all at once, only
     * after approval, from the store frozen with the request only, expecting
     * exactly the link state and revision the prompt was built from. A
     * different state or revision (`SecretChanged`), an entry that expired
     * since (`SecretExpired`), one gone from that store (`SecretNotFound`,
     * also when it moved to the other store) or a link that cannot be
     * followed (`LinkFailed`) ends the call with the provider's fixed text,
     * which names the secret and field only.
     */
    const resolveAll = (bindings: ReadonlyArray<EnvBinding>) =>
      Effect.gen(function* () {
        const distinct = [...new Map(bindings.map((b) => [b.label, b])).values()]
        const fields = yield* secrets
          .resolve(
            distinct.map(({ ref, link, provider, revision }) => ({
              ref,
              link,
              provider,
              revision,
            })),
          )
          .pipe(Effect.mapError((e) => toToolError(e, NOTHING_RUN)))
        const resolved = new Map<string, ResolvedField>()
        for (const [i, { label }] of distinct.entries()) {
          const field = fields[i]
          const value: unknown = Redacted.isRedacted(field?.value)
            ? Redacted.value(field.value)
            : undefined
          if (
            field === undefined ||
            typeof value !== "string" ||
            typeof field.sensitive !== "boolean"
          ) {
            return yield* toolError(`Secret ${label} could not be read${NOTHING_RUN}`)
          }
          if (hasUnsafeText(value)) {
            return yield* toolError(
              `Secret ${label} cannot be passed in an environment variable: its value contains a ` +
                `NUL character or an unpaired UTF-16 surrogate${NOTHING_RUN}`,
            )
          }
          resolved.set(label, field)
        }
        return bindings.map((b): Injection => {
          const { value, sensitive } = resolved.get(b.label) as ResolvedField
          return { env: b.env, label: b.label, value, sensitive }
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

    /** Steps 3 to 7, under the approval gate (C6). */
    const askAndRun = (ask: Ask, checked: CheckedRunRequest) =>
      Effect.gen(function* () {
        const { states, now } = yield* listBindings(checked.env)
        const request = yield* freeze(checked, states, now)
        yield* approve(ask, request)
        const injections = yield* resolveAll(request.env)
        const result = yield* execute(request, injections)
        return { request, result }
      })

    return (input: unknown) =>
      Effect.gen(function* () {
        const checked = yield* check(input)
        yield* requireWorkingDirectory(checked.cwd)
        const { request, result } = yield* approval
          .exclusively((ask) => askAndRun(ask, checked))
          .pipe(Effect.catchTag("ApprovalBusy", (e) => Effect.fail(toToolError(e, NOTHING_RUN))))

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

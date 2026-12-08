/**
 * `secrets add NAME [--field F]... [--ttl 30m|8h|1d]` (T9): put a secret
 * into the local store from the user's own terminal.
 *
 * - Values are read only at a hidden prompt (`hiddenPrompt.ts`: raw mode, no
 *   echo, output independent of what is typed), one per field, never from an argument, the
 *   environment or a pipe: stdin and stdout must both be terminals (exit 64
 *   otherwise, before anything is asked).
 * - For each field the user first says whether it is secret (default yes,
 *   S5); a secret value shorter than 8 characters, an empty one, one with a
 *   NUL, a control character or an unpaired surrogate (S9) or one over
 *   16 KiB is refused at the prompt with fixed text, cleared and typed again.
 * - The name is checked first across every enabled store (P5): one another
 *   store holds, ignoring ASCII case, is refused (exit 1); one the local
 *   store holds is replaced only after a confirmation whose default is No.
 * - Stored through the registry (P5 checked again, under the per-user lock,
 *   X6) into the local store with the chosen lifetime (T4).
 * - Prints the name, the fields and until when. Never a value or a length.
 *
 * Input typed ahead of the first prompt is not echoed (`startup.ts` puts
 * the terminal in raw mode at once) and is discarded before that prompt is
 * shown (`process/terminal.ts`).
 *
 * Values are single lines. A value that turns out to have had more than
 * one line (a pasted private key: its line breaks arrive as Enter) is
 * refused with fixed text, exit 1, before anything is stored, and none of
 * its later lines answers a later prompt (`hiddenPrompt.ts`, which also
 * states the timing limit of that check). After the last prompt the
 * terminal stays quiet (no echo; Ctrl-C signals) until the command ends,
 * and whatever is still queued on it then is discarded, never left for the
 * shell (`startup.ts`, `process/terminal.ts`).
 *
 * Cancelling a prompt (Ctrl-C, Ctrl-D, Esc: the terminal's raw mode turns
 * them into keys, not signals) stores nothing and exits 130.
 */
import { Clock, Effect, Option, Result } from "effect"
import { Argument, Command, Flag, Prompt } from "effect/cli"
import type { FieldName, SecretName } from "../../domain/names.ts"
import { PROVIDER_LABELS } from "../../domain/storage.ts"
import type { SecretRegistryService } from "../../provider/Registry.ts"
import type { PutField } from "../../provider/SecretProvider.ts"
import { readHidden } from "./hiddenPrompt.ts"
import {
  CommandFailed,
  CommandIo,
  fail,
  loadLocalSettings,
  providerFailure,
  requireTerminal,
  runCommand,
  withRegistry,
} from "./shared.ts"
import {
  describeSecret,
  EXIT_CANCELLED,
  EXIT_FAILURE,
  formatDuration,
  formatExpiry,
  parseFields,
  parseName,
  parseTtl,
  valueProblem,
} from "./text.ts"

export interface AddRequest {
  readonly name: SecretName
  readonly fields: ReadonlyArray<FieldName>
  readonly ttlSeconds: number
}

export const CANCELLED_TEXT = "cancelled at the prompt; nothing was stored"

export const MORE_THAN_ONE_LINE_TEXT =
  "the value had more than one line; secrets add takes single-line values only, so nothing was stored"

const cancelled = () => new CommandFailed({ text: CANCELLED_TEXT, code: EXIT_CANCELLED })

/** A prompt the user cancelled (or whose terminal input ended): exit 130. */
const ask = <A>(prompt: Prompt.Prompt<A>) => Prompt.run(prompt).pipe(Effect.mapError(cancelled))

/** P5: the ASCII case-folded name, as the registry compares across stores. */
const fold = (name: string) => name.replace(/[A-Z]/g, (c) => c.toLowerCase())

/**
 * Whether `name` may be stored, and whether that replaces a local entry.
 * Refuses a name another store holds (any case) and a local entry that
 * differs only in case.
 */
const checkName = (registry: SecretRegistryService, name: SecretName) =>
  Effect.gen(function* () {
    const listed = yield* Effect.mapError(registry.list, providerFailure)
    const same = listed.filter((s) => fold(s.name) === fold(name))
    const elsewhere = same.find((s) => s.provider !== "local")
    if (elsewhere !== undefined) {
      return yield* fail({
        text:
          `${elsewhere.name} is already in ${PROVIDER_LABELS[elsewhere.provider]}; a name can be ` +
          "in only one store (compared ignoring case). Nothing was stored",
        code: EXIT_FAILURE,
      })
    }
    const local = same.find((s) => s.provider === "local")
    if (local !== undefined && local.name !== name) {
      return yield* fail({
        text:
          `the local store already has ${local.name}, which differs from ${name} only in case. ` +
          "Nothing was stored",
        code: EXIT_FAILURE,
      })
    }
    return local
  })

/**
 * T9: the work of `secrets add` once settings, the terminal and the registry
 * are in place. `nowMs` comes from the clock just before the store call.
 */
export const addSecret = (registry: SecretRegistryService, request: AddRequest) =>
  Effect.gen(function* () {
    const io = yield* CommandIo
    const { name, fields, ttlSeconds } = request
    const existing = yield* checkName(registry, name)
    // T9: what was typed before the first prompt (while the command started
    // or waited for the lock) is never an answer. Not before later prompts:
    // there it would be the start of the user's answer.
    yield* io.discardTypeAhead()
    if (existing !== undefined) {
      const replace = yield* ask(
        Prompt.Confirm({
          message:
            existing.unusable === true
              ? `${name} is in the local store but cannot be used. Replace it?`
              : `${name} is already in the local store. Replace its value and lifetime?`,
          initial: false,
        }),
      )
      if (!replace) return yield* fail({ text: "nothing was changed", code: EXIT_FAILURE })
    }
    const put: Array<PutField> = []
    for (const field of fields) {
      const label = fields.length === 1 ? name : `${name}.${field}`
      const sensitive = yield* ask(
        Prompt.Confirm({
          message: `Is ${label} secret (masked in command output, at least 8 characters)?`,
          initial: true,
        }),
      )
      const answer = yield* readHidden({
        message: `Value for ${label} (typing is not shown)`,
        label,
        check: (typed) => valueProblem(typed, sensitive),
      }).pipe(Effect.mapError(cancelled))
      if (answer._tag === "Quit") return yield* Effect.fail(cancelled())
      if (answer._tag === "MoreThanOneLine") {
        return yield* fail({ text: MORE_THAN_ONE_LINE_TEXT, code: EXIT_FAILURE })
      }
      put.push({ name: field, sensitive, value: answer.value })
    }
    // No echo while the value is stored (the per-user lock may take a while),
    // and Ctrl-C a signal again.
    yield* io.holdQuietTerminal()
    const nowMs = yield* Clock.currentTimeMillis
    yield* Effect.mapError(
      registry.put("local", name, put, { overwrite: existing !== undefined, ttlSeconds }),
      (error) =>
        error._tag === "SecretAlreadyExists"
          ? new CommandFailed({
              text: `${name} was stored by someone else in the meantime. Nothing was stored`,
              code: EXIT_FAILURE,
            })
          : providerFailure(error),
    )
    yield* io.out(
      `Stored ${describeSecret(name, fields)} in the local store until ` +
        `${formatExpiry(nowMs + ttlSeconds * 1000, nowMs)}.`,
    )
  }).pipe(Effect.scoped)

/** Parse the arguments into an `AddRequest` (exit 64 on any problem). */
export const parseAddArgs = (
  input: {
    readonly name: string
    readonly field: ReadonlyArray<string>
    readonly ttl: Option.Option<string>
  },
  policy: Parameters<typeof parseTtl>[1],
): Result.Result<AddRequest, { readonly text: string; readonly code: number }> =>
  Result.gen(function* () {
    const name = yield* parseName(input.name)
    const fields = yield* parseFields(input.field)
    const ttlSeconds = yield* parseTtl(Option.getOrUndefined(input.ttl), policy)
    return { name, fields, ttlSeconds }
  })

export const addCommand = Command.make(
  "add",
  {
    name: Argument.String("name").pipe(
      Argument.withDescription("The secret's name (letters, digits, - and _)"),
    ),
    field: Flag.String("field").pipe(
      Flag.withDescription("A field to ask for (repeatable; default: value)"),
      Flag.atLeast(0),
    ),
    ttl: Flag.String("ttl").pipe(
      Flag.withDescription(
        "How long the local store keeps it: 30m, 8h, 1d... from 1 min to 7 days " +
          "(default: SECRETS_LOCAL_TTL_SECONDS, else 24 hours)",
      ),
      Flag.optional,
    ),
  },
  (input) =>
    runCommand(
      Effect.gen(function* () {
        // Settings (78; the default lifetime is one), then usage (64), then the terminal (64).
        const settings = yield* loadLocalSettings
        const request = parseAddArgs(input, settings.localTtl)
        if (Result.isFailure(request)) return yield* fail(request.failure)
        yield* requireTerminal
        yield* withRegistry(settings, (registry) => addSecret(registry, request.success))
      }),
    ),
).pipe(
  Command.withDescription(
    `Put a secret into the local store, typed at a hidden prompt (kept for up to ${formatDuration(604_800)})`,
  ),
)

/**
 * Validating and freezing a `run` request (C3, C4, X4, X5, X7).
 *
 * Everything here is agent input and therefore hostile. `freezeRunRequest`
 * checks it against fixed limits and the domain types, renders the approval
 * prompt from the checked values, and returns one deeply frozen object. That
 * object is what the user is shown (its `prompt`) and what is executed: the
 * caller passes the same object on, never the raw input (C4).
 *
 * Errors are fixed text (`InvalidRunInput`) and never quote the input.
 */

import { Result, Schema } from "effect"
import { type EnvNamePattern, isEnvVarNameSyntax, matchesEnvNamePattern } from "../domain/env.ts"
import { isPlainObject } from "../domain/guards.ts"
import {
  RUN_TIMEOUT_DEFAULT_SECONDS,
  RUN_TIMEOUT_MAX_SECONDS,
  RUN_TIMEOUT_MIN_SECONDS,
} from "../domain/limits.ts"
import {
  type EnvVarName,
  parseEnvVarName,
  parseSecretRef,
  refLabel,
  type SecretRef,
} from "../domain/names.ts"
import { hasLoneSurrogate, hasUnsafeText } from "../domain/unicode.ts"
import { MAX_PROMPT_CHARS, renderPrompt } from "./prompt.ts"

/** Most arguments a command may have. */
export const MAX_ARGS = 64
/** Longest single argument, in UTF-16 code units (before escaping). */
export const MAX_ARG_LENGTH = 4096
/** Longest working directory, in UTF-16 code units. */
export const MAX_CWD_LENGTH = 1024
/** Most environment variables one run may bind. */
export const MAX_ENV = 32
/** @deprecated Use `RUN_TIMEOUT_DEFAULT_SECONDS` (`domain/limits.ts`); kept while `mcp/run.ts` imports it. */
export const DEFAULT_TIMEOUT_SECONDS = RUN_TIMEOUT_DEFAULT_SECONDS
/** @deprecated Use `RUN_TIMEOUT_MAX_SECONDS` (`domain/limits.ts`); kept while `mcp/run.ts` imports it. */
export const MAX_TIMEOUT_SECONDS = RUN_TIMEOUT_MAX_SECONDS

const REASONS = {
  "invalid-command": "command must be a non-empty array of strings",
  "too-many-arguments": `command may have at most ${MAX_ARGS} arguments`,
  "empty-executable": "command[0] (the executable) must not be empty",
  "argument-nul": "an argument contains a NUL character",
  "argument-invalid-unicode": "an argument contains an unpaired UTF-16 surrogate",
  "argument-too-long": `an argument is longer than ${MAX_ARG_LENGTH} characters`,
  "invalid-env": "env must be an object mapping environment variable names to secret references",
  "too-many-env": `env may bind at most ${MAX_ENV} variables`,
  "invalid-env-name":
    "an environment variable name is invalid (it must match ^[A-Za-z_][A-Za-z0-9_]*$, at most 128 characters)",
  "denied-env-name":
    "an environment variable name is on the denylist (it changes how programs load code or route traffic)",
  "provider-env-name": "an environment variable name is reserved for the password manager",
  "duplicate-env-name": "two environment variable names differ only by letter case",
  "invalid-secret-ref":
    "a secret reference is invalid (use NAME or NAME.field; names match ^[A-Za-z][A-Za-z0-9_-]{0,63}$, fields ^[a-z][a-z0-9_]{0,31}$)",
  "invalid-cwd": `cwd must be an absolute path (starting with /) of at most ${MAX_CWD_LENGTH} characters, without NUL or unpaired surrogates`,
  "invalid-timeout": `timeoutSeconds must be a whole number from ${RUN_TIMEOUT_MIN_SECONDS} to ${RUN_TIMEOUT_MAX_SECONDS}`,
  "too-large-to-display": `the request is too large to show the user in full (the approval prompt may be at most ${MAX_PROMPT_CHARS} characters); split it or shorten the arguments`,
} as const

export type InvalidRunInputReason = keyof typeof REASONS

/** The request was refused before anyone was asked. Fixed text only. */
export class InvalidRunInput extends Schema.TaggedError<InvalidRunInput>()("InvalidRunInput", {
  reason: Schema.Literals(
    Object.keys(REASONS) as [InvalidRunInputReason, ...Array<InvalidRunInputReason>],
  ),
}) {
  override get message(): string {
    return `Invalid run request: ${REASONS[this.reason]}. Nothing was run.`
  }
}

/** One environment variable bound to one secret reference. */
export interface EnvBinding {
  readonly env: EnvVarName
  readonly ref: SecretRef
  /** `NAME` or `NAME.field`; the label in `[secret:LABEL]` masks. */
  readonly label: string
}

/**
 * A validated, deeply frozen request. The same object is shown to the user
 * (`prompt`, rendered from the other fields at freeze time) and executed.
 */
export interface FrozenRunRequest {
  readonly command: readonly [string, ...Array<string>]
  /** Absolute; the server's working directory when the agent gave none. */
  readonly cwd: string
  readonly env: ReadonlyArray<EnvBinding>
  readonly timeoutSeconds: number
  /**
   * X7: the extra variables passed through from the server's environment
   * (the user's `SECRETS_PASS_ENV`, those set and not bound to a secret).
   * Shown in the prompt; the runner passes exactly these on top of its
   * defaults.
   */
  readonly passEnv: ReadonlyArray<string>
  /** The exact approval prompt text. */
  readonly prompt: string
}

/** The raw tool input. Every field is untrusted. */
export interface RunInput {
  readonly command: unknown
  readonly env?: unknown
  readonly cwd?: unknown
  readonly timeoutSeconds?: unknown
}

export interface FreezeOptions {
  /** Used when the agent gives no `cwd`. Must be absolute. */
  readonly defaultCwd: string
  /** The provider's credential variables (X3); refused as targets. */
  readonly providerEnvDenylist: ReadonlyArray<EnvNamePattern>
  /**
   * X7: the user's extra pass-through names that are set in the server's
   * environment. Names bound to a secret in this request, provider
   * credential names and invalid names are dropped. Default none.
   */
  readonly passEnv?: ReadonlyArray<string> | undefined
}

/** @deprecated Import from `domain/unicode.ts`; kept while `mcp/run.ts` imports it from here. */
export { hasUnsafeText } from "../domain/unicode.ts"

type Check<A> = Result.Result<A, InvalidRunInput>

const fail = (reason: InvalidRunInputReason): Check<never> =>
  Result.fail(new InvalidRunInput({ reason }))

/**
 * argv: a non-empty array of at most `MAX_ARGS` strings, each without NUL or
 * a lone surrogate (S9: the child would see something else) and at most
 * `MAX_ARG_LENGTH` long, and a non-empty executable. Copied element by
 * element, so later mutation of the input is moot.
 */
const checkCommand = (raw: unknown): Check<readonly [string, ...Array<string>]> => {
  if (!Array.isArray(raw) || raw.length === 0) return fail("invalid-command")
  if (raw.length > MAX_ARGS) return fail("too-many-arguments")
  const command: Array<string> = []
  for (const arg of raw as ReadonlyArray<unknown>) {
    if (typeof arg !== "string") return fail("invalid-command")
    if (arg.includes("\u0000")) return fail("argument-nul")
    if (hasLoneSurrogate(arg)) return fail("argument-invalid-unicode")
    if (arg.length > MAX_ARG_LENGTH) return fail("argument-too-long")
    command.push(arg)
  }
  const [executable, ...rest] = command
  if (executable === undefined || executable === "") return fail("empty-executable")
  return Result.succeed([executable, ...rest])
}

/**
 * One env name (X4, X3). A name that fails X4's syntax (including
 * `__proto__`, which matches the pattern but is not an ordinary property
 * name) is `invalid-env-name`; a well-formed name the X4 denylist refuses is
 * `denied-env-name`.
 */
const checkEnvName = (
  raw: string,
  providerEnvDenylist: ReadonlyArray<EnvNamePattern>,
): Check<EnvVarName> => {
  if (!isEnvVarNameSyntax(raw)) return fail("invalid-env-name")
  const name = parseEnvVarName(raw)
  if (Result.isFailure(name)) return fail("denied-env-name")
  if (matchesEnvNamePattern(providerEnvDenylist, name.success)) return fail("provider-env-name")
  return Result.succeed(name.success)
}

/**
 * env: a plain object of at most `MAX_ENV` bindings, each a valid name (see
 * `checkEnvName`), unique ignoring case, bound to a valid reference (P2).
 */
const checkEnv = (
  raw: unknown,
  providerEnvDenylist: ReadonlyArray<EnvNamePattern>,
): Check<Array<EnvBinding>> =>
  Result.gen(function* () {
    if (!isPlainObject(raw)) return yield* fail("invalid-env")
    const entries = Object.entries(raw)
    if (entries.length > MAX_ENV) return yield* fail("too-many-env")
    const env: Array<EnvBinding> = []
    const seen = new Set<string>()
    for (const [rawName, rawRef] of entries) {
      const name = yield* checkEnvName(rawName, providerEnvDenylist)
      const folded = name.toUpperCase()
      if (seen.has(folded)) return yield* fail("duplicate-env-name")
      seen.add(folded)
      const ref = parseSecretRef(rawRef)
      if (Result.isFailure(ref)) return yield* fail("invalid-secret-ref")
      env.push(Object.freeze({ env: name, ref: ref.success, label: refLabel(ref.success) }))
    }
    return env
  })

/** cwd: absolute, at most `MAX_CWD_LENGTH` long, without NUL or a lone surrogate. */
const isValidCwd = (p: unknown): p is string =>
  typeof p === "string" && p.startsWith("/") && p.length <= MAX_CWD_LENGTH && !hasUnsafeText(p)

/** X5: whole seconds from `RUN_TIMEOUT_MIN_SECONDS` to `RUN_TIMEOUT_MAX_SECONDS`. */
const isValidTimeout = (t: unknown): t is number =>
  typeof t === "number" &&
  Number.isInteger(t) &&
  t >= RUN_TIMEOUT_MIN_SECONDS &&
  t <= RUN_TIMEOUT_MAX_SECONDS

/**
 * X7: the pass-through names shown in the prompt and passed to the child.
 * Defence in depth: the caller already filtered them with `presentPassEnv`
 * (`runner/env.ts`), and they are filtered again here with the same domain
 * helpers (name syntax, provider credentials, X3), because the frozen request
 * is what is shown and run (C4) and must not trust its caller's list. One
 * rule exists only here, where the bindings are known: a name bound to a
 * secret in this request is not passed through (the secret replaces it).
 */
const promptPassEnv = (
  passEnv: ReadonlyArray<string>,
  bound: ReadonlyArray<EnvBinding>,
  providerEnvDenylist: ReadonlyArray<EnvNamePattern>,
): ReadonlyArray<string> => {
  const boundNames = new Set<string>(bound.map((b) => b.env))
  return [...new Set(passEnv)]
    .filter(
      (n) =>
        isEnvVarNameSyntax(n) &&
        !boundNames.has(n) &&
        !matchesEnvNamePattern(providerEnvDenylist, n),
    )
    .sort()
}

/**
 * Validate each part of the input (in this order: command, env, cwd,
 * timeout), render the prompt from the validated parts, refuse it if it is
 * too long to show in full (C3), then freeze everything into the one object
 * that is shown and run (C4).
 */
export const freezeRunRequest = (
  input: RunInput,
  options: FreezeOptions,
): Result.Result<FrozenRunRequest, InvalidRunInput> =>
  Result.gen(function* () {
    const command = yield* checkCommand(input.command)
    const env = yield* checkEnv(input.env ?? {}, options.providerEnvDenylist)
    const cwd = input.cwd ?? options.defaultCwd
    if (!isValidCwd(cwd)) return yield* fail("invalid-cwd")
    const timeoutSeconds = input.timeoutSeconds ?? RUN_TIMEOUT_DEFAULT_SECONDS
    if (!isValidTimeout(timeoutSeconds)) return yield* fail("invalid-timeout")

    const shown = {
      command: Object.freeze(command),
      cwd,
      env: Object.freeze(env),
      timeoutSeconds,
      passEnv: Object.freeze(
        promptPassEnv(options.passEnv ?? [], env, options.providerEnvDenylist),
      ),
    }
    const prompt = renderPrompt(shown)
    if (prompt.length > MAX_PROMPT_CHARS) return yield* fail("too-large-to-display")
    return Object.freeze({ ...shown, prompt })
  })

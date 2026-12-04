/**
 * Validating and freezing a `run` request (C3, C4).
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
import { type EnvNamePattern, matchesEnvNamePattern } from "../domain/env.ts"
import {
  type EnvVarName,
  parseEnvVarName,
  parseSecretRef,
  type SecretRef,
} from "../domain/names.ts"
import { hasLoneSurrogate } from "../domain/unicode.ts"
import { MAX_PROMPT_CHARS, refLabel, renderPrompt } from "./prompt.ts"

/** Most arguments a command may have. */
export const MAX_ARGS = 64
/** Longest single argument, in UTF-16 code units (before escaping). */
export const MAX_ARG_LENGTH = 4096
/** Longest working directory, in UTF-16 code units. */
export const MAX_CWD_LENGTH = 1024
/** Most environment variables one run may bind. */
export const MAX_ENV = 32
/** Timeout when the agent gives none. */
export const DEFAULT_TIMEOUT_SECONDS = 120
/** Longest timeout the agent may ask for. */
export const MAX_TIMEOUT_SECONDS = 1800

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
  "invalid-timeout": `timeoutSeconds must be a whole number from 1 to ${MAX_TIMEOUT_SECONDS}`,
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

export { hasLoneSurrogate, hasUnsafeText } from "../domain/unicode.ts"

const isPlainObject = (u: unknown): u is Record<string, unknown> =>
  typeof u === "object" && u !== null && !Array.isArray(u)

const checkPath = (p: unknown): p is string =>
  typeof p === "string" &&
  p.startsWith("/") &&
  p.length <= MAX_CWD_LENGTH &&
  !p.includes("\u0000") &&
  !hasLoneSurrogate(p)

export const freezeRunRequest = (
  input: RunInput,
  options: FreezeOptions,
): Result.Result<FrozenRunRequest, InvalidRunInput> => {
  const fail = (reason: InvalidRunInputReason) => Result.fail(new InvalidRunInput({ reason }))

  // command: copy element by element, so later mutation of the input is moot.
  const rawCommand = input.command
  if (!Array.isArray(rawCommand) || rawCommand.length === 0) return fail("invalid-command")
  if (rawCommand.length > MAX_ARGS) return fail("too-many-arguments")
  const command: Array<string> = []
  for (const arg of rawCommand as ReadonlyArray<unknown>) {
    if (typeof arg !== "string") return fail("invalid-command")
    if (arg.includes("\u0000")) return fail("argument-nul")
    if (hasLoneSurrogate(arg)) return fail("argument-invalid-unicode")
    if (arg.length > MAX_ARG_LENGTH) return fail("argument-too-long")
    command.push(arg)
  }
  const [executable, ...rest] = command
  if (executable === undefined || executable === "") return fail("empty-executable")

  // env: names (X4, X3, case-insensitive duplicates) and references (P2).
  const rawEnv = input.env ?? {}
  if (!isPlainObject(rawEnv)) return fail("invalid-env")
  const entries = Object.entries(rawEnv)
  if (entries.length > MAX_ENV) return fail("too-many-env")
  const env: Array<EnvBinding> = []
  const seen = new Set<string>()
  for (const [rawName, rawRef] of entries) {
    // `__proto__` passes X4's pattern but is not an ordinary property name.
    if (rawName === "__proto__") return fail("invalid-env-name")
    const name = parseEnvVarName(rawName)
    if (Result.isFailure(name)) {
      return fail(
        /^[A-Za-z_][A-Za-z0-9_]{0,127}$/.test(rawName) ? "denied-env-name" : "invalid-env-name",
      )
    }
    if (matchesEnvNamePattern(options.providerEnvDenylist, name.success)) {
      return fail("provider-env-name")
    }
    const folded = name.success.toUpperCase()
    if (seen.has(folded)) return fail("duplicate-env-name")
    seen.add(folded)
    const ref = parseSecretRef(rawRef)
    if (Result.isFailure(ref)) return fail("invalid-secret-ref")
    env.push(Object.freeze({ env: name.success, ref: ref.success, label: refLabel(ref.success) }))
  }

  const cwd = input.cwd ?? options.defaultCwd
  if (!checkPath(cwd)) return fail("invalid-cwd")

  const t = input.timeoutSeconds ?? DEFAULT_TIMEOUT_SECONDS
  if (typeof t !== "number" || !Number.isInteger(t) || t < 1 || t > MAX_TIMEOUT_SECONDS) {
    return fail("invalid-timeout")
  }

  const frozenCommand = Object.freeze([executable, ...rest]) as readonly [string, ...Array<string>]
  const frozenEnv = Object.freeze(env)
  const bound = new Set<string>(env.map((b) => b.env))
  const passEnv = Object.freeze(
    [...new Set(options.passEnv ?? [])]
      .filter(
        (n) =>
          typeof n === "string" &&
          /^[A-Za-z_][A-Za-z0-9_]{0,127}$/.test(n) &&
          n !== "__proto__" &&
          !bound.has(n) &&
          !matchesEnvNamePattern(options.providerEnvDenylist, n),
      )
      .sort(),
  )
  const prompt = renderPrompt({
    command: frozenCommand,
    cwd,
    env: frozenEnv,
    timeoutSeconds: t,
    passEnv,
  })
  if (prompt.length > MAX_PROMPT_CHARS) return fail("too-large-to-display")

  return Result.succeed(
    Object.freeze({
      command: frozenCommand,
      cwd,
      env: frozenEnv,
      timeoutSeconds: t,
      passEnv,
      prompt,
    }),
  )
}

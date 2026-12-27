/**
 * Validating and freezing a `run` request (C3, C4, X4, X5, X7).
 *
 * Two steps, with the provider's listing between them (`mcp/run.ts`):
 *
 * - `checkRunRequest`: everything the agent sent is hostile; it is checked
 *   against fixed limits and the domain types, and copied.
 * - `freezeRunRequest`: adds, per bound field, whether it is a link and the
 *   reference it reads, the store that holds it, its revision and expiry, as
 *   the listing found them (C3, L3); renders the approval prompt from those
 *   values; and returns one deeply frozen object. That object is what the
 *   user is shown (its `prompt`) and what is executed, and its states are
 *   what `resolve` must find (C4): the caller passes the same object on,
 *   never the raw input.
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
import { isLinkReferenceText, type LinkReference } from "../domain/reference.ts"
import {
  isProviderId,
  PROVIDER_LABELS,
  type ProviderId,
  REVISION_PATTERN,
} from "../domain/storage.ts"
import { hasLoneSurrogate, hasUnsafeText } from "../domain/unicode.ts"
import { type ApprovalPrompt, MAX_PROMPT_CHARS } from "./layout.ts"
import { renderPrompt } from "./prompt.ts"

/** Most arguments a command may have. */
export const MAX_ARGS = 64
/** Longest single argument, in UTF-16 code units (before escaping). */
export const MAX_ARG_LENGTH = 4096
/** Longest working directory, in UTF-16 code units. */
export const MAX_CWD_LENGTH = 1024
/** Most environment variables one run may bind. */
export const MAX_ENV = 32

/** What the agent can do about a script that is too long to show. */
const USE_A_FILE = "put a long script in a file the user can read and run that file"

/** The arguments of `run`. A test compares them with the advertised schema. */
export const RUN_ARGUMENTS = ["command", "env", "cwd", "timeoutSeconds"] as const

const REASONS = {
  "invalid-arguments": "the arguments must be an object",
  "unknown-argument": "run takes only command, env, cwd and timeoutSeconds",
  "invalid-command": "command must be a non-empty array of strings",
  "too-many-arguments": `command may have at most ${MAX_ARGS} arguments`,
  "empty-executable": "command[0] (the executable) must not be empty",
  "argument-nul": "an argument contains a NUL character",
  "argument-invalid-unicode": "an argument contains an unpaired UTF-16 surrogate",
  "argument-too-long": `an argument is longer than ${MAX_ARG_LENGTH} characters; ${USE_A_FILE}`,
  "invalid-env": "env must be an object mapping environment variable names to secret references",
  "too-many-env": `env may bind at most ${MAX_ENV} variables`,
  "invalid-env-name":
    "an environment variable name is invalid (it must match ^[A-Za-z_][A-Za-z0-9_]*$, at most 128 characters)",
  // The message says which rule it is: `detail`.
  "denied-env-name": "an environment variable name is refused",
  "provider-env-name": "an environment variable name is reserved for the password manager",
  "duplicate-env-name": "two environment variable names differ only by letter case",
  "invalid-secret-ref":
    "a secret reference is invalid (use NAME or NAME.field; names match ^[A-Za-z][A-Za-z0-9_-]{0,63}$, fields ^[a-z][a-z0-9_]{0,31}$)",
  "invalid-cwd": `cwd must be an absolute path (starting with /) of at most ${MAX_CWD_LENGTH} characters, without NUL or unpaired surrogates`,
  "invalid-timeout": `timeoutSeconds must be a whole number from ${RUN_TIMEOUT_MIN_SECONDS} to ${RUN_TIMEOUT_MAX_SECONDS}`,
  "unknown-link-state": "whether a secret is a link could not be determined",
  "unknown-store": "which store holds a secret, or when it expires, could not be determined",
  "secret-expired": "a secret has expired; ask the user to store it again",
  "too-large-to-display": `the request is too large to show the user in full (the approval prompt, with its fixed text, may be at most ${MAX_PROMPT_CHARS} characters); ${USE_A_FILE}, shorten the arguments, or bind fewer secrets`,
} as const

export type InvalidRunInputReason = keyof typeof REASONS

/**
 * The request was refused before anyone was asked. Fixed text only: `detail`
 * is what `parseEnvVarName` says of a refused name, which never quotes it.
 */
export class InvalidRunInput extends Schema.TaggedError<InvalidRunInput>()("InvalidRunInput", {
  reason: Schema.Literals(
    Object.keys(REASONS) as [InvalidRunInputReason, ...Array<InvalidRunInputReason>],
  ),
  detail: Schema.optionalKey(Schema.String),
}) {
  override get message(): string {
    return `Invalid run request: ${this.detail ?? REASONS[this.reason]}. Nothing was run.`
  }
}

/** One environment variable bound to one secret reference, as checked. */
export interface CheckedBinding {
  readonly env: EnvVarName
  readonly ref: SecretRef
  /** `NAME` or `NAME.field`; the label in `[secret:LABEL]` masks. */
  readonly label: string
}

/**
 * What the listing found about one bound field, frozen with the request
 * (C3, C4): its link state and the store that holds it.
 */
export interface BindingState {
  /**
   * The reference the bound field links to, or `null` for a field that is
   * not a link. Shown in the prompt and passed to `resolve`, which refuses
   * any other state (C4).
   */
  readonly link: LinkReference | null
  /** C4: the store that holds the secret; `resolve` reads from it only. */
  readonly provider: ProviderId
  /**
   * C3: the store's label (`PROVIDER_LABELS`). Named `storeLabel`, not
   * `label`: `CheckedBinding.label` is the secret's mask label.
   */
  readonly storeLabel: string
  /** C3: where the store keeps it (1Password's vault); `undefined` for the local store. */
  readonly location: string | undefined
  /** C4: the entry's revision as listed. Not shown. */
  readonly revision: string
  /** T4: when the entry expires, epoch ms, or `null` for a store that does not expire. */
  readonly expiresAt: number | null
}

/** A bound secret as frozen: with what the prompt shows about it (C3, C4). */
export interface EnvBinding extends CheckedBinding, BindingState {}

/** The agent's request, checked and copied, before the listing (`checkRunRequest`). */
export interface CheckedRunRequest {
  readonly command: readonly [string, ...Array<string>]
  /** Absolute; the server's working directory when the agent gave none. */
  readonly cwd: string
  readonly env: ReadonlyArray<CheckedBinding>
  readonly timeoutSeconds: number
  /**
   * X7: the extra variables passed through from the server's environment
   * (the user's `SECRETS_PASS_ENV`, those set and not bound to a secret).
   * Shown in the prompt; the runner passes exactly these on top of its
   * defaults.
   */
  readonly passEnv: ReadonlyArray<string>
}

/**
 * A validated, deeply frozen request. The same object is shown to the user
 * (`prompt`, rendered from the other fields at freeze time) and executed.
 */
export interface FrozenRunRequest extends CheckedRunRequest {
  readonly env: ReadonlyArray<EnvBinding>
  /** The exact texts of the approval prompt. */
  readonly prompt: ApprovalPrompt
}

/** The key of a bound field in the state map `freezeRunRequest` takes. */
export const linkKey = (ref: SecretRef): string => `${ref.name}.${ref.field}`

/** What `freezeRunRequest` may use besides the request and its states. */
export interface FreezeContext {
  /** Epoch ms when the prompt is rendered. */
  readonly now: number
  /** C3: whether the local store is enabled. */
  readonly localStoreEnabled: boolean
}

export interface FreezeOptions {
  /** Used when the agent gives no `cwd`. Must be absolute. */
  readonly defaultCwd: string
  /** The provider's reserved variables (X3, all of `OP_*`); refused as targets. */
  readonly providerEnvDenylist: ReadonlyArray<EnvNamePattern>
  /**
   * X7: the user's extra pass-through names that are set in the server's
   * environment. Names bound to a secret in this request, provider
   * credential names and invalid names are dropped. Default none.
   */
  readonly passEnv?: ReadonlyArray<string> | undefined
}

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
  if (Result.isFailure(name)) {
    const detail = name.failure.reason
    return Result.fail(new InvalidRunInput({ reason: "denied-env-name", detail }))
  }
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
): Check<Array<CheckedBinding>> =>
  Result.gen(function* () {
    if (!isPlainObject(raw)) return yield* fail("invalid-env")
    const entries = Object.entries(raw)
    if (entries.length > MAX_ENV) return yield* fail("too-many-env")
    const env: Array<CheckedBinding> = []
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
  bound: ReadonlyArray<CheckedBinding>,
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
 * Validate the raw tool input, every part of it untrusted, in this order: no
 * argument that `run` does not know (C3: the prompt could not show it, but a
 * client's transcript would, next to what the prompt sends the user there to
 * read), command, env, cwd, timeout; then work out the pass-through names.
 * Copies everything, so later changes to the input are moot.
 */
export const checkRunRequest = (
  input: unknown,
  options: FreezeOptions,
): Result.Result<CheckedRunRequest, InvalidRunInput> =>
  Result.gen(function* () {
    if (!isPlainObject(input)) return yield* fail("invalid-arguments")
    const known: ReadonlyArray<string> = RUN_ARGUMENTS
    if (Object.keys(input).some((k) => !known.includes(k))) return yield* fail("unknown-argument")
    const command = yield* checkCommand(input.command)
    const env = yield* checkEnv(input.env ?? {}, options.providerEnvDenylist)
    const cwd = input.cwd ?? options.defaultCwd
    if (!isValidCwd(cwd)) return yield* fail("invalid-cwd")
    const timeoutSeconds = input.timeoutSeconds ?? RUN_TIMEOUT_DEFAULT_SECONDS
    if (!isValidTimeout(timeoutSeconds)) return yield* fail("invalid-timeout")
    return {
      command: Object.freeze(command),
      cwd,
      env: Object.freeze(env),
      timeoutSeconds,
      passEnv: Object.freeze(
        promptPassEnv(options.passEnv ?? [], env, options.providerEnvDenylist),
      ),
    }
  })

/** Whether a state is there and its link well formed: never trusted, the prompt never guesses (C3, C4). */
const isBindingState = (s: BindingState | undefined): s is BindingState =>
  s !== undefined && (s.link === null || isLinkReferenceText(s.link))

/** The latest instant `Date` can show; a later expiry cannot be displayed. */
const MAX_DATE_MS = 8.64e15

/**
 * Whether the store part of a state is well formed (C3, C4): a shipped
 * store with its own fixed label, a vault that is text, a revision as
 * stores report them, an expiry `Date` can show.
 */
const isStoreState = (s: BindingState): boolean =>
  isProviderId(s.provider) &&
  s.storeLabel === PROVIDER_LABELS[s.provider] &&
  (s.location === undefined || typeof s.location === "string") &&
  typeof s.revision === "string" &&
  REVISION_PATTERN.test(s.revision) &&
  (s.expiresAt === null ||
    (Number.isSafeInteger(s.expiresAt) && Math.abs(s.expiresAt) <= MAX_DATE_MS))

/**
 * Add each bound field's state from `states` (keyed by `linkKey`, as the
 * listing found it: its link, or `null` for a field that is not a link, its
 * store, revision and expiry), render the prompt from the result at
 * `context.now`, refuse it if it is too long to show in full (C3), then
 * freeze everything into the one object that is shown and run (C4).
 *
 * - A bound field missing from `states`, or whose link is malformed, is
 *   `unknown-link-state`; a malformed store part is `unknown-store`: the
 *   prompt never guesses.
 * - A secret that has expired by `context.now` is `secret-expired` (C4,
 *   T4): nobody is asked to approve a run that cannot read it.
 * - The prompt carries `LOCAL_STORE_TEXT` exactly when
 *   `context.localStoreEnabled` (C3).
 */
export const freezeRunRequest = (
  checked: CheckedRunRequest,
  states: ReadonlyMap<string, BindingState>,
  context: FreezeContext,
): Result.Result<FrozenRunRequest, InvalidRunInput> =>
  Result.gen(function* () {
    const env: Array<EnvBinding> = []
    for (const b of checked.env) {
      const state = states.get(linkKey(b.ref))
      if (!isBindingState(state)) return yield* fail("unknown-link-state")
      if (!isStoreState(state)) return yield* fail("unknown-store")
      if (state.expiresAt !== null && state.expiresAt <= context.now) {
        return yield* fail("secret-expired")
      }
      env.push(
        Object.freeze({
          env: b.env,
          ref: b.ref,
          label: b.label,
          link: state.link,
          provider: state.provider,
          storeLabel: state.storeLabel,
          location: state.location,
          revision: state.revision,
          expiresAt: state.expiresAt,
        }),
      )
    }
    const shown = {
      command: Object.freeze([...checked.command] as [string, ...Array<string>]),
      cwd: checked.cwd,
      env: Object.freeze(env),
      timeoutSeconds: checked.timeoutSeconds,
      passEnv: Object.freeze([...checked.passEnv]),
    }
    const prompt = renderPrompt({
      ...shown,
      now: context.now,
      localStoreEnabled: context.localStoreEnabled,
    })
    if (prompt.message.length > MAX_PROMPT_CHARS) return yield* fail("too-large-to-display")
    return Object.freeze({ ...shown, prompt: Object.freeze(prompt) })
  })

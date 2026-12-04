/**
 * Intake sessions (I1, I2, I5, I6, S5, S9).
 *
 * A session is created by the MCP tool for one secret name and a list of
 * field names. The agent does not say whether a field is sensitive: the user
 * decides that in the form, per field, and the choice arrives with each
 * submitted value (see `validate.ts`). A session is identified by a 256-bit
 * single-use token (see `token.ts`), has a 256-bit page key for server
 * authentication on the localhost page (see `proof.ts`), and ends in exactly
 * one outcome: `stored`, `expired`, `cancelled` or `exists`.
 *
 * Lifecycle rules:
 * - At most `MAX_PENDING` sessions are pending at once; `create` fails with
 *   `TooManyPendingIntakes` beyond that.
 * - The first successful submit consumes the session.
 * - A submit that fails validation leaves the session pending, so the user can
 *   correct the form within the TTL. This gives nothing to an attacker: the
 *   only way to submit at all is to hold the 256-bit token, and a token holder
 *   could equally submit a valid value. Validation errors carry field names
 *   and fixed codes only, never a value.
 * - A sink that is unavailable also leaves the session pending (the user can
 *   retry once the password manager is unlocked). The value is not retained:
 *   the `Redacted` is dropped with the request and the page resends it.
 * - `AlreadyExists` from the sink ends the session with outcome `exists`: the
 *   user cannot fix that from the page, and the agent needs to know (I6).
 * - Submits on one session are serialized, so two concurrent submits can never
 *   both store. Expiry and cancellation wait for an in-flight store.
 * - Ended sessions are removed from the index immediately, so an unknown, an
 *   expired and a used token take the same path (a hash-indexed miss) and get
 *   the same answer (I5).
 */
import {
  Clock,
  Context,
  Deferred,
  Duration,
  Effect,
  Fiber,
  Layer,
  Option,
  Redacted,
  Scope,
  Semaphore,
} from "effect"
import {
  FIELD_NAME_PATTERN,
  type FieldName,
  SECRET_NAME_PATTERN,
  type SecretName,
} from "../domain/names.ts"
import { InvalidIntakeRequest, TooManyPendingIntakes } from "./errors.ts"
import { SecretSink } from "./ports.ts"
import { digestsEqual, digestToken, makePageKey, makeToken } from "./token.ts"
import { type FieldProblem, LIMITS, type Submitted, validateSubmission } from "./validate.ts"

export const DEFAULT_TTL = Duration.minutes(10)
export const MIN_TTL = Duration.seconds(1)
export const MAX_TTL = Duration.minutes(30)
/** Pending sessions per process (I1). A user answers one request at a time. */
export const MAX_PENDING = 8

export type IntakeOutcome =
  | { readonly _tag: "stored" }
  | { readonly _tag: "expired" }
  | { readonly _tag: "cancelled" }
  /** The secret exists and overwriting was not approved (I6). */
  | { readonly _tag: "exists" }

export interface IntakeRequest {
  readonly name: SecretName
  /**
   * 1 to 16 distinct field names. Names only: whether a field is sensitive is
   * the user's choice in the form, never the agent's (S5).
   */
  readonly fields: ReadonlyArray<FieldName>
  /** Agent-supplied and hostile. Stored as is; the page must render it as text only. */
  readonly reason: string
  /**
   * I6: `true` only when the user explicitly approved overwriting an existing
   * secret of this name. Defaults to `false`, in which case an existing secret
   * ends the session with outcome `exists`.
   */
  readonly overwrite?: boolean | undefined
  /**
   * I6, overwrite only: the existing item's other fields as far as its
   * metadata knows them (the overwrite removes them). Shown in the form.
   */
  readonly removedFields?: ReadonlyArray<FieldName> | undefined
  /** Default 10 minutes; must be between 1 second and 30 minutes. */
  readonly ttl?: Duration.Input | undefined
}

/** What the form shows. Never includes the token. */
export interface SessionView {
  readonly name: SecretName
  readonly fields: ReadonlyArray<FieldName>
  readonly reason: string
  /** Unix epoch milliseconds. */
  readonly expiresAt: number
  readonly overwrite: boolean
  /** I6: fields the overwrite is known to remove (empty unless `overwrite`). */
  readonly removedFields: ReadonlyArray<FieldName>
}

/** What the localhost handler needs for a pending session: the view and the page key. */
export interface PageView extends SessionView {
  /** I10: embedded in the served page only; never logged, never in a URL or tool result. */
  readonly pageKey: Redacted.Redacted<Uint8Array>
}

export interface IntakeSession extends SessionView {
  /** Process-local, non-secret identifier (for logs and bookkeeping). */
  readonly id: number
  /** The single-use capability. Deliver it only through channels the model does not read (I5). */
  readonly token: Redacted.Redacted<string>
  /** Waits for the session to end. Never fails. */
  readonly outcome: Effect.Effect<IntakeOutcome>
  readonly isPending: Effect.Effect<boolean>
  /** Ends a pending session with `cancelled`; waits for an in-flight store. No-op once ended. */
  readonly cancel: Effect.Effect<void>
}

export type SubmitResult =
  | { readonly _tag: "stored" }
  /** Unknown, expired or used token: deliberately one case (I5). */
  | { readonly _tag: "gone" }
  | { readonly _tag: "invalid"; readonly fields: Readonly<Record<string, FieldProblem>> }
  | { readonly _tag: "exists" }
  | { readonly _tag: "unavailable" }

export type CancelResult = { readonly _tag: "cancelled" } | { readonly _tag: "gone" }

export interface IntakeSessionsService {
  readonly create: (
    request: IntakeRequest,
  ) => Effect.Effect<IntakeSession, InvalidIntakeRequest | TooManyPendingIntakes>
  /** The page data and key for a pending session. Does not consume it. */
  readonly view: (token: string) => Effect.Effect<Option.Option<PageView>>
  /** Validate and store. `submitted` values must already be `Redacted`. */
  readonly submit: (token: string, submitted: Submitted) => Effect.Effect<SubmitResult>
  /** The user cancelled from the page: end the session with `cancelled`. */
  readonly cancel: (token: string) => Effect.Effect<CancelResult>
  readonly pendingCount: Effect.Effect<number>
}

export class IntakeSessions extends Context.Service<IntakeSessions, IntakeSessionsService>()(
  "secrets/intake/IntakeSessions",
) {}

interface Entry {
  readonly id: number
  readonly key: string
  readonly digest: Buffer
  readonly view: SessionView
  readonly pageKey: Redacted.Redacted<Uint8Array>
  readonly lock: Semaphore.Semaphore
  readonly outcome: Deferred.Deferred<IntakeOutcome>
  pending: boolean
  timer: Fiber.Fiber<void> | undefined
}

/** The most removed fields a session lists (I6; the form shows them all). */
export const MAX_REMOVED_FIELDS = 64

const checkRequest = (request: IntakeRequest): InvalidIntakeRequest | undefined => {
  const fail = (reason: InvalidIntakeRequest["reason"]) => new InvalidIntakeRequest({ reason })
  // The types are branded, but a cast is one keystroke away: re-check (P2).
  if (typeof request.name !== "string" || !SECRET_NAME_PATTERN.test(request.name)) {
    return fail("invalid-name")
  }
  if (!Array.isArray(request.fields)) return fail("invalid-field-name")
  if (request.fields.length === 0) return fail("no-fields")
  for (const field of request.fields) {
    if (typeof field !== "string" || !FIELD_NAME_PATTERN.test(field)) {
      return fail("invalid-field-name")
    }
  }
  if (request.fields.length > LIMITS.maxFields) return fail("too-many-fields")
  if (new Set(request.fields).size !== request.fields.length) return fail("duplicate-field")
  const removed: unknown = request.removedFields ?? []
  if (
    !Array.isArray(removed) ||
    removed.length > MAX_REMOVED_FIELDS ||
    removed.some((f) => typeof f !== "string" || !FIELD_NAME_PATTERN.test(f)) ||
    new Set(removed).size !== removed.length
  ) {
    return fail("invalid-field-name")
  }
  if (typeof request.reason !== "string") return fail("reason-not-text")
  if (request.reason.length > LIMITS.maxReasonLength) return fail("reason-too-long")
  return undefined
}

export const make = Effect.gen(function* () {
  const sink = yield* SecretSink
  const scope = yield* Effect.scope
  const entries = new Map<string, Entry>()
  let nextId = 1

  /** Ends a session. Call with `entry.lock` held (or from code that cannot race a store). */
  const finish = (entry: Entry, outcome: IntakeOutcome) =>
    Effect.gen(function* () {
      if (!entry.pending) return false
      entry.pending = false
      entries.delete(entry.key)
      yield* Deferred.succeed(entry.outcome, outcome)
      yield* Effect.logDebug(`intake: session ${entry.id} ended (${outcome._tag})`)
      return true
    })

  /** `finish`, then stop the expiry timer (in the background: it may be waiting on our lock). */
  const end = (entry: Entry, outcome: IntakeOutcome) =>
    Effect.gen(function* () {
      const ended = yield* finish(entry, outcome)
      if (ended && entry.timer !== undefined) {
        yield* Fiber.interrupt(entry.timer).pipe(Effect.forkIn(scope))
      }
      return ended
    })

  /**
   * The pending, unexpired entry for a candidate token, or none. Every
   * candidate is hashed and looked up the same way; there is no early exit on
   * the token's shape.
   */
  const lookup = (candidate: string) =>
    Effect.gen(function* () {
      const digest = digestToken(candidate)
      const entry = entries.get(digest.toString("hex"))
      const now = yield* Clock.currentTimeMillis
      if (entry === undefined || !digestsEqual(entry.digest, digest)) return undefined
      if (!entry.pending || now >= entry.view.expiresAt) return undefined
      return entry
    })

  // Pending sessions never outlive the service: end them as cancelled.
  yield* Scope.addFinalizer(
    scope,
    Effect.suspend(() =>
      Effect.forEach([...entries.values()], (entry) => finish(entry, { _tag: "cancelled" }), {
        discard: true,
      }),
    ),
  )

  const create = (request: IntakeRequest) =>
    Effect.gen(function* () {
      const problem = checkRequest(request)
      if (problem !== undefined) return yield* problem
      const ttl = Duration.fromInputUnsafe(request.ttl ?? DEFAULT_TTL)
      if (Duration.isLessThan(ttl, MIN_TTL) || Duration.isGreaterThan(ttl, MAX_TTL)) {
        return yield* new InvalidIntakeRequest({ reason: "ttl-out-of-range" })
      }
      if (entries.size >= MAX_PENDING) {
        yield* Effect.logWarning("intake: refused a request (too many pending)")
        return yield* new TooManyPendingIntakes({ limit: MAX_PENDING })
      }
      const token = yield* makeToken
      const digest = digestToken(token)
      const now = yield* Clock.currentTimeMillis
      const entry: Entry = {
        id: nextId++,
        key: digest.toString("hex"),
        digest,
        view: {
          name: request.name,
          fields: [...request.fields],
          reason: request.reason,
          expiresAt: now + Duration.toMillis(ttl),
          overwrite: request.overwrite === true,
          removedFields: request.overwrite === true ? [...(request.removedFields ?? [])] : [],
        },
        pageKey: yield* makePageKey,
        lock: yield* Semaphore.make(1),
        outcome: yield* Deferred.make<IntakeOutcome>(),
        pending: true,
        timer: undefined,
      }
      entries.set(entry.key, entry)
      entry.timer = yield* Effect.sleep(ttl).pipe(
        Effect.andThen(entry.lock.withPermit(finish(entry, { _tag: "expired" }))),
        Effect.asVoid,
        Effect.forkIn(scope),
      )
      yield* Effect.logDebug(`intake: session ${entry.id} created`)

      const session: IntakeSession = {
        ...entry.view,
        id: entry.id,
        token: Redacted.make(token, { label: "intake-token" }),
        outcome: Deferred.await(entry.outcome),
        isPending: Effect.sync(() => entry.pending),
        cancel: entry.lock.withPermit(end(entry, { _tag: "cancelled" })).pipe(Effect.asVoid),
      }
      return session
    })

  const view = (token: string) =>
    Effect.map(lookup(token), (entry) =>
      entry === undefined
        ? Option.none<PageView>()
        : Option.some<PageView>({ ...entry.view, pageKey: entry.pageKey }),
    )

  const gone: SubmitResult = { _tag: "gone" }

  const submit = (token: string, submitted: Submitted) =>
    Effect.gen(function* () {
      const found = yield* lookup(token)
      if (found === undefined) return gone
      const entry = found
      return yield* entry.lock.withPermit(
        Effect.gen(function* () {
          // Re-check under the lock: an earlier submit may have consumed it,
          // or it may have expired while we waited.
          const now = yield* Clock.currentTimeMillis
          if (!entry.pending) return gone
          if (now >= entry.view.expiresAt) {
            yield* end(entry, { _tag: "expired" })
            return gone
          }
          const validation = validateSubmission(entry.view.fields, submitted)
          if (validation._tag === "invalid") {
            return { _tag: "invalid", fields: validation.fields } satisfies SubmitResult
          }
          const result = yield* sink
            .store(entry.view.name, validation.fields, { overwrite: entry.view.overwrite })
            .pipe(
              Effect.as("stored" as const),
              Effect.catchTag("AlreadyExists", () => Effect.succeed("exists" as const)),
              // SinkUnavailable or a defect: never log the cause, it is the sink's.
              Effect.catchCause(() => Effect.succeed("unavailable" as const)),
            )
          if (result === "stored") yield* end(entry, { _tag: "stored" })
          if (result === "exists") yield* end(entry, { _tag: "exists" })
          if (result === "unavailable") {
            yield* Effect.logWarning(`intake: session ${entry.id} store failed (unavailable)`)
          }
          return { _tag: result } satisfies SubmitResult
        }),
      )
    }).pipe(
      // A store that started must be recorded, even if the HTTP client goes away.
      Effect.uninterruptible,
    )

  const cancel = (token: string) =>
    Effect.gen(function* () {
      const entry = yield* lookup(token)
      if (entry === undefined) return { _tag: "gone" } satisfies CancelResult
      const ended = yield* entry.lock.withPermit(end(entry, { _tag: "cancelled" }))
      return (ended ? { _tag: "cancelled" } : { _tag: "gone" }) satisfies CancelResult
    }).pipe(Effect.uninterruptible)

  return IntakeSessions.of({
    create,
    view,
    submit,
    cancel,
    pendingCount: Effect.sync(() => entries.size),
  })
})

export const layer: Layer.Layer<IntakeSessions, never, SecretSink> = Layer.effect(
  IntakeSessions,
  make,
)

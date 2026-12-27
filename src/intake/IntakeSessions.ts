/**
 * Intake sessions (I1, I2, I5, I6, S5, S9, L1, L2).
 *
 * A session is created by the MCP tool for one secret name and a list of
 * field names. The agent does not say whether a field is sensitive: the user
 * decides that in the form, per field, and the choice arrives with each
 * submitted value (see `validate.ts`). A session is identified by a 256-bit
 * single-use token (see `token.ts`), has a 256-bit page key for server
 * authentication on the localhost page (see `proof.ts`), and ends in exactly
 * one outcome: `stored`, `expired`, `cancelled`, `exists`, `declined`,
 * `failed` or `unconfirmed`.
 *
 * States: `open` (the form is open; the token is live), `confirming` (a
 * valid submit carried a link and waits for the user's link approval; the
 * token is spent), and ended.
 *
 * Lifecycle rules:
 * - At most `MAX_PENDING_INTAKES` sessions are pending (open or confirming)
 *   at once; `create` fails with `TooManyPendingIntakes` beyond that.
 * - The first successful submit consumes the session.
 * - A submit that fails validation leaves the session open, so the user can
 *   correct the form within the TTL. This gives nothing to an attacker: the
 *   only way to submit at all is to hold the 256-bit token, and a token holder
 *   could equally submit a valid value. Validation errors carry field names
 *   and fixed codes only, never a value.
 * - A sink that is unavailable also leaves the session open (the user can
 *   retry once the password manager is unlocked). The value is not retained:
 *   the `Redacted` is dropped with the request and the page resends it.
 * - `SinkUnconfirmed` (the store may have happened) also leaves the session
 *   open. From then on nobody is told that nothing was stored: a later
 *   `unavailable` is `unconfirmed` too, and so is the outcome, unless a retry
 *   ends in `stored` or `exists`.
 * - `AlreadyExists` from the sink ends the session with outcome `exists`: the
 *   user cannot fix that from the page, and the agent needs to know (I6).
 * - L1: a valid submit that carries at least one link stores nothing. The
 *   session moves to `confirming`, leaves the token index (the token is
 *   spent; I5) and holds the validated fields, values as `Redacted`, until it
 *   is settled. The MCP side asks the user inside a tool call it has in
 *   flight (`PendingLink.claim`, then `LinkApproval.settle`): only an
 *   approval stores (outcome `stored`, `exists`, `failed` or `unconfirmed`);
 *   anything else ends it `declined`. Expiry, cancel and shutdown end it with
 *   nothing stored. This is the one place intake keeps typed values beyond a request
 *   (design.md 6.4), and they are dropped when the session ends.
 * - Submits and settling on one session are serialized, so two concurrent
 *   submits can never both store. Expiry and cancellation wait for an
 *   in-flight store.
 * - Ended and confirming sessions are not in the token index, so an unknown,
 *   an expired, a used and a confirming token take the same path (a
 *   hash-indexed miss) and get the same answer (I5).
 *
 * I11: where a secret is kept, and for how long, is the user's choice. A
 * session fixes its storage offer at creation from the sink's enabled
 * stores (`sessionStorageFor`): every store for a new secret, only the store
 * that holds it for an overwrite (I6). Every submit must carry a choice the
 * offer allows (`checkStorage`); anything else is `invalid` with no field
 * named, stores nothing and keeps the session (I1). A link is parsed with
 * the selected store's syntax only (L1, L3). The outcome `stored` records the
 * store and, for one that expires, until when.
 *
 * I12: a session of the MCP App path (`IntakeRequest.sealed`) has a key pair
 * of its own. Its submit comes through the MCP client, so it is taken only
 * sealed for that key (`submitSealed`), and only by such a session. Each path
 * knows only its own tokens (`lookup`): to `view`, `submit` and `cancel` the
 * token of such a session is an unknown one, and so is a localhost session's
 * token to `submitSealed` and `cancelSealed`. A submit that does not
 * open, or opens to something malformed, is `invalid` with no field named and
 * keeps the session, like any failed validation (I1). The private key is
 * dropped as soon as no submit can come any more: when the session ends or
 * its token is spent.
 *
 * `sessionRequest.ts` checks what `create` is given; `validate.ts` checks
 * what a submit carries. This file is the session state machine: the
 * public types, the entry index, and the operations on it.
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
  Result,
  Scope,
  Semaphore,
} from "effect"
import { MAX_PENDING_INTAKES } from "../domain/limits.ts"
import type { FieldName, SecretName } from "../domain/names.ts"
import type { ReferenceSyntax } from "../domain/reference.ts"
import {
  encodeSubmitKey,
  newRecipient,
  openSubmit,
  type Recipient,
  type Sealed,
} from "../domain/sealedSubmit.ts"
import type { ProviderId } from "../domain/storage.ts"
import { type InvalidIntakeRequest, TooManyPendingIntakes } from "./errors.ts"
import {
  type LinkOffer,
  SecretSink,
  type SinkField,
  type SinkLink,
  type StorageChoice,
  type StorageOffer,
} from "./ports.ts"
import {
  checkRequest,
  type IntakeRequest,
  type LinkProposal,
  resolveTtl,
  sessionStorageFor,
} from "./sessionRequest.ts"
import { digestsEqual, digestToken, makePageKey, makeToken } from "./token.ts"
import {
  checkStorage,
  type FieldProblem,
  parseSealedBody,
  type Submission,
  validateSubmission,
} from "./validate.ts"

export type { LinkOffer, StorageChoice, StorageOffer, StorageOfferEntry } from "./ports.ts"
export type { IntakeRequest, LinkProposal } from "./sessionRequest.ts"
export { offerForForm } from "./sessionRequest.ts"
export type { Submission } from "./validate.ts"

// ---------------------------------------------------------------------------
// Public types
// ---------------------------------------------------------------------------

/**
 * I2, I11: where a submit was stored: the store the user chose and, for a
 * store that expires, the time it is kept until (epoch milliseconds, read
 * from the clock just before the store, so the store's own expiry is never
 * earlier).
 */
export interface StoredIn {
  readonly provider: ProviderId
  readonly storedUntil: number | undefined
}

export type IntakeOutcome =
  | ({ readonly _tag: "stored" } & StoredIn)
  | { readonly _tag: "expired" }
  | { readonly _tag: "cancelled" }
  /** The secret exists and overwriting was not approved (I6). */
  | { readonly _tag: "exists" }
  /** L1: the link approval was not given (declined, cancelled, timed out, refused). */
  | { readonly _tag: "declined" }
  /** L1: the link approval was given, but the store failed. Nothing was stored. */
  | { readonly _tag: "failed" }
  /** A store was started, and nothing says whether it happened. */
  | { readonly _tag: "unconfirmed" }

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
  /**
   * L1, L2: the link offer, set exactly when some offered store has
   * `links: true` (it has a reference syntax and the requesting client can
   * show the link approval).
   */
  readonly link: LinkOffer | undefined
  /** I11: the stores the form offers, fixed at creation (every session has one). */
  readonly storage: StorageOffer
}

/** What the localhost handler needs for an open session: the view and the page key. */
export interface PageView extends SessionView {
  /** I10: embedded in the served page only; never logged, never in a URL or tool result. */
  readonly pageKey: Redacted.Redacted<Uint8Array>
}

/**
 * L1: a session waiting for its link approval. Whoever claims it asks the
 * user (inside a tool call the client has in flight) and settles it.
 */
export interface PendingLink {
  readonly proposal: LinkProposal
  /**
   * Take the right to ask the user. `None` when another call has taken it
   * or the session has ended. Claim before showing the approval, so the
   * user is asked at most once.
   */
  readonly claim: Effect.Effect<Option.Option<LinkApproval>>
  /** Waits for the session to end. Never fails. */
  readonly outcome: Effect.Effect<IntakeOutcome>
}

/** L1: a claimed link approval. */
export interface LinkApproval {
  readonly proposal: LinkProposal
  /** Waits for the session to end (expiry, cancel or shutdown can end it first). */
  readonly outcome: Effect.Effect<IntakeOutcome>
  /**
   * `true` only for the user's explicit approval: stores, under the session
   * lock and uninterruptibly (`stored`, `exists`, `failed` or `unconfirmed`).
   * `false` ends the session `declined`. Once the session has ended, returns
   * its outcome and stores nothing.
   */
  readonly settle: (approved: boolean) => Effect.Effect<IntakeOutcome>
  /**
   * Give the claim back when the user could not be asked at all (C6: another
   * approval was open), so a later call can claim the session and ask. No-op
   * once it has ended.
   */
  readonly release: Effect.Effect<void>
}

/** What happens next to a session: it ends, or it waits for a link approval. */
export type SessionEvent =
  | { readonly _tag: "ended"; readonly outcome: IntakeOutcome }
  | { readonly _tag: "confirming"; readonly link: PendingLink }

export interface IntakeSession extends SessionView {
  /** Process-local, non-secret identifier (for logs and bookkeeping). */
  readonly id: number
  /** The single-use capability. Deliver it only through channels the model does not read (I5). */
  readonly token: Redacted.Redacted<string>
  /** I12: the key the form seals its submit for; `undefined` unless the request was `sealed`. */
  readonly submitKey: string | undefined
  /** Waits for the session to end. Never fails. */
  readonly outcome: Effect.Effect<IntakeOutcome>
  /** Waits until the session ends or starts waiting for a link approval. Never fails. */
  readonly next: Effect.Effect<SessionEvent>
  /** Whether the form is still open (the token is live). */
  readonly isPending: Effect.Effect<boolean>
  /** Ends an open or confirming session with `cancelled`; waits for an in-flight store. No-op once ended. */
  readonly cancel: Effect.Effect<void>
}

export type SubmitResult =
  | ({ readonly _tag: "stored" } & StoredIn)
  /** Unknown, expired, used or confirming token: deliberately one case (I5). */
  | { readonly _tag: "gone" }
  | { readonly _tag: "invalid"; readonly fields: Readonly<Record<string, FieldProblem>> }
  | { readonly _tag: "exists" }
  | { readonly _tag: "unavailable" }
  /** This submit, or an earlier one of the session, may have stored; the user may try again. */
  | { readonly _tag: "unconfirmed" }
  /** L1: a valid submit with a link; the token is spent, nothing is stored yet. */
  | { readonly _tag: "confirming"; readonly link: PendingLink }

export type CancelResult = { readonly _tag: "cancelled" } | { readonly _tag: "gone" }

/** `claimLink`: the confirming session of a name, for the next `secret_request` call. */
export type LinkClaim =
  | { readonly _tag: "none" }
  /** A session of that name is confirming, and another call is asking the user. */
  | { readonly _tag: "busy" }
  | { readonly _tag: "claimed"; readonly approval: LinkApproval }

export interface IntakeSessionsService {
  readonly create: (
    request: IntakeRequest,
  ) => Effect.Effect<IntakeSession, InvalidIntakeRequest | TooManyPendingIntakes>
  /** The page data and key for an open session of the localhost path. Does not consume it. */
  readonly view: (token: string) => Effect.Effect<Option.Option<PageView>>
  /**
   * Validate and store, or (for a submit with a link) move to `confirming`.
   * `submission.fields` values and references must already be `Redacted`.
   * `submission.storage` is the user's choice as sent; it must be one the
   * session's offer allows (I11), or the submit is `invalid` and stores
   * nothing. The localhost path only.
   */
  readonly submit: (token: string, submission: Submission) => Effect.Effect<SubmitResult>
  /**
   * I12: `submit` for the MCP App path: opens what the form sealed for this
   * session, then does the same. What does not open, or is no submission, is
   * `invalid` with no field named.
   */
  readonly submitSealed: (token: string, sealed: Sealed) => Effect.Effect<SubmitResult>
  /** The user cancelled on the localhost page: end the session with `cancelled`. */
  readonly cancel: (token: string) => Effect.Effect<CancelResult>
  /** `cancel` for the MCP App path (I5: each path knows only its own tokens). */
  readonly cancelSealed: (token: string) => Effect.Effect<CancelResult>
  /**
   * L1: claim the oldest unclaimed confirming session of `name` created with
   * `linkClaimableByRequest` (the localhost path), so the caller (a
   * `secret_request` call in flight) can ask the user to approve its link.
   * Sessions of the MCP App path are invisible here.
   */
  readonly claimLink: (name: SecretName) => Effect.Effect<LinkClaim>
  /** Open and confirming sessions (I1). */
  readonly pendingCount: Effect.Effect<number>
}

export class IntakeSessions extends Context.Service<IntakeSessions, IntakeSessionsService>()(
  "secrets/intake/IntakeSessions",
) {}

// ---------------------------------------------------------------------------
// Session state: open sessions indexed by token digest, confirming ones aside
// ---------------------------------------------------------------------------

/** How a session's form reaches the server: its page on 127.0.0.1, or the MCP App (I12). */
type Path = "localhost" | "app"

/** What a confirming session holds until it is settled (values as `Redacted`). */
interface Held {
  readonly fields: ReadonlyArray<SinkField>
  readonly links: ReadonlyArray<SinkLink>
  readonly storage: StorageChoice
}

interface Entry {
  readonly id: number
  readonly key: string
  readonly digest: Buffer
  readonly view: SessionView
  /** L3: the syntax of each offered store with `links: true`; no entry for any other. */
  readonly syntaxes: ReadonlyMap<ProviderId, ReferenceSyntax>
  readonly pageKey: Redacted.Redacted<Uint8Array>
  readonly lock: Semaphore.Semaphore
  readonly outcome: Deferred.Deferred<IntakeOutcome>
  /** Completed when a link submit moves the session to `confirming`. */
  readonly confirming: Deferred.Deferred<PendingLink>
  state: "open" | "confirming" | "ended"
  /** Set only while `confirming`; dropped when the session ends. */
  held: Held | undefined
  /** Whether a caller has claimed the link approval. */
  claimed: boolean
  /** A store is under way, or one ended without saying whether it happened. */
  maybeStored: boolean
  /** I12: set exactly while the session is open and takes sealed submits only. */
  recipient: Recipient | undefined
  /** L1: whether `claimLink` (a `secret_request` call) may claim it: the localhost path only. */
  readonly claimableByRequest: boolean
  timer: Fiber.Fiber<void> | undefined
}

export const make = Effect.gen(function* () {
  const sink = yield* SecretSink
  const scope = yield* Effect.scope
  /** Open sessions by token digest (hex). A session that is not open is removed at once (I5). */
  const open = new Map<string, Entry>()
  /** Sessions waiting for their link approval (L1). They count toward the cap (I1). */
  const confirming = new Set<Entry>()
  let nextId = 1

  const pendingCount = () => open.size + confirming.size

  // --- Ending a session ------------------------------------------------------

  /**
   * Ends a session. Call with `entry.lock` held; without it (shutdown), a store
   * under way ends the session `unconfirmed`.
   */
  const finish = (entry: Entry, ended: IntakeOutcome) =>
    Effect.gen(function* () {
      if (entry.state === "ended") return false
      const known = !entry.maybeStored || ended._tag === "stored" || ended._tag === "exists"
      const outcome: IntakeOutcome = known ? ended : { _tag: "unconfirmed" }
      if (entry.state === "open") open.delete(entry.key)
      else confirming.delete(entry)
      entry.state = "ended"
      // Typed values held while confirming are dropped here, whatever the outcome.
      entry.held = undefined
      entry.recipient = undefined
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

  // --- Token lookup ----------------------------------------------------------

  /**
   * The open, unexpired entry of this path for a candidate token, or none.
   * Every candidate is hashed and looked up the same way; there is no early
   * exit on the token's shape. A token of the other path is an unknown one
   * (I5, I12). The clock is read, not only the expiry timer trusted: a timer
   * is late when the machine slept.
   */
  const lookup = (path: Path, candidate: string) =>
    Effect.gen(function* () {
      const digest = digestToken(candidate)
      const entry = open.get(digest.toString("hex"))
      const now = yield* Clock.currentTimeMillis
      if (entry === undefined || !digestsEqual(entry.digest, digest)) return undefined
      if (entry.state !== "open" || now >= entry.view.expiresAt) return undefined
      return (entry.recipient === undefined ? "localhost" : "app") === path ? entry : undefined
    })

  /** Whether a session can still take a submit, now. Ends it if its time is over. */
  const stillOpen = (entry: Entry) =>
    Effect.gen(function* () {
      const now = yield* Clock.currentTimeMillis
      if (entry.state !== "open") return false
      if (now < entry.view.expiresAt) return true
      yield* end(entry, { _tag: "expired" })
      return false
    })

  // Pending sessions never outlive the service: end them as cancelled.
  yield* Scope.addFinalizer(
    scope,
    Effect.suspend(() =>
      Effect.forEach(
        [...open.values(), ...confirming],
        (entry) => finish(entry, { _tag: "cancelled" }),
        { discard: true },
      ),
    ),
  )

  // --- Storing ---------------------------------------------------------------

  /**
   * Give the sink what the user entered, with the session's lock held.
   * `unavailable` (LinkTargetFailed, SinkUnavailable or a defect) says that
   * nothing was stored, so after an earlier `unconfirmed` it is that again.
   * Never log the cause: it is the sink's.
   */
  const store = (entry: Entry, { fields, links, storage }: Held) =>
    Effect.gen(function* () {
      const earlier = entry.maybeStored
      entry.maybeStored = true
      const result = yield* sink
        .store(entry.view.name, fields, {
          overwrite: entry.view.overwrite,
          ...(links.length === 0 ? {} : { links }),
          storage,
        })
        .pipe(
          Effect.as("stored" as const),
          Effect.catchTags({
            AlreadyExists: () => Effect.succeed("exists" as const),
            SinkUnconfirmed: () => Effect.succeed("unconfirmed" as const),
          }),
          Effect.catchCause(() => Effect.succeed("unavailable" as const)),
        )
      entry.maybeStored = earlier || result === "unconfirmed"
      return result === "unavailable" && earlier ? ("unconfirmed" as const) : result
    })

  // --- Link approval (L1) ------------------------------------------------------

  /**
   * Settle a confirming session. Approved: store what it holds, then end it
   * with the store's outcome. Anything else: `declined`. Under the session
   * lock and uninterruptible, so a store that started is always recorded.
   */
  const settle = (entry: Entry, approved: boolean) =>
    entry.lock
      .withPermit(
        Effect.gen(function* () {
          const held = entry.held
          if (entry.state !== "confirming" || held === undefined) {
            return yield* Deferred.await(entry.outcome)
          }
          const now = yield* Clock.currentTimeMillis
          if (now >= entry.view.expiresAt) {
            yield* end(entry, { _tag: "expired" })
            return yield* Deferred.await(entry.outcome)
          }
          if (approved !== true) {
            yield* end(entry, { _tag: "declined" })
            return yield* Deferred.await(entry.outcome)
          }
          const stored = yield* storedIn(held.storage)
          const result = yield* store(entry, held)
          // The token is spent, so whatever failed is final.
          const tag = result === "unavailable" ? "failed" : result
          if (tag === "failed" || tag === "unconfirmed") {
            yield* Effect.logWarning(`intake: session ${entry.id} link store ${tag}`)
          }
          yield* end(entry, tag === "stored" ? { _tag: tag, ...stored } : { _tag: tag })
          return yield* Deferred.await(entry.outcome)
        }),
      )
      .pipe(Effect.uninterruptible)

  const approvalOf = (entry: Entry, proposal: LinkProposal): LinkApproval => ({
    proposal,
    outcome: Deferred.await(entry.outcome),
    settle: (approved) => settle(entry, approved),
    release: Effect.sync(() => {
      entry.claimed = false
    }),
  })

  /** Take the right to ask the user, once. */
  const claim = (entry: Entry, proposal: LinkProposal) =>
    Effect.sync(() => {
      if (entry.state !== "confirming" || entry.claimed) return Option.none<LinkApproval>()
      entry.claimed = true
      return Option.some(approvalOf(entry, proposal))
    })

  const proposalOf = (entry: Entry, held: Held): LinkProposal => ({
    name: entry.view.name,
    fields: entry.view.fields,
    links: held.links.map((l) => ({ name: l.name, reference: l.reference })),
    values: held.fields.map((f) => f.name),
    overwrite: entry.view.overwrite,
    removedFields: entry.view.removedFields,
    storage: held.storage,
  })

  /** Move an open session to `confirming` (with its lock held): the token is spent (I1, I5). */
  const startConfirming = (entry: Entry, held: Held) =>
    Effect.gen(function* () {
      open.delete(entry.key)
      confirming.add(entry)
      entry.state = "confirming"
      entry.held = held
      entry.recipient = undefined
      const proposal = proposalOf(entry, held)
      const pending: PendingLink = {
        proposal,
        claim: claim(entry, proposal),
        outcome: Deferred.await(entry.outcome),
      }
      yield* Deferred.succeed(entry.confirming, pending)
      yield* Effect.logDebug(
        `intake: session ${entry.id} waits for its link approval (${held.links.length} linked)`,
      )
      return pending
    })

  /** I11: where a store with this choice keeps the secret, read just before storing. */
  const storedIn = (choice: StorageChoice) =>
    Effect.map(Clock.currentTimeMillis, (now): StoredIn => ({
      provider: choice.provider,
      storedUntil: choice.ttlSeconds === undefined ? undefined : now + choice.ttlSeconds * 1000,
    }))

  // --- Operations ------------------------------------------------------------

  const create = (request: IntakeRequest) =>
    Effect.gen(function* () {
      const problem = checkRequest(request)
      if (problem !== undefined) return yield* problem
      const resolved = resolveTtl(request)
      if (Result.isFailure(resolved)) return yield* resolved.failure
      const ttl = resolved.success
      // I11, I6, L1: the offer is the sink's, fixed now; the agent has no say.
      const storage = sessionStorageFor(request, sink)
      if (Result.isFailure(storage)) return yield* storage.failure
      // I12. Before the cap is checked: making a key lets other calls run.
      const recipient = request.sealed === true ? yield* Effect.promise(newRecipient) : undefined
      if (pendingCount() >= MAX_PENDING_INTAKES) {
        yield* Effect.logWarning("intake: refused a request (too many pending)")
        return yield* new TooManyPendingIntakes({ limit: MAX_PENDING_INTAKES })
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
          link: storage.success.link,
          storage: storage.success.offer,
        },
        syntaxes: storage.success.syntaxes,
        pageKey: yield* makePageKey,
        lock: yield* Semaphore.make(1),
        outcome: yield* Deferred.make<IntakeOutcome>(),
        confirming: yield* Deferred.make<PendingLink>(),
        state: "open",
        held: undefined,
        claimed: false,
        maybeStored: false,
        recipient,
        claimableByRequest: request.linkClaimableByRequest === true,
        timer: undefined,
      }
      open.set(entry.key, entry)
      entry.timer = yield* Effect.sleep(ttl).pipe(
        Effect.andThen(entry.lock.withPermit(finish(entry, { _tag: "expired" }))),
        Effect.asVoid,
        Effect.forkIn(scope),
      )
      yield* Effect.logDebug(`intake: session ${entry.id} created`)

      const outcome = Deferred.await(entry.outcome)
      const session: IntakeSession = {
        ...entry.view,
        id: entry.id,
        token: Redacted.make(token, { label: "intake-token" }),
        submitKey: recipient === undefined ? undefined : encodeSubmitKey(recipient),
        outcome,
        next: Effect.raceFirst(
          Effect.map(outcome, (o): SessionEvent => ({ _tag: "ended", outcome: o })),
          Effect.map(Deferred.await(entry.confirming), (link): SessionEvent => ({
            _tag: "confirming",
            link,
          })),
        ),
        isPending: Effect.sync(() => entry.state === "open"),
        cancel: entry.lock.withPermit(end(entry, { _tag: "cancelled" })).pipe(Effect.asVoid),
      }
      return session
    })

  const view = (token: string) =>
    Effect.map(lookup("localhost", token), (entry) =>
      entry === undefined
        ? Option.none<PageView>()
        : Option.some<PageView>({ ...entry.view, pageKey: entry.pageKey }),
    )

  const gone: SubmitResult = { _tag: "gone" }

  const malformed: SubmitResult = { _tag: "invalid", fields: {} }

  /** I12: what the form sealed for this session; `undefined` when it does not open or is no submission. */
  const openFor = (token: string, sealed: Sealed) => (recipient: Recipient | undefined) =>
    recipient === undefined
      ? Effect.undefined
      : Effect.map(
          Effect.promise(() => openSubmit(recipient, token, sealed)),
          (plaintext) => {
            if (plaintext === undefined) return undefined
            const submission = parseSealedBody(plaintext)
            plaintext.fill(0)
            return submission
          },
        )

  /**
   * One submit, under the session's lock. `read` gets the session's key, which
   * only a session of the MCP App path has, and gives the submission.
   */
  const submitTo = (
    path: Path,
    token: string,
    read: (recipient: Recipient | undefined) => Effect.Effect<Submission | undefined>,
  ) =>
    Effect.gen(function* () {
      const entry = yield* lookup(path, token)
      if (entry === undefined) return gone
      return yield* entry.lock.withPermit(
        Effect.gen(function* () {
          // Re-check under the lock: an earlier submit may have consumed it,
          // or it may have expired while we waited.
          if (!(yield* stillOpen(entry))) return gone
          const submission = yield* read(entry.recipient)
          // And again: opening a sealed submit takes time, in which the server
          // may have shut down (which does not wait for the lock) or the
          // session's time may have run out. From here to the store nothing waits.
          if (!(yield* stillOpen(entry))) return gone
          if (submission === undefined) {
            yield* Effect.logDebug(`intake: session ${entry.id} refused a malformed submit`)
            return malformed
          }
          // I11: the user's choice, checked against the offer. Without a valid
          // one, fields are still checked (against the default store's syntax)
          // so the user sees their own mistakes; either way nothing is stored.
          const choice = checkStorage(entry.view.storage, submission.storage)
          const syntax = entry.syntaxes.get(choice?.provider ?? entry.view.storage.defaultProvider)
          const validation = validateSubmission(entry.view.fields, submission.fields, syntax)
          if (validation._tag === "invalid") {
            return { _tag: "invalid", fields: validation.fields } satisfies SubmitResult
          }
          if (choice === undefined) {
            yield* Effect.logDebug(`intake: session ${entry.id} refused a storage choice`)
            return malformed
          }
          const held: Held = {
            fields: validation.fields,
            links: validation.links,
            storage: choice,
          }
          if (held.links.length > 0) {
            const link = yield* startConfirming(entry, held)
            return { _tag: "confirming", link } satisfies SubmitResult
          }
          const stored = yield* storedIn(choice)
          const result = yield* store(entry, held)
          if (result === "stored") {
            yield* end(entry, { _tag: "stored", ...stored })
            return { _tag: "stored", ...stored } satisfies SubmitResult
          }
          if (result === "exists") yield* end(entry, { _tag: "exists" })
          else yield* Effect.logWarning(`intake: session ${entry.id} store failed (${result})`)
          return { _tag: result } satisfies SubmitResult
        }),
      )
    }).pipe(
      // A store that started must be recorded, even if the HTTP client goes away.
      Effect.uninterruptible,
    )

  const submit = (token: string, submission: Submission) =>
    submitTo("localhost", token, () => Effect.succeed(submission))

  const submitSealed = (token: string, sealed: Sealed) =>
    submitTo("app", token, openFor(token, sealed))

  const cancelOn = (path: Path) => (token: string) =>
    Effect.gen(function* () {
      const entry = yield* lookup(path, token)
      if (entry === undefined) return { _tag: "gone" } satisfies CancelResult
      const ended = yield* entry.lock.withPermit(end(entry, { _tag: "cancelled" }))
      return (ended ? { _tag: "cancelled" } : { _tag: "gone" }) satisfies CancelResult
    }).pipe(Effect.uninterruptible)

  const claimLink = (name: SecretName) =>
    Effect.sync((): LinkClaim => {
      const waiting = [...confirming]
        // L1: never a session whose approval belongs to the App's `secret_submit`.
        .filter((e) => e.view.name === name && e.claimableByRequest && e.held !== undefined)
        .sort((a, b) => a.id - b.id)
      if (waiting.length === 0) return { _tag: "none" }
      const entry = waiting.find((e) => !e.claimed)
      if (entry === undefined || entry.held === undefined) return { _tag: "busy" }
      entry.claimed = true
      return { _tag: "claimed", approval: approvalOf(entry, proposalOf(entry, entry.held)) }
    })

  return IntakeSessions.of({
    create,
    view,
    submit,
    submitSealed,
    cancel: cancelOn("localhost"),
    cancelSealed: cancelOn("app"),
    claimLink,
    pendingCount: Effect.sync(pendingCount),
  })
})

export const layer: Layer.Layer<IntakeSessions, never, SecretSink> = Layer.effect(
  IntakeSessions,
  make,
)

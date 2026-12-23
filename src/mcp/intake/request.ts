/**
 * `secret_request`: ask the user to type a new secret into a form (I1, I2,
 * I5, I6, I8, I11, S5, S8). The value goes from the form to the store the
 * user chooses there and never through the model. The agent chooses neither
 * the store nor the lifetime: no argument sets them (I11), and the session
 * fixes its offer from the registry's enabled stores.
 *
 * The handler reads top to bottom as the steps below, in this order; each
 * step either ends the call with fixed text (never quoting input) or hands
 * its output to the next one:
 *
 * 1. `parseRequestArgs`: `name`, `fields`, `reason`; no sensitivity (S5).
 * 2. `chooseChannel` from the client's declared capabilities
 *    (`capabilities.ts`). Neither channel: fixed guidance for adding the item
 *    by hand; no provider call, no session.
 * 2a. `finishLink` (L1, localhost): if a localhost session of this name was
 *    submitted with a link and waits for its approval, this call asks it (the client's
 *    request in flight), settles the session and returns its outcome. The
 *    agent decides only when the prompt appears, never what it says or what
 *    the user answers. A session of the MCP App path is never claimed here:
 *    its approval belongs to the App's own `secret_submit` call.
 * 3. The pending cap (I1).
 * 4. `checkOverwrite`: a metadata-only lookup across every store (S8). If
 *    the secret exists, its listed fields name the item's other fields
 *    (`removedFields`), and the user is asked through the form-mode approval
 *    whether the form may replace it (I6); the session is then pinned to
 *    the store that holds it. Any answer but an explicit yes ends
 *    the call with the secret untouched; a client that cannot show the
 *    approval gets an "already exists" error. The approval names the store
 *    that holds the secret. It waits for its turn (C6), and the secret is
 *    looked up again then, so the prompt shows what is there at that moment.
 * 5. `createSession` (`IntakeSessions.create`, overwrite only if approved;
 *    linking offered only to a client that can show the link approval, L1;
 *    the stores it offers are the sink's, pinned to the holding store for an
 *    overwrite, I11).
 * 6. Present it:
 *    - `presentApp`: return at once with `status: "pending"`. The token goes
 *      only in the result's `_meta["secrets/intake"]` (I5), which the host
 *      relays to the App and keeps out of model context, and beside it the
 *      public key the App encrypts its submit for (I12).
 *    - `presentUrl`: a URL-mode elicitation for the localhost page (the URL
 *      holds the token and goes only to the client, never into a result or a
 *      log). A decline or cancel ends the session. After an accept, wait up
 *      to the configured bound for the outcome, else return `pending`; the
 *      session lives on either way, and `notifications/elicitation/complete`
 *      is sent when it ends, independently of this call. If the user submits
 *      a link while this call waits, the link approval is asked inside it
 *      (L1); otherwise the next call for the name asks it (step 2a).
 */
import { randomBytes } from "node:crypto"
import { Cause, Clock, Duration, Effect, Exit, Option, Redacted, Result, type Scope } from "effect"
import { McpSchema, type McpServer } from "effect/ai"
import {
  type Approval,
  type Ask,
  OVERWRITE_APPROVAL,
  supportsFormElicitation,
} from "../../approval/Approval.ts"
import { elicit } from "../../approval/elicit.ts"
import { renderOverwritePrompt } from "../../approval/prompt.ts"
import { SecretAmbiguous } from "../../domain/errors.ts"
import { MAX_PENDING_INTAKES, MAX_REMOVED_FIELDS } from "../../domain/limits.ts"
import type { FieldMetadata } from "../../domain/metadata.ts"
import { FIELD_NAME_PATTERN, type FieldName } from "../../domain/names.ts"
import { PROVIDER_LABELS, type ProviderId } from "../../domain/storage.ts"
import type { IntakeServer } from "../../intake/IntakeServer.ts"
import {
  type IntakeSession,
  type IntakeSessions,
  type LinkApproval,
  offerForForm,
  type PendingLink,
} from "../../intake/IntakeSessions.ts"
import type { ListedSecret, SecretRegistry } from "../../provider/Registry.ts"
import { secretRequestResultMeta } from "../../ui/index.ts"
import { parseRequestArgs, type RequestArgs } from "./args.ts"
import { type Channel, channelFor } from "./capabilities.ts"
import { askLinkApprovalInTurn, type LinkDeps } from "./link.ts"
import {
  errorResult,
  messages,
  outcomeResult,
  overwriteRefusedResult,
  statusResult,
  urlElicitationMessage,
} from "./messages.ts"

export interface RequestDeps {
  readonly registry: McpServer.McpServer["Service"]
  /** The secret registry: every enabled store (metadata only here, S8). */
  readonly secrets: SecretRegistry["Service"]
  readonly sessions: IntakeSessions["Service"]
  readonly server: IntakeServer["Service"]
  readonly approval: Approval["Service"]
  /** Where the elicitation-complete notifier runs: it outlives the tool call. */
  readonly layerScope: Scope.Scope
  readonly ttl: Duration.Duration
  /** URL mode: how long the call waits for the user before returning `pending`. */
  readonly wait: Duration.Duration
}

type Client = McpSchema.McpServerClient["Service"]

/** What the overwrite check lets the session do (I6). */
interface OverwritePlan {
  readonly overwrite: boolean
  readonly removedFields: ReadonlyArray<FieldName>
  /** I6: the store that holds the secret when overwriting; `undefined` for a new one. */
  readonly provider: ProviderId | undefined
}

const NO_OVERWRITE: OverwritePlan = { overwrite: false, removedFields: [], provider: undefined }

/**
 * A step's output, or (as the failure) the result that ends the call.
 * Not always an error: a declined overwrite ends the call with a status.
 */
type Step<A> = Result.Result<A, McpSchema.CallToolResult>

/** A provider failure: its own message (fixed text plus names, S6), else a generic one. */
const providerFailure = <E extends { readonly message: string }>(cause: Cause.Cause<E>) => {
  const failure = Cause.findErrorOption(cause)
  return errorResult(
    Option.isSome(failure) ? messages.providerFailed(failure.value.message) : messages.internal(),
  )
}

/** A non-secret id for one URL elicitation (never derived from the token). */
const newElicitationId = (session: IntakeSession) =>
  `secrets-intake-${session.id}-${randomBytes(8).toString("hex")}`

/** The `secret_request` handler. Takes the raw arguments. */
export const makeRequestHandler = (deps: RequestDeps) => {
  const { registry, secrets, sessions, server, approval } = deps
  const linkDeps: LinkDeps = { approval, secrets }

  /** The result of a settled link approval, for the session's own name and fields. */
  const linkResult = (link: LinkApproval | PendingLink, client: Client) =>
    Effect.gen(function* () {
      const p = link.proposal
      const forSession: RequestArgs = { name: p.name, fields: p.fields, reason: "" }
      const outcome =
        "settle" in link
          ? yield* askLinkApprovalInTurn(linkDeps, link, client)
          : yield* link.outcome
      return outcome === undefined
        ? statusResult(forSession, "pending", messages.linkNotAsked(forSession))
        : // The store the link was for.
          outcomeResult(forSession, outcome, [{ id: p.storage.provider }])
    })

  /**
   * Step 2a (L1, localhost): a session of this name waits for its link
   * approval. Ask it inside this call. `undefined` when there is none.
   */
  const finishLink = (args: RequestArgs, client: Client) =>
    Effect.gen(function* () {
      const claim = yield* sessions.claimLink(args.name)
      if (claim._tag === "none") return undefined
      if (claim._tag === "busy") return statusResult(args, "pending", messages.linkBusy(args))
      yield* Effect.logInfo("secret_request: asking a link approval")
      return yield* linkResult(claim.approval, client)
    })

  /** Step 2: the requesting client and the channel it supports. */
  const chooseChannel = (
    args: RequestArgs,
  ): Effect.Effect<Step<{ client: Client; channel: Exclude<Channel, "none"> }>> =>
    Effect.gen(function* () {
      const noChannel = () => Result.fail(errorResult(messages.noChannel(args, secrets.providers)))
      const found = yield* Effect.serviceOption(McpSchema.McpServerClient)
      if (Option.isNone(found)) return noChannel()
      const client = found.value
      const channel = channelFor(client.clientCapabilities)
      if (channel === "none") return noChannel()
      return Result.succeed({ client, channel })
    })

  /**
   * I6: the existing item's fields that an overwrite removes, as far as its
   * metadata (S8: the listing, no values) knows them. Hints can be
   * incomplete; the prompt and the form say so.
   */
  const knownRemovedFields = (args: RequestArgs, listed: ReadonlyArray<FieldMetadata>) => {
    const asked = new Set<string>(args.fields)
    const out: Array<FieldName> = []
    for (const f of listed) {
      if (asked.has(f.name) || out.includes(f.name)) continue
      if (typeof f.name !== "string" || !FIELD_NAME_PATTERN.test(f.name)) continue
      out.push(f.name)
    }
    return out.slice(0, MAX_REMOVED_FIELDS)
  }

  /**
   * I6: the store that holds the secret, as the overwrite prompt names it:
   * its fixed label, 1Password's vault (configuration), the local entry's
   * current expiry, and whether the store keeps the previous version
   * (1Password's item history; the local store keeps none, and the form asks
   * for a new lifetime).
   */
  const holdingStore = (existing: ListedSecret) => {
    const info = secrets.providers.find((p) => p.id === existing.provider)
    const expiresAt = existing.expiresAt === undefined ? Number.NaN : Date.parse(existing.expiresAt)
    return {
      label: PROVIDER_LABELS[existing.provider],
      ...(info?.location === undefined ? {} : { location: info.location }),
      ...(Number.isFinite(expiresAt) ? { expiresAt } : {}),
      keepsHistory: existing.provider === "onepassword",
    }
  }

  /** I6: ask before a form may replace an existing secret. */
  const confirmOverwrite = (
    ask: Ask,
    args: RequestArgs,
    removedFields: ReadonlyArray<FieldName>,
    existing: ListedSecret,
    client: Client,
  ) =>
    Effect.gen(function* () {
      const now = yield* Clock.currentTimeMillis
      return yield* ask(
        renderOverwritePrompt({
          name: args.name,
          fields: args.fields,
          removedFields,
          store: holdingStore(existing),
          now,
        }),
        OVERWRITE_APPROVAL,
      )
    }).pipe(Effect.provideService(McpSchema.McpServerClient, client))

  /** The secret of this name, metadata only (S8); `undefined` when there is none. */
  const findExisting = (args: RequestArgs): Effect.Effect<Step<ListedSecret | undefined>> =>
    Effect.gen(function* () {
      const found = yield* Effect.exit(secrets.find(args.name))
      if (Exit.isFailure(found)) return Result.fail(providerFailure(found.cause))
      if (found.value._tag === "none") return Result.succeed(undefined)
      if (found.value._tag === "ambiguous") {
        // P5: held by two stores; refused before anyone is asked.
        const ambiguous = new SecretAmbiguous({ secret: args.name })
        return Result.fail(errorResult(messages.providerFailed(ambiguous.message)))
      }
      return Result.succeed(found.value.secret)
    })

  /**
   * Step 4 once the secret exists, under the approval gate (C6): look it up
   * again, since waiting for the gate takes time and the prompt must show
   * what is there now, then ask.
   */
  const askOverwrite = (
    ask: Ask,
    args: RequestArgs,
    client: Client,
  ): Effect.Effect<Step<OverwritePlan>> =>
    Effect.gen(function* () {
      const found = yield* findExisting(args)
      if (Result.isFailure(found)) return Result.fail(found.failure)
      const existing = found.success
      if (existing === undefined) return Result.succeed(NO_OVERWRITE)
      const removedFields = knownRemovedFields(args, existing.fields)
      const decision = yield* confirmOverwrite(ask, args, removedFields, existing, client)
      if (!decision.approved) {
        yield* Effect.logInfo("secret_request: overwrite not approved", {
          reason: decision.reason,
        })
        if (decision.reason === "unsupported") {
          return Result.fail(errorResult(messages.overwriteUnsupported(args, existing.provider)))
        }
        return Result.fail(overwriteRefusedResult(args, decision.reason))
      }
      return Result.succeed({ overwrite: true, removedFields, provider: existing.provider })
    })

  /**
   * Step 4: may the form overwrite, and which fields would it remove (I6,
   * S8)? Only an existing secret needs an approval, and so the gate: a new
   * one never waits for another call's prompt.
   */
  const checkOverwrite = (args: RequestArgs, client: Client): Effect.Effect<Step<OverwritePlan>> =>
    Effect.gen(function* () {
      const found = yield* findExisting(args)
      if (Result.isFailure(found)) return Result.fail(found.failure)
      if (found.success === undefined) return Result.succeed(NO_OVERWRITE)
      return yield* approval
        .exclusively((ask) => askOverwrite(ask, args, client))
        .pipe(
          Effect.catchTag("ApprovalBusy", () =>
            Effect.succeed(Result.fail(overwriteRefusedResult(args, "busy"))),
          ),
        )
    })

  /** Step 5: the session, or a fixed error (the cap may have been reached meanwhile). */
  const createSession = (
    args: RequestArgs,
    plan: OverwritePlan,
    client: Client,
    channel: Exclude<Channel, "none">,
  ): Effect.Effect<Step<IntakeSession>> =>
    Effect.gen(function* () {
      const created = yield* Effect.exit(
        sessions.create({
          name: args.name,
          fields: args.fields,
          reason: args.reason,
          overwrite: plan.overwrite,
          removedFields: plan.removedFields,
          ttl: deps.ttl,
          // L1: offer linking only to a client that can show the link approval.
          linkApproval: supportsFormElicitation(client.clientCapabilities),
          // L1: on the App path the approval belongs to `secret_submit`; only
          // the localhost path lets a later `secret_request` ask it (step 2a).
          linkClaimableByRequest: channel === "url",
          // I12: the App's submit travels through the client: only sealed.
          sealed: channel === "app",
          // I6: an overwrite offers only the store that holds the secret.
          provider: plan.provider,
        }),
      )
      if (Exit.isSuccess(created)) return Result.succeed(created.value)
      const failure = Cause.findErrorOption(created.cause)
      return Result.fail(
        errorResult(
          Option.isSome(failure) && failure.value._tag === "TooManyPendingIntakes"
            ? messages.tooMany()
            : messages.internal(),
        ),
      )
    })

  /** Step 6, `app`: pending at once; the token only in `_meta` (I5), with the key to seal for (I12). */
  const presentApp = (args: RequestArgs, session: IntakeSession) =>
    statusResult(args, "pending", messages.appPending(args, session.expiresAt), {
      expiresAt: session.expiresAt,
      _meta: secretRequestResultMeta({
        token: Redacted.value(session.token),
        // The form takes no input without it.
        ...(session.submitKey === undefined ? {} : { submitKey: session.submitKey }),
        name: session.name,
        fields: [...session.fields],
        reason: session.reason,
        expiresAt: session.expiresAt,
        overwrite: session.overwrite,
        ...(session.overwrite ? { removedFields: [...session.removedFields] } : {}),
        ...(session.link === undefined ? {} : { link: session.link }),
        storage: offerForForm(session.storage),
      }),
    })

  /** Step 6, `url`: the localhost link by URL-mode elicitation, then a bounded wait. */
  const presentUrl = (args: RequestArgs, session: IntakeSession, client: Client) =>
    Effect.gen(function* () {
      const url = yield* Effect.exit(server.urlFor(session))
      if (Exit.isFailure(url)) {
        yield* session.cancel
        return errorResult(messages.noForm())
      }
      const stores = session.storage.providers
      const elicitationId = newElicitationId(session)
      const request = new McpSchema.ElicitRequestURLParams({
        mode: "url",
        message: urlElicitationMessage(args, session),
        elicitationId,
        url: Redacted.value(url.value),
      })
      const remaining = Math.max(1, session.expiresAt - (yield* Clock.currentTimeMillis))
      const reply = yield* elicit(client, request, Duration.millis(remaining)).pipe(
        // The tool call was cancelled before the user answered: end the session.
        Effect.onInterrupt(() => session.cancel),
      )
      if (reply._tag === "Unsupported" || reply._tag === "Failed") {
        yield* session.cancel
        return errorResult(messages.noForm())
      }
      if (reply._tag === "TimedOut") {
        yield* session.cancel
        return statusResult(args, "expired", messages.expired(args, stores))
      }
      const action: unknown = (reply.reply as { readonly action?: unknown }).action
      if (action !== "accept") {
        yield* session.cancel
        return action === "decline"
          ? statusResult(args, "declined", messages.declined(args, stores))
          : statusResult(args, "cancelled", messages.dismissed(args, stores))
      }
      // Tell the client when the page is done, whenever that is (not tied to this call).
      yield* session.outcome.pipe(
        Effect.andThen(
          registry.notifyElicitationComplete({ clientId: client.clientId, elicitationId }),
        ),
        Effect.forkIn(deps.layerScope),
      )
      const pending = () =>
        statusResult(args, "pending", messages.urlPending(args, session.expiresAt, session), {
          expiresAt: session.expiresAt,
        })
      const next = yield* session.next.pipe(Effect.timeoutOption(deps.wait))
      if (Option.isNone(next)) return pending()
      if (next.value._tag === "ended") return outcomeResult(args, next.value.outcome, stores)
      // L1: the user submitted a link while this call waits: ask it here.
      const link = next.value.link
      const claimed = yield* link.claim
      if (Option.isSome(claimed)) return yield* linkResult(claimed.value, client)
      const outcome = yield* link.outcome.pipe(Effect.timeoutOption(deps.wait))
      return Option.isSome(outcome) ? outcomeResult(args, outcome.value, stores) : pending()
    })

  return (input: unknown) =>
    Effect.gen(function* () {
      const parsed = parseRequestArgs(input)
      if (Result.isFailure(parsed)) return errorResult(messages.invalidArguments(parsed.failure))
      const args = parsed.success

      const chosen = yield* chooseChannel(args)
      if (Result.isFailure(chosen)) return chosen.failure
      const { client, channel } = chosen.success

      const finished = yield* finishLink(args, client)
      if (finished !== undefined) return finished

      if ((yield* sessions.pendingCount) >= MAX_PENDING_INTAKES) {
        return errorResult(messages.tooMany())
      }

      const plan = yield* checkOverwrite(args, client)
      if (Result.isFailure(plan)) return plan.failure

      const created = yield* createSession(args, plan.success, client, channel)
      if (Result.isFailure(created)) return created.failure
      const session = created.success
      yield* Effect.logInfo(`secret_request: session ${session.id} created (${channel})`)

      if (channel === "app") return presentApp(args, session)
      return yield* presentUrl(args, session, client)
    }).pipe(
      // Interruption (the call was cancelled) propagates; anything else is a
      // fixed error. The cause is never logged: it could hold client data.
      Effect.catchCause((cause) =>
        Cause.hasInterruptsOnly(cause)
          ? Effect.failCause(cause)
          : Effect.succeed(errorResult(messages.internal())),
      ),
    )
}

/**
 * What `IntakeSessions.create` accepts, and its own check of it (I1, I6, S5,
 * P2), the storage offer it fixes (I11, L1), and what a link submit proposes
 * (L1). Pure: no state, no I/O.
 *
 * The MCP tool parses the agent's arguments first (`src/mcp/intake/args.ts`)
 * with model-facing messages. This second check is deliberate: the types are
 * branded, but a cast is one keystroke away, and the port must hold for any
 * caller. Both use the limits from `src/domain/limits.ts`, so they agree on
 * every bound.
 */
import { Duration, Result } from "effect"
import {
  INTAKE_TTL_DEFAULT_SECONDS,
  INTAKE_TTL_MAX_SECONDS,
  INTAKE_TTL_MIN_SECONDS,
  MAX_FIELDS,
  MAX_REASON_LENGTH,
  MAX_REMOVED_FIELDS,
} from "../domain/limits.ts"
import {
  FIELD_NAME_PATTERN,
  type FieldName,
  SECRET_NAME_PATTERN,
  type SecretName,
} from "../domain/names.ts"
import {
  type LinkReference,
  REFERENCE_PREFIX_PATTERN,
  type ReferenceSyntax,
} from "../domain/reference.ts"
import { isExpiryPolicy, isProviderId, PROVIDER_IDS, type ProviderId } from "../domain/storage.ts"
import { InvalidIntakeRequest } from "./errors.ts"
import type {
  LinkOffer,
  SecretSinkService,
  StorageChoice,
  StorageOffer,
  StorageOfferEntry,
} from "./ports.ts"

export const DEFAULT_TTL = Duration.seconds(INTAKE_TTL_DEFAULT_SECONDS)
export const MIN_TTL = Duration.seconds(INTAKE_TTL_MIN_SECONDS)
export const MAX_TTL = Duration.seconds(INTAKE_TTL_MAX_SECONDS)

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
  /**
   * L1: `true` only when the requesting client can show the link approval
   * (form-mode elicitation). The session offers linking only then, and only
   * when the sink has a reference syntax. Default `false`.
   */
  readonly linkApproval?: boolean | undefined
  /**
   * L1: `true` only on the localhost (URL) path, where the page's submit is
   * not a tool call, so a `secret_request` call for the name asks the link
   * approval (`IntakeSessions.claimLink`). On the MCP App path the approval
   * belongs to the App's own `secret_submit` call, and no `secret_request`
   * may claim it. Default `false`.
   */
  readonly linkClaimableByRequest?: boolean | undefined
  /**
   * I12: `true` only on the MCP App path, where the submit travels through the
   * MCP client. The session then has a key pair of its own, and takes only
   * submits sealed for it (`IntakeSessions.submitSealed`). Default `false`.
   */
  readonly sealed?: boolean | undefined
  /**
   * I6, overwrite only: the store that holds the secret being replaced. The
   * session then offers only that store, so an overwrite never moves or
   * shadows a secret. Required for an overwrite when the sink has more than
   * one store; refused without `overwrite`. Never the agent's: the MCP side
   * takes it from the registry's metadata lookup.
   */
  readonly provider?: ProviderId | undefined
}

/**
 * L1: what a submit that carries a link proposes, for the link approval.
 * Validated names and parsed references only; the typed values stay in the
 * session and are never part of it.
 */
export interface LinkProposal {
  readonly name: SecretName
  /** The session's fields, in the order the agent asked for them. */
  readonly fields: ReadonlyArray<FieldName>
  /** The fields the user chose to link, with their parsed references (L3). */
  readonly links: ReadonlyArray<{ readonly name: FieldName; readonly reference: LinkReference }>
  /** The fields stored as the values the user typed. */
  readonly values: ReadonlyArray<FieldName>
  /** I6: whether the store replaces an existing secret (approved earlier). */
  readonly overwrite: boolean
  /** I6: the fields the overwrite is known to remove (empty unless `overwrite`). */
  readonly removedFields: ReadonlyArray<FieldName>
  /** I11: where the user chose to store it (checked against the session's offer). */
  readonly storage: StorageChoice
}

/** The first problem with a request's name, fields, removed fields and reason, if any. */
export const checkRequest = (request: IntakeRequest): InvalidIntakeRequest | undefined => {
  const fail = (reason: InvalidIntakeRequest["reason"]) => new InvalidIntakeRequest({ reason })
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
  if (request.fields.length > MAX_FIELDS) return fail("too-many-fields")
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
  if (request.reason.length > MAX_REASON_LENGTH) return fail("reason-too-long")
  return undefined
}

/** The session lifetime: the request's `ttl` (default 10 minutes), within 1 s..30 min (I1). */
export const resolveTtl = (
  request: IntakeRequest,
): Result.Result<Duration.Duration, InvalidIntakeRequest> => {
  const ttl = Duration.fromInputUnsafe(request.ttl ?? DEFAULT_TTL)
  if (Duration.isLessThan(ttl, MIN_TTL) || Duration.isGreaterThan(ttl, MAX_TTL)) {
    return Result.fail(new InvalidIntakeRequest({ reason: "ttl-out-of-range" }))
  }
  return Result.succeed(ttl)
}

// ---------------------------------------------------------------------------
// The storage offer (I11, I6, L1)
// ---------------------------------------------------------------------------

const LINK_LABEL_MAX = 64
const LINK_EXAMPLE_MAX = 128
/** The form's own bounds (`src/ui/session.ts`): an entry beyond them would refuse the whole session. */
const STORE_LABEL_MAX = 32
const STORE_LOCATION_MAX = 100

/**
 * The offer the form gets (label, prefix, example), if the syntax fits what
 * the form accepts. A syntax that does not fit offers nothing (fail closed).
 */
export const linkOfferFor = (syntax: ReferenceSyntax | undefined): LinkOffer | undefined => {
  if (syntax === undefined) return undefined
  const { label, prefix, example } = syntax
  if (typeof label !== "string" || label.length === 0 || label.length > LINK_LABEL_MAX) {
    return undefined
  }
  if (typeof prefix !== "string" || !REFERENCE_PREFIX_PATTERN.test(prefix)) return undefined
  if (typeof example !== "string" || example.length > LINK_EXAMPLE_MAX) return undefined
  return { label, prefix, example }
}

const sameLinkOffer = (a: LinkOffer, b: LinkOffer) =>
  a.label === b.label && a.prefix === b.prefix && a.example === b.example

/** What a session fixes at creation: the offer, the link offer, and each linkable store's syntax. */
export interface SessionStorage {
  readonly offer: StorageOffer
  /** L1, L2: set exactly when some offered store has `links: true`. */
  readonly link: LinkOffer | undefined
  /** L3: the syntax of each offered store with `links: true`; no entry for any other. */
  readonly syntaxes: ReadonlyMap<ProviderId, ReferenceSyntax>
}

/** One sink store as an offer entry, or `undefined` when the form could not show it. */
const entryOf = (store: unknown): Omit<StorageOfferEntry, "links"> | undefined => {
  if (typeof store !== "object" || store === null) return undefined
  const { id, label, location, expiry } = store as Record<string, unknown>
  if (!isProviderId(id)) return undefined
  if (typeof label !== "string" || label.length === 0 || label.length > STORE_LABEL_MAX) {
    return undefined
  }
  if (
    location !== undefined &&
    (typeof location !== "string" || location.length > STORE_LOCATION_MAX)
  ) {
    return undefined
  }
  if (expiry !== undefined && !isExpiryPolicy(expiry)) return undefined
  return {
    id,
    label,
    location,
    expiry:
      expiry === undefined
        ? undefined
        : {
            defaultSeconds: expiry.defaultSeconds,
            minSeconds: expiry.minSeconds,
            maxSeconds: expiry.maxSeconds,
          },
  }
}

/**
 * I11, I6, L1: the stores a new session offers, fixed at creation from the
 * sink (never from the agent):
 *
 * - a new secret: every enabled store, the sink's default preselected;
 * - an overwrite: only the store that holds the secret (`request.provider`,
 *   or the sink's only store), so it is never moved or shadowed;
 * - `links: true` for an offered store only when the requesting client can
 *   show the link approval and the store has a reference syntax the form can
 *   offer; the session's `link` offer is then present.
 *
 * Fails closed (`storage`) when the sink lists no store, an unusable or
 * repeated one, a default it does not list, when a store is pinned without
 * an overwrite or is not listed, and when an overwrite of one of two stores
 * names none.
 */
export const sessionStorageFor = (
  request: IntakeRequest,
  sink: Pick<SecretSinkService, "providers" | "defaultProvider" | "referencesFor">,
): Result.Result<SessionStorage, InvalidIntakeRequest> => {
  const refuse = Result.fail(new InvalidIntakeRequest({ reason: "storage" }))
  const listed: unknown = sink.providers
  if (!Array.isArray(listed) || listed.length === 0 || listed.length > PROVIDER_IDS.length) {
    return refuse
  }
  const stores: Array<Omit<StorageOfferEntry, "links">> = []
  for (const store of listed) {
    const entry = entryOf(store)
    if (entry === undefined || stores.some((s) => s.id === entry.id)) return refuse
    stores.push(entry)
  }
  if (!stores.some((s) => s.id === sink.defaultProvider)) return refuse

  const overwrite = request.overwrite === true
  const pinned: unknown = request.provider
  let offered = stores
  let defaultProvider: ProviderId = sink.defaultProvider
  if (pinned !== undefined) {
    if (!overwrite) return refuse
    const only = stores.find((s) => s.id === pinned)
    if (only === undefined) return refuse
    offered = [only]
    defaultProvider = only.id
  } else if (overwrite) {
    const [only] = stores
    if (stores.length !== 1 || only === undefined) return refuse
    defaultProvider = only.id
  }

  // L1: linking only for a client that can show the link approval, and only
  // for a store whose syntax the form can offer. One link offer per session.
  let link: LinkOffer | undefined
  const syntaxes = new Map<ProviderId, ReferenceSyntax>()
  if (request.linkApproval === true) {
    for (const store of offered) {
      const syntax = sink.referencesFor(store.id)
      const offer = linkOfferFor(syntax)
      if (syntax === undefined || offer === undefined) continue
      if (link === undefined) link = offer
      if (sameLinkOffer(link, offer)) syntaxes.set(store.id, syntax)
    }
  }
  return Result.succeed({
    offer: {
      providers: offered.map((s) => ({ ...s, links: syntaxes.has(s.id) })),
      defaultProvider,
    },
    link,
    syntaxes,
  })
}

/**
 * I11: the offer as the form receives it (localhost page data block, MCP App
 * `_meta`): the same entries with absent `location` and `expiry` left out
 * rather than `undefined`, since both channels are JSON.
 */
export const offerForForm = (offer: StorageOffer): StorageOffer => ({
  providers: offer.providers.map(
    (p) =>
      ({
        id: p.id,
        label: p.label,
        ...(p.location === undefined ? {} : { location: p.location }),
        ...(p.expiry === undefined ? {} : { expiry: p.expiry }),
        links: p.links,
      }) as StorageOfferEntry,
  ),
  defaultProvider: offer.defaultProvider,
})

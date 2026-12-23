/**
 * What the intake form is given (`IntakeFormProps`) and what a submit can
 * come back with (`SubmitOutcome`). Host-neutral (no DOM, no I/O): bundled
 * into both browser documents and imported by the server side.
 *
 * Both hosts decode what they receive with these Schemas before rendering:
 * the localhost page reads the props from a JSON data block the server
 * wrote, the MCP App from a tool result's `_meta` relayed by the chat host.
 * Neither channel is trusted to be well formed, and `reason` is written by
 * the agent, so it is hostile text (rendered strictly as text, I9: see
 * `form/text.ts`).
 *
 * The props carry field names only. Whether a field is secret is the user's
 * choice in the form (default: secret), never the agent's (S5).
 *
 * `link` is set by the server, never by the agent: present only when the
 * provider has a reference syntax and the client can show the link approval
 * (L1). Its `label` and `example` are displayed like agent text all the same.
 * The browser uses `prefix` only to offer the choice (L2); the server parses.
 *
 * The name patterns come from `domain/patterns.ts`, not `domain/names.ts`:
 * the latter carries server-only policy (the env-name denylist) that must not
 * end up in a browser bundle.
 */
import { Option, Schema } from "effect"
import { MAX_FIELDS, MAX_REMOVED_FIELDS } from "../domain/limits.ts"
import { FIELD_NAME_PATTERN, SECRET_NAME_PATTERN } from "../domain/patterns.ts"
import { isExpiryPolicy, PROVIDER_IDS } from "../domain/storage.ts"

/** P2 syntax only; the server brands field names itself. */
const FormFieldName = Schema.String.check(Schema.isPattern(FIELD_NAME_PATTERN))

const uniqueNames = (fields: ReadonlyArray<string>) => new Set(fields).size === fields.length

/** A provider's reference scheme, such as `op://`: lowercase ASCII only. */
export const LINK_PREFIX_PATTERN = /^[a-z][a-z0-9+.-]{0,15}:\/\/$/

/** What the form needs to offer linking (L2): the server's `LinkOffer`. */
export const LinkOffer = Schema.Struct({
  label: Schema.String.check(Schema.isMaxLength(64)),
  prefix: Schema.String.check(Schema.isPattern(LINK_PREFIX_PATTERN)),
  example: Schema.String.check(Schema.isMaxLength(128)),
})
export type LinkOffer = typeof LinkOffer.Type

/**
 * I11: one store the form may offer (the server's `StorageOfferEntry`).
 *
 * - `label` is not shown: the form names each store by its id in fixed text
 *   (`form/text.ts`).
 * - `location` (1Password: the vault) is shown like agent text (I9).
 * - `expiry` must be a usable policy within T4's bounds, or the whole session
 *   is refused (the form would otherwise offer a lifetime the server
 *   refuses).
 * - `links`: whether the store takes links; the form offers the link choice
 *   (L2) only while such a store is selected, and only with a `link` offer.
 */
export const StorageOfferEntry = Schema.Struct({
  id: Schema.Literals(PROVIDER_IDS),
  label: Schema.String.check(Schema.isMaxLength(32)),
  location: Schema.optional(Schema.String.check(Schema.isMaxLength(100))),
  expiry: Schema.optional(
    Schema.Struct({
      defaultSeconds: Schema.Int,
      minSeconds: Schema.Int,
      maxSeconds: Schema.Int,
    }).check(Schema.makeFilter(isExpiryPolicy)),
  ),
  links: Schema.Boolean,
})
export type StorageOfferEntry = typeof StorageOfferEntry.Type

/**
 * I11: the stores the form offers (1 or 2, distinct ids) and the one
 * preselected, which must be one of them.
 */
export const StorageOffer = Schema.Struct({
  providers: Schema.Array(StorageOfferEntry).check(
    Schema.makeFilter(
      (providers) =>
        providers.length >= 1 &&
        providers.length <= PROVIDER_IDS.length &&
        uniqueNames(providers.map((p) => p.id)),
    ),
  ),
  defaultProvider: Schema.Literals(PROVIDER_IDS),
}).check(Schema.makeFilter((offer) => offer.providers.some((p) => p.id === offer.defaultProvider)))
export type StorageOffer = typeof StorageOffer.Type

/**
 * I11: the storage choice a submit carries (localhost body and
 * `secret_submit` arguments): exactly `{ provider }` for a store that does
 * not expire, exactly `{ provider, ttlSeconds }` for one that does. The form
 * sends only an offered store and one of the lifetimes it lists
 * (`form/storage.ts`); the server checks both again.
 */
export const SubmitStorage = Schema.Struct({
  provider: Schema.Literals(PROVIDER_IDS),
  ttlSeconds: Schema.optional(Schema.Int),
})
export type SubmitStorage = typeof SubmitStorage.Type

/** What the form shows and asks for. The contract with `src/intake`. */
export const IntakeFormProps = Schema.Struct({
  name: Schema.String.check(Schema.isPattern(SECRET_NAME_PATTERN)),
  fields: Schema.Array(FormFieldName).check(
    Schema.makeFilter(
      (fields) => fields.length >= 1 && fields.length <= MAX_FIELDS && uniqueNames(fields),
    ),
  ),
  reason: Schema.String,
  expiresAt: Schema.Finite,
  overwrite: Schema.Boolean,
  /**
   * I6, overwrite only: the item's other fields as far as its metadata knows
   * them, which the overwrite removes. May be incomplete (the form says so).
   */
  removedFields: Schema.optional(
    Schema.Array(FormFieldName).check(
      Schema.makeFilter((fields) => fields.length <= MAX_REMOVED_FIELDS && uniqueNames(fields)),
    ),
  ),
  /** L2: absent means linking is not offered, and nothing about it is shown. */
  link: Schema.optional(LinkOffer),
  /** I11: absent means no choice is offered (not yet sent by the server). */
  storage: Schema.optional(StorageOffer),
})
export type IntakeFormProps = typeof IntakeFormProps.Type

/**
 * Decodes untrusted session data into the form's props. Returns `None` on
 * any mismatch and never says why: a SchemaError message could quote the
 * input.
 */
export const decodeSession = (input: unknown): Option.Option<IntakeFormProps> =>
  Schema.decodeUnknownOption(IntakeFormProps)(input)

/** Why the server refused a field (the localhost 400 body / submit tool result). */
export const FieldProblem = Schema.Literals([
  "too_short",
  "required",
  "too_long",
  "invalid_characters",
  "unexpected",
  "invalid_reference",
  "link_not_allowed",
])
export type FieldProblem = typeof FieldProblem.Type

export const FieldProblems = Schema.Record(Schema.String, FieldProblem)
export type FieldProblems = typeof FieldProblems.Type

/**
 * The result of one submit, as the form understands it.
 *
 * - `Stored`: the values are in the store. `provider` and `storedUntil`
 *   (epoch milliseconds) only when the server's result says so (MCP App);
 *   the localhost reply proves the outcome only, so it carries neither.
 * - `Rejected`: validation failed server-side; nothing was stored.
 * - `Gone`: the session is unknown, used or expired (the server does not say
 *   which, I5). Nothing from this page was stored.
 * - `Exists`: a secret of that name exists and overwriting was not approved.
 * - `Unavailable`: the password manager could not take it (locked, offline).
 * - `NotRunning`: the localhost page could not confirm it was talking to
 *   secrets (no answer, or no valid proof), so it sent nothing (I10).
 * - `Unconfirmed`: the values were (or may have been) sent, but no
 *   trustworthy answer came back: they may or may not be stored.
 * - `Confirming`: a submit with a link was accepted and the token is spent;
 *   it is stored only if the user approves the link prompt in their MCP
 *   client (L1). Final for the form.
 * - `Declined`: the link was not approved (declined, not answered, or the
 *   prompt could not be shown); nothing was stored. MCP App only (the answer
 *   comes back from the same call).
 * - `Failed`: the link approval was given but the store failed; nothing was
 *   stored. MCP App only.
 */
export const SubmitOutcome = Schema.TaggedUnion({
  Stored: {
    provider: Schema.optionalKey(Schema.Literals(PROVIDER_IDS)),
    storedUntil: Schema.optionalKey(Schema.Finite),
  },
  Rejected: { fields: FieldProblems },
  Gone: {},
  Exists: {},
  Unavailable: {},
  NotRunning: {},
  Unconfirmed: {},
  Confirming: {},
  Declined: {},
  Failed: {},
})
export type SubmitOutcome = typeof SubmitOutcome.Type

/** The `status` values of a `secret_submit` result for a submit (`SecretSubmitResult`). */
export const SUBMIT_STATUSES = ["stored", "confirming", "declined", "failed"] as const
export type SubmitStatus = (typeof SUBMIT_STATUSES)[number]

/** The `error` values of a `secret_submit` result (`SecretSubmitResult`). */
export const SUBMIT_ERRORS = ["invalid", "gone", "exists", "unavailable"] as const
export type SubmitError = (typeof SUBMIT_ERRORS)[number]

const StatusBody = Schema.Struct({
  status: Schema.Literals(SUBMIT_STATUSES),
  /** I2, `stored` only: where it was stored and, for a store that expires, until when. */
  provider: Schema.optionalKey(Schema.Literals(PROVIDER_IDS)),
  storedUntil: Schema.optionalKey(Schema.String),
})

/** A UTC ISO-8601 time as `Date.toISOString` writes it. */
const ISO_UTC = /^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d{3})?Z$/

/** `storedUntil` as epoch milliseconds; `undefined` for anything malformed (then not shown). */
const parseStoredUntil = (text: string | undefined): number | undefined => {
  if (text === undefined || !ISO_UTC.test(text)) return undefined
  const ms = Date.parse(text)
  return Number.isFinite(ms) ? ms : undefined
}
const ErrorBody = Schema.Struct({
  error: Schema.Literals(SUBMIT_ERRORS),
  fields: Schema.optionalKey(FieldProblems),
})
const ResponseBody = Schema.Union([StatusBody, ErrorBody])

/**
 * Maps a `secret_submit` result's `structuredContent` (MCP App) to an
 * outcome. Anything unexpected is `Unconfirmed`: the request reached the
 * host, so the values may have been stored.
 */
export const outcomeFromBody = (body: unknown): SubmitOutcome => {
  const decoded = Schema.decodeUnknownOption(ResponseBody)(body)
  if (Option.isNone(decoded)) return SubmitOutcome.cases.Unconfirmed.make({})
  const value = decoded.value
  if ("status" in value) {
    switch (value.status) {
      case "stored": {
        const until = parseStoredUntil(value.storedUntil)
        return SubmitOutcome.cases.Stored.make({
          ...(value.provider === undefined ? {} : { provider: value.provider }),
          ...(until === undefined ? {} : { storedUntil: until }),
        })
      }
      case "confirming":
        return SubmitOutcome.cases.Confirming.make({})
      case "declined":
        return SubmitOutcome.cases.Declined.make({})
      case "failed":
        return SubmitOutcome.cases.Failed.make({})
    }
  }
  switch (value.error) {
    case "invalid":
      return SubmitOutcome.cases.Rejected.make({ fields: value.fields ?? {} })
    case "gone":
      return SubmitOutcome.cases.Gone.make({})
    case "exists":
      return SubmitOutcome.cases.Exists.make({})
    case "unavailable":
      return SubmitOutcome.cases.Unavailable.make({})
  }
}

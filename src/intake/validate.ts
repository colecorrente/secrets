/**
 * Submission parsing and validation (I2, S5, S9, L2, L3). Pure functions,
 * shared by the localhost page and the MCP App submit tool.
 *
 * The agent does not decide whether a field is sensitive: a session carries
 * field names only, and each submitted field carries the user's own choice
 * (`sensitive`, ticked by default in the form). S5 is checked against that
 * choice, and the choice is what the sink stores.
 *
 * A field is either a value, exactly `{ value, sensitive }`, or a link the
 * user chose in the form, exactly `{ reference }` (L2). Nothing else, and no
 * mix: a link is never inferred from a value, and a value that happens to
 * parse as a reference is stored as a value.
 *
 * Values and references are wrapped in `Redacted` as soon as they are taken
 * out of the parsed body. A value is unwrapped here only to measure it, a
 * reference only to hand it to the sink's parser (L3). Nothing in a result or
 * an error derived from these functions contains a value or a reference;
 * field keys are echoed only when they are valid field names (P2).
 */
import { Redacted, Result } from "effect"
import { hasExactKeys, isPlainObject } from "../domain/guards.ts"
import { MAX_FIELDS, MAX_VALUE_LENGTH, MIN_SENSITIVE_LENGTH } from "../domain/limits.ts"
import { FIELD_NAME_PATTERN, type FieldName } from "../domain/names.ts"
import {
  isLinkReferenceText,
  type LinkReference,
  type ReferenceSyntax,
} from "../domain/reference.ts"
import { isWithinExpiry } from "../domain/storage.ts"
import { codePointLength, hasUnsafeText } from "../domain/unicode.ts"
import type { SinkField, SinkLink, StorageChoice, StorageOffer } from "./ports.ts"
import { TOKEN_PATTERN } from "./token.ts"

/**
 * Why a field was refused. Fixed codes; the localhost 400 body and the
 * `secret_submit` result carry them by field name.
 *
 * - `required`: missing, empty, or neither `{ value: string, sensitive: boolean }`
 *   nor `{ reference: string }`.
 * - `too_long`: more than `MAX_VALUE_LENGTH` UTF-16 code units.
 * - `invalid_characters` (S9, I9): contains U+0000, an unpaired surrogate,
 *   or a CR. The form sends a value of several lines in its canonical form
 *   (LF line endings, `domain/lines.ts`) and never a CR; refusing one keeps
 *   other line endings out of the stores whatever the client. LF is
 *   accepted. Nothing is added or removed here.
 * - `too_short` (S5): marked sensitive and shorter than 8 code points.
 * - `unexpected`: a valid field name the session did not ask for.
 * - `invalid_reference` (L3): a link whose reference the sink's syntax refuses.
 * - `link_not_allowed` (L1, L4): a link on a session that does not offer
 *   linking, or a reference outside the allowed vaults.
 */
export type FieldProblem =
  | "too_short"
  | "required"
  | "too_long"
  | "invalid_characters"
  | "unexpected"
  | "invalid_reference"
  | "link_not_allowed"

/** A field submitted as a value, with the user's sensitivity choice. */
export interface SubmittedValue {
  readonly value: Redacted.Redacted<string>
  /** The user's choice in the form (default: sensitive). */
  readonly sensitive: boolean
}

/** A field the user chose to link (L2): the reference as typed, untrimmed. */
export interface SubmittedLink {
  readonly reference: Redacted.Redacted<string>
}

/** One submitted field: a value, or a link the user chose. */
export type SubmittedField = SubmittedValue | SubmittedLink

/**
 * Submitted fields by key. `undefined` means the key was present but its
 * entry was neither `{ value: string, sensitive: boolean }` nor
 * `{ reference: string }`.
 */
export type Submitted = ReadonlyMap<string, SubmittedField | undefined>

export type Validation =
  | {
      readonly _tag: "valid"
      /** Fields stored as typed values. */
      readonly fields: ReadonlyArray<SinkField>
      /** Fields stored as links (L1): stored only after the link approval. */
      readonly links: ReadonlyArray<SinkLink>
    }
  | { readonly _tag: "invalid"; readonly fields: Readonly<Record<string, FieldProblem>> }

const fatalUtf8 = new TextDecoder("utf-8", { fatal: true, ignoreBOM: false })

/** Parses JSON from UTF-8 bytes; `undefined` on any error (the error is discarded). */
export const parseJsonBytes = (body: Uint8Array): unknown => {
  try {
    // V8 quotes the input in `SyntaxError` messages: never let one escape.
    return JSON.parse(fatalUtf8.decode(body))
  } catch {
    return undefined
  }
}

const parseEntry = (entry: unknown): SubmittedField | undefined => {
  if (!isPlainObject(entry)) return undefined
  if (hasExactKeys(entry, ["reference"])) {
    const { reference } = entry
    if (typeof reference !== "string") return undefined
    return { reference: Redacted.make(reference, { label: "intake-reference" }) }
  }
  if (!hasExactKeys(entry, ["value", "sensitive"])) return undefined
  const { value, sensitive } = entry
  if (typeof value !== "string" || typeof sensitive !== "boolean") return undefined
  return { value: Redacted.make(value, { label: "intake" }), sensitive }
}

/** Whether a submitted field is a link the user chose (L2). */
export const isSubmittedLink = (entry: SubmittedField): entry is SubmittedLink =>
  "reference" in entry

/**
 * Parses the `fields` object of a submission:
 * `{ "<field>": { "value": "<text>", "sensitive": <boolean> } | { "reference": "<text>" }, ... }`.
 * Used for the localhost body and for what the in-chat form sealed (I12).
 * Returns `undefined` when `fields` is not an object or has more than twice
 * the field limit of keys; a malformed entry becomes `undefined` in the map
 * (reported as `required` for a known field).
 */
export const parseSubmittedFields = (fields: unknown): Submitted | undefined => {
  if (!isPlainObject(fields)) return undefined
  const entries = Object.entries(fields)
  if (entries.length > MAX_FIELDS * 2) return undefined
  const out = new Map<string, SubmittedField | undefined>()
  for (const [key, entry] of entries) out.set(key, parseEntry(entry))
  return out
}

/**
 * A challenge chosen by the page: 32 random bytes, unpadded base64url. That
 * is exactly a session token's format, so it is the same pattern.
 */
export const CHALLENGE_PATTERN = TOKEN_PATTERN

export interface SubmitBody {
  readonly challenge: string
  readonly fields: Submitted
  /** I11: the storage choice as sent, unchecked (`checkStorage` does that against the session). */
  readonly storage: unknown
}

/**
 * Parses a localhost submit body: exactly
 * `{ "challenge": "<43 base64url>", "fields": { ... }, "storage": ... }`.
 * `storage` is passed on as sent: the session checks it against its offer
 * (I11), so a missing or wrong one is the session's proven `invalid`, which
 * keeps the session open (I1). A body without `storage` parses (with
 * `storage` undefined) for the same reason. Returns `undefined` for anything
 * else (bad UTF-8, bad JSON, wrong shape).
 */
export const parseSubmitBody = (body: Uint8Array): SubmitBody | undefined => {
  const parsed = parseJsonBytes(body)
  if (
    !isPlainObject(parsed) ||
    !(
      hasExactKeys(parsed, ["challenge", "fields", "storage"]) ||
      hasExactKeys(parsed, ["challenge", "fields"])
    )
  ) {
    return undefined
  }
  const { challenge } = parsed
  if (typeof challenge !== "string" || !CHALLENGE_PATTERN.test(challenge)) return undefined
  const fields = parseSubmittedFields(parsed.fields)
  return fields === undefined ? undefined : { challenge, fields, storage: parsed.storage }
}

/** One submit: the field values (already `Redacted`), and the storage choice as sent (I11). */
export interface Submission {
  readonly fields: Submitted
  /** Unchecked: `checkStorage` does that against the session's offer. */
  readonly storage: unknown
}

/**
 * I12: parses what the in-chat form sealed, once it is open: exactly
 * `{ "fields": { ... }, "storage": ... }`, with `fields` and `storage` as in a
 * localhost submit body. `undefined` for anything else.
 */
export const parseSealedBody = (body: Uint8Array): Submission | undefined => {
  const parsed = parseJsonBytes(body)
  if (
    !isPlainObject(parsed) ||
    !(hasExactKeys(parsed, ["fields", "storage"]) || hasExactKeys(parsed, ["fields"]))
  ) {
    return undefined
  }
  const fields = parseSubmittedFields(parsed.fields)
  return fields === undefined ? undefined : { fields, storage: parsed.storage }
}

/**
 * I11: the user's storage choice, checked against the session's offer, or
 * `undefined` for anything else. `storage` is hostile input (whoever holds
 * the token sent it); it is never echoed. Accepted exactly:
 *
 * - `{ "provider": P }` where P is an offered store that does not expire;
 * - `{ "provider": P, "ttlSeconds": N }` where P is an offered store that
 *   expires and N is a whole number of seconds within that store's offered
 *   bounds (`minSeconds..maxSeconds`, inside T4's 60 s..7 days). Any value
 *   in the bounds is accepted: the presets are the form's matter, the
 *   bounds the server's.
 *
 * Anything else, including a missing `storage`, extra keys, a store the
 * session did not offer, a lifetime for a store that does not expire, or a
 * missing, fractional, non-numeric or out-of-bounds one, is `undefined`.
 */
export const checkStorage = (offer: StorageOffer, storage: unknown): StorageChoice | undefined => {
  if (!isPlainObject(storage)) return undefined
  const timed = hasExactKeys(storage, ["provider", "ttlSeconds"])
  if (!timed && !hasExactKeys(storage, ["provider"])) return undefined
  const { provider } = storage
  if (typeof provider !== "string") return undefined
  const store = offer.providers.find((p) => p.id === provider)
  if (store === undefined) return undefined
  if (store.expiry === undefined) {
    return timed ? undefined : { provider: store.id, ttlSeconds: undefined }
  }
  if (!timed) return undefined
  const { ttlSeconds } = storage
  return isWithinExpiry(store.expiry, ttlSeconds) ? { provider: store.id, ttlSeconds } : undefined
}

/**
 * Parses a localhost hello or cancel body: exactly
 * `{ "challenge": "<43 base64url>" }`. Returns the challenge or `undefined`.
 */
export const parseChallengeBody = (body: Uint8Array): string | undefined => {
  const parsed = parseJsonBytes(body)
  if (!isPlainObject(parsed) || !hasExactKeys(parsed, ["challenge"])) return undefined
  const { challenge } = parsed
  return typeof challenge === "string" && CHALLENGE_PATTERN.test(challenge) ? challenge : undefined
}

const valueProblem = (entry: SubmittedValue): FieldProblem | undefined => {
  const value = Redacted.value(entry.value)
  if (value.length === 0) return "required"
  if (value.length > MAX_VALUE_LENGTH) return "too_long"
  if (hasUnsafeText(value) || value.includes("\r")) return "invalid_characters"
  if (entry.sensitive && codePointLength(value) < MIN_SENSITIVE_LENGTH) return "too_short"
  return undefined
}

/**
 * L3: the reference as the sink's syntax parses it (trimmed, grammar and
 * allowlist), or why not. A session that does not offer linking refuses
 * every link (L1). The parser is the provider's; a defect in it refuses too.
 */
const parseLink = (
  entry: SubmittedLink,
  syntax: ReferenceSyntax | undefined,
): Result.Result<LinkReference, FieldProblem> => {
  if (syntax === undefined) return Result.fail("link_not_allowed")
  const text = Redacted.value(entry.reference)
  if (text.length > MAX_VALUE_LENGTH) return Result.fail("invalid_reference")
  try {
    const parsed = syntax.parse(text)
    if (Result.isFailure(parsed)) {
      return Result.fail(
        parsed.failure === "link_not_allowed" ? "link_not_allowed" : "invalid_reference",
      )
    }
    // The brand's outline once more: the parser is the provider's code.
    return isLinkReferenceText(parsed.success)
      ? Result.succeed(parsed.success)
      : Result.fail("invalid_reference")
  } catch {
    return Result.fail("invalid_reference")
  }
}

/**
 * The submitted key set must equal the session's field set. A field the
 * user marked sensitive needs at least 8 code points (S5); a non-sensitive
 * one may be short but not empty. No value may contain NUL or an unpaired
 * surrogate (S9). Unknown keys are `unexpected`; an unknown key that is not
 * even a valid field name makes the submission invalid without being echoed.
 *
 * A link (`{ reference }`) is checked with `links`, the session's syntax
 * (`undefined` when the session does not offer linking: every link is then
 * `link_not_allowed`).
 */
export const validateSubmission = (
  expected: ReadonlyArray<FieldName>,
  submitted: Submitted,
  links?: ReferenceSyntax | undefined,
): Validation => {
  const problems: Record<string, FieldProblem> = Object.create(null)
  let invalid = false
  const known = new Set<string>(expected)
  for (const key of submitted.keys()) {
    if (known.has(key)) continue
    invalid = true
    if (FIELD_NAME_PATTERN.test(key)) problems[key] = "unexpected"
  }
  const fields: Array<SinkField> = []
  const linked: Array<SinkLink> = []
  const refuse = (name: FieldName, problem: FieldProblem) => {
    invalid = true
    problems[name] = problem
  }
  for (const name of expected) {
    const entry = submitted.get(name)
    if (entry === undefined) {
      refuse(name, "required")
      continue
    }
    if (isSubmittedLink(entry)) {
      const parsed = parseLink(entry, links)
      if (Result.isFailure(parsed)) refuse(name, parsed.failure)
      else linked.push({ name, reference: parsed.success })
      continue
    }
    const problem = valueProblem(entry)
    if (problem !== undefined) refuse(name, problem)
    else fields.push({ name, sensitive: entry.sensitive, value: entry.value })
  }
  return invalid ? { _tag: "invalid", fields: problems } : { _tag: "valid", fields, links: linked }
}

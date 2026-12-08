/**
 * The form's own field checks and their wording. Browser code; pure.
 *
 * S5 and S9 mirrored client-side so the user sees a problem before sending:
 * the server is authoritative and repeats every check (`src/intake/validate.ts`).
 * Lengths count code points, as the server does, so a value is never shorter
 * here than there.
 *
 * L2: whether a field's text starts with the link prefix decides whether the
 * form asks the user to choose between linking and storing the text. The
 * check here is only a prefix match and a light reference check; the server
 * parses references strictly (L3). Values are unwrapped here only to be
 * compared, never to be shown or kept.
 *
 * I9: a multi-line field (text of several lines was pasted) is always a
 * value, never a link choice, and is checked in its canonical form
 * (`domain/lines.ts`), which is what the submit sends. A paste of several
 * lines into a field in link mode is refused (a reference is one line): the
 * field keeps its value and shows `reference_one_line` until it is edited
 * again; until then the form does not submit.
 */
import { Redacted } from "effect"
import {
  MAX_REFERENCE_LENGTH,
  MAX_VALUE_LENGTH,
  MIN_SENSITIVE_LENGTH,
} from "../../domain/limits.ts"
import { canonicalValue } from "../../domain/lines.ts"
import { codePointLength, hasUnsafeText } from "../../domain/unicode.ts"
import type { FieldProblem, LinkOffer } from "../session.ts"
import { EMPTY_VALUE, type IntakeFormModel, isSecret } from "./model.ts"
import { LINK_TEXT, MULTILINE_TEXT } from "./text.ts"

/**
 * A problem only the form finds: a field whose link choice is still open
 * (L2), or one in link mode whose last paste was refused for having several
 * lines (I9).
 */
export type ClientProblem = FieldProblem | "undecided" | "reference_one_line"

/** I9: whether `field` is a multi-line field. */
export const isMultilineField = (model: IntakeFormModel, field: string): boolean =>
  model.multiline.includes(field)

/**
 * I9: the value a field is checked and submitted with: a multi-line field's
 * in canonical form (LF line endings, one final LF; single-line again if it
 * was edited down to one line), any other as it is.
 */
export const submittedValue = (
  model: IntakeFormModel,
  field: string,
): Redacted.Redacted<string> => {
  const value = model.values[field] ?? EMPTY_VALUE
  return isMultilineField(model, field)
    ? Redacted.make(canonicalValue(Redacted.value(value)))
    : value
}

/** The client-side check for one stored value: `undefined` when it passes. */
export const checkField = (
  secret: boolean,
  value: Redacted.Redacted<string>,
): FieldProblem | undefined => {
  const raw = Redacted.value(value)
  if (raw.length === 0) return "required"
  if (raw.length > MAX_VALUE_LENGTH) return "too_long"
  if (hasUnsafeText(raw)) return "invalid_characters"
  if (secret && codePointLength(raw) < MIN_SENSITIVE_LENGTH) return "too_short"
  return undefined
}

const ASCII_EDGE_SPACE = /^[\t\n\v\f\r ]+|[\t\n\v\f\r ]+$/g
const PRINTABLE_ASCII = /^[\x20-\x7E]*$/

const trimAscii = (text: string): string => text.replace(ASCII_EDGE_SPACE, "")

/** ASCII-only lowercasing: no locale rules, no non-ASCII case mappings. */
const asciiLower = (text: string): string =>
  text.replace(/[A-Z]/g, (c) => String.fromCharCode(c.charCodeAt(0) + 32))

const startsWithPrefix = (text: string, prefix: string): boolean =>
  asciiLower(trimAscii(text).slice(0, prefix.length)) === prefix

/**
 * L2: whether the text starts with the provider's reference prefix (after
 * trimming ASCII whitespace, ASCII case-insensitive), so the form must ask
 * the user what it is. Always `false` without a link offer.
 */
export const matchesLinkPrefix = (
  link: LinkOffer | undefined,
  value: Redacted.Redacted<string>,
): boolean => link !== undefined && startsWithPrefix(Redacted.value(value), link.prefix)

/** The client-side check for a reference: `undefined` when it may be sent. */
export const checkReference = (
  link: LinkOffer,
  value: Redacted.Redacted<string>,
): FieldProblem | undefined => {
  const text = trimAscii(Redacted.value(value))
  if (text.length === 0) return "required"
  if (
    !PRINTABLE_ASCII.test(text) ||
    text.length > MAX_REFERENCE_LENGTH ||
    text.length <= link.prefix.length ||
    !startsWithPrefix(text, link.prefix)
  ) {
    return "invalid_reference"
  }
  return undefined
}

/**
 * How a field is handled now (L2):
 *
 * - `plain`: no link offer, or the text does not start with the prefix;
 * - `undecided`: it does and the user has not chosen (no default);
 * - `value`: the user chose to store the text;
 * - `link`: the user chose to link.
 */
export type FieldMode = "plain" | "undecided" | "value" | "link"

export const fieldMode = (
  link: LinkOffer | undefined,
  model: IntakeFormModel,
  field: string,
): FieldMode => {
  // I9: a reference is one line, so a multi-line field is always a value.
  if (isMultilineField(model, field)) return "plain"
  if (!matchesLinkPrefix(link, model.values[field] ?? EMPTY_VALUE)) return "plain"
  return model.mode[field] ?? "undecided"
}

/** Everything the form checks for one field before a submit. */
export const checkEntry = (
  link: LinkOffer | undefined,
  model: IntakeFormModel,
  field: string,
): ClientProblem | undefined => {
  if (model.refusedPaste.includes(field)) return "reference_one_line"
  const value = submittedValue(model, field)
  const mode = fieldMode(link, model, field)
  switch (mode) {
    case "undecided":
      return "undecided"
    case "link":
      // `fieldMode` is `link` only with an offer.
      return link === undefined ? "undecided" : checkReference(link, value)
    case "plain":
    case "value":
      return checkField(isSecret(model, field), value)
  }
}

/** What the form says about a problem, whether the client or the server found it. */
export const problemText = (problem: ClientProblem): string => {
  switch (problem) {
    case "required":
      return "Enter a value."
    case "too_short":
      return `Use at least ${MIN_SENSITIVE_LENGTH} characters: shorter secrets can't be masked safely. If this value isn't secret (a username, say), untick Secret.`
    case "too_long":
      return "This value is too long."
    case "invalid_characters":
      return "This value contains a character that can't be stored safely (a null character or a broken Unicode character). Remove it and try again."
    case "unexpected":
      return "This field wasn't expected. Ask the agent to start a new request."
    case "invalid_reference":
      return LINK_TEXT.invalidReference
    case "link_not_allowed":
      return LINK_TEXT.linkNotAllowed
    case "undecided":
      return LINK_TEXT.undecided
    case "reference_one_line":
      return MULTILINE_TEXT.referenceOneLine
  }
}

/**
 * The problem a field shows now: a server rejection, else the client check
 * once the user has left the field or tried to submit.
 */
export const shownProblem = (
  link: LinkOffer | undefined,
  model: IntakeFormModel,
  field: string,
): ClientProblem | undefined => {
  // Shown at once: the user just pasted, and nothing visible changed.
  if (model.refusedPaste.includes(field)) return "reference_one_line"
  const rejected = model.rejected[field]
  if (rejected !== undefined) return rejected
  if (!model.attempted && !model.touched.includes(field)) return undefined
  return checkEntry(link, model, field)
}

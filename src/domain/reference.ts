/**
 * Links (L1-L4): a secret field that reads a field of an existing item
 * elsewhere in the password manager, named by a provider's own reference
 * syntax (1Password: `op://vault/item/field`).
 *
 * This module is provider-neutral and server-only (not in the browser
 * bundles): the brand every parsed reference carries, and the shape of a
 * provider's syntax. Each provider parses its own references
 * (`provider/onepassword/reference.ts`), applying its allowlist (L4).
 *
 * A reference is hostile display input (L3): whoever can write the vault can
 * write one. It is shown only in approval prompts, never in a tool result, an
 * error or a log line.
 */
import { type Result, Schema } from "effect"
import { MAX_REFERENCE_LENGTH } from "./limits.ts"

/** Printable ASCII, no space at either end. */
export const REFERENCE_TEXT_PATTERN = /^[\x21-\x7E](?:[\x20-\x7E]*[\x21-\x7E])?$/

/** A provider's reference prefix: a URL scheme followed by `://`. */
export const REFERENCE_PREFIX_PATTERN = /^[a-z][a-z0-9+.-]{0,15}:\/\/$/

/**
 * A reference that a provider's parser accepted (L3). The brand alone checks
 * only the outline (printable ASCII, no edge spaces, at most
 * `MAX_REFERENCE_LENGTH`); providers re-parse it at their boundary.
 */
export const LinkReference = Schema.String.check(
  Schema.isPattern(REFERENCE_TEXT_PATTERN, { message: "not a valid reference" }),
  Schema.isMaxLength(MAX_REFERENCE_LENGTH, { message: "not a valid reference" }),
).pipe(Schema.brand("LinkReference"))
export type LinkReference = typeof LinkReference.Type

/** Why a reference was refused: bad syntax, or outside the allowlist (L4). */
export type LinkRefusal = "invalid_reference" | "link_not_allowed"

/** A provider's reference syntax (`SecretProviderService.references`). */
export interface ReferenceSyntax {
  /** Fixed text naming the syntax, e.g. "1Password secret reference". */
  readonly label: string
  /** Matches `REFERENCE_PREFIX_PATTERN`, e.g. "op://". */
  readonly prefix: string
  /** Fixed example, e.g. "op://Private/npm/token". */
  readonly example: string
  /**
   * Pure. Trims surrounding ASCII whitespace, checks the full grammar and the
   * allowlist, and returns the canonical reference. Never quotes its input.
   */
  readonly parse: (text: string) => Result.Result<LinkReference, LinkRefusal>
}

/** ASCII whitespace as WHATWG defines it: TAB, LF, FF, CR, SPACE. */
const isAsciiWhitespace = (c: number) =>
  c === 0x09 || c === 0x0a || c === 0x0c || c === 0x0d || c === 0x20

/** Trim ASCII whitespace only (`String.prototype.trim` also trims Unicode spaces). */
export const trimAsciiWhitespace = (text: string): string => {
  let start = 0
  let end = text.length
  while (start < end && isAsciiWhitespace(text.charCodeAt(start))) start++
  while (end > start && isAsciiWhitespace(text.charCodeAt(end - 1))) end--
  return text.slice(start, end)
}

const isLinkReference = Schema.is(LinkReference)

/** Whether `u` is a well-formed `LinkReference` (outline only; not a provider parse). */
export const isLinkReferenceText = (u: unknown): u is LinkReference => isLinkReference(u)

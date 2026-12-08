/**
 * 1Password secret references for links (L3, L4). Pure; server-only.
 *
 * Grammar: `op://VAULT/ITEM/FIELD` or `op://VAULT/ITEM/SECTION/FIELD`, where
 * each segment is 1 to 100 characters of `[A-Za-z0-9 _.-]`, starts with
 * neither a space nor `-`, ends without a space, holds no two spaces in a
 * row (a doubled space reads like one in a prompt, so `deploy  key` could
 * pass for `deploy key`; such an item is named by its ID), and is not made
 * only of dots. Surrounding ASCII whitespace is trimmed and the scheme is matched
 * without regard to case (the canonical form is lowercase `op://`); the whole
 * is at most `MAX_REFERENCE_LENGTH`. There is no query (`?attribute=otp`),
 * fragment or percent-escape: `?`, `#`, `%`, `=`, `,` and `/` inside a
 * segment are outside the charset.
 *
 * The vault must be one of the link vaults the user configured
 * (`SECRETS_LINK_VAULTS`) and never the configured vault itself (L4).
 *
 * What reaches `op` argv (P3): the vault as the value of `--vault` (only
 * through a `LinkVault`, which only this module constructs) and the field as
 * `label=<field>`, one argv element. The item segment is matched against the
 * vault's listing, and the positional is the matching item's ID; the section
 * never reaches argv.
 */
import { Result } from "effect"
import { MAX_REFERENCE_LENGTH } from "../../domain/limits.ts"
import {
  type LinkReference,
  type LinkRefusal,
  type ReferenceSyntax,
  trimAsciiWhitespace,
} from "../../domain/reference.ts"

/**
 * Vault names come from the user's configuration, not the agent, but are
 * still checked: they end up in argv.
 */
export const VAULT_NAME_PATTERN = /^[^\s\-/\\\p{Cc}][^/\\\p{Cc}]{0,99}$/u

export const OP_REFERENCE_PREFIX = "op://"

const SEGMENT_PATTERN = /^[A-Za-z0-9_.-](?:[A-Za-z0-9 _.-]{0,98}[A-Za-z0-9_.-])?$/

const isSegment = (s: string): boolean =>
  SEGMENT_PATTERN.test(s) && !s.startsWith("-") && !s.includes("  ") && !/^\.+$/.test(s)

/** Whether a configured link vault can be named by a reference at all. */
export const isLinkableVaultName = (name: string): boolean =>
  VAULT_NAME_PATTERN.test(name) && isSegment(name)

const sameVaultName = (a: string, b: string) => a.toLowerCase() === b.toLowerCase()

const TOKEN: unique symbol = Symbol("secrets/onepassword/LinkVault")

/**
 * A vault a link may read (L4): only `parseOpReference` constructs one, after
 * the allowlist check, so `itemCommand` cannot be handed an arbitrary vault.
 */
export class LinkVault {
  readonly kind = "link" as const
  readonly name: string
  constructor(token: typeof TOKEN, name: string) {
    if (token !== TOKEN) throw new Error("LinkVault is constructed by the parser only")
    this.name = name
  }
}

export interface OpLinkPolicy {
  /** `SECRETS_VAULT`: never a link target. */
  readonly configuredVault: string
  /** `SECRETS_LINK_VAULTS`: the only vaults a link may point into. */
  readonly linkVaults: ReadonlyArray<string>
}

export interface ParsedOpReference {
  /** Canonical text: what is stored, shown and compared (C4). */
  readonly reference: LinkReference
  readonly vault: LinkVault
  readonly item: string
  readonly section: string | undefined
  readonly field: string
}

/** Parse untrusted text (typed by the user, or read back from a tag). Never quotes it. */
export const parseOpReference = (
  text: string,
  policy: OpLinkPolicy,
): Result.Result<ParsedOpReference, LinkRefusal> => {
  if (typeof text !== "string") return Result.fail("invalid_reference")
  const trimmed = trimAsciiWhitespace(text)
  if (trimmed.length > MAX_REFERENCE_LENGTH) return Result.fail("invalid_reference")
  if (trimmed.slice(0, OP_REFERENCE_PREFIX.length).toLowerCase() !== OP_REFERENCE_PREFIX) {
    return Result.fail("invalid_reference")
  }
  const segments = trimmed.slice(OP_REFERENCE_PREFIX.length).split("/")
  if (segments.length !== 3 && segments.length !== 4) return Result.fail("invalid_reference")
  if (!segments.every(isSegment)) return Result.fail("invalid_reference")
  const [vault, item, a, b] = segments as [string, string, string, string | undefined]
  if (!VAULT_NAME_PATTERN.test(vault)) return Result.fail("invalid_reference")
  if (sameVaultName(vault, policy.configuredVault)) return Result.fail("link_not_allowed")
  if (!policy.linkVaults.includes(vault)) return Result.fail("link_not_allowed")
  const reference = `${OP_REFERENCE_PREFIX}${segments.join("/")}` as LinkReference
  return Result.succeed({
    reference,
    vault: new LinkVault(TOKEN, vault),
    item,
    section: b === undefined ? undefined : a,
    field: b === undefined ? a : b,
  })
}

/** The syntax `OnePassword` declares, or `undefined` when no link vault is configured. */
export const opReferenceSyntax = (policy: OpLinkPolicy): ReferenceSyntax | undefined =>
  policy.linkVaults.length === 0
    ? undefined
    : {
        label: "1Password secret reference",
        prefix: OP_REFERENCE_PREFIX,
        example: "op://Private/npm/token",
        parse: (text) => Result.map(parseOpReference(text, policy), (p) => p.reference),
      }

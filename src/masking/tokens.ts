/**
 * The replacement token `[secret:LABEL]` and the rules that keep it from
 * completing a pattern (S2): output is unmatched input plus tokens, so a
 * pattern must never be finishable by the bytes of a token next to it.
 *
 * Patterns are plaintext. Nothing in this file may log, print or throw one.
 */
import { ascii, indexOfBytes, startsWithAt } from "./bytes.ts"
import { MIN_PATTERN_BYTES } from "./patterns.ts"

/** Allowed characters of a token label (it is printed in output, so it must be inert). */
export const LABEL_PATTERN = /^[A-Za-z0-9_][A-Za-z0-9_.-]{0,127}$/

export const isValidMaskLabel = (label: string): boolean => LABEL_PATTERN.test(label)

export const tokenFor = (label: string): string => `[secret:${label}]`

export const tokenBytes = (label: string): Uint8Array => ascii(tokenFor(label))

const OPEN_BRACKET = 0x5b
const CLOSE_BRACKET = 0x5d

/**
 * Longest k >= 1 such that the first k bytes of `p` equal the last k bytes of
 * some token (0 if none).
 */
const tokenSuffixPrefixLength = (p: Uint8Array, tokens: ReadonlyArray<Uint8Array>): number => {
  let best = 0
  for (const t of tokens) {
    const max = Math.min(t.length, p.length)
    for (let k = max; k > best; k--) {
      if (startsWithAt(t, t.length - k, p.subarray(0, k))) {
        best = k
        break
      }
    }
  }
  return best
}

/** Longest k >= 1 such that the last k bytes of `p` equal the first k bytes of some token. */
const tokenPrefixSuffixLength = (p: Uint8Array, tokens: ReadonlyArray<Uint8Array>): number => {
  let best = 0
  for (const t of tokens) {
    const max = Math.min(t.length, p.length)
    for (let k = max; k > best; k--) {
      if (startsWithAt(p, p.length - k, t.subarray(0, k))) {
        best = k
        break
      }
    }
  }
  return best
}

const hasBracket = (p: Uint8Array): boolean => p.includes(OPEN_BRACKET) || p.includes(CLOSE_BRACKET)

export type TrimResult =
  | { readonly _tag: "Ok"; readonly bytes: Uint8Array }
  | { readonly _tag: "Collision" }

/**
 * Make a pattern safe against the replacement token.
 *
 * The masker's output is input bytes that matched nothing, plus tokens. A
 * pattern occurrence in the output that touches a token must (1) start with
 * the tail of a token, (2) end with the head of a token, (3) contain a whole
 * token, or (4) lie inside a token. (1) and (2) are removed by stripping such
 * edges off the pattern: masking the stripped core masks every occurrence of
 * the full pattern, and the core can no longer be completed by a token. (3)
 * and (4), and a core shorter than `MIN_PATTERN_BYTES`, are collisions: the
 * pattern cannot be masked soundly.
 *
 * Only forms that can contain `[` or `]` (raw, JSON-escaped, lines, windows,
 * percent-literal variants) ever change here; base64, hex and percent forms
 * cannot overlap a token's edges.
 */
export const trimForTokens = (
  pattern: Uint8Array,
  tokens: ReadonlyArray<Uint8Array>,
): TrimResult => {
  let p = pattern
  // Every suffix of a token ends with `]` and every prefix starts with `[`, so
  // a pattern without brackets has no edge to strip (the common case: base64,
  // hex, percent forms and most values).
  if (!hasBracket(p)) {
    if (p.length < MIN_PATTERN_BYTES) return { _tag: "Collision" }
    for (const t of tokens) if (indexOfBytes(t, p) !== -1) return { _tag: "Collision" }
    return { _tag: "Ok", bytes: p }
  }
  for (;;) {
    const head = tokenSuffixPrefixLength(p, tokens)
    if (head > 0) {
      p = p.subarray(head)
      continue
    }
    const tail = tokenPrefixSuffixLength(p, tokens)
    if (tail > 0) {
      p = p.subarray(0, p.length - tail)
      continue
    }
    break
  }
  if (p.length < MIN_PATTERN_BYTES) return { _tag: "Collision" }
  const bracket = hasBracket(p)
  for (const t of tokens) {
    // A pattern without `[` cannot contain a whole token.
    if ((bracket && indexOfBytes(p, t) !== -1) || indexOfBytes(t, p) !== -1) {
      return { _tag: "Collision" }
    }
  }
  return { _tag: "Ok", bytes: p }
}

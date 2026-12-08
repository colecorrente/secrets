/**
 * Values of several lines (a PEM or OpenSSH private key, a JSON key file, a
 * certificate chain): the one canonical form the form, `secrets add` and the
 * tests store them in (I9, T9). Pure; no Effect import, so the browser
 * bundles can use it.
 *
 * - A value is **multi-line** when, once its trailing line breaks (CR, LF)
 *   are removed, it still has a CR or LF.
 * - A single-line value loses its trailing line breaks (a copied line's own)
 *   and nothing else.
 * - A multi-line value has every CR LF and every lone CR turned into LF, and
 *   ends with exactly one LF (OpenSSH refuses a key file without a final
 *   line break). Nothing else changes: no trimming of spaces, no Unicode
 *   normalisation, inner blank lines kept.
 *
 * Every function looks at the text only to answer; none keeps, logs or
 * throws it. Loops instead of a trailing `/[\r\n]+$/`, which backtracks
 * quadratically on a long run of line breaks before other text.
 */

const CR = 13
const LF = 10

const isLineBreakAt = (text: string, i: number): boolean => {
  const c = text.charCodeAt(i)
  return c === CR || c === LF
}

/** `text` without its trailing CR and LF characters. */
const withoutTrailingLineBreaks = (text: string): string => {
  let end = text.length
  while (end > 0 && isLineBreakAt(text, end - 1)) end--
  return text.slice(0, end)
}

const hasLineBreak = (text: string): boolean => {
  for (let i = 0; i < text.length; i++) if (isLineBreakAt(text, i)) return true
  return false
}

/** Whether `value` has a line break before its trailing ones. */
export const isMultiline = (value: string): boolean =>
  hasLineBreak(withoutTrailingLineBreaks(value))

/**
 * The form a value is stored in: single-line without trailing line breaks;
 * multi-line with LF line endings and exactly one final LF. Idempotent.
 */
export const canonicalValue = (value: string): string => {
  const body = withoutTrailingLineBreaks(value)
  if (!hasLineBreak(body)) return body
  return `${body.replace(/\r\n?/g, "\n")}\n`
}

/**
 * The number of lines of the canonical value, for display only: 0 for an
 * empty value, 1 for a single-line one, otherwise the number of LFs.
 */
export const lineCount = (value: string): number => {
  const canonical = canonicalValue(value)
  if (canonical === "") return 0
  let lines = 0
  for (let i = 0; i < canonical.length; i++) if (canonical.charCodeAt(i) === LF) lines++
  return Math.max(lines, 1)
}

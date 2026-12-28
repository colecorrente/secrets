/**
 * What forms of a secret value the masker looks for (S2): the constants that
 * bound them, and `rawPatterns`, the list of forms per value. How each form is
 * written lives in `encodings.ts`; how a form is kept safe from the
 * replacement token lives in `tokens.ts`.
 *
 * Everything here handles plaintext. Nothing in this file may log, print or
 * throw a pattern: callers get bytes back and keep them inside the masker.
 */
import { MIN_SENSITIVE_LENGTH } from "../domain/limits.ts"
import { codePointLength } from "../domain/unicode.ts"
import { ascii, concat, utf8 } from "./bytes.ts"
import {
  base64Parts,
  base64Strings,
  hexOf,
  isFormUnreserved,
  isUriUnreserved,
  percentEncode,
  percentLiteralVariants,
  spaceAsPlus,
  trimAscii,
  wrap,
} from "./encodings.ts"

/** S5: values shorter than this many characters (code points) are not maskable. */
export const MIN_MASKABLE_LENGTH = MIN_SENSITIVE_LENGTH

/** Patterns shorter than this many bytes are never used (they would mask ordinary text). */
export const MIN_PATTERN_BYTES = 8

/**
 * Lines of a multi-line value are masked on their own when they are at least
 * this many bytes long after trimming surrounding whitespace, so a value that
 * a tool reprints with different line breaks (`echo $KEY` unquoted, JSON with
 * `\n`, CRLF) is still covered line by line.
 */
export const LINE_MIN_BYTES = 16

/**
 * Values at least this many bytes long also have every window of
 * `WINDOW_BYTES` bytes masked, at every byte offset (not only at character
 * boundaries), so a long partial copy (a truncated print such as
 * `head -c 16`, a reflowed PEM line) is caught too. A window may start or end
 * inside a multi-byte character; the masker then widens the masked region to
 * whole characters (see `Masker.ts`), so masked valid UTF-8 stays valid.
 */
export const WINDOW_MIN_VALUE_BYTES = 24
export const WINDOW_BYTES = 16

/**
 * S2 percent view: a value that itself contains `%XX` sequences is also
 * searched with every combination of those sequences decoded, so a print that
 * escapes some other byte and leaves the value's own `%XX` literal (which the
 * percent-decoded view of the output decodes) is found. Only for values with
 * at most this many `%XX` sequences (2^n variants).
 */
export const MAX_PERCENT_LITERALS = 4

/** Line widths at which common tools wrap base64 (`base64`: 76, `openssl base64`/PEM: 64). */
export const BASE64_WRAP_WIDTHS: ReadonlyArray<number> = [76, 64]
/** `xxd -p` wraps hex at 60 characters. */
export const HEX_WRAP_WIDTH = 60

/**
 * Whether a form is required by S2 (a collision with the token makes the
 * value unmaskable) or an extra (dropped quietly when it collides).
 */
export type FormClass = "required" | "extra"

export interface Pattern {
  readonly form: string
  readonly cls: FormClass
  readonly bytes: Uint8Array
  /** Searched in the output as is. */
  readonly main: boolean
  /** Searched in the percent-decoded view of the output. */
  readonly percent: boolean
  /** Searched in the JSON-unescaped view of the output. */
  readonly json: boolean
  /** Searched in the percent-decoded view, JSON-unescaped. */
  readonly percentJson: boolean
}

type Views = Pick<Pattern, "main" | "percent" | "json" | "percentJson">
const MAIN_ONLY: Views = { main: true, percent: false, json: false, percentJson: false }
const TEXT: Views = { main: true, percent: true, json: true, percentJson: true }
const MAIN_AND_JSON: Views = { main: true, percent: false, json: true, percentJson: false }
const PERCENT_ONLY: Views = { main: false, percent: true, json: false, percentJson: false }
const FORM: Views = { main: false, percent: true, json: false, percentJson: true }

/**
 * All S2 forms (and the extras documented above) of one value, before token
 * collision handling. Patterns may repeat; the caller dedupes.
 */
export const rawPatterns = (value: string): ReadonlyArray<Pattern> => {
  const out: Array<Pattern> = []
  const add = (form: string, cls: FormClass, bytes: Uint8Array, views: Views = MAIN_ONLY) => {
    out.push({ form, cls, bytes, ...views })
  }

  const trimmed = trimAscii(value)
  const variants: Array<{ readonly text: string; readonly cls: FormClass; readonly tag: string }> =
    [{ text: value, cls: "required", tag: "" }]
  if (trimmed !== value && codePointLength(trimmed) >= MIN_MASKABLE_LENGTH) {
    variants.push({ text: trimmed, cls: "extra", tag: "trimmed-" })
  }

  for (const { text, cls, tag } of variants) {
    const data = utf8(text)
    add(`${tag}raw`, cls, data, TEXT)
    // Encoders differ in which characters they leave alone and in the case of
    // the hex; the percent-decoded view makes them all equal but for a space,
    // which form-urlencoding writes as `+` (and a `+` of the value as `%2B`).
    const form = text.includes(" ") ? [spaceAsPlus(data)] : []
    for (const v of form) add(`${tag}form`, cls, v, FORM)
    for (const printed of [data, ...form]) {
      for (const v of percentLiteralVariants(printed, MAX_PERCENT_LITERALS)) {
        add(`${tag}percent-literal`, "extra", v, PERCENT_ONLY)
      }
    }

    const json = JSON.stringify(text).slice(1, -1)
    if (json !== text) add(`${tag}json-escaped`, cls, utf8(json))

    for (const withNewline of [false, true]) {
      const input = withNewline ? concat([data, ascii("\n")]) : data
      const nl = withNewline ? "+newline" : ""
      for (const url of [false, true]) {
        const name = url ? "base64url" : "base64"
        for (const offset of [0, 1, 2] as const) {
          for (const s of base64Strings(base64Parts(input, offset, url))) {
            add(`${tag}${name}@${offset}${nl}`, cls, ascii(s))
          }
        }
      }
      // Line-wrapped base64 of the value at the start of the encoded input.
      const p = base64Parts(input, 0, false)
      for (const width of BASE64_WRAP_WIDTHS) {
        for (const s of [p.core, p.core + p.trail, p.core + p.end, p.core + p.end + p.pad]) {
          if (s.length > width)
            add(`${tag}base64-wrap${width}${nl}`, "extra", ascii(wrap(s, width)))
        }
      }
    }

    const hex = hexOf(data)
    add(`${tag}hex-lower`, cls, ascii(hex))
    add(`${tag}hex-upper`, cls, ascii(hex.toUpperCase()))
    if (hex.length > HEX_WRAP_WIDTH)
      add(`${tag}hex-wrap`, "extra", ascii(wrap(hex, HEX_WRAP_WIDTH)))

    // The percent-decoded view finds these too, but not behind a stray `%`,
    // which it reads as an escape with the first two characters (`%ab`).
    add(`${tag}percent`, cls, ascii(percentEncode(data, isUriUnreserved, true)))
    add(`${tag}percent-lower`, cls, ascii(percentEncode(data, isUriUnreserved, false)))
    add(`${tag}percent-all-upper`, cls, ascii(percentEncode(data, () => false, true)))
    add(`${tag}percent-all-lower`, cls, ascii(percentEncode(data, () => false, false)))
    add(`${tag}form-urlencoded`, cls, ascii(percentEncode(data, isFormUnreserved, true, true)))
  }

  const data = utf8(value)
  if (value.includes("\n")) {
    for (const line of value.split("\n")) {
      const t = trimAscii(line)
      const bytes = utf8(t)
      if (bytes.length >= LINE_MIN_BYTES) add("line", "extra", bytes, MAIN_AND_JSON)
    }
  }

  if (data.length >= WINDOW_MIN_VALUE_BYTES) {
    for (let i = 0; i + WINDOW_BYTES <= data.length; i++) {
      add("window", "extra", data.subarray(i, i + WINDOW_BYTES), MAIN_AND_JSON)
    }
  }

  return out
}

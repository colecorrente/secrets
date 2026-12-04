/**
 * The byte patterns that reveal a secret value (S2), and the rules that keep
 * the replacement token from completing one of them.
 *
 * Everything here handles plaintext. Nothing in this file may log, print or
 * throw a pattern: callers get bytes back and keep them inside the masker.
 */

/** S5: values shorter than this many characters (code points) are not maskable. */
export const MIN_MASKABLE_LENGTH = 8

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
 * Values at least this many bytes long also have every char-aligned window of
 * `WINDOW_BYTES` bytes masked, so a long partial copy (a truncated print, a
 * reflowed PEM line) is caught too.
 */
export const WINDOW_MIN_VALUE_BYTES = 24
export const WINDOW_BYTES = 16

/** Line widths at which common tools wrap base64 (`base64`: 76, `openssl base64`/PEM: 64). */
export const BASE64_WRAP_WIDTHS: ReadonlyArray<number> = [76, 64]
/** `xxd -p` wraps hex at 60 characters. */
export const HEX_WRAP_WIDTH = 60

/** Allowed characters of a token label (it is printed in output, so it must be inert). */
export const LABEL_PATTERN = /^[A-Za-z0-9_][A-Za-z0-9_.-]{0,127}$/

export const tokenFor = (label: string): string => `[secret:${label}]`

/**
 * Whether a form is required by S2 (a collision with the token makes the
 * value unmaskable) or an extra (dropped quietly when it collides).
 */
export type FormClass = "required" | "extra"

export interface Pattern {
  readonly form: string
  readonly cls: FormClass
  readonly bytes: Uint8Array
  /** Also searched in the percent-decoded view of the output. */
  readonly percentView: boolean
}

const encoder = new TextEncoder()
const utf8 = (s: string): Uint8Array => encoder.encode(s)
const ascii = (s: string): Uint8Array => {
  const out = new Uint8Array(s.length)
  for (let i = 0; i < s.length; i++) out[i] = s.charCodeAt(i)
  return out
}

const concat = (...parts: ReadonlyArray<Uint8Array>): Uint8Array => {
  let n = 0
  for (const p of parts) n += p.length
  const out = new Uint8Array(n)
  let o = 0
  for (const p of parts) {
    out.set(p, o)
    o += p.length
  }
  return out
}

const B64_STD = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/"
const B64_URL = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_"

/**
 * The parts of `base64(prefix ++ data ++ suffix)` that depend only on `data`
 * when `data` starts `offset` bytes after a 3-byte group boundary.
 *
 * - `core`: the 4-character groups whose 3 bytes all lie inside `data`.
 * - `lead`: characters of the group before `core` whose 6 bits come only from
 *   `data` (2 for offset 1, 1 for offset 2).
 * - `trail`: the same after `core` (1 or 2 characters).
 * - `end`/`pad`: when `data` is the end of the encoded input, the whole final
 *   partial group and its `=` padding.
 */
export interface Base64Parts {
  readonly lead: string
  readonly core: string
  readonly trail: string
  readonly end: string
  readonly pad: string
}

export const base64Parts = (data: Uint8Array, offset: 0 | 1 | 2, url: boolean): Base64Parts => {
  const alphabet = url ? B64_URL : B64_STD
  const total = offset + data.length
  const byteAt = (i: number): number => {
    const j = i - offset
    return j >= 0 && j < data.length ? (data[j] as number) : 0
  }
  const groups = Math.ceil(total / 3)
  const chars: Array<string> = []
  for (let g = 0; g < groups; g++) {
    const n = (byteAt(3 * g) << 16) | (byteAt(3 * g + 1) << 8) | byteAt(3 * g + 2)
    chars.push(
      alphabet[(n >> 18) & 63] as string,
      alphabet[(n >> 12) & 63] as string,
      alphabet[(n >> 6) & 63] as string,
      alphabet[n & 63] as string,
    )
  }
  // Source bytes of character j of a group starting at byte b.
  const sources = (index: number): ReadonlyArray<number> => {
    const b = 3 * Math.floor(index / 4)
    switch (index % 4) {
      case 0:
        return [b]
      case 1:
        return [b, b + 1]
      case 2:
        return [b + 1, b + 2]
      default:
        return [b + 2]
    }
  }
  const inData = (i: number) => i >= offset && i < total
  const determined = (index: number) => sources(index).every(inData)
  const firstFull = Math.ceil(offset / 3)
  const fullEnd = Math.floor(total / 3)
  const coreStart = firstFull * 4
  const coreEnd = Math.max(coreStart, fullEnd * 4)
  let leadStart = coreStart
  while (leadStart > 0 && determined(leadStart - 1)) leadStart--
  let trailEnd = coreEnd
  while (trailEnd < chars.length && determined(trailEnd)) trailEnd++
  const rest = total % 3
  const endChars = rest === 0 ? 0 : rest + 1
  return {
    lead: chars.slice(leadStart, coreStart).join(""),
    core: chars.slice(coreStart, coreEnd).join(""),
    trail: chars.slice(coreEnd, trailEnd).join(""),
    end: chars.slice(coreEnd, coreEnd + endChars).join(""),
    pad: rest === 0 ? "" : "=".repeat(3 - rest),
  }
}

/** Every combination of the determined parts, so whichever subset is printed is found. */
const base64Strings = (p: Base64Parts): ReadonlyArray<string> => {
  const out = new Set<string>()
  for (const lead of ["", p.lead]) {
    out.add(lead + p.core)
    out.add(lead + p.core + p.trail)
    out.add(lead + p.core + p.end)
    out.add(lead + p.core + p.end + p.pad)
  }
  return [...out]
}

const wrap = (s: string, width: number): string => {
  const lines: Array<string> = []
  for (let i = 0; i < s.length; i += width) lines.push(s.slice(i, i + width))
  return lines.join("\n")
}

const HEX = "0123456789abcdef"
const hexOf = (data: Uint8Array): string => {
  let s = ""
  for (const b of data) s += (HEX[b >> 4] as string) + (HEX[b & 15] as string)
  return s
}

const isAlnum = (b: number) =>
  (b >= 0x30 && b <= 0x39) || (b >= 0x41 && b <= 0x5a) || (b >= 0x61 && b <= 0x7a)

/** encodeURIComponent's unreserved set: A-Z a-z 0-9 - _ . ! ~ * ' ( ) */
const isUriUnreserved = (b: number) => isAlnum(b) || "-_.!~*'()".includes(String.fromCharCode(b))
/** application/x-www-form-urlencoded (URLSearchParams): A-Z a-z 0-9 * - . _ */
const isFormUnreserved = (b: number) => isAlnum(b) || "*-._".includes(String.fromCharCode(b))

const percentEncode = (
  data: Uint8Array,
  keep: (b: number) => boolean,
  upper: boolean,
  spaceAsPlus = false,
): string => {
  let s = ""
  for (const b of data) {
    if (spaceAsPlus && b === 0x20) s += "+"
    else if (keep(b)) s += String.fromCharCode(b)
    else {
      const h = (HEX[b >> 4] as string) + (HEX[b & 15] as string)
      s += `%${upper ? h.toUpperCase() : h}`
    }
  }
  return s
}

/** Byte offsets of UTF-8 character starts in `data` (plus `data.length`). */
const charBoundaries = (data: Uint8Array): ReadonlyArray<number> => {
  const out: Array<number> = []
  for (let i = 0; i < data.length; i++) {
    if (((data[i] as number) & 0xc0) !== 0x80) out.push(i)
  }
  out.push(data.length)
  return out
}

const isSpace = (c: string) => c === " " || c === "\t" || c === "\r" || c === "\n"

/** Trailing/leading ASCII whitespace removed; non-ASCII whitespace is kept on purpose. */
const trimAscii = (s: string): string => {
  let a = 0
  let b = s.length
  while (a < b && isSpace(s[a] as string)) a++
  while (b > a && isSpace(s[b - 1] as string)) b--
  return s.slice(a, b)
}

/**
 * All S2 forms (and the extras documented above) of one value, before token
 * collision handling. Patterns may repeat; the caller dedupes.
 */
export const rawPatterns = (value: string): ReadonlyArray<Pattern> => {
  const out: Array<Pattern> = []
  const add = (form: string, cls: FormClass, bytes: Uint8Array, percentView = false) => {
    out.push({ form, cls, bytes, percentView })
  }

  const trimmed = trimAscii(value)
  const variants: Array<{ readonly text: string; readonly cls: FormClass; readonly tag: string }> =
    [{ text: value, cls: "required", tag: "" }]
  if (trimmed !== value && [...trimmed].length >= MIN_MASKABLE_LENGTH) {
    variants.push({ text: trimmed, cls: "extra", tag: "trimmed-" })
  }

  for (const { text, cls, tag } of variants) {
    const data = utf8(text)
    add(`${tag}raw`, cls, data, true)

    const json = JSON.stringify(text).slice(1, -1)
    if (json !== text) add(`${tag}json-escaped`, cls, utf8(json))

    for (const withNewline of [false, true]) {
      const input = withNewline ? concat(data, ascii("\n")) : data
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
      if (bytes.length >= LINE_MIN_BYTES) add("line", "extra", bytes)
    }
  }

  if (data.length >= WINDOW_MIN_VALUE_BYTES) {
    const bounds = charBoundaries(data)
    let j = 0
    for (let i = 0; i < bounds.length - 1; i++) {
      const start = bounds[i] as number
      while (j < bounds.length && (bounds[j] as number) - start < WINDOW_BYTES) j++
      if (j >= bounds.length) break
      add("window", "extra", data.subarray(start, bounds[j] as number))
    }
  }

  return out
}

// --- Token collisions -------------------------------------------------------

const startsWithAt = (hay: Uint8Array, at: number, needle: Uint8Array): boolean => {
  if (at < 0 || at + needle.length > hay.length) return false
  for (let i = 0; i < needle.length; i++) if (hay[at + i] !== needle[i]) return false
  return true
}

const indexOf = (hay: Uint8Array, needle: Uint8Array): number => {
  outer: for (let i = 0; i + needle.length <= hay.length; i++) {
    for (let k = 0; k < needle.length; k++) if (hay[i + k] !== needle[k]) continue outer
    return i
  }
  return -1
}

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
 * Only forms that can contain `[` or `]` (raw, JSON-escaped, lines, windows)
 * ever change here; base64, hex and percent forms cannot overlap a token's
 * edges.
 */
export const trimForTokens = (
  pattern: Uint8Array,
  tokens: ReadonlyArray<Uint8Array>,
): TrimResult => {
  let p = pattern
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
  for (const t of tokens) {
    if (indexOf(p, t) !== -1 || indexOf(t, p) !== -1) return { _tag: "Collision" }
  }
  return { _tag: "Ok", bytes: p }
}

export const tokenBytes = (label: string): Uint8Array => ascii(tokenFor(label))

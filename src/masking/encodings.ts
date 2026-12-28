/**
 * The encoders behind the S2 forms: base64 (and which of its characters a
 * value alone determines), hex, percent-encoding, line wrapping and ASCII
 * trimming. `patterns.ts` decides which forms of a value are searched; this
 * file only knows how to write them.
 *
 * Everything here handles plaintext. Nothing in this file may log, print or
 * throw its input or output.
 */
import { HEX_DIGITS, hexValue, isHexDigit, PERCENT } from "./bytes.ts"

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
  // The input bytes whose bits make up character `index` of the encoding.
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
export const base64Strings = (p: Base64Parts): ReadonlyArray<string> => {
  const out = new Set<string>()
  for (const lead of ["", p.lead]) {
    out.add(lead + p.core)
    out.add(lead + p.core + p.trail)
    out.add(lead + p.core + p.end)
    out.add(lead + p.core + p.end + p.pad)
  }
  return [...out]
}

/** `s` cut into lines of `width` characters, joined by `\n` (as `base64` and `xxd -p` print). */
export const wrap = (s: string, width: number): string => {
  const lines: Array<string> = []
  for (let i = 0; i < s.length; i += width) lines.push(s.slice(i, i + width))
  return lines.join("\n")
}

/** Two lowercase hex digits of a byte. */
const hexByte = (b: number): string =>
  (HEX_DIGITS[b >> 4] as string) + (HEX_DIGITS[b & 15] as string)

/** Lowercase hex of `data`, no separators. */
export const hexOf = (data: Uint8Array): string => {
  let s = ""
  for (const b of data) s += hexByte(b)
  return s
}

const isAlnum = (b: number) =>
  (b >= 0x30 && b <= 0x39) || (b >= 0x41 && b <= 0x5a) || (b >= 0x61 && b <= 0x7a)

/** encodeURIComponent's unreserved set: A-Z a-z 0-9 - _ . ! ~ * ' ( ) */
export const isUriUnreserved = (b: number): boolean =>
  isAlnum(b) || "-_.!~*'()".includes(String.fromCharCode(b))
/** application/x-www-form-urlencoded (URLSearchParams): A-Z a-z 0-9 * - . _ */
export const isFormUnreserved = (b: number): boolean =>
  isAlnum(b) || "*-._".includes(String.fromCharCode(b))

const SPACE = 0x20
const PLUS = 0x2b

/** Every space as `+`, as form-urlencoding writes it. */
export const spaceAsPlus = (data: Uint8Array): Uint8Array =>
  data.map((b) => (b === SPACE ? PLUS : b))

/** Percent-encode every byte `keep` rejects, in the given hex case; optionally space as `+`. */
export const percentEncode = (
  data: Uint8Array,
  keep: (b: number) => boolean,
  upper: boolean,
  plusForSpace = false,
): string => {
  let s = ""
  for (const b of data) {
    if (plusForSpace && b === SPACE) s += "+"
    else if (keep(b)) s += String.fromCharCode(b)
    else {
      const h = hexByte(b)
      s += `%${upper ? h.toUpperCase() : h}`
    }
  }
  return s
}

/**
 * The value with every non-empty subset of its own literal `%XX` sequences
 * decoded (what the percent-decoded view of the output shows when a print
 * leaves those sequences unescaped). Empty when there are none or more than
 * `maxLiterals` (the variants grow as 2^n). Sequences cannot overlap (`X` is
 * never `%`).
 */
export const percentLiteralVariants = (
  data: Uint8Array,
  maxLiterals: number,
): ReadonlyArray<Uint8Array> => {
  const at: Array<number> = []
  for (let i = 0; i + 2 < data.length; i++) {
    if (
      data[i] === PERCENT &&
      isHexDigit(data[i + 1] as number) &&
      isHexDigit(data[i + 2] as number)
    ) {
      at.push(i)
      i += 2
    }
  }
  if (at.length === 0 || at.length > maxLiterals) return []
  const out: Array<Uint8Array> = []
  for (let mask = 1; mask < 1 << at.length; mask++) {
    const bytes: Array<number> = []
    let next = 0
    for (let k = 0; k < at.length; k++) {
      const i = at[k] as number
      for (let j = next; j < i; j++) bytes.push(data[j] as number)
      if (mask & (1 << k)) {
        bytes.push((hexValue(data[i + 1] as number) << 4) | hexValue(data[i + 2] as number))
      } else {
        bytes.push(PERCENT, data[i + 1] as number, data[i + 2] as number)
      }
      next = i + 3
    }
    for (let j = next; j < data.length; j++) bytes.push(data[j] as number)
    out.push(Uint8Array.from(bytes))
  }
  return out
}

const isAsciiSpace = (c: string) => c === " " || c === "\t" || c === "\r" || c === "\n"

/** Trailing/leading ASCII whitespace removed; non-ASCII whitespace is kept on purpose. */
export const trimAscii = (s: string): string => {
  let a = 0
  let b = s.length
  while (a < b && isAsciiSpace(s[a] as string)) a++
  while (b > a && isAsciiSpace(s[b - 1] as string)) b--
  return s.slice(a, b)
}

/**
 * Byte-level helpers shared by the masker, its pattern builders and the
 * output cap: concatenation, ASCII hex digits, UTF-8 structure and lengths.
 * Pure functions over bytes; they never see or name a secret.
 */

const encoder = new TextEncoder()

/** UTF-8 encoding of `s` (a lone surrogate becomes U+FFFD, as TextEncoder writes it). */
export const utf8 = (s: string): Uint8Array => encoder.encode(s)

/** The UTF-16 code units of an ASCII-only string as bytes (no encoding step). */
export const ascii = (s: string): Uint8Array => {
  const out = new Uint8Array(s.length)
  for (let i = 0; i < s.length; i++) out[i] = s.charCodeAt(i)
  return out
}

export const concat = (parts: ReadonlyArray<Uint8Array>): Uint8Array => {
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

/** Whether `hay` holds `needle` at byte offset `at`. */
export const startsWithAt = (hay: Uint8Array, at: number, needle: Uint8Array): boolean => {
  if (at < 0 || at + needle.length > hay.length) return false
  for (let i = 0; i < needle.length; i++) if (hay[at + i] !== needle[i]) return false
  return true
}

/** First offset of `needle` in `hay`, or -1. */
export const indexOfBytes = (hay: Uint8Array, needle: Uint8Array): number => {
  outer: for (let i = 0; i + needle.length <= hay.length; i++) {
    for (let k = 0; k < needle.length; k++) if (hay[i + k] !== needle[k]) continue outer
    return i
  }
  return -1
}

// --- Hex digits ---------------------------------------------------------------

export const PERCENT = 0x25

/** Lowercase hex digits, indexed by nibble. */
export const HEX_DIGITS = "0123456789abcdef"

/** Whether `b` is an ASCII hex digit, either case. */
export const isHexDigit = (b: number): boolean =>
  (b >= 0x30 && b <= 0x39) || (b >= 0x41 && b <= 0x46) || (b >= 0x61 && b <= 0x66)

/** The value of an ASCII hex digit (`b` must satisfy `isHexDigit`). */
export const hexValue = (b: number): number => (b <= 0x39 ? b - 0x30 : (b | 0x20) - 0x61 + 10)

// --- UTF-8 structure ----------------------------------------------------------

/** A continuation byte (`10xxxxxx`): never the first byte of a character. */
export const isContinuationByte = (b: number): boolean => (b & 0xc0) === 0x80

/** A lead byte of a multi-byte character (`11xxxxxx`). */
export const isMultiByteLead = (b: number): boolean => (b & 0xc0) === 0xc0

/** UTF-8 length of a string without encoding it (a lone surrogate counts 3, as TextEncoder writes U+FFFD). */
export const utf8Length = (s: string): number => {
  let n = 0
  for (let i = 0; i < s.length; i++) {
    const c = s.charCodeAt(i)
    if (c < 0x80) n += 1
    else if (c < 0x800) n += 2
    else if (c >= 0xd800 && c <= 0xdbff && i + 1 < s.length) {
      const d = s.charCodeAt(i + 1)
      if (d >= 0xdc00 && d <= 0xdfff) {
        n += 4
        i++
      } else n += 3
    } else n += 3
  }
  return n
}

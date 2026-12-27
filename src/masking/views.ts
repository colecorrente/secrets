/**
 * Decoded views of the output (S2): the percent-decoded and the
 * JSON-unescaped byte streams, and the JSON-unescaped form of the
 * percent-decoded one (JSON text put into a URL or a form body), each
 * searched by its own automaton. A decoded byte carries the span of input
 * bytes it came from, so a match in a view becomes a region over the escapes
 * that produced it.
 *
 * A view sees only bytes and reports only input positions; the masker keeps
 * the input and decides what to emit. Every view reports a decoded byte at
 * most a bounded number of input bytes late, which the `*ViewReach`
 * functions state so the masker holds back enough output (S3).
 */
import type { Automaton } from "./automaton.ts"
import { hexValue, isHexDigit, PERCENT } from "./bytes.ts"

/** Called with the input span `[start, end)` of a match in a view, and its labels. */
export type OnMatch = (start: number, end: number, labels: ReadonlyArray<number>) => void

/** Takes the next byte of a stream, with the input span `[start, end)` it came from. */
type Sink = (byte: number, start: number, end: number) => void

export interface DecodedView {
  /** Feed the next byte, which came from the input span `[start, end)`. */
  readonly feed: Sink
  /** End of input: decode whatever is pending as literal bytes. */
  readonly end: () => void
}

/**
 * Feeds decoded bytes to `automaton` and reports each match as the span from
 * its first byte's start to its last byte's end.
 */
const makeMatcher = (automaton: Automaton, onMatch: OnMatch): Sink => {
  const max = Math.max(1, automaton.maxLength)
  const starts = new Float64Array(max)
  let count = 0
  let state = 0
  return (byte, srcStart, srcEnd) => {
    state = automaton.step(state, byte)
    starts[count % max] = srcStart
    count++
    const len = automaton.matchLength(state)
    if (len > 0)
      onMatch(starts[(count - len) % max] as number, srcEnd, automaton.matchLabels(state))
  }
}

// --- Percent-decoded view -------------------------------------------------------

/**
 * How far back (in input bytes) a percent-view match can start: at most 3
 * input bytes per decoded byte, and a decoded byte is reported up to 2 bytes
 * late (0 when the view has no patterns).
 */
export const percentViewReach = (maxPatternLength: number): number =>
  maxPatternLength > 0 ? 3 * maxPatternLength + 3 : 0

/** Decodes `%XX` (either hex case); every other byte, and a malformed `%`, is itself. */
const makePercentDecoder = (decoded: Sink): DecodedView => {
  // 0 = plain, 1 = after `%`, 2 = after `%` and one hex digit.
  let mode = 0
  let start = 0
  let firstHex = 0

  const feed: Sink = (b, s, e) => {
    if (mode === 1) {
      if (isHexDigit(b)) {
        mode = 2
        firstHex = b
        return
      }
      mode = 0
      decoded(PERCENT, start, start + 1)
    } else if (mode === 2) {
      mode = 0
      if (isHexDigit(b)) {
        decoded((hexValue(firstHex) << 4) | hexValue(b), start, e)
        return
      }
      decoded(PERCENT, start, start + 1)
      decoded(firstHex, start + 1, start + 2)
    }
    if (b === PERCENT) {
      mode = 1
      start = s
      return
    }
    decoded(b, s, e)
  }

  const end = () => {
    if (mode === 1) decoded(PERCENT, start, start + 1)
    else if (mode === 2) {
      decoded(PERCENT, start, start + 1)
      decoded(firstHex, start + 1, start + 2)
    }
    mode = 0
  }

  return { feed, end }
}

/**
 * The percent-decoded view (fed the input itself, one position per byte),
 * searched by `automaton`; its bytes, JSON-unescaped, are searched by
 * `thenJson`.
 */
export const makePercentView = (
  automaton: Automaton,
  thenJson: Automaton,
  onMatch: OnMatch,
): DecodedView => {
  const matcher = makeMatcher(automaton, onMatch)
  const json = makeJsonView(thenJson, onMatch)
  const decoder = makePercentDecoder((b, start, end) => {
    matcher(b, start, end)
    json.feed(b, start, end)
  })
  return {
    feed: decoder.feed,
    end: () => {
      decoder.end()
      json.end()
    },
  }
}

// --- JSON-unescaped view --------------------------------------------------------

const BACKSLASH = 0x5c
const LOWER_U = 0x75
/** Length of a `\uXXXX` escape, and of a surrogate pair of them. */
const UNICODE_ESCAPE_BYTES = 6
const SURROGATE_PAIR_ESCAPE_BYTES = 2 * UNICODE_ESCAPE_BYTES

/** JSON's one-character escapes: `\"` `\\` `\/` `\b` `\f` `\n` `\r` `\t`. */
const JSON_SIMPLE_ESCAPES: ReadonlyMap<number, number> = new Map([
  [0x22, 0x22],
  [0x5c, 0x5c],
  [0x2f, 0x2f],
  [0x62, 0x08],
  [0x66, 0x0c],
  [0x6e, 0x0a],
  [0x72, 0x0d],
  [0x74, 0x09],
])

/**
 * How far back (in bytes the view is fed) a JSON-view match can start: at most
 * 6 bytes per decoded byte (`\u0041`), plus up to 12 for an escape cut at
 * either end of the match (a surrogate pair gives 4 bytes from 12), and a
 * decoded byte is reported up to 12 bytes late (a high surrogate waiting for
 * its low half). 0 when the view has no patterns. In the JSON-unescaped form of
 * the percent-decoded view each of those bytes is itself a decoded byte, so
 * `percentViewReach` of this gives the input bytes.
 */
export const jsonViewReach = (maxPatternLength: number): number =>
  maxPatternLength > 0 ? 6 * maxPatternLength + 24 + 12 : 0

/**
 * Decodes `\uXXXX` (surrogate pairs combined, a lone surrogate as U+FFFD) and
 * the one-character escapes to UTF-8; every other byte is itself. An escape
 * that turns out to be malformed is passed through literally.
 */
export const makeJsonView = (automaton: Automaton, onMatch: OnMatch): DecodedView => {
  const decoded = makeMatcher(automaton, onMatch)
  /** Bytes of an escape in progress, and the input span of each. */
  const pending: Array<number> = []
  const starts: Array<number> = []
  const ends: Array<number> = []

  const hold = (b: number, s: number, e: number) => {
    pending.push(b)
    starts.push(s)
    ends.push(e)
  }
  const clear = () => {
    pending.length = 0
    starts.length = 0
    ends.length = 0
  }

  const hex4 = (at: number) => {
    let v = 0
    for (let k = at; k < at + 4; k++) v = (v << 4) | hexValue(pending[k] as number)
    return v
  }

  /** Emit code point `cp` as UTF-8, every byte spanning the input `[s, e)`. */
  const codePoint = (cp: number, s: number, e: number) => {
    if (cp < 0x80) decoded(cp, s, e)
    else if (cp < 0x800) {
      decoded(0xc0 | (cp >> 6), s, e)
      decoded(0x80 | (cp & 63), s, e)
    } else if (cp < 0x10000) {
      decoded(0xe0 | (cp >> 12), s, e)
      decoded(0x80 | ((cp >> 6) & 63), s, e)
      decoded(0x80 | (cp & 63), s, e)
    } else {
      decoded(0xf0 | (cp >> 18), s, e)
      decoded(0x80 | ((cp >> 12) & 63), s, e)
      decoded(0x80 | ((cp >> 6) & 63), s, e)
      decoded(0x80 | (cp & 63), s, e)
    }
  }

  /**
   * Give up on the pending escape's first part: a lone high surrogate escape
   * (6 bytes) becomes U+FFFD, anything shorter emits its first byte literally.
   * The bytes after it are fed again.
   */
  const unwind = () => {
    const bytes = pending.splice(0)
    const from = starts.splice(0)
    const to = ends.splice(0)
    let used: number
    if (bytes.length >= UNICODE_ESCAPE_BYTES) {
      used = UNICODE_ESCAPE_BYTES
      codePoint(0xfffd, from[0] as number, to[used - 1] as number)
    } else {
      used = 1
      decoded(bytes[0] as number, from[0] as number, to[0] as number)
    }
    for (let k = used; k < bytes.length; k++) {
      feed(bytes[k] as number, from[k] as number, to[k] as number)
    }
  }

  const feed: Sink = (b, s, e) => {
    const n = pending.length
    if (n === 0) {
      if (b === BACKSLASH) hold(b, s, e)
      else decoded(b, s, e)
      return
    }
    const first = starts[0] as number
    if (n === 1) {
      const simple = JSON_SIMPLE_ESCAPES.get(b)
      if (simple !== undefined) {
        clear()
        decoded(simple, first, e)
        return
      }
      if (b === LOWER_U) {
        hold(b, s, e)
        return
      }
    } else if (n < UNICODE_ESCAPE_BYTES) {
      if (isHexDigit(b)) {
        hold(b, s, e)
        if (pending.length === UNICODE_ESCAPE_BYTES) {
          const cu = hex4(2)
          if (cu >= 0xd800 && cu <= 0xdbff) return // wait for the low half
          clear()
          codePoint(cu >= 0xdc00 && cu <= 0xdfff ? 0xfffd : cu, first, e)
        }
        return
      }
    } else {
      // A high surrogate escape is pending; this should be `\uDC00`-`\uDFFF`.
      const k = n - UNICODE_ESCAPE_BYTES
      const fits = k === 0 ? b === BACKSLASH : k === 1 ? b === LOWER_U : isHexDigit(b)
      if (fits) {
        hold(b, s, e)
        if (pending.length < SURROGATE_PAIR_ESCAPE_BYTES) return
        const lo = hex4(UNICODE_ESCAPE_BYTES + 2)
        if (lo >= 0xdc00 && lo <= 0xdfff) {
          const hi = hex4(2)
          clear()
          codePoint(0x10000 + ((hi - 0xd800) << 10) + (lo - 0xdc00), first, e)
          return
        }
        unwind()
        return
      }
    }
    unwind()
    feed(b, s, e)
  }

  const end = () => {
    while (pending.length > 0) unwind()
  }

  return { feed, end }
}

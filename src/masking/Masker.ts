/**
 * Masker: streaming, boundary-safe redaction of secret values in command
 * output (S2, S3, S4, S5).
 *
 * Given secrets `{ label, value }`, every occurrence of every form listed in
 * `patterns.ts` is replaced by `[secret:LABEL]`. Overlapping or adjacent
 * occurrences of several forms or secrets are merged into one region, and the
 * region becomes one token per distinct label in it, so no byte of any match
 * survives.
 *
 * S3: the stream processes one byte at a time and its decisions depend only on
 * the bytes seen, never on chunk boundaries, so any chunking gives the same
 * output as masking the whole input at once (the whole-buffer functions are
 * the stream with one chunk). It holds back at most `reach - 1` input bytes,
 * where `reach` is the longest span a match can cover (the longest pattern, or
 * three times the longest raw value for the percent-decoded view).
 *
 * S4: output comes as segments (text or token) so a cap can be applied after
 * masking without cutting a token in half (see `cap.ts`).
 *
 * S5: values shorter than `MIN_MASKABLE_LENGTH` characters are refused with
 * `SecretTooShortToMask`, values larger than `MAX_MASKABLE_VALUE_BYTES` (or
 * more than `MAX_MASKABLE_TOTAL_BYTES` in all) with `SecretTooLargeToMask`;
 * the caller decides what that means (see `runner/policy.ts`).
 *
 * The plaintext and its patterns live only in closures here. Nothing is
 * logged; errors carry the label only.
 */
import { Redacted, Result, Schema } from "effect"
import { type Automaton, type AutomatonPattern, buildAutomaton } from "./automaton.ts"
import {
  LABEL_PATTERN,
  MIN_MASKABLE_LENGTH,
  type Pattern,
  rawPatterns,
  tokenBytes,
  trimForTokens,
} from "./patterns.ts"

export { LABEL_PATTERN, MIN_MASKABLE_LENGTH } from "./patterns.ts"

export interface MaskSecret {
  /** Printed in the token: must match `LABEL_PATTERN`. */
  readonly label: string
  readonly value: Redacted.Redacted<string>
}

export class InvalidMaskLabel extends Schema.TaggedError<InvalidMaskLabel>()(
  "InvalidMaskLabel",
  {},
) {
  override get message(): string {
    return "A mask label must match ^[A-Za-z0-9_][A-Za-z0-9_.-]{0,127}$"
  }
}

/** S5: the value is too short to mask without masking ordinary text. */
export class SecretTooShortToMask extends Schema.TaggedError<SecretTooShortToMask>()(
  "SecretTooShortToMask",
  { label: Schema.String },
) {
  override get message(): string {
    return `The value of ${this.label} is shorter than ${MIN_MASKABLE_LENGTH} characters and cannot be masked`
  }
}

/**
 * The value overlaps the replacement token in a way that masking cannot
 * handle soundly (for example a value that is, or contains, `[secret:LABEL]`).
 */
export class SecretCollidesWithMaskToken extends Schema.TaggedError<SecretCollidesWithMaskToken>()(
  "SecretCollidesWithMaskToken",
  { label: Schema.String },
) {
  override get message(): string {
    return `The value of ${this.label} collides with the mask token and cannot be masked`
  }
}

/**
 * The value (or all values together) is too large to mask: building the
 * matcher is linear in the value's size but not cheap, and it runs on the
 * server's only thread.
 */
export class SecretTooLargeToMask extends Schema.TaggedError<SecretTooLargeToMask>()(
  "SecretTooLargeToMask",
  { label: Schema.String },
) {
  override get message(): string {
    return `The value of ${this.label} is larger than the masker accepts (${MAX_MASKABLE_VALUE_BYTES} bytes per value, ${MAX_MASKABLE_TOTAL_BYTES} bytes in all)`
  }
}

export type MaskerError =
  | InvalidMaskLabel
  | SecretTooShortToMask
  | SecretTooLargeToMask
  | SecretCollidesWithMaskToken

/**
 * Largest value (UTF-8 bytes) a masker accepts. A PEM RSA-4096 key is ~3.3
 * KiB. Building the matcher costs roughly 15 ms per KiB of value (every form,
 * every window), synchronously, so these bounds keep one build well under a
 * second.
 */
export const MAX_MASKABLE_VALUE_BYTES = 16 * 1024
/** Largest sum of value sizes one masker accepts. */
export const MAX_MASKABLE_TOTAL_BYTES = 32 * 1024

export type MaskedSegment =
  | { readonly _tag: "Text"; readonly bytes: Uint8Array }
  | { readonly _tag: "Token"; readonly bytes: Uint8Array }

export interface MaskStream {
  /** Feed the next chunk; returns the output that is now final. */
  readonly push: (chunk: Uint8Array) => ReadonlyArray<MaskedSegment>
  /** End of input; returns the rest of the output. The stream must not be used afterwards. */
  readonly end: () => ReadonlyArray<MaskedSegment>
}

export interface Masker {
  /** The labels this masker replaces values with, in input order. */
  readonly labels: ReadonlyArray<string>
  /** A fresh stream (one per output stream; they share nothing mutable). */
  readonly stream: () => MaskStream
  /** Mask a whole buffer, keeping token boundaries. */
  readonly maskSegments: (input: Uint8Array) => ReadonlyArray<MaskedSegment>
  /** Mask a whole buffer. */
  readonly mask: (input: Uint8Array) => Uint8Array
}

/** S5: whether a value is too short to be masked (counted in code points). */
export const isTooShortToMask = (value: Redacted.Redacted<string>): boolean => {
  let n = 0
  for (const _ of Redacted.value(value)) {
    if (++n >= MIN_MASKABLE_LENGTH) return false
  }
  return true
}

export const isValidMaskLabel = (label: string): boolean => LABEL_PATTERN.test(label)

export const concatSegments = (segments: ReadonlyArray<MaskedSegment>): Uint8Array => {
  let n = 0
  for (const s of segments) n += s.bytes.length
  const out = new Uint8Array(n)
  let o = 0
  for (const s of segments) {
    out.set(s.bytes, o)
    o += s.bytes.length
  }
  return out
}

/** UTF-8 length of a string without encoding it (a lone surrogate counts 3, as TextEncoder writes U+FFFD). */
const utf8Length = (s: string): number => {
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

interface Built {
  readonly main: Automaton
  readonly percent: Automaton
  readonly json: Automaton
  readonly reach: number
}

/**
 * A matched region may start or end inside a UTF-8 character of the output
 * (byte windows, or a match whose neighbour shares a lead byte). It is widened
 * by at most this many bytes on each side to whole characters.
 */
const UTF8_WIDEN = 3

const build = (
  secrets: ReadonlyArray<MaskSecret>,
  labels: ReadonlyArray<string>,
): Result.Result<Built, MaskerError> => {
  const tokens = [...new Set(labels)].map(tokenBytes)
  // Duplicates are fine: the automaton merges identical patterns' labels.
  const main: Array<AutomatonPattern> = []
  const percent: Array<AutomatonPattern> = []
  const json: Array<AutomatonPattern> = []

  for (const secret of secrets) {
    // Secrets that share a label share a token.
    const i = labels.indexOf(secret.label)
    const patterns: ReadonlyArray<Pattern> = rawPatterns(Redacted.value(secret.value))
    for (const p of patterns) {
      const trimmed = trimForTokens(p.bytes, tokens)
      if (trimmed._tag === "Collision" && p.cls === "required") {
        return Result.fail(new SecretCollidesWithMaskToken({ label: secret.label }))
      }
      // The trimmed core carries the guarantee that no token can complete it.
      // The untrimmed pattern is searched as well: it only adds matches (for
      // example the `]` of a value that starts with one), it just cannot
      // promise that a token never completes it in the output.
      const forms =
        trimmed._tag === "Ok" && trimmed.bytes.length < p.bytes.length
          ? [trimmed.bytes, p.bytes]
          : [p.bytes]
      for (const bytes of forms) {
        const entry: AutomatonPattern = { bytes, labels: [i] }
        if (p.main) main.push(entry)
        if (p.percent) percent.push(entry)
        if (p.json) json.push(entry)
      }
    }
  }

  const mainA = buildAutomaton(main)
  const percentA = buildAutomaton(percent)
  const jsonA = buildAutomaton(json)
  // How far back a match found now can start (every match is then widened by
  // up to UTF8_WIDEN bytes to a character boundary):
  // - main: its length.
  // - percent view: at most 3 input bytes per decoded byte, and a decoded
  //   byte is reported up to 2 bytes late.
  // - JSON view: at most 6 input bytes per decoded byte (`\u0041`), plus up
  //   to 12 for an escape cut at either end of the match (a surrogate pair
  //   gives 4 bytes from 12), and a decoded byte is reported up to 12 bytes
  //   late (a high surrogate waiting for its low half).
  const reach =
    UTF8_WIDEN +
    Math.max(
      1,
      mainA.maxLength,
      percentA.maxLength > 0 ? 3 * percentA.maxLength + 3 : 0,
      jsonA.maxLength > 0 ? 6 * jsonA.maxLength + 24 + 12 : 0,
    )
  return Result.succeed({ main: mainA, percent: percentA, json: jsonA, reach })
}

/**
 * Build a masker. Fails if a label is invalid, a value is too short (S5), or
 * a value collides with the token. An empty list gives a pass-through masker.
 */
export const make = (secrets: ReadonlyArray<MaskSecret>): Result.Result<Masker, MaskerError> => {
  const labels = secrets.map((s) => s.label)
  for (const label of labels) {
    if (!isValidMaskLabel(label)) return Result.fail(new InvalidMaskLabel({}))
  }
  let total = 0
  for (const s of secrets) {
    if (isTooShortToMask(s.value)) return Result.fail(new SecretTooShortToMask({ label: s.label }))
    const size = utf8Length(Redacted.value(s.value))
    total += size
    if (size > MAX_MASKABLE_VALUE_BYTES || total > MAX_MASKABLE_TOTAL_BYTES) {
      return Result.fail(new SecretTooLargeToMask({ label: s.label }))
    }
  }
  const built = build(secrets, labels)
  if (Result.isFailure(built)) return Result.fail(built.failure)
  const { main, percent, json, reach } = built.success
  const labelTokens = labels.map(tokenBytes)
  const tokenCache = new Map<string, Uint8Array>()
  const tokenOf = (ids: ReadonlyArray<number>): Uint8Array => {
    const key = ids.join(",")
    let t = tokenCache.get(key)
    if (t === undefined) {
      t = concatSegments(ids.map((i) => ({ _tag: "Token", bytes: labelTokens[i] as Uint8Array })))
      tokenCache.set(key, t)
    }
    return t
  }

  const stream = (): MaskStream => makeStream(main, percent, json, reach, tokenOf)
  const maskSegments = (input: Uint8Array): ReadonlyArray<MaskedSegment> => {
    const s = stream()
    return [...s.push(input), ...s.end()]
  }
  return Result.succeed({
    labels,
    stream,
    maskSegments,
    mask: (input) => concatSegments(maskSegments(input)),
  })
}

interface Region {
  start: number
  end: number
  labels: Array<number>
}

const isHexDigit = (b: number) =>
  (b >= 0x30 && b <= 0x39) || (b >= 0x41 && b <= 0x46) || (b >= 0x61 && b <= 0x66)
const hexValue = (b: number) => (b <= 0x39 ? b - 0x30 : (b | 0x20) - 0x61 + 10)
const PERCENT = 0x25

const mergeLabels = (
  first: ReadonlyArray<number>,
  second: ReadonlyArray<number>,
): Array<number> => {
  const out = [...first]
  for (const l of second) if (!out.includes(l)) out.push(l)
  return out
}

/**
 * A decoded view of the output (percent-decoded, JSON-unescaped): decoded
 * bytes are fed to its automaton together with the input span they came
 * from, and a match becomes a region over those input bytes.
 */
const makeView = (
  automaton: Automaton,
  onMatch: (start: number, end: number, labels: ReadonlyArray<number>) => void,
) => {
  const max = Math.max(1, automaton.maxLength)
  const starts = new Float64Array(max)
  let count = 0
  let state = 0
  return (byte: number, srcStart: number, srcEnd: number) => {
    state = automaton.step(state, byte)
    starts[count % max] = srcStart
    count++
    const len = automaton.matchLength(state)
    if (len > 0)
      onMatch(starts[(count - len) % max] as number, srcEnd, automaton.matchLabels(state))
  }
}

const BACKSLASH = 0x5c
const LOWER_U = 0x75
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

const isCont = (b: number) => (b & 0xc0) === 0x80
const isLead = (b: number) => (b & 0xc0) === 0xc0

const makeStream = (
  main: Automaton,
  percent: Automaton,
  json: Automaton,
  reach: number,
  tokenOf: (ids: ReadonlyArray<number>) => Uint8Array,
): MaskStream => {
  const ring = new Uint8Array(reach)
  /** Bytes consumed so far (the next input position). */
  let pos = 0
  /** Positions below this have been emitted or dropped. */
  let finalized = 0
  let mainState = 0
  const regions: Array<Region> = []
  let head = 0
  let ended = false

  let out: Array<MaskedSegment> = []
  let text = new Uint8Array(256)
  let textLen = 0

  const byteAt = (i: number) => ring[i % reach] as number

  const flushText = () => {
    if (textLen > 0) {
      out.push({ _tag: "Text", bytes: text.slice(0, textLen) })
      textLen = 0
    }
  }
  const emitByte = (b: number) => {
    if (textLen === text.length) {
      const bigger = new Uint8Array(text.length * 2)
      bigger.set(text)
      text = bigger
    }
    text[textLen++] = b
  }

  /** Whether the byte at `e` (already seen) continues a character a region ending at `e` cut. */
  const continuesCut = (e: number) => {
    if (e >= pos || !isCont(byteAt(e))) return false
    let run = 0
    while (run < UTF8_WIDEN && e - run - 1 >= 0 && isCont(byteAt(e - run - 1))) run++
    return run < UTF8_WIDEN
  }

  const addMatch = (matchStart: number, matchEnd: number, labels: ReadonlyArray<number>) => {
    // Widen to whole UTF-8 characters: back over continuation bytes to their
    // lead byte, forward over the continuation bytes of a cut character.
    let start = matchStart
    for (let k = 0; k < UTF8_WIDEN && start > 0 && isCont(byteAt(start)); k++) start--
    if (start < matchStart && !isLead(byteAt(start))) start++
    let end = matchEnd
    while (continuesCut(end)) end++

    let i = regions.length - 1
    const after: Array<Region> = []
    while (i >= head && (regions[i] as Region).start >= end) {
      after.push(regions[i] as Region)
      i--
    }
    let s = start
    let e = end
    let merged: Array<number> | undefined
    let firstMergedStart = Number.POSITIVE_INFINITY
    const absorbed: Array<Region> = []
    while (i >= head && (regions[i] as Region).end > start) {
      absorbed.push(regions[i] as Region)
      i--
    }
    absorbed.reverse()
    for (const r of absorbed) {
      firstMergedStart = Math.min(firstMergedStart, r.start)
      merged = merged === undefined ? [...r.labels] : mergeLabels(merged, r.labels)
      s = Math.min(s, r.start)
      e = Math.max(e, r.end)
    }
    const labelsOut =
      merged === undefined
        ? [...labels]
        : start < firstMergedStart
          ? mergeLabels(labels, merged)
          : mergeLabels(merged, labels)
    regions.length = i + 1
    regions.push({ start: s, end: e, labels: labelsOut })
    for (let k = after.length - 1; k >= 0; k--) regions.push(after[k] as Region)
  }

  /** A new byte at `p` that continues a character cut by the last region's end. */
  const widenLast = (p: number) => {
    const last = regions.length > head ? (regions[regions.length - 1] as Region) : undefined
    if (last !== undefined && last.end === p && continuesCut(p)) last.end = p + 1
  }

  // --- percent-decoded view ---------------------------------------------------
  const pctDecoded = makeView(percent, addMatch)
  // 0 = plain, 1 = after `%`, 2 = after `%` and one hex digit.
  let decMode = 0
  let decStart = 0
  let decHex = 0

  const pctFeed = (b: number, p: number) => {
    if (decMode === 1) {
      if (isHexDigit(b)) {
        decMode = 2
        decHex = b
        return
      }
      decMode = 0
      pctDecoded(PERCENT, decStart, decStart + 1)
    } else if (decMode === 2) {
      decMode = 0
      if (isHexDigit(b)) {
        pctDecoded((hexValue(decHex) << 4) | hexValue(b), decStart, p + 1)
        return
      }
      pctDecoded(PERCENT, decStart, decStart + 1)
      pctDecoded(decHex, decStart + 1, decStart + 2)
    }
    if (b === PERCENT) {
      decMode = 1
      decStart = p
      return
    }
    pctDecoded(b, p, p + 1)
  }

  const pctEnd = () => {
    if (decMode === 1) pctDecoded(PERCENT, decStart, decStart + 1)
    else if (decMode === 2) {
      pctDecoded(PERCENT, decStart, decStart + 1)
      pctDecoded(decHex, decStart + 1, decStart + 2)
    }
    decMode = 0
  }

  // --- JSON-unescaped view ----------------------------------------------------
  // Decodes `\uXXXX` (surrogate pairs combined, a lone surrogate as U+FFFD)
  // and the one-character escapes to UTF-8; every other byte is itself. An
  // escape that turns out to be malformed is passed through literally.
  const jsonDecoded = makeView(json, addMatch)
  /** Raw bytes of an escape in progress, starting at input position `jStart`. */
  const jPend: Array<number> = []
  let jStart = 0

  const hex4 = (at: number) => {
    let v = 0
    for (let k = at; k < at + 4; k++) v = (v << 4) | hexValue(jPend[k] as number)
    return v
  }

  const jsonCodePoint = (cp: number, s: number, e: number) => {
    if (cp < 0x80) jsonDecoded(cp, s, e)
    else if (cp < 0x800) {
      jsonDecoded(0xc0 | (cp >> 6), s, e)
      jsonDecoded(0x80 | (cp & 63), s, e)
    } else if (cp < 0x10000) {
      jsonDecoded(0xe0 | (cp >> 12), s, e)
      jsonDecoded(0x80 | ((cp >> 6) & 63), s, e)
      jsonDecoded(0x80 | (cp & 63), s, e)
    } else {
      jsonDecoded(0xf0 | (cp >> 18), s, e)
      jsonDecoded(0x80 | ((cp >> 12) & 63), s, e)
      jsonDecoded(0x80 | ((cp >> 6) & 63), s, e)
      jsonDecoded(0x80 | (cp & 63), s, e)
    }
  }

  /**
   * Give up on the pending escape's first part: a lone high surrogate escape
   * (6 bytes) becomes U+FFFD, anything shorter emits its first byte literally.
   * The bytes after it are fed again.
   */
  const jsonUnwind = () => {
    const bytes = jPend.splice(0)
    const s = jStart
    let used: number
    if (bytes.length >= 6) {
      jsonCodePoint(0xfffd, s, s + 6)
      used = 6
    } else {
      jsonDecoded(bytes[0] as number, s, s + 1)
      used = 1
    }
    for (let k = used; k < bytes.length; k++) jsonFeed(bytes[k] as number, s + k)
  }

  const jsonFeed = (b: number, p: number): void => {
    const n = jPend.length
    if (n === 0) {
      if (b === BACKSLASH) {
        jPend.push(b)
        jStart = p
      } else jsonDecoded(b, p, p + 1)
      return
    }
    if (n === 1) {
      const simple = JSON_SIMPLE_ESCAPES.get(b)
      if (simple !== undefined) {
        jPend.length = 0
        jsonDecoded(simple, jStart, p + 1)
        return
      }
      if (b === LOWER_U) {
        jPend.push(b)
        return
      }
    } else if (n < 6) {
      if (isHexDigit(b)) {
        jPend.push(b)
        if (jPend.length === 6) {
          const cu = hex4(2)
          if (cu >= 0xd800 && cu <= 0xdbff) return // wait for the low half
          jPend.length = 0
          jsonCodePoint(cu >= 0xdc00 && cu <= 0xdfff ? 0xfffd : cu, jStart, p + 1)
        }
        return
      }
    } else {
      // A high surrogate escape is pending; this should be `\uDC00`-`\uDFFF`.
      const k = n - 6
      const fits = k === 0 ? b === BACKSLASH : k === 1 ? b === LOWER_U : isHexDigit(b)
      if (fits) {
        jPend.push(b)
        if (jPend.length < 12) return
        const lo = hex4(8)
        if (lo >= 0xdc00 && lo <= 0xdfff) {
          const hi = hex4(2)
          jPend.length = 0
          jsonCodePoint(0x10000 + ((hi - 0xd800) << 10) + (lo - 0xdc00), jStart, p + 1)
          return
        }
        jsonUnwind()
        return
      }
    }
    jsonUnwind()
    jsonFeed(b, p)
  }

  const jsonEnd = () => {
    while (jPend.length > 0) jsonUnwind()
  }

  const finalizeUpTo = (limit: number) => {
    while (finalized < limit) {
      const q = finalized
      const r = head < regions.length ? (regions[head] as Region) : undefined
      if (r === undefined || r.start > q) {
        // Fast path: copy literal bytes up to the next region or the limit.
        const stop = Math.min(limit, r === undefined ? limit : r.start)
        for (let k = q; k < stop; k++) emitByte(ring[k % reach] as number)
        finalized = stop
        continue
      }
      if (q === r.end - 1) {
        flushText()
        out.push({ _tag: "Token", bytes: tokenOf(r.labels) })
        head++
        if (head > 1024 && head * 2 > regions.length) {
          regions.splice(0, head)
          head = 0
        }
        finalized = q + 1
      } else {
        // Inside a region: its bytes are never emitted. Skip to its last byte.
        finalized = Math.min(limit, r.end - 1)
      }
    }
  }

  const takeOut = (): ReadonlyArray<MaskedSegment> => {
    flushText()
    const o = out
    out = []
    return o
  }

  const push = (chunk: Uint8Array): ReadonlyArray<MaskedSegment> => {
    if (ended) throw new Error("MaskStream used after end()")
    for (let i = 0; i < chunk.length; i++) {
      const b = chunk[i] as number
      const p = pos
      ring[p % reach] = b
      pos = p + 1
      widenLast(p)
      mainState = main.step(mainState, b)
      const len = main.matchLength(mainState)
      if (len > 0) addMatch(pos - len, pos, main.matchLabels(mainState))
      pctFeed(b, p)
      jsonFeed(b, p)
      finalizeUpTo(pos + 1 - reach)
    }
    return takeOut()
  }

  const end = (): ReadonlyArray<MaskedSegment> => {
    if (ended) throw new Error("MaskStream used after end()")
    ended = true
    pctEnd()
    jsonEnd()
    finalizeUpTo(pos)
    return takeOut()
  }

  return { push, end }
}

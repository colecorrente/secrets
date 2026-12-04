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
 * `SecretTooShortToMask`; the caller decides what that means (see
 * `runner/policy.ts`).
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

export type MaskerError = InvalidMaskLabel | SecretTooShortToMask | SecretCollidesWithMaskToken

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

const keyOf = (bytes: Uint8Array): string => {
  let s = ""
  for (let i = 0; i < bytes.length; i += 4096) {
    s += String.fromCharCode(...bytes.subarray(i, i + 4096))
  }
  return s
}

interface Built {
  readonly main: Automaton
  readonly percent: Automaton
  readonly reach: number
}

const build = (
  secrets: ReadonlyArray<MaskSecret>,
  labels: ReadonlyArray<string>,
): Result.Result<Built, MaskerError> => {
  const tokens = [...new Set(labels)].map(tokenBytes)
  const main = new Map<string, { bytes: Uint8Array; labels: Array<number> }>()
  const percent = new Map<string, { bytes: Uint8Array; labels: Array<number> }>()
  const add = (
    into: Map<string, { bytes: Uint8Array; labels: Array<number> }>,
    bytes: Uint8Array,
    label: number,
  ) => {
    const k = keyOf(bytes)
    const e = into.get(k)
    if (e === undefined) into.set(k, { bytes, labels: [label] })
    else if (!e.labels.includes(label)) e.labels.push(label)
  }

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
      for (const bytes of trimmed._tag === "Ok" ? [trimmed.bytes, p.bytes] : [p.bytes]) {
        add(main, bytes, i)
        if (p.percentView) add(percent, bytes, i)
      }
    }
  }

  const toList = (m: Map<string, { bytes: Uint8Array; labels: Array<number> }>) =>
    [...m.values()].map((e): AutomatonPattern => ({ bytes: e.bytes, labels: e.labels }))
  const mainA = buildAutomaton(toList(main))
  const percentA = buildAutomaton(toList(percent))
  // A percent-view match covers at most 3 input bytes per decoded byte, and a
  // literal `%` is decoded up to 2 bytes late.
  const reach = Math.max(
    1,
    mainA.maxLength,
    percentA.maxLength > 0 ? 3 * percentA.maxLength + 3 : 0,
  )
  return Result.succeed({ main: mainA, percent: percentA, reach })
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
  for (const s of secrets) {
    if (isTooShortToMask(s.value)) return Result.fail(new SecretTooShortToMask({ label: s.label }))
  }
  const built = build(secrets, labels)
  if (Result.isFailure(built)) return Result.fail(built.failure)
  const { main, percent, reach } = built.success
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

  const stream = (): MaskStream => makeStream(main, percent, reach, tokenOf)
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

const makeStream = (
  main: Automaton,
  percent: Automaton,
  reach: number,
  tokenOf: (ids: ReadonlyArray<number>) => Uint8Array,
): MaskStream => {
  const ring = new Uint8Array(reach)
  /** Bytes consumed so far (the next input position). */
  let pos = 0
  /** Positions below this have been emitted or dropped. */
  let finalized = 0
  let mainState = 0
  let pctState = 0
  // Percent decoder: 0 = plain, 1 = after `%`, 2 = after `%` and one hex digit.
  let decMode = 0
  let decStart = 0
  let decHex = 0
  const pctMax = Math.max(1, percent.maxLength)
  const decStarts = new Float64Array(pctMax)
  let decCount = 0
  const regions: Array<Region> = []
  let head = 0
  let ended = false

  let out: Array<MaskedSegment> = []
  let text = new Uint8Array(256)
  let textLen = 0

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

  const addMatch = (start: number, end: number, labels: ReadonlyArray<number>) => {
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

  const decoded = (byte: number, srcStart: number, srcEnd: number) => {
    pctState = percent.step(pctState, byte)
    decStarts[decCount % pctMax] = srcStart
    decCount++
    const len = percent.matchLength(pctState)
    if (len > 0) {
      const first = decStarts[(decCount - len) % pctMax] as number
      addMatch(first, srcEnd, percent.matchLabels(pctState))
    }
  }

  const decode = (b: number, p: number) => {
    if (decMode === 1) {
      if (isHexDigit(b)) {
        decMode = 2
        decHex = b
        return
      }
      decMode = 0
      decoded(PERCENT, decStart, decStart + 1)
    } else if (decMode === 2) {
      decMode = 0
      if (isHexDigit(b)) {
        decoded((hexValue(decHex) << 4) | hexValue(b), decStart, p + 1)
        return
      }
      decoded(PERCENT, decStart, decStart + 1)
      decoded(decHex, decStart + 1, decStart + 2)
    }
    if (b === PERCENT) {
      decMode = 1
      decStart = p
      return
    }
    decoded(b, p, p + 1)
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
      mainState = main.step(mainState, b)
      const len = main.matchLength(mainState)
      if (len > 0) addMatch(pos - len, pos, main.matchLabels(mainState))
      decode(b, p)
      finalizeUpTo(pos + 1 - reach)
    }
    return takeOut()
  }

  const end = (): ReadonlyArray<MaskedSegment> => {
    if (ended) throw new Error("MaskStream used after end()")
    ended = true
    if (decMode === 1) decoded(PERCENT, decStart, decStart + 1)
    else if (decMode === 2) {
      decoded(PERCENT, decStart, decStart + 1)
      decoded(decHex, decStart + 1, decStart + 2)
    }
    decMode = 0
    finalizeUpTo(pos)
    return takeOut()
  }

  return { push, end }
}

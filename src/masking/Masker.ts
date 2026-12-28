/**
 * Masker: streaming, boundary-safe redaction of secret values in command
 * output (S2, S3, S4, S5). This is the module's entry point.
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
 * where `reach` is the longest span a match can cover (see `build`).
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
import { Redacted, Result } from "effect"
import { MAX_MASKABLE_TOTAL_BYTES, MAX_MASKABLE_VALUE_BYTES } from "../domain/limits.ts"
import { codePointLength } from "../domain/unicode.ts"
import { type Automaton, type AutomatonPattern, buildAutomaton } from "./automaton.ts"
import { concat, isContinuationByte, isMultiByteLead, utf8Length } from "./bytes.ts"
import {
  InvalidMaskLabel,
  type MaskerError,
  SecretCollidesWithMaskToken,
  SecretTooLargeToMask,
  SecretTooShortToMask,
} from "./errors.ts"
import { MIN_MASKABLE_LENGTH, type Pattern, rawPatterns } from "./patterns.ts"
import { isValidMaskLabel, tokenBytes, trimForTokens } from "./tokens.ts"
import {
  type DecodedView,
  jsonViewReach,
  makeJsonView,
  makePercentView,
  percentViewReach,
} from "./views.ts"

// The module's public surface beyond `make`: its errors and the label rule.
export * from "./errors.ts"
export { isValidMaskLabel, LABEL_PATTERN } from "./tokens.ts"

export interface MaskSecret {
  /** Printed in the token: must match `LABEL_PATTERN`. */
  readonly label: string
  readonly value: Redacted.Redacted<string>
}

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

/**
 * S5: whether a value is too short to be masked (counted in code points).
 * Counting the whole value costs nothing extra: `make` measures its full
 * UTF-8 length right after.
 */
export const isTooShortToMask = (value: Redacted.Redacted<string>): boolean =>
  codePointLength(Redacted.value(value)) < MIN_MASKABLE_LENGTH

export const concatSegments = (segments: ReadonlyArray<MaskedSegment>): Uint8Array =>
  concat(segments.map((s) => s.bytes))

/**
 * A matched region may start or end inside a UTF-8 character of the output
 * (byte windows, or a match whose neighbour shares a lead byte). It is widened
 * by at most this many bytes on each side to whole characters (the most
 * continuation bytes one character has).
 */
const UTF8_WIDEN = 3

/** Initial capacity of the pending-text buffer; it doubles as needed. */
const TEXT_BUFFER_BYTES = 256

/**
 * Emitted regions are dropped from the front of the region list once more
 * than this many are emitted and they are over half of it, so the list stays
 * short on long outputs without being copied on every token.
 */
const REGION_COMPACT_MIN = 1024

interface Built {
  readonly main: Automaton
  readonly percent: Automaton
  readonly json: Automaton
  readonly percentJson: Automaton
  readonly reach: number
}

/**
 * Every pattern of every secret, split into the four automata (output as is,
 * percent-decoded view, JSON-unescaped view, and the JSON-unescaped form of
 * the percent-decoded view), and the hold-back they need.
 */
const build = (
  secrets: ReadonlyArray<MaskSecret>,
  labels: ReadonlyArray<string>,
): Result.Result<Built, MaskerError> => {
  const tokens = [...new Set(labels)].map(tokenBytes)
  // Duplicates are fine: the automaton merges identical patterns' labels.
  const main: Array<AutomatonPattern> = []
  const percent: Array<AutomatonPattern> = []
  const json: Array<AutomatonPattern> = []
  const percentJson: Array<AutomatonPattern> = []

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
        if (p.percentJson) percentJson.push(entry)
      }
    }
  }

  const mainA = buildAutomaton(main)
  const percentA = buildAutomaton(percent)
  const jsonA = buildAutomaton(json)
  const percentJsonA = buildAutomaton(percentJson)
  // How far back a match found now can start: its length in the output as
  // is, or the views' bound for a match in a decoded view; then every match
  // is widened by up to UTF8_WIDEN bytes to a character boundary.
  const reach =
    UTF8_WIDEN +
    Math.max(
      1,
      mainA.maxLength,
      percentViewReach(percentA.maxLength),
      jsonViewReach(jsonA.maxLength),
      percentViewReach(jsonViewReach(percentJsonA.maxLength)),
    )
  return Result.succeed({
    main: mainA,
    percent: percentA,
    json: jsonA,
    percentJson: percentJsonA,
    reach,
  })
}

/** The first reason any secret cannot be masked at all, checked before any pattern is built. */
const refuseUnmaskable = (secrets: ReadonlyArray<MaskSecret>): MaskerError | undefined => {
  for (const s of secrets) {
    if (!isValidMaskLabel(s.label)) return new InvalidMaskLabel({})
  }
  let total = 0
  for (const s of secrets) {
    if (isTooShortToMask(s.value)) return new SecretTooShortToMask({ label: s.label })
    const size = utf8Length(Redacted.value(s.value))
    total += size
    if (size > MAX_MASKABLE_VALUE_BYTES || total > MAX_MASKABLE_TOTAL_BYTES) {
      return new SecretTooLargeToMask({ label: s.label })
    }
  }
  return undefined
}

/**
 * Build a masker. Fails if a label is invalid, a value is too short or too
 * large (S5), or a value collides with the token. An empty list gives a
 * pass-through masker.
 */
export const make = (secrets: ReadonlyArray<MaskSecret>): Result.Result<Masker, MaskerError> => {
  const refused = refuseUnmaskable(secrets)
  if (refused !== undefined) return Result.fail(refused)
  const labels = secrets.map((s) => s.label)
  const built = build(secrets, labels)
  if (Result.isFailure(built)) return Result.fail(built.failure)
  const automata = built.success
  const labelTokens = labels.map(tokenBytes)
  const tokenCache = new Map<string, Uint8Array>()
  const tokenOf = (ids: ReadonlyArray<number>): Uint8Array => {
    const key = ids.join(",")
    let t = tokenCache.get(key)
    if (t === undefined) {
      t = concat(ids.map((i) => labelTokens[i] as Uint8Array))
      tokenCache.set(key, t)
    }
    return t
  }

  const stream = (): MaskStream => makeStream(automata, tokenOf)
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

// --- The stream ---------------------------------------------------------------

/** Input positions `[start, end)` that become one token per label, in order. */
interface Region {
  start: number
  end: number
  labels: Array<number>
}

/** `first`, then the labels of `second` not already in it. */
const mergeLabels = (
  first: ReadonlyArray<number>,
  second: ReadonlyArray<number>,
): Array<number> => {
  const out = [...first]
  for (const l of second) if (!out.includes(l)) out.push(l)
  return out
}

/**
 * One output stream. Each input byte goes into a ring of the last `reach`
 * bytes and through the main automaton and both decoded views; every match
 * becomes a region (widened to whole characters, merged with the regions it
 * overlaps). A byte is final once `reach` more bytes have arrived, because no
 * later match can start that far back: final bytes outside regions are
 * emitted as text, and each region as its token once its last byte is final.
 */
const makeStream = (
  { main, percent, json, percentJson, reach }: Built,
  tokenOf: (ids: ReadonlyArray<number>) => Uint8Array,
): MaskStream => {
  const ring = new Uint8Array(reach)
  /** Bytes consumed so far (the next input position). */
  let pos = 0
  /** Positions below this have been emitted or dropped. */
  let finalized = 0
  let mainState = 0
  /** Sorted, disjoint regions; those before `head` have been emitted. */
  const regions: Array<Region> = []
  let head = 0
  let ended = false

  let out: Array<MaskedSegment> = []
  let text = new Uint8Array(TEXT_BUFFER_BYTES)
  let textLen = 0

  /** The input byte at position `i` (one of the last `reach`). */
  const byteAt = (i: number) => ring[i % reach] as number

  // --- Output buffer ---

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

  // --- Regions ---

  /** Whether the byte at `e` (already seen) continues a character a region ending at `e` cut. */
  const continuesCut = (e: number) => {
    if (e >= pos || !isContinuationByte(byteAt(e))) return false
    let run = 0
    while (run < UTF8_WIDEN && e - run - 1 >= 0 && isContinuationByte(byteAt(e - run - 1))) run++
    return run < UTF8_WIDEN
  }

  /**
   * Widen a match to whole UTF-8 characters: back over continuation bytes to
   * their lead byte, forward over the continuation bytes (seen so far) of a
   * cut character. Bytes that do not form a character are not widened over.
   */
  const widenToCharacters = (matchStart: number, matchEnd: number): [number, number] => {
    let start = matchStart
    for (let k = 0; k < UTF8_WIDEN && start > 0 && isContinuationByte(byteAt(start)); k++) start--
    if (start < matchStart && !isMultiByteLead(byteAt(start))) start++
    let end = matchEnd
    while (continuesCut(end)) end++
    return [start, end]
  }

  /**
   * Insert `[start, end)` into the sorted region list, merging every region
   * it overlaps into it. The merged labels keep the order in which their
   * regions start, so the token reads left to right.
   */
  const insertRegion = (start: number, end: number, labels: ReadonlyArray<number>) => {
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

  const addMatch = (matchStart: number, matchEnd: number, labels: ReadonlyArray<number>) => {
    const [start, end] = widenToCharacters(matchStart, matchEnd)
    insertRegion(start, end, labels)
  }

  /** A new byte at `p` that continues a character cut by the last region's end. */
  const widenLast = (p: number) => {
    const last = regions.length > head ? (regions[regions.length - 1] as Region) : undefined
    if (last !== undefined && last.end === p && continuesCut(p)) last.end = p + 1
  }

  const percentView: DecodedView = makePercentView(percent, percentJson, addMatch)
  const jsonView: DecodedView = makeJsonView(json, addMatch)

  // --- Releasing output ---

  /** Emit or drop every position below `limit`: text outside regions, a token per region. */
  const finalizeUpTo = (limit: number) => {
    while (finalized < limit) {
      const q = finalized
      const r = head < regions.length ? (regions[head] as Region) : undefined
      if (r === undefined || r.start > q) {
        // Fast path: copy literal bytes up to the next region or the limit.
        const stop = Math.min(limit, r === undefined ? limit : r.start)
        for (let k = q; k < stop; k++) emitByte(byteAt(k))
        finalized = stop
        continue
      }
      if (q === r.end - 1) {
        flushText()
        out.push({ _tag: "Token", bytes: tokenOf(r.labels) })
        head++
        if (head > REGION_COMPACT_MIN && head * 2 > regions.length) {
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
      percentView.feed(b, p, pos)
      jsonView.feed(b, p, pos)
      // Positions at least `reach` bytes back are out of reach of any later match.
      finalizeUpTo(pos + 1 - reach)
    }
    return takeOut()
  }

  const end = (): ReadonlyArray<MaskedSegment> => {
    if (ended) throw new Error("MaskStream used after end()")
    ended = true
    percentView.end()
    jsonView.end()
    finalizeUpTo(pos)
    return takeOut()
  }

  return { push, end }
}

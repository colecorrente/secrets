/**
 * Leak scanner: looks for canaries in bytes the server emitted.
 *
 * It searches for every form listed in S2 (raw; base64 and base64url at all
 * three byte alignments, with and without a trailing newline in the input;
 * lower/upper hex; percent-encoding) plus a few extra forms that would also
 * reveal a value in a JSON transcript (JSON string escaping) or reveal most of
 * it (any 16-byte window of a canary of 24+ bytes). What different encoders
 * write differently is searched in decoded copies of the input: percent-encoding
 * with any subset of bytes escaped, form-urlencoding (a space as `+`), JSON
 * escaping of any style, and JSON text that was then percent-encoded.
 *
 * Detection only has to be sound for the forms above. A transformation not on
 * the list (rot13, reversal, ...) defeats it; see the non-goals in
 * docs/security.md.
 */
import { registeredCanaries } from "./canary.ts"

export type LeakForm =
  | "raw"
  | "raw-window"
  | "json-escaped"
  | `base64@${0 | 1 | 2}`
  | `base64@${0 | 1 | 2}+newline`
  | `base64url@${0 | 1 | 2}`
  | `base64url@${0 | 1 | 2}+newline`
  | "hex-lower"
  | "hex-upper"
  | "percent"
  | "percent-lower"
  | "percent-all-upper"
  | "percent-all-lower"
  | "percent-decoded"
  | "form-decoded"
  | "json-decoded"
  | "percent-json-decoded"

export interface LeakPattern {
  readonly form: LeakForm
  readonly bytes: Buffer
}

export interface LeakFinding {
  readonly canary: string
  readonly form: LeakForm
  readonly offset: number
}

/** Minimum value length, in UTF-8 bytes, for the partial-window check (S2: "a value of 24+ bytes"). */
const WINDOW_MIN_VALUE_BYTES = 24
/** S2: "every 16-byte window": bytes, at every byte offset, not UTF-16 code units. */
const WINDOW_BYTES = 16

/**
 * The part of `base64(prefix(offset) ++ data)` that depends only on `data`:
 * the 4-character groups whose 3 input bytes all lie inside `data`. That
 * substring appears whenever `data` is base64-encoded inside a larger buffer
 * at that byte alignment, whatever comes before or after it.
 */
export const base64Core = (data: Buffer, offset: 0 | 1 | 2, url: boolean): string => {
  const padded = Buffer.concat([Buffer.alloc(offset, 0), data])
  const encoded = padded.toString(url ? "base64url" : "base64")
  const firstGroup = Math.ceil(offset / 3) // groups touching the prefix are skipped
  const lastGroupExclusive = Math.floor(padded.length / 3) // the trailing partial group is skipped
  if (lastGroupExclusive <= firstGroup) return ""
  return encoded.slice(firstGroup * 4, lastGroupExclusive * 4)
}

const isUriUnreserved = (b: number) =>
  (b >= 0x30 && b <= 0x39) ||
  (b >= 0x41 && b <= 0x5a) ||
  (b >= 0x61 && b <= 0x7a) ||
  "-_.!~*'()".includes(String.fromCharCode(b))

/**
 * `encodeURIComponent` computed on the UTF-8 bytes. Unlike the built-in it
 * cannot throw on a lone surrogate (which would abort the whole scan); for
 * well-formed strings it gives the same result.
 */
const percentComponent = (data: Buffer, upper: boolean): string =>
  [...data]
    .map((b) => {
      if (isUriUnreserved(b)) return String.fromCharCode(b)
      const hex = b.toString(16).padStart(2, "0")
      return `%${upper ? hex.toUpperCase() : hex}`
    })
    .join("")

const isHex = (b: number) =>
  (b >= 0x30 && b <= 0x39) || (b >= 0x41 && b <= 0x46) || (b >= 0x61 && b <= 0x66)

/**
 * The haystack with every `%XX` decoded once. S2 promises percent-encoding
 * "with any subset of bytes escaped", which a fixed list of encodings cannot
 * cover; searching the decoded view for the raw value does.
 */
export const percentDecodedView = (haystack: Buffer): Buffer => {
  const out = Buffer.alloc(haystack.length)
  let o = 0
  for (let i = 0; i < haystack.length; i++) {
    const b = haystack[i] as number
    if (
      b === 0x25 &&
      i + 2 < haystack.length &&
      isHex(haystack[i + 1] as number) &&
      isHex(haystack[i + 2] as number)
    ) {
      out[o++] = Number.parseInt(haystack.subarray(i + 1, i + 3).toString("latin1"), 16)
      i += 2
    } else out[o++] = b
  }
  return out.subarray(0, o)
}

/** The haystack with every JSON string escape, of any style, decoded once. */
export const jsonDecodedView = (haystack: Buffer): Buffer =>
  Buffer.from(
    haystack
      .toString("latin1")
      .replace(/(?:\\u[0-9a-fA-F]{4})+|\\["\\/bfnrt]/g, (escapes) =>
        Buffer.from(JSON.parse(`"${escapes}"`) as string, "utf8").toString("latin1"),
      ),
    "latin1",
  )

const percentAll = (data: Buffer, upper: boolean): string =>
  [...data]
    .map((b) => {
      const hex = b.toString(16).padStart(2, "0")
      return `%${upper ? hex.toUpperCase() : hex}`
    })
    .join("")

/** Every byte pattern that reveals `value`. Patterns shorter than 8 bytes are dropped. */
export const leakPatterns = (value: string): ReadonlyArray<LeakPattern> => {
  const data = Buffer.from(value, "utf8")
  const out: Array<LeakPattern> = []
  const add = (form: LeakForm, text: string | Buffer) => {
    const bytes = typeof text === "string" ? Buffer.from(text, "utf8") : text
    if (bytes.length >= 8) out.push({ form, bytes })
  }

  add("raw", value)
  const jsonEscaped = JSON.stringify(value).slice(1, -1)
  if (jsonEscaped !== value) add("json-escaped", jsonEscaped)

  for (const offset of [0, 1, 2] as const) {
    for (const newline of [false, true]) {
      const input = newline ? Buffer.concat([data, Buffer.from("\n")]) : data
      const suffix = newline ? "+newline" : ""
      add(`base64@${offset}${suffix}` as LeakForm, base64Core(input, offset, false))
      add(`base64url@${offset}${suffix}` as LeakForm, base64Core(input, offset, true))
    }
  }

  add("hex-lower", data.toString("hex"))
  add("hex-upper", data.toString("hex").toUpperCase())

  const component = percentComponent(data, true)
  add("percent", component)
  const componentLower = percentComponent(data, false)
  if (componentLower !== component) add("percent-lower", componentLower)
  add("percent-all-upper", percentAll(data, true))
  add("percent-all-lower", percentAll(data, false))

  if (data.length >= WINDOW_MIN_VALUE_BYTES) {
    // Byte windows at every byte offset. Slicing the JS string instead would
    // count UTF-16 units (so a window of a non-ASCII value is longer than 16
    // bytes) and split surrogate pairs (so the window searched for contains
    // U+FFFD and never matches).
    for (let i = 0; i + WINDOW_BYTES <= data.length; i++) {
      add("raw-window", data.subarray(i, i + WINDOW_BYTES))
    }
  }

  // Identical byte patterns under different forms are kept on purpose (for
  // example base64 and base64url agree when the value has no '+' or '/' in its
  // encoding), so a finding reports every form it matches.
  return out
}

const toBuffer = (input: Uint8Array | string): Buffer =>
  typeof input === "string" ? Buffer.from(input, "utf8") : Buffer.from(input)

/** All occurrences of every registered canary (or the given ones) in `input`. */
export const scanForLeaks = (
  input: Uint8Array | string,
  canaries: ReadonlyArray<string> = registeredCanaries(),
): ReadonlyArray<LeakFinding> => {
  const haystack = toBuffer(input)
  const decoded = percentDecodedView(haystack)
  const hasEscapes = decoded.length !== haystack.length
  const jsonDecoded = jsonDecodedView(haystack)
  const percentJsonDecoded = jsonDecodedView(decoded)
  const findings: Array<LeakFinding> = []
  for (const canary of canaries) {
    // Whole values in the decoded views (offsets are in the view). `+` is how a
    // form body writes a space; a `+` of the value itself is `%2B` there.
    const raw = Buffer.from(canary, "utf8")
    const form = Buffer.from(canary.replaceAll(" ", "+"), "utf8")
    /** Unless a view that decodes less (`before`) already shows it. */
    const findIn = (
      view: Buffer,
      name: LeakForm,
      needle: Buffer,
      ...before: ReadonlyArray<Buffer>
    ) => {
      const offset = needle.length >= 8 ? view.indexOf(needle) : -1
      if (offset !== -1 && !before.some((b) => b.includes(needle))) {
        findings.push({ canary, form: name, offset })
      }
    }
    findIn(jsonDecoded, "json-decoded", raw, haystack)
    findIn(percentJsonDecoded, "percent-json-decoded", raw, decoded, jsonDecoded)
    if (!form.equals(raw)) {
      findIn(decoded, "form-decoded", form)
      findIn(percentJsonDecoded, "percent-json-decoded", form, decoded)
    }
    for (const pattern of leakPatterns(canary)) {
      let from = 0
      for (;;) {
        const offset = haystack.indexOf(pattern.bytes, from)
        if (offset === -1) break
        findings.push({ canary, form: pattern.form, offset })
        from = offset + 1
      }
      // Any subset of bytes percent-escaped: the raw value (or a window of
      // it) shows up once the escapes are decoded. Offsets are in the decoded view.
      if (hasEscapes && (pattern.form === "raw" || pattern.form === "raw-window")) {
        const offset = decoded.indexOf(pattern.bytes)
        if (offset !== -1 && haystack.indexOf(pattern.bytes) === -1) {
          findings.push({ canary, form: "percent-decoded", offset })
        }
      }
    }
  }
  return findings
}

export class LeakDetected extends Error {
  readonly source: string
  readonly findings: ReadonlyArray<LeakFinding>
  constructor(source: string, findings: ReadonlyArray<LeakFinding>) {
    const lines = findings
      .slice(0, 20)
      .map((f) => `  - ${f.form} of canary ${f.canary.slice(0, 12)}... at byte ${f.offset}`)
    super(
      `LEAK DETECTED in ${source}: ${findings.length} canary occurrence(s)\n${lines.join("\n")}`,
    )
    this.name = "LeakDetected"
    this.source = source
    this.findings = findings
  }
}

/** Throws `LeakDetected` if any registered canary appears in `input`. */
export const assertNoLeaks = (
  source: string,
  input: Uint8Array | string,
  canaries: ReadonlyArray<string> = registeredCanaries(),
): void => {
  const findings = scanForLeaks(input, canaries)
  if (findings.length > 0) throw new LeakDetected(source, findings)
}

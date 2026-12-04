/**
 * Leak scanner: looks for canaries in bytes the server emitted.
 *
 * It searches for every form listed in S2 (raw; base64 and base64url at all
 * three byte alignments, with and without a trailing newline in the input;
 * lower/upper hex; percent-encoding) plus a few extra forms that would also
 * reveal a value in a JSON transcript (JSON string escaping) or reveal most of
 * it (any 16-character window of a long canary).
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

export interface LeakPattern {
  readonly form: LeakForm
  readonly bytes: Buffer
}

export interface LeakFinding {
  readonly canary: string
  readonly form: LeakForm
  readonly offset: number
}

/** Minimum value length for the partial-window check. */
const WINDOW_MIN_VALUE_LENGTH = 24
const WINDOW_SIZE = 16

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
  const add = (form: LeakForm, text: string) => {
    if (text.length >= 8) out.push({ form, bytes: Buffer.from(text, "utf8") })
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

  const component = encodeURIComponent(value)
  add("percent", component)
  const componentLower = component.replace(/%[0-9A-F]{2}/g, (m) => m.toLowerCase())
  if (componentLower !== component) add("percent-lower", componentLower)
  add("percent-all-upper", percentAll(data, true))
  add("percent-all-lower", percentAll(data, false))

  if (value.length >= WINDOW_MIN_VALUE_LENGTH) {
    // Windows over the value minus the windows that are a prefix of "raw"
    // anyway; skip the first window since a raw match already covers it.
    for (let i = 1; i + WINDOW_SIZE <= value.length; i++) {
      add("raw-window", value.slice(i, i + WINDOW_SIZE))
    }
    add("raw-window", value.slice(0, WINDOW_SIZE))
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
  const findings: Array<LeakFinding> = []
  for (const canary of canaries) {
    for (const pattern of leakPatterns(canary)) {
      let from = 0
      for (;;) {
        const offset = haystack.indexOf(pattern.bytes, from)
        if (offset === -1) break
        findings.push({ canary, form: pattern.form, offset })
        from = offset + 1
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

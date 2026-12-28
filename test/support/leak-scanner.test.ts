import { randomBytes } from "node:crypto"
import { describe, expect, it } from "@effect/vitest"
import fc from "fast-check"
import { makeCanary, registerCanary } from "./canary.ts"
import {
  assertNoLeaks,
  base64Core,
  LeakDetected,
  leakPatterns,
  scanForLeaks,
} from "./leak-scanner.ts"

const forms = (haystack: string | Uint8Array, canary: string) =>
  new Set(scanForLeaks(haystack, [canary]).map((f) => f.form))

const detected = (haystack: string | Uint8Array, canary: string) =>
  scanForLeaks(haystack, [canary]).length > 0

/** Wrap text the way it would reach the transcript: inside a JSON-RPC frame. */
const inFrame = (text: string) =>
  `${JSON.stringify({ jsonrpc: "2.0", id: 7, result: { content: [{ type: "text", text }] } })}\n`

describe("canary helper", () => {
  it("S1: canaries are unique, long and registered", () => {
    const values = new Set(Array.from({ length: 1000 }, () => makeCanary()))
    expect(values.size).toBe(1000)
    for (const v of values) {
      expect(v.length).toBeGreaterThanOrEqual(29)
      expect(JSON.stringify(v)).toBe(`"${v}"`) // survives JSON verbatim
      expect(encodeURIComponent(v)).not.toBe(v) // percent form is distinct
    }
  })

  it("S1: a labelled canary is still unique", () => {
    expect(makeCanary("db")).not.toBe(makeCanary("db"))
  })
})

describe("leak scanner: detection of every S2 form", () => {
  const canary = makeCanary()
  const data = Buffer.from(canary)

  it("S2: the pattern list covers every required form", () => {
    const listed = new Set(leakPatterns(canary).map((p) => p.form))
    for (const form of [
      "raw",
      "base64@0",
      "base64@1",
      "base64@2",
      "base64@0+newline",
      "base64@1+newline",
      "base64@2+newline",
      "base64url@0",
      "base64url@1",
      "base64url@2",
      "base64url@0+newline",
      "base64url@1+newline",
      "base64url@2+newline",
      "hex-lower",
      "hex-upper",
      "percent",
      "percent-all-upper",
      "percent-all-lower",
    ]) {
      expect(listed.has(form as never), form).toBe(true)
    }
  })

  it("S1: detects the raw value inside a JSON-RPC frame", () => {
    expect(forms(inFrame(`token is ${canary}!`), canary).has("raw")).toBe(true)
  })

  it("S1: detects the raw value in arbitrary binary surroundings", () => {
    const buf = Buffer.concat([randomBytes(100), data, randomBytes(100)])
    expect(forms(buf, canary).has("raw")).toBe(true)
  })

  for (const variant of ["base64", "base64url"] as const) {
    for (const offset of [0, 1, 2] as const) {
      for (const newline of [false, true]) {
        const label = `${variant}@${offset}${newline ? "+newline" : ""}`
        it(`S2: detects ${label}`, () => {
          // A stream where the value starts `offset` bytes into a 3-byte group.
          const prefix = Buffer.from("x".repeat(offset + 3 * 5))
          const stream = Buffer.concat([prefix, data, Buffer.from(newline ? "\n" : "")])
          const encoded = stream.toString(variant)
          const found = forms(inFrame(encoded), canary)
          expect(found.has(label as never), `${label} in ${[...found]}`).toBe(true)
        })
      }
    }
  }

  it("S2: detects `echo $SECRET | base64` (trailing newline, value at offset 0)", () => {
    const encoded = Buffer.from(`${canary}\n`).toString("base64")
    expect(detected(encoded, canary)).toBe(true)
  })

  it("S2: detects base64 where the value ends the stream (padding)", () => {
    for (const pre of ["", "a", "ab"]) {
      expect(detected(Buffer.from(pre + canary).toString("base64"), canary), pre).toBe(true)
    }
  })

  it("S2: detects lowercase and uppercase hex", () => {
    const hex = data.toString("hex")
    expect(forms(`dump: ${hex}`, canary).has("hex-lower")).toBe(true)
    expect(forms(`DUMP: ${hex.toUpperCase()}`, canary).has("hex-upper")).toBe(true)
  })

  it("S2: detects percent-encoding (component, lowercase, and every-byte)", () => {
    expect(forms(`?k=${encodeURIComponent(canary)}`, canary).has("percent")).toBe(true)
    expect(
      forms(encodeURIComponent(canary).replace("%2B", "%2b"), canary).has("percent-lower"),
    ).toBe(true)
    const all = [...data].map((b) => `%${b.toString(16).padStart(2, "0")}`).join("")
    expect(forms(all, canary).has("percent-all-lower")).toBe(true)
    expect(forms(all.toUpperCase(), canary).has("percent-all-upper")).toBe(true)
  })

  it("S1: detects a JSON-escaped value", () => {
    const tricky = registerCanary('quote"back\\slash-0123456789abcdef')
    const frame = JSON.stringify({ text: tricky })
    expect(frame.includes(tricky)).toBe(false) // raw search alone would miss it
    expect(forms(frame, tricky).has("json-escaped")).toBe(true)
  })

  it("S1: detects a 16-character window of a long canary", () => {
    const window = canary.slice(7, 23)
    expect(forms(`partial ${window} partial`, canary).has("raw-window")).toBe(true)
  })

  it("S2 (property): finds base64/base64url of any stream containing the value", () => {
    fc.assert(
      fc.property(
        fc.uint8Array({ maxLength: 40 }),
        fc.uint8Array({ maxLength: 40 }),
        fc.boolean(),
        fc.constantFrom("base64" as const, "base64url" as const),
        (before, after, newline, encoding) => {
          const stream = Buffer.concat([
            Buffer.from(before),
            data,
            Buffer.from(newline ? "\n" : ""),
            Buffer.from(after),
          ])
          expect(detected(inFrame(stream.toString(encoding)), canary)).toBe(true)
        },
      ),
      { numRuns: 500 },
    )
  })

  it("S2 (property): finds every form for arbitrary values of 8+ bytes", () => {
    fc.assert(
      fc.property(
        fc.string({ unit: "grapheme", minLength: 8, maxLength: 40 }),
        fc.integer({ min: 0, max: 2 }),
        (value, offset) => {
          const bytes = Buffer.from(value)
          const stream = Buffer.concat([Buffer.alloc(offset, 65), bytes])
          expect(detected(stream.toString("base64"), value)).toBe(true)
          expect(detected(stream.toString("base64url"), value)).toBe(true)
          expect(detected(bytes.toString("hex"), value)).toBe(true)
          expect(detected(bytes.toString("hex").toUpperCase(), value)).toBe(true)
          expect(detected(encodeURIComponent(value), value)).toBe(true)
          expect(detected(JSON.stringify(value), value)).toBe(true)
        },
      ),
      { numRuns: 300 },
    )
  })
})

describe("leak scanner: no false alarms", () => {
  it("S1: does not flag unrelated output", () => {
    const canary = makeCanary()
    const noise = [
      inFrame("hello world"),
      randomBytes(4096).toString("base64"),
      randomBytes(4096).toString("hex"),
      "cnry+ is the prefix but not the value",
    ].join("\n")
    expect(scanForLeaks(noise, [canary])).toEqual([])
  })

  it("S1 (property): random text never matches a fresh canary", () => {
    const canary = makeCanary()
    fc.assert(
      fc.property(fc.string({ maxLength: 500 }), (s) => {
        expect(scanForLeaks(s, [canary])).toEqual([])
      }),
      { numRuns: 500 },
    )
  })

  it("S2: base64Core only keeps groups fully inside the value", () => {
    expect(base64Core(Buffer.from("abcdef"), 0, false)).toBe("YWJjZGVm")
    // offset 1: group 0 holds the prefix byte; only "def" is a full group of the value.
    expect(base64Core(Buffer.from("abcdef"), 1, false)).toBe(
      Buffer.from("\0abcdef").toString("base64").slice(4, 8),
    )
  })
})

describe("assertNoLeaks", () => {
  it("S1: throws LeakDetected naming the source and form", () => {
    const canary = makeCanary()
    expect(() =>
      assertNoLeaks("server stdout", Buffer.from(canary).toString("hex"), [canary]),
    ).toThrow(LeakDetected)
    try {
      assertNoLeaks("server stdout", canary, [canary])
    } catch (e) {
      expect(String(e)).toMatch(/LEAK DETECTED in server stdout/)
      expect(String(e)).toMatch(/raw/)
    }
  })

  it("S1: passes clean input", () => {
    expect(() => assertNoLeaks("x", "nothing to see", [makeCanary()])).not.toThrow()
  })
})

describe("leak scanner: byte windows, lone surrogates and percent subsets", () => {
  it("S2: a 16-byte window of a non-BMP canary is detected (windows are UTF-8 bytes, not UTF-16 units)", () => {
    const value = registerCanary("🔑🔐🗝️🔒🔓🛡️⚿-cnry-🔑🔐🗝️🔒🔓")
    const bytes = Buffer.from(value)
    for (let i = 0; i + 16 <= bytes.length; i += 3) {
      expect(
        detected(
          Buffer.concat([Buffer.from("x"), bytes.subarray(i, i + 16), Buffer.from("y")]),
          value,
        ),
      ).toBe(true)
    }
  })

  it("S2: a 16-byte window of a 3-byte-per-character canary is detected (`head -c 16`)", () => {
    const value = registerCanary("密碼密碼鑰匙鑰匙秘密秘密口令口令")
    expect(detected(Buffer.from(value).subarray(0, 16), value)).toBe(true)
  })

  it("S9: a canary with a lone surrogate does not make the scanner throw, and its raw form is found", () => {
    const value = registerCanary("cnry+lone\uD800surrogate-0123456789")
    expect(() => scanForLeaks("nothing here", [value])).not.toThrow()
    expect(detected(Buffer.from(value), value)).toBe(true)
  })

  it("S2: percent-encoding with an arbitrary subset of bytes escaped is detected", () => {
    const canary = makeCanary()
    const b = Buffer.from(canary)
    const subsets = [
      [...b].map((x, i) => (i % 3 === 0 ? `%${x.toString(16)}` : String.fromCharCode(x))).join(""),
      [...b]
        .map((x, i) => (i === 7 ? `%${x.toString(16).toUpperCase()}` : String.fromCharCode(x)))
        .join(""),
      // `+` lowercase-escaped and one letter escaped, by position.
      [...b]
        .map((x, i) =>
          x === 0x2b ? "%2b" : i === 10 ? `%${x.toString(16)}` : String.fromCharCode(x),
        )
        .join(""),
    ]
    for (const s of subsets) {
      const f = forms(`GET /?k=${s}&x=1`, canary)
      expect(f.has("percent-decoded"), s).toBe(true)
    }
  })

  it("S2: form-urlencoding, JSON escapes of any style and JSON text that was percent-encoded are detected", () => {
    const value = registerCanary('cnry+a b/"\u00e9-0123')
    const quotePlus = (s: string) => encodeURIComponent(s).replaceAll("%20", "+")
    const php = JSON.stringify(value)
      .slice(1, -1)
      .replaceAll("/", "\\/")
      .replace("\u00e9", "\\u00E9")
    for (const [form, printed] of [
      ["form-decoded", quotePlus(value)],
      ["form-decoded", quotePlus(value).toLowerCase()],
      ["json-decoded", php],
      ["percent-json-decoded", encodeURIComponent(php)],
      ["percent-json-decoded", quotePlus(php)],
    ] as const) {
      expect([...forms(`<${printed}>`, value)], printed).toEqual([form])
    }
  })

  it("S1: the percent-decoded view adds no false alarms for unrelated escaped text", () => {
    const canary = makeCanary()
    expect(detected(`${encodeURIComponent("hello world/äöü?&=")}%zz%4`, canary)).toBe(false)
  })
})

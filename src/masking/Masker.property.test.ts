/**
 * Property tests for the masker. The leak scanner in test/support is the
 * independent oracle for "no S2 form survives".
 */
import { describe, expect, it } from "@effect/vitest"
import { Redacted, Result } from "effect"
import fc from "fast-check"
import { measureCpu } from "../../test/support/cpu.ts"
import { scanForLeaks } from "../../test/support/leak-scanner.ts"
import { concatSegments, type Masker, make } from "./Masker.ts"

const enc = new TextEncoder()

const build = (secrets: ReadonlyArray<readonly [string, string]>): Masker | undefined => {
  const r = make(secrets.map(([label, value]) => ({ label, value: Redacted.make(value) })))
  return Result.isSuccess(r) ? r.success : undefined
}

const streamed = (m: Masker, input: Uint8Array, cuts: ReadonlyArray<number>): Uint8Array => {
  const s = m.stream()
  const parts = []
  let at = 0
  for (const c of [...new Set(cuts.map((x) => x % (input.length + 1)))].sort((a, b) => a - b)) {
    parts.push(...s.push(input.subarray(at, c)))
    at = c
  }
  parts.push(...s.push(input.subarray(at)))
  parts.push(...s.end())
  return concatSegments(parts)
}

/** Characters chosen to provoke collisions with the token, encodings and escapes. */
const nastyChar = fc.oneof(
  fc.constantFrom(...'[]:secret%+/=-_ \n\r\t"\\aAbB01'),
  fc.constantFrom("\u{E9}", "\u{FC}", "\u{1F511}", "\u{5BC6}", "\u0000", "\u007f", "\u{2028}"),
  fc.string({ minLength: 1, maxLength: 1 }),
)

const valueArb = fc.oneof(
  // canary-like
  fc
    .string({
      unit: fc.constantFrom(..."ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789"),
      minLength: 24,
      maxLength: 24,
    })
    .map((s) => `cnry+${s}`),
  // short-ish and hostile
  fc.array(nastyChar, { minLength: 8, maxLength: 40 }).map((cs) => cs.join("")),
  // self-overlapping
  fc
    .tuple(fc.string({ minLength: 1, maxLength: 3 }), fc.integer({ min: 3, max: 10 }))
    .map(([s, n]) => s.repeat(n))
    .filter((s) => [...s].length >= 8),
)

type Encoding = (value: string, rand: Uint8Array) => Uint8Array

const b64 =
  (url: boolean, offset: number, newline: boolean, padded: boolean): Encoding =>
  (value, rand) => {
    const data = Buffer.concat([
      rand.subarray(0, offset),
      enc.encode(value + (newline ? "\n" : "")),
      rand.subarray(offset, offset + ((rand[0] ?? 0) % 4)),
    ])
    let s = data.toString(url ? "base64url" : "base64")
    if (!padded) s = s.replace(/=+$/, "")
    return enc.encode(s)
  }

const percentAll =
  (upper: boolean): Encoding =>
  (value) =>
    enc.encode(
      [...enc.encode(value)]
        .map((b) => {
          const h = b.toString(16).padStart(2, "0")
          return `%${upper ? h.toUpperCase() : h}`
        })
        .join(""),
    )

const ENCODINGS: ReadonlyArray<readonly [string, Encoding]> = [
  ["raw", (v) => enc.encode(v)],
  ["raw+newline", (v) => enc.encode(`${v}\n`)],
  ["hex-lower", (v) => enc.encode(Buffer.from(v).toString("hex"))],
  ["hex-upper", (v) => enc.encode(Buffer.from(v).toString("hex").toUpperCase())],
  ["percent", (v) => enc.encode(safeEncodeURIComponent(v))],
  [
    "percent-lower",
    (v) => enc.encode(safeEncodeURIComponent(v).replace(/%[0-9A-F]{2}/g, (x) => x.toLowerCase())),
  ],
  ["percent-all-upper", percentAll(true)],
  ["percent-all-lower", percentAll(false)],
  ...[false, true].flatMap((url) =>
    [0, 1, 2].flatMap((offset) =>
      [false, true].flatMap((newline) =>
        [false, true].map(
          (padded) =>
            [
              `${url ? "base64url" : "base64"}@${offset}${newline ? "+nl" : ""}${padded ? "" : "-nopad"}`,
              b64(url, offset, newline, padded),
            ] as const,
        ),
      ),
    ),
  ),
]

/** encodeURIComponent throws on lone surrogates; fast-check strings can contain them. */
function safeEncodeURIComponent(v: string): string {
  const wellFormed = v.replace(
    /[\uD800-\uDBFF](?![\uDC00-\uDFFF])|(?<![\uD800-\uDBFF])[\uDC00-\uDFFF]/g,
    "\u{FFFD}",
  )
  return encodeURIComponent(wellFormed)
}

/**
 * JSON string escaping in any style: each character raw, as a short escape or
 * as `\uXXXX`. A space stays one, as every encoder leaves it: what a form body
 * makes of it (`+`) is then the same for all of them.
 */
const jsonInAnyStyle = (value: string, pick: (n: number) => number): string =>
  [...value]
    .map((ch) => {
      if (ch === " ") return ch
      const strict = JSON.stringify(ch).slice(1, -1)
      const style = pick(4)
      if (style === 0 && strict === ch) return ch
      if (style === 1) return ch === "/" ? "\\/" : strict
      return Array.from({ length: ch.length }, (_, i) => {
        const h = ch.charCodeAt(i).toString(16).padStart(4, "0")
        return `\\u${style === 2 ? h : h.toUpperCase()}`
      }).join("")
    })
    .join("")

/** Percent-encoding by any encoder: any set of characters left alone, either hex case. */
const percentInAnyStyle = (
  value: string,
  form: boolean,
  pick: (n: number) => number,
): Uint8Array => {
  const kept = new Set(Array.from({ length: 256 }, (_, b) => b).filter(() => pick(2) === 0))
  kept.delete(0x25)
  if (form) kept.delete(0x2b)
  const upper = pick(2) === 0
  return Uint8Array.from(
    [...enc.encode(value)].flatMap((b) => {
      if (form && b === 0x20) return [0x2b]
      if (kept.has(b)) return [b]
      const h = b.toString(16).padStart(2, "0")
      return [...enc.encode(`%${upper ? h.toUpperCase() : h}`)]
    }),
  )
}

const surroundings = (value: string) =>
  fc.oneof(
    fc.uint8Array({ maxLength: 64 }),
    fc.string({ maxLength: 40 }).map((s) => enc.encode(s)),
    // partial copies of the value (secret interleaved with prefixes/suffixes of itself)
    fc
      .tuple(fc.nat(), fc.nat())
      .map(([a, b]) =>
        enc.encode(value.slice(Math.min(a, b) % value.length, Math.max(a, b) % value.length)),
      ),
    fc.constantFrom(
      enc.encode("["),
      enc.encode("]"),
      enc.encode("[secret:"),
      enc.encode("%"),
      enc.encode("%2"),
    ),
  )

describe("Masker properties", () => {
  it("S2: for any surrounding bytes and any S2 encoding, no S2 form of the secret survives (scanner oracle)", () => {
    fc.assert(
      fc.property(
        valueArb.chain((value) =>
          fc.record({
            value: fc.constant(value),
            encodings: fc.array(fc.constantFrom(...ENCODINGS), { minLength: 1, maxLength: 4 }),
            around: fc.array(surroundings(value), { minLength: 1, maxLength: 5 }),
            rand: fc.uint8Array({ minLength: 8, maxLength: 8 }),
            other: fc.option(valueArb, { nil: undefined }),
          }),
        ),
        ({ value, encodings, around, rand, other }) => {
          const secrets: Array<readonly [string, string]> = [["K", value]]
          if (other !== undefined && other !== value) secrets.push(["OTHER", other])
          const m = build(secrets)
          fc.pre(m !== undefined)
          if (m === undefined) return
          const parts: Array<Uint8Array> = []
          encodings.forEach(([, encode], i) => {
            parts.push(around[i % around.length] as Uint8Array, encode(value, rand))
          })
          parts.push(around[around.length - 1] as Uint8Array)
          const out = m.mask(Buffer.concat(parts))
          // Every scanner form is asserted absent, including its extras
          // (JSON-escaped, 16-character windows) that partial copies can produce.
          expect(
            scanForLeaks(
              out,
              secrets.map(([, v]) => v),
            ),
          ).toEqual([])
        },
      ),
      { numRuns: 1500 },
    )
  })

  it("S2 S3: any percent- or form-urlencoding of a value, of its trimmed text, or of either as JSON text of any style, is masked whole for any chunking", () => {
    const space = fc.constantFrom("", " ", "\n", "\t \r\n")
    fc.assert(
      fc.property(
        fc.array(nastyChar, { minLength: 8, maxLength: 30 }).map((cs) => cs.join("")),
        fc.tuple(space, space),
        fc.record({ trimmed: fc.boolean(), json: fc.boolean(), form: fc.boolean() }),
        fc.infiniteStream(fc.nat()),
        fc.array(fc.nat(), { maxLength: 20 }),
        (core, [before, after], { trimmed, json, form }, choices, cuts) => {
          fc.pre(!/[<>]/.test(core) && [...core.trim()].length >= 8)
          const value = before + core + after
          const m = build([["K", value]])
          fc.pre(m !== undefined)
          if (m === undefined) return
          const pick = (n: number) => (choices.next().value as number) % n
          const printed = trimmed ? value.replace(/^[ \t\r\n]+|[ \t\r\n]+$/g, "") : value
          const end = pick(2) === 0 ? ">" : ""
          const input = Buffer.concat([
            enc.encode("<"),
            percentInAnyStyle(json ? jsonInAnyStyle(printed, pick) : printed, form, pick),
            enc.encode(end),
          ])
          expect(scanForLeaks(input, [printed])).not.toEqual([])
          expect(Buffer.from(m.mask(input)).toString()).toBe(`<[secret:K]${end}`)
          expect(Buffer.from(streamed(m, input, cuts)).toString()).toBe(`<[secret:K]${end}`)
        },
      ),
      { numRuns: 600 },
    )
  })

  it("S2: the replacement token never completes a secret, whatever is printed around it", () => {
    const bracketValue = fc
      .tuple(
        fc.constantFrom("", "]", "A]", "]]", "secret:A]", ":B]"),
        fc.string({ unit: fc.constantFrom(..."xyz019[]:-_"), minLength: 8, maxLength: 16 }),
        fc.constantFrom("", "[", "[s", "[secret", "[secret:", "[secret:A", "[["),
      )
      .map(([a, b, c]) => a + b + c)
    fc.assert(
      fc.property(
        valueArb,
        bracketValue,
        fc.array(fc.nat(), { minLength: 1, maxLength: 12 }),
        (a, b, picks) => {
          const m = build([
            ["A", a],
            ["B", b],
          ])
          fc.pre(m !== undefined)
          if (m === undefined) return
          // Pieces an attacker would print: each secret, and every split of B
          // around a token boundary.
          const pieces = [
            a,
            b,
            "[secret:A]",
            "[secret:B]",
            ...Array.from({ length: b.length + 1 }, (_, i) => b.slice(0, i)),
            ...Array.from({ length: b.length + 1 }, (_, i) => b.slice(i)),
          ]
          const input = picks.map((i) => pieces[i % pieces.length]).join("")
          // Windows (an extra, not an S2 form) that contain token-like text such
          // as `[secret:A` cannot be protected from completion by a token; S2
          // forms and the whole value always are.
          const leaks = scanForLeaks(m.mask(enc.encode(input)), [a, b]).filter(
            (f) => f.form !== "raw-window",
          )
          expect(leaks).toEqual([])
        },
      ),
      { numRuns: 2000 },
    )
  })

  it("S3: for any chunking of any input, streaming equals masking the whole input", () => {
    fc.assert(
      fc.property(
        valueArb,
        fc.array(
          fc.oneof(
            fc.uint8Array({ maxLength: 50 }),
            fc.constantFrom(...ENCODINGS.map(([, e]) => e)),
          ),
          { maxLength: 8 },
        ),
        fc.array(fc.nat(), { maxLength: 20 }),
        (value, pieces, cuts) => {
          const m = build([["K", value]])
          fc.pre(m !== undefined)
          if (m === undefined) return
          const rand = new Uint8Array(8).fill(7)
          const input = Buffer.concat(
            pieces.map((p) => (typeof p === "function" ? p(value, rand) : p)),
          )
          expect(Buffer.from(streamed(m, input, cuts))).toEqual(Buffer.from(m.mask(input)))
        },
      ),
      { numRuns: 1000 },
    )
  })

  it("S3: byte-at-a-time streaming equals the whole input", () => {
    fc.assert(
      fc.property(valueArb, fc.uint8Array({ maxLength: 30 }), (value, noise) => {
        const m = build([["K", value]])
        fc.pre(m !== undefined)
        if (m === undefined) return
        const input = Buffer.concat([noise, enc.encode(value), noise, enc.encode(value.slice(1))])
        const cuts = Array.from({ length: input.length }, (_, i) => i)
        expect(Buffer.from(streamed(m, input, cuts))).toEqual(Buffer.from(m.mask(input)))
      }),
      { numRuns: 300 },
    )
  })

  it("S2: text that contains no form of the secret passes through byte-identical", () => {
    fc.assert(
      fc.property(
        valueArb,
        fc.oneof(
          fc.uint8Array({ maxLength: 2000 }),
          fc.string({ maxLength: 500 }).map((s) => enc.encode(s)),
        ),
        (value, input) => {
          const m = build([["K", value]])
          fc.pre(m !== undefined)
          if (m === undefined) return
          fc.pre(scanForLeaks(input, [value]).length === 0)
          expect(Buffer.from(m.mask(input))).toEqual(Buffer.from(input))
        },
      ),
      { numRuns: 1000 },
    )
  })

  it("S2: near misses (one character changed, one missing) pass through unchanged", () => {
    fc.assert(
      fc.property(
        fc.string({
          unit: fc.constantFrom(..."abcdefghijklmnopqrstuvwxyz0123456789"),
          minLength: 8,
          maxLength: 20,
        }),
        fc.nat(),
        (value, at) => {
          const m = build([["K", value]])
          if (m === undefined) return
          const i = at % value.length
          const changed = `${value.slice(0, i)}#${value.slice(i + 1)}`
          const missing = value.slice(0, i) + value.slice(i + 1)
          for (const text of [changed, missing, value.slice(0, 7)]) {
            const input = enc.encode(`<${text}>`)
            expect(Buffer.from(m.mask(input))).toEqual(Buffer.from(input))
          }
        },
      ),
      { numRuns: 500 },
    )
  })

  it("S2: no input makes the masker throw, and every input finishes quickly", () => {
    fc.assert(
      fc.property(
        fc.array(valueArb, { minLength: 0, maxLength: 4 }),
        fc.uint8Array({ maxLength: 4000 }),
        fc.array(fc.nat(), { maxLength: 10 }),
        (values, input, cuts) => {
          const m = build(values.map((v, i) => [`S${i}`, v] as const))
          if (m === undefined) return
          expect(measureCpu(() => streamed(m, input, cuts)).cpuMs).toBeLessThan(2000)
        },
      ),
      { numRuns: 300 },
    )
  })
})

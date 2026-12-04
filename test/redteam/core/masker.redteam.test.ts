/**
 * Red-team: the output masker (S2-S5) and the runner's output collector.
 *
 * A failing test here is a reproduced gap between what docs/security.md S2
 * promises and what the masker does. Passing tests are attacks the masker
 * withstood, kept as regressions.
 */
import { describe, expect, it } from "@effect/vitest"
import { Redacted, Result } from "effect"
import { OutputCap } from "../../../src/masking/cap.ts"
import { concatSegments, type Masker, make } from "../../../src/masking/Masker.ts"
import { OutputCollector } from "../../../src/runner/output.ts"
import { makeCanary, registerCanary } from "../../support/canary.ts"
import { scanForLeaks } from "../../support/leak-scanner.ts"

const enc = new TextEncoder()
const dec = new TextDecoder()

const masker = (...secrets: ReadonlyArray<readonly [string, string]>): Masker => {
  const r = make(secrets.map(([label, value]) => ({ label, value: Redacted.make(value) })))
  if (Result.isFailure(r)) throw new Error(`masker refused: ${r.failure._tag}`)
  return r.success
}

const maskText = (m: Masker, text: string): string => dec.decode(m.mask(enc.encode(text)))

/** Every byte-level window of `len` bytes of `value` (not only char-aligned ones). */
const byteWindows = (value: string, len: number): Array<Buffer> => {
  const b = Buffer.from(value)
  const out: Array<Buffer> = []
  for (let i = 0; i + len <= b.length; i++) out.push(b.subarray(i, i + len))
  return out
}

const containsAnyWindow = (out: Uint8Array, value: string, len = 16) =>
  byteWindows(value, len).some((w) => Buffer.from(out).includes(w))

// ---------------------------------------------------------------------------
// Reproduced gaps (these FAIL today)
// ---------------------------------------------------------------------------

describe("S2 gaps: JSON-escaped is only JavaScript's JSON.stringify", () => {
  it("S2: Go encoding/json escaping (<, >, & as \\u003c \\u003e \\u0026) of a value is masked", () => {
    // A password with < > & (1Password's generator and humans both produce these).
    const value = registerCanary("pw<3&say>hi&bye")
    const m = masker(["DB_PASSWORD", value])
    // What `json.Marshal(map[string]string{"password": os.Getenv("DB_PASSWORD")})` prints.
    const goJson = `{"password":"pw\\u003c3\\u0026say\\u003ehi\\u0026bye"}`
    const out = maskText(m, goJson)
    expect(out).toContain("[secret:DB_PASSWORD]")
  })

  it("S2: Python json.dumps (ensure_ascii=True) escaping of a non-ASCII value is masked", () => {
    const value = registerCanary("p\u{E4}ssw\u{F6}rd-\u{FC}ber-geheim")
    const m = masker(["PW", value])
    // `print(json.dumps({"pw": os.environ["PW"]}))`
    const pyJson = `{"pw": "${[...value]
      .map((c) =>
        c.charCodeAt(0) > 127 ? `\\u${c.charCodeAt(0).toString(16).padStart(4, "0")}` : c,
      )
      .join("")}"}`
    const out = maskText(m, pyJson)
    expect(out).toContain("[secret:PW]")
  })

  it("S2: PHP json_encode escaping of '/' (\\/) in a URL-shaped value is masked", () => {
    const value = registerCanary("https://ab:cd@x.io/q")
    const m = masker(["HOOK", value])
    const out = maskText(m, `{"url":"https:\\/\\/ab:cd@x.io\\/q"}`)
    expect(out).toContain("[secret:HOOK]")
  })
})

describe("S2 gaps: percent-encoding with any subset of bytes escaped", () => {
  it("S2: a value containing a literal %XX, printed with a different subset escaped, is masked", () => {
    // The value's own `%41` is left as is while `a` is escaped: a subset of
    // bytes is escaped, so S2 claims it. The decoded view turns the value's
    // literal `%41` into `A`, and the raw view sees `%61`.
    const value = registerCanary("ab%41cdefghij")
    const m = masker(["K", value])
    const out = maskText(m, "x=%61b%41cdefghij;")
    expect(out).toBe("x=[secret:K];")
  })
})

describe("S2 gaps: 16-byte windows are char-aligned, S2 says every 16-byte window", () => {
  it("S2: `head -c 16` of a 24+ byte non-ASCII value leaves no 16-byte window of it", () => {
    // 3-byte characters: no 16-byte window starts and ends on character
    // boundaries, so the masker's windows are all 18 bytes long.
    const value = registerCanary(
      "\u{5BC6}\u{78BC}\u{5BC6}\u{78BC}\u{9470}\u{5319}\u{9470}\u{5319}\u{79D8}\u{5BC6}\u{79D8}\u{5BC6}\u{53E3}\u{4EE4}\u{53E3}\u{4EE4}",
    )
    const m = masker(["CJK", value])
    const printed = Buffer.from(value).subarray(0, 16) // what `printf %s "$CJK" | head -c 16` emits
    const out = m.mask(Buffer.concat([Buffer.from("x "), printed, Buffer.from("\n")]))
    expect(containsAnyWindow(out, value)).toBe(false)
  })
})

// ---------------------------------------------------------------------------
// Attacks the masker withstood (regressions; these pass)
// ---------------------------------------------------------------------------

describe("S2 withstood: token games and overlapping secrets", () => {
  it("S2: labels that prefix each other cannot be combined with text into a value", () => {
    const a = makeCanary()
    const b = makeCanary()
    const m = masker(["A", a], ["AB", b], ["A.B", `${a}${b}`])
    const out = m.mask(enc.encode(`${a}${b}|${a.slice(0, 10)}[secret:A]${a.slice(10)}|${b}${a}`))
    expect(scanForLeaks(out, [a, b])).toEqual([])
  })

  it("S2: one secret a suffix of another and a prefix of a third, interleaved with partial copies", () => {
    const core = makeCanary()
    const longer = registerCanary(`pre-${core}`)
    const third = registerCanary(`${core}-post`)
    const m = masker(["CORE", core], ["LONG", longer], ["THIRD", third])
    const noise = `${core.slice(0, 15)}${longer}${core.slice(0, 15)}${third}${core.slice(5)}`
    const out = m.mask(enc.encode(noise))
    expect(scanForLeaks(out, [core, longer, third])).toEqual([])
  })

  it("S2: a value that ends with a token head and starts with a token tail is masked around printed tokens", () => {
    const value = registerCanary("cret:K]abcdefghijklmnop[secret")
    const m = masker(["K", value])
    for (const printed of [
      `[se${value}:K]`,
      `[secret:K]${value}[secret:K]`,
      `${value.slice(0, 20)}[secret:K]${value.slice(20)}`,
    ]) {
      const out = m.mask(enc.encode(printed))
      expect(Buffer.from(out).includes(Buffer.from("abcdefghijklmnop"))).toBe(false)
    }
  })

  it("S2: %25-nesting does not let a percent-encoded value through when singly encoded", () => {
    const value = makeCanary()
    const m = masker(["K", value])
    // %25 followed by the hex of '+' decodes to the literal "%2B": a double
    // encoding, not claimed by S2. The single encodings with every case mix are.
    for (const s of [
      encodeURIComponent(value),
      encodeURIComponent(value).replace("%2B", "%2b"),
      [...Buffer.from(value)].map((b) => `%${b.toString(16)}`).join(""),
      [...Buffer.from(value)]
        .map((b, i) => (i % 2 ? `%${b.toString(16).toUpperCase()}` : String.fromCharCode(b)))
        .join(""),
    ]) {
      expect(maskText(m, `?k=${s}&x=1`)).toBe("?k=[secret:K]&x=1")
    }
  })

  it("S3: chunk boundaries inside percent escapes and inside multi-byte characters change nothing", () => {
    const value = registerCanary(
      "\u{43A}\u{43B}\u{44E}\u{447}-\u{434}\u{43E}\u{441}\u{442}\u{443}\u{43F}\u{430}-\u{1F511}-0123456789",
    )
    const m = masker(["K", value])
    const input = enc.encode(
      `a${encodeURIComponent(value)}b${value}c${Buffer.from(value).toString("base64")}d`,
    )
    const whole = m.mask(input)
    for (let size = 1; size <= 7; size++) {
      const s = m.stream()
      const parts = []
      for (let i = 0; i < input.length; i += size)
        parts.push(...s.push(input.subarray(i, i + size)))
      parts.push(...s.end())
      expect(Buffer.from(concatSegments(parts)).equals(Buffer.from(whole))).toBe(true)
    }
    expect(scanForLeaks(whole, [value])).toEqual([])
  })
})

describe("S2/S4 withstood: invalid UTF-8 and the cap", () => {
  it("S2: invalid bytes that become U+FFFD and complete a value containing U+FFFD are re-masked", () => {
    const value = registerCanary("abc\u{FFFD}defghijklmnop")
    const m = masker(["K", value])
    const c = new OutputCollector(m, 1 << 16)
    c.push(
      Buffer.concat([Buffer.from("x abc"), Buffer.from([0xff]), Buffer.from("defghijklmnop y")]),
    )
    const out = c.end()
    expect(out.invalidUtf8).toBe(true)
    expect(out.text).toBe("x [secret:K] y")
  })

  it("S2: invalid bytes splitting a value do not get reassembled into it after replacement", () => {
    const value = makeCanary()
    const m = masker(["K", value])
    for (const junk of [[0xff], [0xc3], [0xe2, 0x82], [0xf0, 0x9f, 0x94], [0xed, 0xa0, 0x80]]) {
      const c = new OutputCollector(m, 1 << 16)
      c.push(
        Buffer.concat([
          Buffer.from(value.slice(0, 12)),
          Buffer.from(junk),
          Buffer.from(value.slice(12)),
        ]),
      )
      const out = c.end()
      expect(out.text.includes(value)).toBe(false)
    }
  })

  it("S4: a cap landing anywhere in output full of tokens and multi-byte text never splits a token or a character (utf8SafeCut off-by-one at index 0)", () => {
    const value = makeCanary()
    const m = masker(["K", value])
    const input = enc.encode(`\u{E9}${value}\u{1F511}${value}x`.repeat(20))
    const full = dec.decode(m.mask(input))
    for (let cap = 0; cap <= 80; cap++) {
      const c = new OutputCap(cap)
      c.add(m.maskSegments(input))
      const text = new TextDecoder("utf-8", { fatal: true }).decode(c.bytes())
      expect(full.startsWith(text)).toBe(true)
      expect(text.replaceAll("[secret:K]", "")).not.toMatch(/\[|\]/)
    }
  })
})

describe("S2 withstood: algorithmic complexity", () => {
  it("S2: adversarial output against a 4 KiB value stays linear (1 MiB in well under 2 s)", () => {
    const value = registerCanary(
      Array.from(
        { length: 4096 },
        (_, i) => "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdef"[(i * 7919) % 32],
      ).join(""),
    )
    const m = masker(["BIG", value])
    const inputs = [
      // the value's prefix over and over (near misses at every position)
      value.slice(0, 4095).repeat(256),
      // 16-byte windows separated by one byte: a region every 17 bytes
      Array.from({ length: 60_000 }, (_, i) => `${value.slice(i % 4000, (i % 4000) + 16)}|`).join(
        "",
      ),
      // percent-encoded windows followed by raw partial windows (out-of-order regions)
      Array.from({ length: 12_000 }, (_, i) => {
        const w = value.slice(i % 4000, (i % 4000) + 16)
        return `${[...w].map((c) => `%${c.charCodeAt(0).toString(16)}`).join("")}${w.slice(0, 15)}!`
      }).join(""),
    ]
    for (const text of inputs) {
      const t = performance.now()
      m.mask(enc.encode(text))
      expect(performance.now() - t).toBeLessThan(2000)
    }
  })
})

import { describe, expect, it } from "@effect/vitest"
import { Redacted, Result } from "effect"
import { makeCanary, registerCanary } from "../../test/support/canary.ts"
import { measureCpu } from "../../test/support/cpu.ts"
import { scanForLeaks } from "../../test/support/leak-scanner.ts"
import { MAX_MASKABLE_TOTAL_BYTES, MAX_MASKABLE_VALUE_BYTES } from "../domain/limits.ts"
import { OutputCap, utf8SafeCut } from "./cap.ts"
import { base64Parts } from "./encodings.ts"
import type { MaskerError } from "./errors.ts"
import { concatSegments, isTooShortToMask, type Masker, make } from "./Masker.ts"
import { MIN_MASKABLE_LENGTH } from "./patterns.ts"

const enc = new TextEncoder()
const dec = new TextDecoder()
const bytes = (s: string | Uint8Array) => (typeof s === "string" ? enc.encode(s) : s)

const build = (...secrets: ReadonlyArray<readonly [string, string]>): Masker => {
  const r = make(secrets.map(([label, value]) => ({ label, value: Redacted.make(value) })))
  if (Result.isFailure(r)) throw new Error(`masker refused: ${r.failure._tag}`)
  return r.success
}

const refusal = (...secrets: ReadonlyArray<readonly [string, string]>): MaskerError => {
  const r = make(secrets.map(([label, value]) => ({ label, value: Redacted.make(value) })))
  if (Result.isSuccess(r)) throw new Error("expected the masker to refuse")
  return r.failure
}

const maskText = (m: Masker, s: string | Uint8Array): string => dec.decode(m.mask(bytes(s)))

/** Every chunking into pieces of `size` bytes gives the same output as the whole. */
const chunked = (m: Masker, input: Uint8Array, size: number): Uint8Array => {
  const s = m.stream()
  const parts = []
  for (let i = 0; i < input.length; i += size) parts.push(...s.push(input.subarray(i, i + size)))
  parts.push(...s.end())
  return concatSegments(parts)
}

const noLeak = (out: Uint8Array | string, ...values: ReadonlyArray<string>) =>
  expect(scanForLeaks(out, values)).toEqual([])

describe("Masker: S2 forms", () => {
  const v = makeCanary()
  const m = build(["API_KEY", v])

  it("S2: raw value, also inside other text and repeated", () => {
    expect(maskText(m, `token=${v}; again ${v} ${v}${v}`)).toBe(
      "token=[secret:API_KEY]; again [secret:API_KEY] [secret:API_KEY][secret:API_KEY]",
    )
  })

  it("S2: the token does not reveal the length", () => {
    const short = build(["K", "abcdefgh"])
    const long = build(["K", "abcdefgh".repeat(20)])
    expect(maskText(short, "abcdefgh")).toBe(maskText(long, "abcdefgh".repeat(20)))
  })

  for (const url of [false, true]) {
    for (const newline of [false, true]) {
      for (const offset of [0, 1, 2]) {
        const name = `${url ? "base64url" : "base64"} at offset ${offset}${newline ? " with trailing newline" : ""}`
        it(`S2: ${name}, embedded mid-stream in a larger blob`, () => {
          for (let trial = 0; trial < 20; trial++) {
            const before = crypto.getRandomValues(new Uint8Array(offset + 3 * trial))
            const after = crypto.getRandomValues(new Uint8Array(trial % 5))
            const blob = Buffer.concat([before, bytes(v + (newline ? "\n" : "")), after])
            const out = m.mask(bytes(`data: ${blob.toString(url ? "base64url" : "base64")} end`))
            noLeak(out, v)
            expect(dec.decode(out)).toContain("[secret:API_KEY]")
          }
        })
      }
    }
  }

  it("S2: `echo $KEY | base64` is masked completely, padding included", () => {
    for (const value of [v, `${v}x`, `${v}xy`]) {
      const mm = build(["K", value])
      const echoed = Buffer.from(`${value}\n`).toString("base64")
      expect(maskText(mm, `${echoed}\n`)).toBe("[secret:K]\n")
      const plain = Buffer.from(value).toString("base64")
      expect(maskText(mm, plain)).toBe("[secret:K]")
      expect(maskText(mm, Buffer.from(value).toString("base64url"))).toBe("[secret:K]")
    }
  })

  it("S2: line-wrapped base64 of a long value (base64 at 76, openssl at 64)", () => {
    const long = Array.from({ length: 6 }, () => makeCanary()).join("")
    const mm = build(["K", long])
    const b64 = Buffer.from(`${long}\n`).toString("base64")
    for (const width of [76, 64]) {
      const wrapped = b64.replace(new RegExp(`(.{${width}})`, "g"), "$1\n")
      const out = maskText(mm, wrapped)
      expect(out.replace(/\[secret:K\]/g, "").trim()).toBe("")
    }
  })

  it("S2: hex, lower and upper case", () => {
    const hex = Buffer.from(v).toString("hex")
    expect(maskText(m, `${hex} ${hex.toUpperCase()}`)).toBe("[secret:API_KEY] [secret:API_KEY]")
  })

  it("S2: percent-encoding in every variant, including mixed escapes", () => {
    const all = (upper: boolean) =>
      [...Buffer.from(v)].map((b) => {
        const h = b.toString(16).padStart(2, "0")
        return `%${upper ? h.toUpperCase() : h}`
      })
    const component = encodeURIComponent(v)
    const variants = [
      component,
      component.replace(/%[0-9A-F]{2}/g, (x) => x.toLowerCase()),
      all(true).join(""),
      all(false).join(""),
      new URLSearchParams({ k: v }).toString().slice(2),
      // A library that escapes a different subset, mixing case.
      [...v].map((c, i) => (i % 3 === 0 ? `%${c.charCodeAt(0).toString(16)}` : c)).join(""),
    ]
    for (const variant of variants) {
      const out = maskText(m, `GET /x?key=${variant}&y=1`)
      expect(out).toBe("GET /x?key=[secret:API_KEY]&y=1")
    }
  })

  it("S2: percent- and form-urlencoding as real encoders write it, of the value and of JSON text with it", () => {
    // Printed by the tools themselves for this value: they differ in the
    // characters they leave alone, the case of the hex and the space.
    const value = registerCanary('cnry+a b*c~d/"\u00e9')
    const mm = build(["K", value])
    for (const [encoder, printed] of [
      ["Python quote", "cnry%2Ba%20b%2Ac~d/%22%C3%A9"],
      ["Python quote_plus and urlencode", "cnry%2Ba+b%2Ac~d%2F%22%C3%A9"],
      ["Python quote_plus of json.dumps", "cnry%2Ba+b%2Ac~d%2F%5C%22%5Cu00e9"],
      ["curl --data-urlencode", "cnry%2ba+b%2ac~d%2f%22%c3%a9"],
      ["jq @uri", "cnry%2Ba%20b%2Ac~d%2F%22%C3%A9"],
      ["jq tojson | @uri", "cnry%2Ba%20b%2Ac~d%2F%5C%22%C3%A9"],
      ["encodeURIComponent", encodeURIComponent(value)],
      ["encodeURI", encodeURI(value)],
      ["URLSearchParams", new URLSearchParams({ "": value }).toString().slice(1)],
      [
        "URLSearchParams of JSON.stringify",
        new URLSearchParams({ "": JSON.stringify(value).slice(1, -1) }).toString().slice(1),
      ],
    ] as const) {
      expect(scanForLeaks(printed, [value]), encoder).not.toEqual([])
      expect(maskText(mm, `p=${printed}&x=1`), encoder).toBe("p=[secret:K]&x=1")
    }
  })

  it("S2: the value with surrounding whitespace trimmed is masked in every form", () => {
    // Under 24 bytes and on one line, so neither windows nor lines cover it.
    const core = 'cnry a+b"c/d'
    const mm = build(["K", registerCanary(` \t${core}\r\n`)])
    const b = Buffer.from(core)
    const allEscaped = [...b].map((x) => `%${x.toString(16)}`).join("")
    for (const printed of [
      core,
      JSON.stringify(core).slice(1, -1),
      JSON.stringify(core).slice(1, -1).replaceAll("/", "\\/"),
      b.toString("base64"),
      Buffer.from(`${core}\n`).toString("base64"),
      Buffer.from(`${core}\n`).toString("base64url"),
      b.toString("hex"),
      b.toString("hex").toUpperCase(),
      encodeURIComponent(core),
      allEscaped,
      new URLSearchParams({ "": core }).toString().slice(1),
    ]) {
      expect(maskText(mm, `<${printed}>`), printed).toBe("<[secret:K]>")
    }
  })

  it("S2: JSON-escaped value", () => {
    const tricky = `a"b\\c\td${makeCanary()}`
    registerCanary(tricky)
    const mm = build(["K", tricky])
    const json = JSON.stringify({ k: tricky })
    expect(maskText(mm, json)).toBe('{"k":"[secret:K]"}')
  })

  it("S2: a long partial copy (16+ bytes of a 24+ byte value) is masked too", () => {
    const out = maskText(m, `prefix ${v.slice(0, 20)} | suffix ${v.slice(-17)}`)
    expect(out).toBe("prefix [secret:API_KEY] | suffix [secret:API_KEY]")
  })
})

describe("Masker: S2 JSON-unescaped view", () => {
  /** JSON string body with every code unit matching `pick` written as \\uXXXX (lower hex). */
  const uEscape = (value: string, pick: (c: number) => boolean, upper = false) =>
    [...value]
      .flatMap((ch) => (ch.length === 2 ? [ch[0] as string, ch[1] as string] : [ch]))
      .map((u) => {
        const c = u.charCodeAt(0)
        if (!pick(c)) return JSON.stringify(u).slice(1, -1)
        const h = c.toString(16).padStart(4, "0")
        return `\\u${upper ? h.toUpperCase() : h}`
      })
      .join("")

  it("S2: Go's encoding/json (<, >, & and U+2028 as \\u escapes) is masked", () => {
    const value = registerCanary(`pw<3&say>hi\u2028${makeCanary()}`)
    const m = build(["K", value])
    const goJson = `{"p":"${uEscape(value, (c) => c === 0x3c || c === 0x3e || c === 0x26 || c === 0x2028)}"}`
    expect(maskText(m, goJson)).toBe('{"p":"[secret:K]"}')
  })

  it("S2: Python json.dumps (every non-ASCII code unit escaped, astral as a surrogate pair) is masked", () => {
    const value = registerCanary(`p\u00e4ss-\u{1F511}-\u5bc6-${makeCanary()}`)
    const m = build(["K", value])
    for (const upper of [false, true]) {
      const py = `{"p": "${uEscape(value, (c) => c > 0x7e, upper)}"}`
      expect(maskText(m, py)).toBe('{"p": "[secret:K]"}')
    }
  })

  it("S2: PHP json_encode (\\/ for /) of a base64-looking or URL value is masked", () => {
    for (const value of [
      registerCanary(`https://u:${makeCanary()}@x.io/q/r`),
      registerCanary(`ab/cd+ef/gh${makeCanary()}/==`),
    ]) {
      const m = build(["K", value])
      const php = `{"k":"${JSON.stringify(value).slice(1, -1).replaceAll("/", "\\/")}"}`
      expect(maskText(m, php)).toBe('{"k":"[secret:K]"}')
    }
  })

  it("S2: every character escaped, and a long partial copy escaped, are masked", () => {
    const value = makeCanary()
    const m = build(["K", value])
    expect(maskText(m, `"${uEscape(value, () => true)}"`)).toBe('"[secret:K]"')
    expect(maskText(m, `"${uEscape(value.slice(0, 18), () => true)}"`)).toBe('"[secret:K]"')
  })

  it("S3: the JSON view gives the same result for every chunking, escapes split anywhere", () => {
    const value = registerCanary(`k\u00e9y/\u{1F511}<${makeCanary()}>`)
    const m = build(["K", value])
    const input = bytes(
      `a "${uEscape(value, (c) => c > 0x7e || c === 0x3c)}" b ${JSON.stringify(value).replaceAll("/", "\\/")} \\uD83D\\u0041 \\u12 \\x \\`,
    )
    const whole = m.mask(input)
    noLeak(whole, value)
    for (let size = 1; size <= 13; size++) {
      expect(Buffer.from(chunked(m, input, size)).equals(Buffer.from(whole))).toBe(true)
    }
  })

  it("S3: the longest print of a value (every byte escaped as JSON, then percent-encoded) is held back whole", () => {
    const value = makeCanary()
    const m = build(["K", value])
    const input = bytes(
      `<${[...uEscape(value, () => true)].map((c) => `%${c.charCodeAt(0).toString(16)}`).join("")}>`,
    )
    expect(input.length).toBe(2 + 18 * value.length)
    expect(maskText(m, input)).toBe("<[secret:K]>")
    expect(dec.decode(chunked(m, input, 1))).toBe("<[secret:K]>")
  })

  it("S2: malformed and lone-surrogate escapes pass through unchanged", () => {
    const m = build(["K", makeCanary()])
    const text = [String.raw`\uD800 \uDC00x \uD83D\uZZZZ \u00 \q \ end`, "\\"].join("")
    expect(maskText(m, text)).toBe(text)
  })
})

describe("Masker: S2 percent-encoding of a value containing %XX", () => {
  it("S2: a value's own %XX left literal while other bytes are escaped is masked", () => {
    const value = registerCanary("ab%41cd%2Fef-ghij")
    const m = build(["K", value])
    for (const printed of [
      "%61b%41cd%2Fef-ghij", // only `a` escaped
      "%61b%2541cd%2Fef-ghij", // `a` and the first `%` escaped
      "ab%41cd%252Fef%2Dghij", // second `%` and `-` escaped
      encodeURIComponent(value),
      value,
    ]) {
      expect(maskText(m, `x=${printed};`), printed).toBe("x=[secret:K];")
    }
  })

  it("S2: a stray % that reads as an escape with the value's first characters does not hide its usual encodings", () => {
    const value = registerCanary("ab12 cnry*x~y")
    const m = build(["K", value])
    for (const printed of [
      encodeURIComponent(value),
      encodeURIComponent(value).toLowerCase(),
      new URLSearchParams({ "": value }).toString().slice(1),
    ]) {
      expect(maskText(m, `100%${printed}`), printed).toBe("100%[secret:K]")
    }
  })

  it("S2: the variants are bounded: a value with more than 4 %XX sequences is still masked raw and fully escaped", () => {
    const value = registerCanary("%41%42%43%44%45-abcdefgh")
    const m = build(["K", value])
    expect(maskText(m, value)).toBe("[secret:K]")
    expect(maskText(m, encodeURIComponent(value))).toBe("[secret:K]")
  })
})

describe("Masker: S2 byte windows", () => {
  const value = registerCanary(
    "\u5bc6\u78bc\u5bc6\u78bc\u9470\u5319\u9470\u5319\u79d8\u5bc6\u79d8\u5bc6",
  )

  it("S2: `head -c 16` of a non-ASCII value (cut inside a character) is masked", () => {
    const m = build(["K", value])
    const printed = Buffer.from(value).subarray(0, 16)
    const out = m.mask(Buffer.concat([Buffer.from("x "), printed, Buffer.from("\n")]))
    expect(dec.decode(out)).toBe("x [secret:K]\n")
  })

  it("S2: a region cut inside a character is widened to whole characters, so valid UTF-8 stays valid", () => {
    const m = build(["K", value])
    // The value's first 7 characters followed by a different character that
    // shares its lead byte (U+5B00 vs U+5BC6): the match ends after that
    // lead byte, the masked region takes the whole character.
    const out = m.mask(bytes(`<${[...value].slice(0, 7).join("")}\u5b00\u00e9>`))
    expect(new TextDecoder("utf-8", { fatal: true }).decode(out)).toBe("<[secret:K]\u00e9>")
    // A copy that starts inside a character: the byte windows match from a
    // continuation byte, and the region is widened back to the lead byte.
    const tail = Buffer.from(value).subarray(1) // starts with two continuation bytes
    const out2 = m.mask(Buffer.concat([Buffer.from("\u{4e00}"), tail]))
    expect(() => new TextDecoder("utf-8", { fatal: true }).decode(out2)).not.toThrow()
    noLeak(out2, value)
  })
})

describe("Masker: hard inputs", () => {
  it("S2: several secrets, each replaced by its own label", () => {
    const a = makeCanary()
    const b = makeCanary()
    const m = build(["A", a], ["B", b])
    expect(maskText(m, `${a} ${b} ${Buffer.from(b).toString("hex")}`)).toBe(
      "[secret:A] [secret:B] [secret:B]",
    )
  })

  it("S2: one secret a prefix or substring of another", () => {
    const short = "abcdefgh12"
    const long = `${short}345678`
    const m = build(["SHORT", short], ["LONG", long])
    expect(maskText(m, `x ${long} y ${short} z`)).toBe(
      "x [secret:SHORT][secret:LONG] y [secret:SHORT] z",
    )
    const inner = "cdefgh1234"
    const m2 = build(["OUTER", long], ["INNER", inner])
    const out = maskText(m2, `>${long}<`)
    expect(out).not.toContain("cdefgh")
    expect(out.startsWith(">[secret:")).toBe(true)
  })

  it("S2: overlapping matches of two secrets leave no byte of either", () => {
    const a = "AAAAxyzw1234"
    const b = "1234QQQQrrrr"
    const m = build(["A", a], ["B", b])
    const out = maskText(m, `[${a}QQQQrrrr]`)
    expect(out).toBe("[[secret:A][secret:B]]")
  })

  it("S2: a secret interleaved with partial copies of itself", () => {
    const v = "abcabcabd-0123"
    const m = build(["K", v])
    const input = `abcabcab${v}abcab${v.slice(0, 7)}${v}`
    const out = maskText(m, input)
    expect(out).not.toContain(v)
    expect(out).toBe("abcabcab[secret:K]abcababcabca[secret:K]")
  })

  it("S2: a self-overlapping secret printed overlapping itself", () => {
    const v = "abababab"
    const m = build(["K", v])
    expect(maskText(m, "ababababab")).toBe("[secret:K]")
    expect(maskText(m, "xabababax")).toBe("xabababax")
  })

  it("S2: regex metacharacters are matched literally", () => {
    // oxlint-disable-next-line eslint/no-template-curly-in-string -- a literal metacharacter string
    const v = ".*+?^${}()|[]\\/"
    const m = build(["K", v])
    expect(maskText(m, `a${v}b`)).toBe("a[secret:K]b")
    expect(maskText(m, "aXXXXXXXXXXXXXXXb")).toBe("aXXXXXXXXXXXXXXXb")
  })

  it("S2: non-ASCII values, in every form", () => {
    const v = "p\u{E4}ssw\u{F6}rd-\u{FC}n\u{EF}c\u{F6}d\u{E9}-\u{1F511}-\u{5BC6}\u{7801}"
    const m = build(["K", v])
    const forms = [
      v,
      Buffer.from(v).toString("base64"),
      Buffer.from(`x${v}`).toString("base64url"),
      Buffer.from(v).toString("hex"),
      encodeURIComponent(v),
    ]
    for (const f of forms) {
      // Base64 characters that mix a secret byte with a neighbouring byte stay.
      expect(maskText(m, `<${f}>`)).toMatch(/^<[A-Za-z0-9_-]{0,2}\[secret:K\]>$/)
    }
    noLeak(m.mask(bytes(forms.join(" "))), v)
  })

  it("S2: multi-line values (PEM): whole value, each long line, reflowed and JSON forms", () => {
    const body = Array.from({ length: 5 }, () => makeCanary().replace("+", "/").padEnd(64, "Q"))
    const pem = `-----BEGIN TEST KEY-----\n${body.join("\n")}\n-----END TEST KEY-----\n`
    registerCanary(pem)
    const m = build(["PEM", pem])
    expect(maskText(m, pem)).toBe("[secret:PEM]")
    // `echo $KEY` unquoted joins lines with spaces; CRLF; JSON-escaped; reindented.
    for (const printed of [
      pem.split("\n").join(" "),
      pem.replace(/\n/g, "\r\n"),
      JSON.stringify(pem),
      pem
        .split("\n")
        .map((l) => `    ${l}`)
        .join("\n"),
    ]) {
      const out = maskText(m, printed)
      for (const line of body) expect(out).not.toContain(line.slice(0, 16))
    }
  })

  it("S2: a line of 16 bytes is masked on its own, also of a value too short for windows; one of 15 is not", () => {
    const line = "cnry+0123456789a"
    const m = build(["K", registerCanary(`${line}\nxyz`)])
    expect(maskText(m, `<${line}> <${line.slice(1)}>`)).toBe(`<[secret:K]> <${line.slice(1)}>`)
    const shorter = build(["K", registerCanary(`${line.slice(1)}\nxyz`)])
    expect(maskText(shorter, `<${line.slice(1)}>`)).toBe(`<${line.slice(1)}>`)
  })

  it("S2: a value that looks like the replacement token is masked", () => {
    const v = "[secret:NOT_A_LABEL]"
    const m = build(["K", v], ["OTHER", makeCanary()])
    expect(maskText(m, `x${v}y`)).toBe("x[secret:K]y")
    // ...unless it is exactly the token of a label in the same run.
    expect(refusal(["K", "[secret:OTHER]"], ["OTHER", makeCanary()])._tag).toBe(
      "SecretCollidesWithMaskToken",
    )
  })

  it("S2: output that would make the token complete a secret is still masked", () => {
    // B starts with the tail of A's token: printing A then B minus that tail
    // must not produce B in the output once A is replaced.
    const a = makeCanary()
    const b = "]tail-of-token-xyz"
    const c = "head-of-token-xyz[sec"
    registerCanary(b)
    registerCanary(c)
    const m = build(["A", a], ["B", b], ["C", c])
    const out1 = maskText(m, `${a}${b.slice(1)}`)
    expect(out1).not.toContain(b)
    const out2 = maskText(m, `${c.slice(0, -4)}${a}`)
    expect(out2).not.toContain(c)
    noLeak(m.mask(bytes(`${a}${b.slice(1)} ${c.slice(0, -4)}${a} ${a}]${b} ${c}${a}`)), a, b, c)
  })

  it("S2: values that are or contain a token, or sit inside one, are refused", () => {
    expect(refusal(["K", "[secret:K]"])._tag).toBe("SecretCollidesWithMaskToken")
    expect(refusal(["K", "x[secret:K]yyyyyy"])._tag).toBe("SecretCollidesWithMaskToken")
    expect(refusal(["LONG_LABEL_NAME", "secret:LONG_LABEL"])._tag).toBe(
      "SecretCollidesWithMaskToken",
    )
    expect(refusal(["K", "]]]]]]]]]]]]"])._tag).toBe("SecretCollidesWithMaskToken")
  })

  it("S2: labels must be inert (no brackets, spaces or control characters)", () => {
    for (const label of ["", "a b", "a]b", "a[b", "x\ny", "a:b", "-x", "a".repeat(129)]) {
      expect(refusal([label, makeCanary()])._tag).toBe("InvalidMaskLabel")
    }
    expect(
      Result.isSuccess(make([{ label: "GH.token", value: Redacted.make(makeCanary()) }])),
    ).toBe(true)
  })

  it("S2: a secret shared by two labels is masked; same label twice gives one token", () => {
    const v = makeCanary()
    expect(maskText(build(["A", v], ["A", v]), v)).toBe("[secret:A]")
    expect(maskText(build(["A", v], ["B", v]), v)).toBe("[secret:A][secret:B]")
  })

  it("S2: a 1 MiB run of a secret that is all one byte becomes one token", () => {
    const m = build(["K", "aaaaaaaa"])
    const out = m.mask(new Uint8Array(1 << 20).fill(0x61))
    expect(dec.decode(out)).toBe("[secret:K]")
  })
})

describe("Masker: size bound", () => {
  it("S5: a value over 16 KiB, or over 32 KiB in all, is refused quickly with a typed error", () => {
    const big = registerCanary(`${makeCanary()}${"x".repeat(MAX_MASKABLE_VALUE_BYTES)}`)
    const { result, cpuMs } = measureCpu(() => refusal(["K", big]))
    expect(result).toMatchObject({ _tag: "SecretTooLargeToMask", label: "K" })
    expect(cpuMs).toBeLessThan(100)
    // Bytes, not characters: 3-byte characters count three times.
    const wide = "\u5bc6".repeat(Math.floor(MAX_MASKABLE_VALUE_BYTES / 3) + 1)
    expect(refusal(["W", wide])._tag).toBe("SecretTooLargeToMask")
    const half = (seed: string) => `${seed}${"y".repeat(MAX_MASKABLE_VALUE_BYTES - seed.length)}`
    expect(
      refusal(["A", half(makeCanary())], ["B", half(makeCanary())], ["C", half(makeCanary())])._tag,
    ).toBe("SecretTooLargeToMask")
    expect(MAX_MASKABLE_TOTAL_BYTES).toBe(2 * MAX_MASKABLE_VALUE_BYTES)
  })

  it("S2: the largest accepted values build in bounded time and still mask", () => {
    // Pseudo-random filler, different per value (so no 16-byte window is shared).
    const value = (seed: string, mul: number) =>
      registerCanary(
        `${seed}${Array.from(
          { length: MAX_MASKABLE_VALUE_BYTES - seed.length },
          (_, i) => "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdef0123456789+/"[((i * mul) ^ (i >> 3)) % 44],
        ).join("")}`,
      )
    const a = value(makeCanary(), 7919)
    const b = value(makeCanary(), 104729)
    const { result: m, cpuMs } = measureCpu(() => build(["A", a], ["B", b]))
    // Seen: up to 4.5 s on a small machine with other work.
    expect(cpuMs).toBeLessThan(10_000)
    expect(maskText(m, `${b} ${a.slice(100, 140)}`)).toBe("[secret:B] [secret:A]")
  })
})

describe("Masker: S5 short values", () => {
  it("S5: values shorter than 8 characters are refused with a typed error, never skipped", () => {
    for (const v of [
      "",
      "a",
      "1234567",
      "\u{E9}\u{E9}\u{E9}\u{E9}\u{E9}\u{E9}\u{E9}",
      "\u{1F511}\u{1F511}\u{1F511}\u{1F511}\u{1F511}\u{1F511}\u{1F511}",
    ]) {
      const e = refusal(["SHORT", v])
      expect(e._tag).toBe("SecretTooShortToMask")
      expect(e.message).toBe("The value of SHORT is shorter than 8 characters and cannot be masked")
      expect(isTooShortToMask(Redacted.make(v))).toBe(true)
    }
    expect(MIN_MASKABLE_LENGTH).toBe(8)
    expect(isTooShortToMask(Redacted.make("12345678"))).toBe(false)
    expect(
      isTooShortToMask(
        Redacted.make("\u{1F511}\u{1F511}\u{1F511}\u{1F511}\u{1F511}\u{1F511}\u{1F511}\u{1F511}"),
      ),
    ).toBe(false)
  })

  it("S5: the refusal does not depend on other secrets in the set", () => {
    expect(refusal(["OK", makeCanary()], ["SHORT", "abc"])._tag).toBe("SecretTooShortToMask")
  })
})

describe("Masker: S3 streaming", () => {
  it("S3: every chunk size gives the whole-input result, including 1-byte chunks", () => {
    const v = makeCanary()
    const m = build(["K", v])
    const input = bytes(
      `${v} ${Buffer.from(v).toString("base64")} ${encodeURIComponent(v)}%4 ${v.slice(0, 10)}%`,
    )
    const whole = m.mask(input)
    for (const size of [1, 2, 3, 5, 7, 16, 64, input.length]) {
      expect(dec.decode(chunked(m, input, size))).toBe(dec.decode(whole))
    }
  })

  it("S3: output is released before the end of input (bounded hold-back)", () => {
    const m = build(["K", makeCanary()])
    const s = m.stream()
    const first = concatSegments(s.push(new Uint8Array(100_000).fill(0x2e)))
    expect(first.length).toBeGreaterThan(90_000)
    const rest = concatSegments(s.end())
    expect(first.length + rest.length).toBe(100_000)
  })

  it("S3: a pass-through masker with no secrets is the identity", () => {
    const m = build()
    const input = crypto.getRandomValues(new Uint8Array(4096))
    expect(chunked(m, input, 7)).toEqual(input)
  })

  it("S3: a stream cannot be reused after end()", () => {
    const s = build(["K", makeCanary()]).stream()
    s.end()
    expect(() => s.end()).toThrow()
  })
})

describe("Masker: S4 cap after masking", () => {
  it("S4: a cap that falls inside a secret never emits part of it", () => {
    const v = makeCanary()
    const m = build(["K", v])
    for (let max = 0; max < 60; max++) {
      const cap = new OutputCap(max)
      const s = m.stream()
      cap.add(s.push(bytes(`hello ${v} world`)))
      cap.add(s.end())
      const out = dec.decode(cap.bytes())
      expect(out.length).toBeLessThanOrEqual(max)
      expect(out).not.toContain(v.slice(0, 5))
      expect(out.includes("[secret") ? out.includes("[secret:K]") : true).toBe(true)
      expect(cap.truncated).toBe(max < "hello [secret:K] world".length)
    }
  })

  it("S4: a cap never splits a multi-byte character", () => {
    const text = bytes("a\u{E9}\u{1F511}b")
    for (let n = 0; n <= text.length; n++) {
      const cut = utf8SafeCut(text, n)
      expect(cut).toBeLessThanOrEqual(n)
      expect(() =>
        new TextDecoder("utf-8", { fatal: true }).decode(text.subarray(0, cut)),
      ).not.toThrow()
    }
    const cap = new OutputCap(4)
    cap.add([{ _tag: "Text", bytes: text }])
    expect(dec.decode(cap.bytes())).toBe("a\u{E9}")
    expect(cap.truncated).toBe(true)
  })

  it("S4: a cap inside a character at the very start of a segment emits nothing of it", () => {
    for (const ch of ["\u{E9}", "\u5bc6", "\u{1F511}"]) {
      const text = bytes(`${ch}abc`)
      const width = bytes(ch).length
      for (let n = 1; n < width; n++) expect(utf8SafeCut(text, n), `${ch} at ${n}`).toBe(0)
      expect(utf8SafeCut(text, width)).toBe(width)
    }
  })
})

describe("Masker: performance", () => {
  it("S2: masks megabytes in linear-ish time with a handful of secrets", () => {
    const secrets = Array.from({ length: 5 }, (_, i) => [`S${i}`, makeCanary()] as const)
    const lines = Array.from({ length: 40 }, () => makeCanary().padEnd(64, "x"))
    const pem = `-----BEGIN TEST KEY-----\n${lines.join("\n")}\n-----END TEST KEY-----\n`
    registerCanary(pem)
    const m = build(...secrets, ["PEM", pem])
    const noise = new Uint8Array(4 << 20)
    for (let i = 0; i < noise.length; i++) noise[i] = 32 + ((i * 7919) % 95)
    const firstBytes = new Uint8Array(4 << 20).fill(0x63) // 'c', the canaries' first byte
    const input = Buffer.concat([
      noise,
      bytes(secrets[0]?.[1] ?? ""),
      firstBytes,
      bytes(pem),
      bytes(Buffer.from(secrets[1]?.[1] ?? "").toString("base64")),
    ])
    const time = (data: Uint8Array) => measureCpu(() => m.mask(data))
    time(input.subarray(0, 1 << 20)) // warm up the JIT
    const small = time(input.subarray(0, 1 << 20))
    const { result: out, cpuMs } = time(input)
    // ~8x the input; generous slack, but not for quadratic growth.
    expect(cpuMs).toBeLessThan(15_000)
    expect(cpuMs).toBeLessThan(Math.max(2_000, small.cpuMs * 40))
    const outBuf = Buffer.from(out)
    // The scanner's 16-char windows of the PEM would make the oracle itself slow on 8 MiB,
    // so the PEM is checked by its lines and whole value; the canaries by the scanner.
    expect(outBuf.indexOf(pem)).toBe(-1)
    for (const line of lines) expect(outBuf.indexOf(line.slice(0, 16))).toBe(-1)
    noLeak(out, ...secrets.map(([, v]) => v))
  }, 60_000)
})

describe("Masker: base64 parts", () => {
  it("S2: lead/core/trail characters depend only on the value", () => {
    const v = bytes("0123456789abcdef")
    for (const offset of [0, 1, 2] as const) {
      const p = base64Parts(v, offset, false)
      for (let k = 0; k < 10; k++) {
        const pre = crypto.getRandomValues(new Uint8Array(offset))
        const post = crypto.getRandomValues(new Uint8Array(3))
        expect(Buffer.concat([pre, v, post]).toString("base64")).toContain(
          p.lead + p.core + p.trail,
        )
      }
      expect(Buffer.concat([new Uint8Array(offset), v]).toString("base64")).toContain(
        p.lead + p.core + p.end + p.pad,
      )
    }
  })
})

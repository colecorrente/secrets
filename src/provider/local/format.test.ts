import { describe, expect, it } from "@effect/vitest"
import { Redacted, Result } from "effect"
import fc from "fast-check"
import { makeCanary } from "../../../test/support/canary.ts"
import { assertNoLeaks } from "../../../test/support/leak-scanner.ts"
import {
  LOCAL_CLOCK_SKEW_SECONDS,
  LOCAL_MAX_ENTRY_BYTES,
  LOCAL_MAX_HEADER_BYTES,
  LOCAL_TTL_MAX_SECONDS,
  LOCAL_TTL_MIN_SECONDS,
} from "../../domain/limits.ts"
import type { FieldName, SecretName } from "../../domain/names.ts"
import { FIELD_NAME_PATTERN, SECRET_NAME_PATTERN } from "../../domain/patterns.ts"
import { LOCAL_EXPIRY_POLICY } from "../../domain/storage.ts"
import {
  decodeEntry,
  decodeHeader,
  type EntryHeader,
  encodeEntry,
  fileNameFor,
  headerLength,
  isEntryFileName,
  isTempFileName,
  lifetime,
  nameFromFileName,
  PREFIX_BYTES,
} from "./format.ts"

const NAME = "NPM" as SecretName
const REV = "0123456789abcdef0123456789abcdef"
const T0 = 1_800_000_000_000
const DAY = 86_400_000

const header = (over: Partial<EntryHeader> = {}): EntryHeader => ({
  v: 1,
  name: NAME,
  rev: REV,
  createdAt: T0,
  expiresAt: T0 + DAY,
  fields: [
    { name: "password" as FieldName, sensitive: true },
    { name: "username" as FieldName, sensitive: false },
  ],
  ...over,
})

const values = (h: EntryHeader, vs: ReadonlyArray<string>) =>
  new Map(h.fields.map((f, i) => [f.name, Redacted.make(vs[i] ?? "x")] as const))

const enc = new TextEncoder()
const dec = new TextDecoder()

/** A file assembled by hand: prefix with a given H, header text, body text. */
const build = (headerText: string, bodyText: string, h = enc.encode(headerText).length) => {
  const hx = h.toString(16).padStart(8, "0")
  return enc.encode(`SECRETS-STORE-1\n${hx}\n${headerText}\n${bodyText}\n`)
}

const canonicalHeader = (h: EntryHeader) =>
  JSON.stringify({
    v: h.v,
    name: h.name,
    rev: h.rev,
    createdAt: h.createdAt,
    expiresAt: h.expiresAt,
    fields: h.fields,
  })

describe("local store entry format", () => {
  it("T5: file names are the lowercase hex of the name plus .secret, and decode back", () => {
    expect(fileNameFor("NPM" as SecretName)).toBe("4e504d.secret")
    expect(fileNameFor("npm" as SecretName)).toBe("6e706d.secret")
    expect(nameFromFileName("4e504d.secret")).toBe("NPM")
    for (const bad of [
      "4E504D.secret", // uppercase hex
      "4e504.secret", // odd length
      "4e504d.secret.tmp",
      ".secret",
      "2f.secret", // "/" is not a valid name
      "30.secret", // "0": names start with a letter
      "4e002d.secret", // NUL
      `${"61".repeat(65)}.secret`, // 65 characters
    ]) {
      expect(nameFromFileName(bad), bad).toBeUndefined()
    }
    expect(isEntryFileName("30.secret")).toBe(true) // counted for flooding, never used
    expect(isTempFileName(`.tmp-${"a".repeat(32)}`)).toBe(true)
    expect(isTempFileName(`.tmp-${"a".repeat(31)}`)).toBe(false)
    expect(isTempFileName(`.tmp-${"A".repeat(32)}`)).toBe(false)
    fc.assert(
      fc.property(fc.stringMatching(SECRET_NAME_PATTERN), (name) => {
        const file = fileNameFor(name as SecretName)
        expect(file).toMatch(/^[0-9a-f]+\.secret$/)
        expect(nameFromFileName(file)).toBe(name)
      }),
    )
  })

  it("the format is byte for byte the documented one", () => {
    const h = header({ fields: [{ name: "value" as FieldName, sensitive: true }] })
    const file = Redacted.value(encodeEntry(h, values(h, ["v1"])))
    const text = dec.decode(file)
    const headerText = `{"v":1,"name":"NPM","rev":"${REV}","createdAt":${T0},"expiresAt":${T0 + DAY},"fields":[{"name":"value","sensitive":true}]}`
    expect(text).toBe(
      `SECRETS-STORE-1\n${headerText.length.toString(16).padStart(8, "0")}\n${headerText}\n{"rev":"${REV}","values":{"value":"v1"}}\n`,
    )
    expect(PREFIX_BYTES).toBe(25)
  })

  it("S6: an encoded entry is Redacted", () => {
    const h = header()
    const canary = makeCanary()
    const encoded = encodeEntry(h, values(h, [canary, canary]))
    expect(Redacted.isRedacted(encoded)).toBe(true)
    assertNoLeaks("encoded entry", `${String(encoded)}\n${JSON.stringify(encoded)}`)
  })

  it("S6 T7: round trip: every header and value decodes back exactly (fast-check)", () => {
    const fieldsArb = fc
      .uniqueArray(
        fc.record({ name: fc.stringMatching(FIELD_NAME_PATTERN), sensitive: fc.boolean() }),
        { minLength: 1, maxLength: 16, selector: (f) => f.name },
      )
      .map((fs) => [...fs].sort((a, b) => (a.name < b.name ? -1 : 1)))
    fc.assert(
      fc.property(
        fc.stringMatching(SECRET_NAME_PATTERN),
        fc.stringMatching(/^[0-9a-f]{32}$/),
        fc.nat({ max: 4_000_000_000_000 }),
        fc.integer({ min: LOCAL_TTL_MIN_SECONDS, max: LOCAL_TTL_MAX_SECONDS }),
        fieldsArb,
        fc.array(fc.string({ unit: "binary", minLength: 1, maxLength: 40 }), {
          minLength: 16,
          maxLength: 16,
        }),
        (name, rev, createdAt, ttl, fields, vs) => {
          const h: EntryHeader = {
            v: 1,
            name: name as SecretName,
            rev,
            createdAt,
            expiresAt: createdAt + ttl * 1000,
            fields: fields as unknown as EntryHeader["fields"],
          }
          const file = Redacted.value(encodeEntry(h, values(h, vs)))
          const len = headerLength(file.subarray(0, PREFIX_BYTES))
          expect(len).toBeDefined()
          const onlyHeader = decodeHeader(
            file.subarray(PREFIX_BYTES, PREFIX_BYTES + (len ?? 0)),
            h.name,
          )
          expect(onlyHeader).toEqual(Result.succeed(h))
          const full = decodeEntry(file, h.name)
          expect(Result.isSuccess(full)).toBe(true)
          if (Result.isFailure(full)) return
          expect(full.success.header).toEqual(h)
          expect(
            [...full.success.values].map(([k, v]) => [k, Redacted.value(v), String(v)]),
          ).toEqual(h.fields.map((f, i) => [f.name, vs[i], `<redacted:${name}.${f.name}>`]))
        },
      ),
    )
  })

  it("S8: the header holds no value and no value length", () => {
    const h = header()
    const canary = makeCanary()
    const short = Redacted.value(encodeEntry(h, values(h, ["a", "b"])))
    const long = Redacted.value(encodeEntry(h, values(h, [canary, canary.repeat(50)])))
    const headerOf = (f: Uint8Array) =>
      f.subarray(0, PREFIX_BYTES + (headerLength(f.subarray(0, PREFIX_BYTES)) ?? 0))
    expect(headerOf(long)).toEqual(headerOf(short))
    expect(dec.decode(headerOf(long))).not.toContain(canary)
  })

  it("T6: the header length must be 8 lowercase hex digits in 1..16384, after the exact magic", () => {
    const prefix = (s: string) => enc.encode(s)
    expect(headerLength(prefix("SECRETS-STORE-1\n00000001\n"))).toBe(1)
    expect(headerLength(prefix("SECRETS-STORE-1\n00004000\n"))).toBe(LOCAL_MAX_HEADER_BYTES)
    for (const bad of [
      "SECRETS-STORE-1\n00004001\n", // 16385
      "SECRETS-STORE-1\n00000000\n",
      "SECRETS-STORE-1\nffffffff\n", // a huge claim
      "SECRETS-STORE-1\n0000400A\n", // uppercase
      "SECRETS-STORE-1\n 0000400\n",
      "SECRETS-STORE-1\n00000010 ",
      "SECRETS-STORE-2\n00000010\n",
      "secrets-store-1\n00000010\n",
    ]) {
      expect(headerLength(prefix(bad)), JSON.stringify(bad)).toBeUndefined()
    }
    expect(headerLength(prefix("SECRETS-STORE-1\n00000010"))).toBeUndefined() // 24 bytes
    expect(headerLength(prefix("SECRETS-STORE-1\n00000010\n\n"))).toBeUndefined() // 26 bytes
  })

  it("T6: a file over 1 MiB, or shorter than its header claims, is corrupt before decoding", () => {
    const h = header()
    const good = Redacted.value(encodeEntry(h, values(h, ["a", "b"])))
    const huge = new Uint8Array(LOCAL_MAX_ENTRY_BYTES + 1)
    huge.set(good)
    expect(decodeEntry(huge, NAME)).toEqual(Result.fail("corrupt"))
    // A header claiming 16 KiB in a small file.
    const claim = build(canonicalHeader(h), `{"rev":"${REV}","values":{}}`, LOCAL_MAX_HEADER_BYTES)
    expect(decodeEntry(claim, NAME)).toEqual(Result.fail("corrupt"))
    expect(decodeEntry(good.subarray(0, good.length - 1), NAME)).toEqual(Result.fail("corrupt"))
    expect(decodeHeader(new Uint8Array(LOCAL_MAX_HEADER_BYTES + 1), NAME)).toEqual(
      Result.fail("corrupt"),
    )
  })

  it("T7: the header's name must be the file's name; another secret's content is corrupt", () => {
    const h = header()
    const file = Redacted.value(encodeEntry(h, values(h, ["a", "b"])))
    expect(Result.isSuccess(decodeEntry(file, NAME))).toBe(true)
    expect(decodeEntry(file, "npm" as SecretName)).toEqual(Result.fail("corrupt"))
    expect(decodeEntry(file, "OTHER" as SecretName)).toEqual(Result.fail("corrupt"))
  })

  it("T7: the body's revision and fields must be the header's, each object with exactly its keys", () => {
    const h = header()
    const hd = canonicalHeader(h)
    const body = (rev: string, vals: string) => `{"rev":"${rev}","values":${vals}}`
    const ok = build(hd, body(REV, `{"password":"p","username":"u"}`))
    expect(Result.isSuccess(decodeEntry(ok, NAME))).toBe(true)
    const corrupt: ReadonlyArray<[string, Uint8Array]> = [
      ["other revision", build(hd, body("f".repeat(32), `{"password":"p","username":"u"}`))],
      ["missing field", build(hd, body(REV, `{"password":"p"}`))],
      ["extra field", build(hd, body(REV, `{"password":"p","token":"t","username":"u"}`))],
      ["renamed field", build(hd, body(REV, `{"password":"p","usernam":"u"}`))],
      ["wrong order", build(hd, body(REV, `{"username":"u","password":"p"}`))],
      ["duplicate key", build(hd, body(REV, `{"password":"p","password":"q","username":"u"}`))],
      ["empty value", build(hd, body(REV, `{"password":"","username":"u"}`))],
      ["non-string value", build(hd, body(REV, `{"password":1,"username":"u"}`))],
      [
        "extra body key",
        build(hd, `{"rev":"${REV}","values":{"password":"p","username":"u"},"x":1}`),
      ],
      ["whitespace", build(hd, `{"rev":"${REV}", "values":{"password":"p","username":"u"}}`)],
      ["body not JSON", build(hd, "garbage")],
      [
        "body not UTF-8",
        build(hd, String.fromCodePoint(0xfffd)).map((b, i, a) => (i === a.length - 2 ? 0xff : b)),
      ],
    ]
    for (const [what, file] of corrupt) {
      expect(decodeEntry(file, NAME), what).toEqual(Result.fail("corrupt"))
    }
    const badHeaders: ReadonlyArray<[string, string]> = [
      ["extra key", hd.replace(`{"v":1,`, `{"v":1,"x":1,`)],
      ["missing key", hd.replace(`"rev":"${REV}",`, "")],
      ["duplicate key", hd.replace(`{"v":1,`, `{"v":1,"v":1,`)],
      ["version 2", hd.replace(`{"v":1,`, `{"v":2,`)],
      ["reordered", hd.replace(`{"v":1,"name":"NPM",`, `{"name":"NPM","v":1,`)],
      ["whitespace", hd.replace(`{"v":1,`, `{ "v":1,`)],
      ["revision upper", hd.replace(REV, REV.toUpperCase())],
      ["fractional time", hd.replace(`"createdAt":${T0}`, `"createdAt":${T0}.5`)],
      ["negative time", hd.replace(`"createdAt":${T0}`, `"createdAt":-1`)],
      ["unsorted fields", canonicalHeader(header({ fields: h.fields.toReversed() }))],
      [
        "duplicate fields",
        canonicalHeader(header({ fields: [h.fields[0], h.fields[0]] as EntryHeader["fields"] })),
      ],
      ["no fields", canonicalHeader(header({ fields: [] }))],
      [
        "17 fields",
        canonicalHeader(
          header({
            fields: Array.from({ length: 17 }, (_, i) => ({
              name: `f${String(i).padStart(2, "0")}` as FieldName,
              sensitive: true,
            })),
          }),
        ),
      ],
      ["field extra key", hd.replace(`"sensitive":true}`, `"sensitive":true,"link":"x"}`)],
      ["sensitive not boolean", hd.replace(`"sensitive":true`, `"sensitive":1`)],
      ["bad field name", hd.replace(`"name":"password"`, `"name":"Password"`)],
      ["non-ASCII", hd.replace(`"name":"NPM"`, `"name":"NPM${String.fromCodePoint(0xe9)}"`)],
      ["control character", hd.replace(`{"v":1,`, `{"v":1,\t`)],
      ["array", `[${hd}]`],
    ]
    for (const [what, text] of badHeaders) {
      expect(decodeHeader(enc.encode(text), NAME), what).toEqual(Result.fail("corrupt"))
      expect(
        decodeEntry(build(text, body(REV, `{"password":"p","username":"u"}`)), NAME),
        what,
      ).toEqual(Result.fail("corrupt"))
    }
  })

  it("T5 T6: hostile bytes never throw and fail with the fixed corrupt (fast-check)", () => {
    const h = header()
    const good = Redacted.value(encodeEntry(h, values(h, ["a", "b"])))
    fc.assert(
      fc.property(fc.uint8Array({ maxLength: 400 }), (bytes) => {
        const r = decodeEntry(bytes, NAME)
        expect(Result.isFailure(r) ? r.failure : "ok").toBe("corrupt")
        const hr = decodeHeader(bytes, NAME)
        expect(Result.isFailure(hr) ? hr.failure : "ok").toBe("corrupt")
        headerLength(bytes.subarray(0, PREFIX_BYTES))
      }),
    )
    // Mutations of a valid file: decode or fail with exactly "corrupt", never throw.
    fc.assert(
      fc.property(
        fc.nat({ max: good.length - 1 }),
        fc.integer({ min: 0, max: 255 }),
        fc.nat({ max: good.length }),
        (at, byte, cut) => {
          const mutated = good.slice(0, cut)
          if (at < mutated.length) mutated[at] = byte
          const r = decodeEntry(mutated, NAME)
          if (Result.isFailure(r)) expect(r.failure).toBe("corrupt")
        },
      ),
    )
    for (const u of [undefined, null, "x", 1, {}, [1, 2]]) {
      expect(decodeEntry(u as never, NAME)).toEqual(Result.fail("corrupt"))
      expect(decodeHeader(u as never, NAME)).toEqual(Result.fail("corrupt"))
      expect(headerLength(u as never)).toBeUndefined()
    }
  })

  it("T5: a decoding failure never quotes its input", () => {
    const canary = makeCanary()
    const h = header()
    const file = build(canonicalHeader(h), `{"rev":"${REV}","values":{"password":"${canary}"}}`)
    const r = decodeEntry(file, NAME)
    expect(r).toEqual(Result.fail("corrupt"))
    assertNoLeaks("decode failure", JSON.stringify(r))
  })

  it("T4: lifetime is live, expired, or corrupt outside the bounds or when created in the future", () => {
    const p = LOCAL_EXPIRY_POLICY
    const skew = LOCAL_CLOCK_SKEW_SECONDS * 1000
    const at = (createdAt: number, life: number) =>
      header({ createdAt, expiresAt: createdAt + life })
    expect(lifetime(at(T0, DAY), T0, p)).toBe("live")
    expect(lifetime(at(T0, DAY), T0 + DAY - 1, p)).toBe("live")
    expect(lifetime(at(T0, DAY), T0 + DAY, p)).toBe("expired")
    expect(lifetime(at(T0, DAY), T0 + 10 * DAY, p)).toBe("expired")
    // Bounds: 60 s to 7 days, inclusive.
    expect(lifetime(at(T0, 60_000), T0, p)).toBe("live")
    expect(lifetime(at(T0, 59_999), T0, p)).toBe("corrupt")
    expect(lifetime(at(T0, 7 * DAY), T0, p)).toBe("live")
    expect(lifetime(at(T0, 7 * DAY + 1), T0, p)).toBe("corrupt")
    expect(lifetime(at(T0, 0), T0, p)).toBe("corrupt")
    expect(lifetime(at(T0, -DAY), T0 - 2 * DAY, p)).toBe("corrupt")
    // A "forever" entry is corrupt even once its time has passed.
    expect(lifetime(at(T0, 365 * DAY), T0 + 400 * DAY, p)).toBe("corrupt")
    // Created in the future: within the tolerance live, beyond it unusable.
    expect(lifetime(at(T0 + skew, DAY), T0, p)).toBe("live")
    expect(lifetime(at(T0 + skew + 1, DAY), T0, p)).toBe("corrupt")
    expect(lifetime(header({ createdAt: Number.NaN }), T0, p)).toBe("corrupt")
  })
})

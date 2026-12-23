import fc from "fast-check"
import { describe, expect, it } from "vitest"
import { fromBase64url, toBase64url } from "./base64url.ts"

describe("base64url", () => {
  it("round-trips and agrees with Node's (property)", () => {
    fc.assert(
      fc.property(fc.uint8Array({ maxLength: 64 }), (bytes) => {
        expect(fromBase64url(toBase64url(bytes))).toEqual(bytes)
        expect(toBase64url(bytes)).toBe(Buffer.from(bytes).toString("base64url"))
      }),
    )
  })

  it("takes megabytes, encoded in pieces that join without padding", () => {
    for (const length of [29_999, 30_000, 30_001, 60_002, 2 * 1024 * 1024 + 16]) {
      const bytes = Uint8Array.from({ length }, (_, i) => (i * 7 + (i >> 8)) & 0xff)
      const text = toBase64url(bytes)
      expect(text === Buffer.from(bytes).toString("base64url")).toBe(true)
      expect(Buffer.from(fromBase64url(text) ?? []).equals(Buffer.from(bytes))).toBe(true)
    }
  })

  it("refuses padding, the other alphabet, white space and an impossible length", () => {
    for (const bad of ["AA==", "AAA=", "A+AA", "A/AA", "AA AA", "AAAA\n", "A", "AAAAA"]) {
      expect(fromBase64url(bad), JSON.stringify(bad)).toBeUndefined()
    }
  })
})

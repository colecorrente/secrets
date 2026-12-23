import fc from "fast-check"
import { describe, expect, it } from "vitest"
import { measureCpu } from "../../test/support/cpu.ts"
import { fromBase64url, toBase64url } from "./base64url.ts"
import { MAX_SEALED_BYTES } from "./limits.ts"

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

  it("I5: decodes the longest submit in a moment, since anyone can send one without a token", () => {
    const text = toBase64url(new Uint8Array(MAX_SEALED_BYTES).fill(0xa7))
    // The best of a few runs: the first ones also compile the code.
    const runs = Array.from({ length: 5 }, () => measureCpu(() => fromBase64url(text)))
    expect(runs[0]?.result?.length).toBe(MAX_SEALED_BYTES)
    expect(Math.min(...runs.map((run) => run.cpuMs))).toBeLessThan(100)
  })

  it("refuses padding, the other alphabet, white space and an impossible length", () => {
    for (const bad of ["AA==", "AAA=", "A+AA", "A/AA", "AA AA", "AAAA\n", "A", "AAAAA"]) {
      expect(fromBase64url(bad), JSON.stringify(bad)).toBeUndefined()
    }
  })
})

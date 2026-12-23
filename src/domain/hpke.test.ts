import { describe, expect, it } from "vitest"
import { hpkeChecks } from "../../test/support/hpke/checks.ts"

describe("HPKE (RFC 9180, base mode, P-256, HKDF-SHA256, AES-128-GCM) on Node", async () => {
  const results = await hpkeChecks()
  it.each(Object.keys(results))("I12: %s", (check) => {
    expect(results[check]).toBe(true)
  })
})

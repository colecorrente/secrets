import { describe, expect, it } from "@effect/vitest"
import {
  LOCAL_TTL_DEFAULT_SECONDS,
  LOCAL_TTL_MAX_SECONDS,
  LOCAL_TTL_MIN_SECONDS,
} from "./limits.ts"
import {
  isExpiryPolicy,
  isProviderId,
  isWithinExpiry,
  LOCAL_EXPIRY_POLICY,
  PROVIDER_IDS,
  PROVIDER_LABELS,
  REVISION_PATTERN,
} from "./storage.ts"

describe("storage", () => {
  it("P4: only local and onepassword are provider ids; the in-memory provider has none", () => {
    expect(PROVIDER_IDS).toEqual(["local", "onepassword"])
    for (const id of PROVIDER_IDS) expect(isProviderId(id)).toBe(true)
    const refused = [
      "memory",
      "inmemory",
      "in-memory",
      "InMemory",
      "mem",
      "test",
      "Local",
      "LOCAL",
      " local",
      "local ",
      "onepassword\n",
      "1password",
      "op",
      "",
      "local,onepassword",
      undefined,
      null,
      0,
      ["local"],
      { id: "local" },
    ]
    for (const u of refused) expect(isProviderId(u), String(u)).toBe(false)
  })

  it("C3: each provider has its fixed label", () => {
    expect(PROVIDER_LABELS).toEqual({ local: "local store", onepassword: "1Password" })
    expect(Object.keys(PROVIDER_LABELS).sort()).toEqual([...PROVIDER_IDS].sort())
  })

  it("T4: the local policy is 24 hours by default, 60 s to 7 days", () => {
    expect(LOCAL_EXPIRY_POLICY).toEqual({
      defaultSeconds: 86_400,
      minSeconds: 60,
      maxSeconds: 604_800,
    })
    expect(isExpiryPolicy(LOCAL_EXPIRY_POLICY)).toBe(true)
  })

  it("T4: a policy must be whole seconds, ordered, and within the local bounds", () => {
    const ok = (d: number, min: number, max: number) =>
      isExpiryPolicy({ defaultSeconds: d, minSeconds: min, maxSeconds: max })
    expect(ok(60, 60, 60)).toBe(true)
    expect(ok(3600, 60, LOCAL_TTL_MAX_SECONDS)).toBe(true)
    expect(ok(LOCAL_TTL_MAX_SECONDS, LOCAL_TTL_MIN_SECONDS, LOCAL_TTL_MAX_SECONDS)).toBe(true)
    expect(ok(LOCAL_TTL_DEFAULT_SECONDS, 59, LOCAL_TTL_MAX_SECONDS)).toBe(false)
    expect(ok(LOCAL_TTL_DEFAULT_SECONDS, 60, LOCAL_TTL_MAX_SECONDS + 1)).toBe(false)
    expect(ok(30, 60, 3600)).toBe(false)
    expect(ok(7200, 60, 3600)).toBe(false)
    expect(ok(3600, 3601, 7200)).toBe(false)
    expect(ok(3600.5, 60, 7200)).toBe(false)
    expect(ok(Number.NaN, 60, 7200)).toBe(false)
    expect(ok(Number.POSITIVE_INFINITY, 60, Number.POSITIVE_INFINITY)).toBe(false)
    for (const bad of [undefined, null, "86400", { defaultSeconds: 86_400 }, []]) {
      expect(isExpiryPolicy(bad)).toBe(false)
    }
    expect(
      isExpiryPolicy({ defaultSeconds: "3600", minSeconds: 60, maxSeconds: 7200 } as never),
    ).toBe(false)
  })

  it("T4: a lifetime must be whole seconds within the policy", () => {
    const p = { defaultSeconds: 3600, minSeconds: 60, maxSeconds: 7200 }
    for (const ok of [60, 61, 3600, 7200]) expect(isWithinExpiry(p, ok), String(ok)).toBe(true)
    const refused = [59, 7201, 0, -60, 60.5, Number.NaN, Number.POSITIVE_INFINITY, "3600", null]
    for (const bad of refused) expect(isWithinExpiry(p, bad), String(bad)).toBe(false)
    expect(isWithinExpiry(p, undefined)).toBe(false)
  })

  it("C4: a revision is exactly 32 lowercase hex digits", () => {
    expect(REVISION_PATTERN.test("0123456789abcdef0123456789abcdef")).toBe(true)
    for (const bad of [
      "",
      "0123456789ABCDEF0123456789ABCDEF",
      "0123456789abcdef0123456789abcde",
      "0123456789abcdef0123456789abcdef0",
      "0123456789abcdef0123456789abcdeg",
      "0123456789abcdef0123456789abcde\n",
    ]) {
      expect(REVISION_PATTERN.test(bad), bad).toBe(false)
    }
  })
})

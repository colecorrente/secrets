import { describe, expect, it } from "@effect/vitest"
import * as L from "./limits.ts"

describe("limits", () => {
  it("every limit is a non-negative safe integer, or a list of them", () => {
    for (const [name, value] of Object.entries(L)) {
      const values: ReadonlyArray<unknown> = Array.isArray(value) ? value : [value]
      expect(values.length, name).toBeGreaterThan(0)
      for (const v of values) {
        expect(Number.isSafeInteger(v) && (v as number) >= 0, name).toBe(true)
      }
    }
  })

  it("S5: the shortest sensitive value fits well within the masker's size limits", () => {
    expect(L.MIN_SENSITIVE_LENGTH).toBe(8)
    expect(L.MAX_MASKABLE_VALUE_BYTES).toBe(16 * 1024)
    expect(L.MAX_MASKABLE_TOTAL_BYTES).toBe(32 * 1024)
    expect(L.MAX_MASKABLE_VALUE_BYTES).toBeLessThanOrEqual(L.MAX_MASKABLE_TOTAL_BYTES)
  })

  it("I1: intake TTL default lies within its bounds (default 10 minutes, at most 30)", () => {
    expect(L.INTAKE_TTL_DEFAULT_SECONDS).toBe(600)
    expect(L.INTAKE_TTL_MAX_SECONDS).toBe(1800)
    expect(L.INTAKE_TTL_MIN_SECONDS).toBeLessThanOrEqual(L.INTAKE_TTL_DEFAULT_SECONDS)
    expect(L.INTAKE_TTL_DEFAULT_SECONDS).toBeLessThanOrEqual(L.INTAKE_TTL_MAX_SECONDS)
    expect(L.MAX_PENDING_INTAKES).toBe(8)
  })

  it("I3: an intake body can hold every field at its longest value (UTF-8 worst case for BMP text)", () => {
    expect(L.MAX_INTAKE_BODY_BYTES).toBe(1024 * 1024)
    expect(L.MAX_FIELDS * L.MAX_VALUE_LENGTH * 3).toBeLessThan(L.MAX_INTAKE_BODY_BYTES)
  })

  it("the intake wait lies within its bounds and ends before a 60 s tool-call timeout", () => {
    expect(L.INTAKE_WAIT_MIN_SECONDS).toBeLessThanOrEqual(L.INTAKE_WAIT_DEFAULT_SECONDS)
    expect(L.INTAKE_WAIT_DEFAULT_SECONDS).toBeLessThanOrEqual(L.INTAKE_WAIT_MAX_SECONDS)
    expect(L.INTAKE_WAIT_MAX_SECONDS).toBeLessThan(60)
  })

  it("C1: the approval timeout defaults to 10 minutes, within its bounds", () => {
    expect(L.APPROVAL_TIMEOUT_DEFAULT_SECONDS).toBe(600)
    expect(L.APPROVAL_TIMEOUT_MIN_SECONDS).toBeGreaterThanOrEqual(1)
    expect(L.APPROVAL_TIMEOUT_MIN_SECONDS).toBeLessThanOrEqual(L.APPROVAL_TIMEOUT_DEFAULT_SECONDS)
    expect(L.APPROVAL_TIMEOUT_DEFAULT_SECONDS).toBeLessThanOrEqual(L.APPROVAL_TIMEOUT_MAX_SECONDS)
  })

  it("X5: run timeout default 120 s, maximum 1800 s, output cap 16 KiB per stream", () => {
    expect(L.RUN_TIMEOUT_DEFAULT_SECONDS).toBe(120)
    expect(L.RUN_TIMEOUT_MAX_SECONDS).toBe(1800)
    expect(L.RUN_OUTPUT_MAX_BYTES).toBe(16 * 1024)
    expect(L.RUN_TIMEOUT_MIN_SECONDS).toBeLessThanOrEqual(L.RUN_TIMEOUT_DEFAULT_SECONDS)
    expect(L.RUN_TIMEOUT_DEFAULT_SECONDS).toBeLessThanOrEqual(L.RUN_TIMEOUT_MAX_SECONDS)
  })

  it("X5: the agent-facing run limits lie within the runner's sanity ceilings", () => {
    expect(L.RUN_TIMEOUT_MAX_SECONDS).toBeLessThanOrEqual(L.RUNNER_TIMEOUT_CEILING_SECONDS)
    expect(L.RUN_OUTPUT_MAX_BYTES).toBeLessThanOrEqual(L.RUNNER_OUTPUT_CEILING_BYTES)
  })

  it("T4: a local entry lives 60 s to 7 days, 24 hours by default; every preset lies within", () => {
    expect(L.LOCAL_TTL_MIN_SECONDS).toBe(60)
    expect(L.LOCAL_TTL_DEFAULT_SECONDS).toBe(86_400)
    expect(L.LOCAL_TTL_MAX_SECONDS).toBe(604_800)
    expect(L.LOCAL_TTL_PRESETS_SECONDS).toEqual([3600, 86_400, 604_800])
    for (const preset of L.LOCAL_TTL_PRESETS_SECONDS) {
      expect(preset).toBeGreaterThanOrEqual(L.LOCAL_TTL_MIN_SECONDS)
      expect(preset).toBeLessThanOrEqual(L.LOCAL_TTL_MAX_SECONDS)
    }
    expect(L.LOCAL_TTL_PRESETS_SECONDS).toContain(L.LOCAL_TTL_DEFAULT_SECONDS)
    expect(L.LOCAL_CLOCK_SKEW_SECONDS).toBe(300)
    expect(L.LOCAL_SWEEP_INTERVAL_SECONDS).toBe(600)
  })

  it("T6: the local store's bounds (256 entries, 16 KiB header, 1 MiB entry)", () => {
    expect(L.LOCAL_MAX_ENTRIES).toBe(256)
    expect(L.LOCAL_MAX_HEADER_BYTES).toBe(16 * 1024)
    expect(L.LOCAL_MAX_ENTRY_BYTES).toBe(1024 * 1024)
    expect(L.LOCAL_MAX_HEADER_BYTES).toBeLessThan(L.LOCAL_MAX_ENTRY_BYTES)
  })
})

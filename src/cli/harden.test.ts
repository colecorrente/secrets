import { describe, expect, it } from "vitest"
import {
  type HardenReport,
  isProviderCredential,
  isProviderVariable,
  mustRefuse,
} from "./harden.ts"

const report = (over: Partial<HardenReport>): HardenReport => ({
  platform: "linux",
  credentialsPresent: false,
  environScrubbed: true,
  inspectionBlocked: true,
  problems: [],
  ...over,
})

describe("hardening policy (X6)", () => {
  it("X6: refuses when credentials are present and the environment block was not scrubbed", () => {
    expect(mustRefuse(report({ credentialsPresent: true, environScrubbed: false }))).toBe(true)
    expect(
      mustRefuse(report({ platform: "darwin", credentialsPresent: true, environScrubbed: false })),
    ).toBe(true)
    expect(
      mustRefuse(report({ platform: "win32", credentialsPresent: true, environScrubbed: false })),
    ).toBe(true)
  })

  it("X6: refuses on Linux whenever the process could not be made non-dumpable", () => {
    expect(mustRefuse(report({ inspectionBlocked: false }))).toBe(true)
  })

  it("X6: only warns for a missing PT_DENY_ATTACH on macOS or no hardening without credentials elsewhere", () => {
    expect(mustRefuse(report({ platform: "darwin", inspectionBlocked: false }))).toBe(false)
    expect(
      mustRefuse(report({ platform: "win32", environScrubbed: false, inspectionBlocked: false })),
    ).toBe(false)
    expect(mustRefuse(report({}))).toBe(false)
  })

  it("X6: scrubs every OP_* variable and treats tokens and sessions as credentials", () => {
    for (const n of [
      "OP_SERVICE_ACCOUNT_TOKEN",
      "OP_SESSION",
      "OP_SESSION_abc",
      "OP_CONNECT_TOKEN",
    ]) {
      expect(isProviderCredential(n), n).toBe(true)
      expect(isProviderVariable(n), n).toBe(true)
    }
    expect(isProviderCredential("OP_ACCOUNT")).toBe(false)
    expect(isProviderVariable("OP_ACCOUNT")).toBe(true)
    expect(isProviderVariable("XOP_SESSION")).toBe(false)
  })
})

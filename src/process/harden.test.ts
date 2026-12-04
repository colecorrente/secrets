import { describe, expect, it } from "vitest"
import {
  isOnePasswordCredential as isProviderCredential,
  isOnePasswordVariable as isProviderVariable,
} from "../provider/onepassword/env.ts"
import { type HardenReport, mustRefuse, procArgsHoldProviderValue } from "./harden.ts"

/** What `cli/startup.ts` passes: 1Password's variables. */
const OP_VARIABLES = { isVariable: isProviderVariable, isCredential: isProviderCredential }

const report = (over: Partial<HardenReport>): HardenReport => ({
  platform: "linux",
  credentialsPresent: false,
  environScrubbed: true,
  inspectionBlocked: true,
  childSubreaper: true,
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

  it("X5 X6: refuses on Linux when the process could not become a child subreaper (escaped processes could not be found)", () => {
    expect(mustRefuse(report({ childSubreaper: false }))).toBe(true)
    expect(mustRefuse(report({ platform: "darwin", childSubreaper: false }))).toBe(false)
  })

  it("X6: the macOS KERN_PROCARGS2 check finds an unscrubbed OP_* value and accepts a scrubbed one", () => {
    const argc = Buffer.alloc(4)
    argc.writeInt32LE(2)
    const block = (env: Array<Buffer | string>) =>
      Buffer.concat([
        argc,
        Buffer.from("/usr/local/bin/secrets\0\0\0secrets\0mcp\0"),
        ...env.flatMap((e) => [Buffer.from(e), Buffer.from([0])]),
      ])
    expect(
      procArgsHoldProviderValue(block(["PATH=/bin", "OP_SERVICE_ACCOUNT_TOKEN=abc"]), OP_VARIABLES),
    ).toBe(true)
    // A value that is not UTF-8.
    expect(
      procArgsHoldProviderValue(
        block([Buffer.concat([Buffer.from("OP_SESSION_x="), Buffer.from([0xff, 0xfe])])]),
        OP_VARIABLES,
      ),
    ).toBe(true)
    // Scrubbed in place: the name and '=' remain, the value bytes are NULs.
    expect(
      procArgsHoldProviderValue(
        block(["PATH=/bin", Buffer.concat([Buffer.from("OP_SESSION_x="), Buffer.alloc(5)])]),
        OP_VARIABLES,
      ),
    ).toBe(false)
    expect(procArgsHoldProviderValue(block(["XOP_SESSION=abc"]), OP_VARIABLES)).toBe(false)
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

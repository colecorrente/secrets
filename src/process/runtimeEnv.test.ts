import { describe, expect, it } from "vitest"
import { refusalMessage, refusedRuntimeVariables } from "./runtimeEnv.ts"

describe("Bun runtime variables (X8 startup refusal)", () => {
  it.each([
    ["BUN_OPTIONS", "--preload=/tmp/x.js", "BUN_OPTIONS"],
    ["BUN_INSPECT", "ws://127.0.0.1:9229/x", "BUN_INSPECT*"],
    ["BUN_INSPECT_CONNECT_TO", "ws://127.0.0.1:9229/x", "BUN_INSPECT*"],
    ["BUN_INSPECT_NOTIFY", "unix:///tmp/s", "BUN_INSPECT*"],
    ["BUN_INSPECT_PRELOAD", "/tmp/x.js", "BUN_INSPECT*"],
    ["BUN_JSC_useDollarVM", "1", "BUN_JSC_*"],
    ["BUN_RUNTIME_TRANSPILER_CACHE_PATH", "/tmp/c", "BUN_RUNTIME_TRANSPILER_CACHE_PATH"],
    ["NODE_PATH", "/tmp/mods", "NODE_PATH"],
  ])("X8: %s is refused", (name, value, label) => {
    expect(refusedRuntimeVariables({ [name]: value })).toEqual([label])
  })

  it.each([
    "NODE_OPTIONS",
    "NODE_COMPILE_CACHE",
    "NODE_ENV",
    "BUN_ENV",
    "BUN_INSTALL",
    "BUN_CONFIG_VERBOSE_FETCH",
    "BUN_GARBAGE_COLLECTOR_LEVEL",
    "XBUN_OPTIONS",
    "bun_options",
    "OP_SERVICE_ACCOUNT_TOKEN",
  ])("X8: %s is not refused (ignored by the binary, or not code)", (name) => {
    expect(refusedRuntimeVariables({ [name]: "x" })).toEqual([])
  })

  it("X8: an empty value is allowed, so a client config can clear an inherited one", () => {
    expect(refusedRuntimeVariables({ BUN_OPTIONS: "", NODE_PATH: "", BUN_INSPECT: "" })).toEqual([])
  })

  it("X8 S1: reports fixed labels only, never the variable's own name or value", () => {
    const labels = refusedRuntimeVariables({
      "BUN_JSC_\u001b[31mevil": "v",
      BUN_INSPECT_X: "cnry+secretvalue",
      BUN_OPTIONS: "--x",
    })
    expect(labels).toEqual(["BUN_INSPECT*", "BUN_JSC_*", "BUN_OPTIONS"])
    const text = refusalMessage(labels)
    expect(text).not.toContain("evil")
    expect(text).not.toContain("cnry")
    expect(text).toMatch(/^refusing to start: BUN_INSPECT\*, BUN_JSC_\*, BUN_OPTIONS are set\./)
  })
})

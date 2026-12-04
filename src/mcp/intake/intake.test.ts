/**
 * Unit tests for the intake tools' pure parts: capability detection (which
 * channel a client gets) and `secret_request` argument parsing (P2, S5).
 * The flows themselves are proven end to end in test/e2e/intake.test.ts.
 */
import { describe, expect, it } from "@effect/vitest"
import { Result } from "effect"
import { parseRequestArgs } from "./args.ts"
import { channelFor } from "./capabilities.ts"
import { requestTool, submitTool } from "./descriptors.ts"

const APPS = {
  extensions: { "io.modelcontextprotocol/ui": { mimeTypes: ["text/html;profile=mcp-app"] } },
}

describe("channelFor", () => {
  it("I5: MCP Apps only with the extension and our MIME type; URL only when declared; else none", () => {
    expect(channelFor(APPS)).toBe("app")
    expect(channelFor({ ...APPS, elicitation: { url: {} } })).toBe("app")
    expect(channelFor({ elicitation: { form: {}, url: {} } })).toBe("url")
    expect(channelFor({ elicitation: { url: {} } })).toBe("url")
    for (const caps of [
      {},
      undefined,
      null,
      { elicitation: {} },
      { elicitation: { form: {} } },
      { elicitation: { url: true } },
      { extensions: { "io.modelcontextprotocol/ui": {} } },
      { extensions: { "io.modelcontextprotocol/ui": { mimeTypes: ["text/html"] } } },
      { extensions: { "io.modelcontextprotocol/ui": { mimeTypes: "text/html;profile=mcp-app" } } },
      { extensions: { "other/ui": { mimeTypes: ["text/html;profile=mcp-app"] } } },
    ]) {
      expect(channelFor(caps), JSON.stringify(caps)).toBe("none")
    }
  })
})

describe("parseRequestArgs", () => {
  it("S5: defaults to one `value` field and never takes a sensitivity from the agent", () => {
    expect(parseRequestArgs({ name: "A", reason: "r" })).toEqual(
      Result.succeed({ name: "A", fields: ["value"], reason: "r" }),
    )
    expect(Result.isFailure(parseRequestArgs({ name: "A", reason: "r", sensitive: false }))).toBe(
      true,
    )
    expect(Object.keys(requestTool.inputSchema.properties ?? {}).sort()).toEqual([
      "fields",
      "name",
      "reason",
    ])
  })

  it("P2: refuses bad names, field names, duplicates, too many fields and bad reasons, without quoting", () => {
    const marker = "QUOTE_ME_NOT"
    for (const input of [
      null,
      [],
      "x",
      { name: `1${marker}`, reason: "r" },
      { name: "A", fields: [`${marker}!`], reason: "r" },
      { name: "A", fields: ["a", "a"], reason: "r" },
      { name: "A", fields: [], reason: "r" },
      { name: "A", fields: "value", reason: "r" },
      { name: "A", fields: Array.from({ length: 17 }, (_, i) => `f${i}`), reason: "r" },
      { name: "A" },
      { name: "A", reason: " " },
      { name: "A", reason: "x".repeat(1001) },
      { name: "A", reason: "r", [marker]: 1 },
    ]) {
      const parsed = parseRequestArgs(input)
      expect(Result.isFailure(parsed), JSON.stringify(input)).toBe(true)
      if (Result.isFailure(parsed)) expect(parsed.failure).not.toContain(marker)
    }
  })

  it("I5: secret_submit is app-only and secret_request renders the App", () => {
    expect(submitTool._meta).toEqual({
      ui: { resourceUri: "ui://secrets/intake", visibility: ["app"] },
    })
    expect(requestTool._meta).toEqual({
      ui: { resourceUri: "ui://secrets/intake", visibility: ["model", "app"] },
    })
  })
})

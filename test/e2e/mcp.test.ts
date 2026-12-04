import { describe, expect, it } from "vitest"
import { canaryItem, resultText, serverMode, startServer } from "../support/e2e/harness.ts"
import { isMetadataOnlyOpCall, type SeedItem } from "../support/fake-op/index.ts"
import { assertNoLeaks } from "../support/leak-scanner.ts"

describe(`secrets mcp (${serverMode()})`, () => {
  it("S1: initialize handshake reports the server and its tools capability", async () => {
    const server = await startServer()
    expect(server.client.getServerVersion()?.name).toBe("secrets")
    expect(server.client.getServerCapabilities()?.tools).toBeDefined()
    expect(server.client.getInstructions()).toMatch(/never shown/)
    expect(server.client.getInstructions()).toMatch(/approves every run/)
    expect(server.client.getInstructions()).toContain("[secret:NAME]")
  })

  it("S7: tools/list shows secrets_list and run, and nothing unexpected (no reveal tool)", async () => {
    const server = await startServer()
    const { tools } = await server.client.listTools()
    expect(tools.map((t) => t.name).sort()).toEqual(["run", "secrets_list"])
    const list = tools.find((t) => t.name === "secrets_list")
    expect(list?.annotations?.readOnlyHint).toBe(true)
    expect(list?.inputSchema.properties ?? {}).toEqual({})
  })

  /** A hand-made 1Password Login: field hints come from its category (S8). */
  const loginItem = (title: string): SeedItem => {
    const { values } = canaryItem(title, ["username", "password"])
    return {
      title,
      category: "LOGIN",
      fields: [
        {
          label: "username",
          value: values.username as string,
          type: "STRING",
          purpose: "USERNAME",
        },
        {
          label: "password",
          value: values.password as string,
          type: "CONCEALED",
          purpose: "PASSWORD",
        },
      ],
    }
  }

  it("S7: secrets_list returns names, field names and sensitivity for seeded items, never values", async () => {
    const token = canaryItem("GITHUB_TOKEN")
    const server = await startServer({
      seed: { vaults: { Agents: [token.item, loginItem("db-login")] } },
    })
    const result = await server.callTool("secrets_list")
    expect(result.isError ?? false).toBe(false)
    expect(result.structuredContent).toEqual({
      secrets: [
        {
          name: "GITHUB_TOKEN",
          fields: [{ name: "value", sensitive: true }],
          updatedAt: "2026-01-02T03:04:05Z",
        },
        {
          name: "db-login",
          fields: [
            { name: "password", sensitive: true },
            { name: "username", sensitive: false },
          ],
          updatedAt: "2026-01-02T03:04:05Z",
        },
      ],
    })
    // Explicit as well as automatic: the result itself carries no value (S1).
    assertNoLeaks("secrets_list result", JSON.stringify(result))
  })

  it("S8: secrets_list makes only metadata-only op calls (no value-returning call)", async () => {
    const server = await startServer({
      seed: { vaults: { Agents: [canaryItem("A_KEY").item, loginItem("b-login")] } },
    })
    const result = await server.callTool("secrets_list")
    expect(result.isError ?? false).toBe(false)
    const calls = server.opLog()
    expect(calls.some((r) => r.argv[0] === "item" && r.argv[1] === "list")).toBe(true)
    for (const rec of calls) {
      expect(isMetadataOnlyOpCall(rec.argv), rec.argv.join(" ")).toBe(true)
      expect(rec.stdin).toBeNull()
    }
  })

  it("P1: every op call carries the configured vault; other vaults stay invisible", async () => {
    const mine = canaryItem("MINE")
    const theirs = canaryItem("THEIRS")
    const server = await startServer({
      vault: "Team-Agents",
      seed: { vaults: { "Team-Agents": [mine.item], Private: [theirs.item], Agents: [] } },
    })
    const result = await server.callTool("secrets_list")
    expect(resultText(result)).toContain("MINE")
    expect(resultText(result)).not.toContain("THEIRS")
    const itemCalls = server.opLog().filter((r) => r.argv[0] === "item")
    expect(itemCalls.length).toBeGreaterThan(0)
    for (const rec of itemCalls) {
      const i = rec.argv.indexOf("--vault")
      expect(rec.argv[i + 1], rec.argv.join(" ")).toBe("Team-Agents")
    }
  })

  it("S1: stdout contains only valid JSON-RPC frames", async () => {
    const server = await startServer({ seed: { vaults: { Agents: [canaryItem("A").item] } } })
    await server.client.listTools()
    await server.callTool("secrets_list")
    await server.client.ping()
    await server.close()
    expect(server.transcript.frameProblems()).toEqual([])
    const frames = server.transcript.frames()
    expect(frames.length).toBeGreaterThanOrEqual(4)
    for (const f of frames) expect(f.jsonrpc).toBe("2.0")
  })

  it("S6: a provider failure that prints values on stderr reaches the client sanitized", async () => {
    const { item } = canaryItem("A_KEY")
    const server = await startServer({
      seed: { vaults: { Agents: [item] } },
      failMode: "stderr-leak",
    })
    const result = await server.callTool("secrets_list")
    expect(result.isError).toBe(true)
    expect(resultText(result)).toMatch(/Password manager unavailable/)
    // The automatic scan after this test proves no value reached stdout or stderr.
  })

  it("fail closed: an op that is not signed in yields a clear error", async () => {
    const server = await startServer({ failMode: "not-signed-in" })
    const result = await server.callTool("secrets_list")
    expect(result.isError).toBe(true)
    expect(resultText(result)).toMatch(/not signed in/)
  })

  it("P4: no setting selects the in-memory provider; listing always goes to op", async () => {
    const real = canaryItem("FROM_OP")
    const server = await startServer({
      seed: { vaults: { Agents: [real.item] } },
      env: {
        SECRETS_PROVIDER: "memory",
        SECRETS_PROVIDER_KIND: "in-memory",
        SECRETS_IN_MEMORY: "1",
        NODE_ENV: "test",
      },
    })
    const result = await server.callTool("secrets_list")
    expect(resultText(result)).toContain("FROM_OP")
    expect(server.opLog().some((r) => r.argv[0] === "item" && r.argv[1] === "list")).toBe(true)
  })

  it("harness: the server sends no elicitation for secrets_list", async () => {
    const server = await startServer({ elicitation: { answers: [] } })
    await server.callTool("secrets_list")
    expect(server.elicitations).toEqual([])
  })

  it("fail closed: listing does not need elicitation support", async () => {
    const server = await startServer({ elicitation: { supported: false } })
    const result = await server.callTool("secrets_list")
    expect(result.isError ?? false).toBe(false)
  })

  it("lifecycle: the server exits cleanly when the client closes stdin", async () => {
    const server = await startServer()
    await server.close()
    expect(server.transport.exitStatus?.signal ?? null).toBeNull()
    expect(server.transport.exitStatus?.code).toBe(0)
  })
})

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
    expect(server.client.getInstructions()).toMatch(/call secret_request/)
    expect(server.client.getInstructions()).toMatch(/Never ask the user to paste a secret/)
  })

  it("S7/I5: tools/list shows exactly the four tools (no reveal tool); run takes command, env, cwd, timeout; secret_submit is app-only", async () => {
    const server = await startServer()
    const { tools } = await server.client.listTools()
    expect(tools.map((t) => t.name).sort()).toEqual([
      "run",
      "secret_request",
      "secret_submit",
      "secrets_list",
    ])
    const run = tools.find((t) => t.name === "run")
    expect(Object.keys(run?.inputSchema.properties ?? {}).sort()).toEqual([
      "command",
      "cwd",
      "env",
      "timeoutSeconds",
    ])
    expect(run?.inputSchema.required).toEqual(["command"])
    expect(run?.annotations?.readOnlyHint).toBe(false)
    expect(run?.annotations?.destructiveHint).toBe(true)
    const list = tools.find((t) => t.name === "secrets_list")
    expect(list?.annotations?.readOnlyHint).toBe(true)
    expect(list?.inputSchema.properties ?? {}).toEqual({})
    const request = tools.find((t) => t.name === "secret_request")
    expect(request?._meta).toEqual({
      ui: { resourceUri: "ui://secrets/intake", visibility: ["model", "app"] },
    })
    // S5: the agent names fields; it cannot say whether they are sensitive.
    expect(Object.keys(request?.inputSchema.properties ?? {}).sort()).toEqual([
      "fields",
      "name",
      "reason",
    ])
    expect(request?.inputSchema.required).toEqual(["name", "reason"])
    const submit = tools.find((t) => t.name === "secret_submit")
    expect(submit?._meta).toEqual({
      ui: { resourceUri: "ui://secrets/intake", visibility: ["app"] },
    })
  })

  it("I9: resources/list has exactly the intake App, with the MCP App MIME type", async () => {
    const server = await startServer()
    const { resources } = await server.client.listResources()
    expect(resources.map((r) => [r.uri, r.mimeType])).toEqual([
      ["ui://secrets/intake", "text/html;profile=mcp-app"],
    ])
    expect(resources[0]?._meta).toEqual({ ui: { prefersBorder: true } })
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

  it("S1: a request id that is an object or an array, and a jsonrpc 1.0 frame, are answered without logging and the server keeps working (Effect quirks, see docs/effect-notes.md)", async () => {
    const server = await startServer({ logLevel: "all" })
    await server.transport.writeRaw(
      `${JSON.stringify({ jsonrpc: "2.0", id: { marker: "objectid-marker" }, method: "ping" })}\n`,
    )
    await server.transport.writeRaw(
      `${JSON.stringify({ jsonrpc: "2.0", id: ["arrayid-marker"], method: "ping" })}\n`,
    )
    await server.transport.writeRaw(
      `${JSON.stringify({ jsonrpc: "1.0", id: "v1-marker", method: "ping" })}\n`,
    )
    await server.client.ping()
    expect(resultText(await server.callTool("secrets_list"))).toBeDefined()
    await server.close()
    expect(server.transcript.frameProblems()).toEqual([])
    const frames = server.transcript.frames()
    for (const f of frames) expect(f.jsonrpc).toBe("2.0")
    // Every reply carries a JSON-RPC id that is a string, a number or null:
    // never the object or array the request sent.
    for (const f of frames as ReadonlyArray<{ id?: unknown }>) {
      if (f.id !== undefined && f.id !== null) expect(["string", "number"]).toContain(typeof f.id)
    }
    const stderr = server.transcript.stderr()
    for (const marker of ["objectid-marker", "arrayid-marker", "v1-marker"]) {
      expect(stderr).not.toContain(marker)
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

  it("S6: an op that is not signed in yields a clear, fixed error", async () => {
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

  it("S7: secrets_list asks the user nothing (no elicitation)", async () => {
    const server = await startServer({ elicitation: { answers: [] } })
    await server.callTool("secrets_list")
    expect(server.elicitations).toEqual([])
  })

  it("S7: secrets_list works for a client without elicitation support", async () => {
    const server = await startServer({ elicitation: { supported: false } })
    const result = await server.callTool("secrets_list")
    expect(result.isError ?? false).toBe(false)
  })

  it("X5: with nothing running, the server exits 0 when the client closes stdin", async () => {
    const server = await startServer()
    await server.close()
    expect(server.transport.exitStatus?.signal ?? null).toBeNull()
    expect(server.transport.exitStatus?.code).toBe(0)
  })
})

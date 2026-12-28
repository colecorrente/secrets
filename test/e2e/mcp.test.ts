import { spawnSync } from "node:child_process"
import { tmpdir } from "node:os"
import { describe, expect, it } from "vitest"
import { makeCanary } from "../support/canary.ts"
import { isStateless, statelessMeta } from "../support/e2e/client.ts"
import {
  canaryItem,
  MCP_APP_MIME_TYPE,
  MCP_APPS_EXTENSION,
  resultText,
  secretsCommand,
  serverMode,
  startServer,
  isolatedProcessEnv,
  waitFor,
} from "../support/e2e/harness.ts"
import { APPROVE, js, linkedItem, linkTag, output, rawMeta } from "../support/e2e/run-helpers.ts"
import { isMetadataOnlyOpCall, type SeedItem, vaultOf } from "../support/fake-op/index.ts"
import { assertNoLeaks } from "../support/leak-scanner.ts"

describe(`secrets mcp (${serverMode()})`, () => {
  it("S1: initialize handshake reports the server and its tools capability", async () => {
    const server = await startServer()
    expect(server.client.getServerVersion()?.name).toBe("secrets")
    expect(server.client.getServerCapabilities()?.tools).toBeDefined()
    expect(server.client.getInstructions()).toMatch(/never shown/)
    expect(server.client.getInstructions()).toMatch(/approves every run/)
    // As many characters as `COMMAND_SHOWN_WHOLE_CHARS`, which a unit test proves.
    expect(server.client.getInstructions()).toContain(
      "A command of up to about 80 characters is shown to the user whole; a longer one may be hard for them to check.",
    )
    expect(server.client.getInstructions()).toContain("[secret:NAME]")
    expect(server.client.getInstructions()).toMatch(/call secret_request/)
    expect(server.client.getInstructions()).toMatch(/Never ask the user to paste a secret/)
  })

  it("the server offers MCP 2026-07-28 first and serves every older revision a client asks for", () => {
    const line = (id: string, method: string, params: object) =>
      `${JSON.stringify({ jsonrpc: "2.0", id, method, params })}\n`
    /** Every answer of a fresh server to these lines, by id. */
    const answersTo = (input: string) => {
      const [cmd, ...rest] = secretsCommand()
      const r = spawnSync(cmd as string, rest, {
        encoding: "utf8",
        input,
        timeout: 20_000,
        cwd: tmpdir(),
        env: { PATH: process.env.PATH ?? "", HOME: tmpdir(), ...isolatedProcessEnv() },
      })
      expect(r.status, r.stderr).toBe(0)
      const frames = r.stdout
        .split("\n")
        .filter((l) => l !== "")
        .map((l) => JSON.parse(l) as { id: string; result?: Record<string, unknown> })
      return Object.fromEntries(frames.map((f) => [f.id, f]))
    }
    const older = ["2025-11-25", "2025-06-18", "2025-03-26"]
    const { discover } = answersTo(line("discover", "server/discover", { _meta: statelessMeta() }))
    expect(discover?.result?.supportedVersions).toEqual(["2026-07-28", ...older])
    for (const [asked, served] of [
      ...older.map((v) => [v, v] as const),
      // A revision nobody knows gets the newest one that has a handshake.
      ["1999-01-01", "2025-11-25"] as const,
    ]) {
      const { init } = answersTo(
        line("init", "initialize", {
          protocolVersion: asked,
          capabilities: {},
          clientInfo: { name: "raw", version: "0" },
        }),
      )
      expect(init?.result?.protocolVersion).toBe(served)
    }
    const unknown = { ...statelessMeta(), "io.modelcontextprotocol/protocolVersion": "1999-01-01" }
    const { list } = answersTo(line("list", "tools/list", { _meta: unknown }))
    expect(list).toMatchObject({ error: { code: expect.any(Number) } })
    expect(list?.result).toBeUndefined()
  })

  // The older revisions have none of these members.
  it.runIf(isStateless)(
    "in MCP 2026-07-28 every result says that it is complete and which server it is from, and a list how long it may be kept",
    async () => {
      const server = await startServer({
        apps: true,
        seed: { vaults: { Agents: [canaryItem("A").item] } },
        elicitation: { answers: [APPROVE] },
      })
      await server.client.listTools()
      const { resources } = await server.client.listResources()
      await server.client.readResource({ uri: resources[0]?.uri as string })
      const lists = server.transcript.jsonLines().map((frame) => frame.result)
      expect(lists).toHaveLength(4) // with server/discover
      for (const result of lists) expect(result).toMatchObject({ ttlMs: 0, cacheScope: "private" })
      await server.callTool("secrets_list")
      await server.callTool("run", { command: [""] })
      const ran = output(await server.callTool("run", { command: js("console.log(1)") }))
      expect(ran).toMatchObject({ exitCode: 0, stdout: "1\n" })
      await server.callTool("secret_request", { name: "NEW", reason: "t" })
      const results = server.transcript
        .jsonLines()
        .map((frame) => frame.result as Record<string, unknown>)
      expect(results.map((r) => r.resultType)).toEqual([
        ...Array.from({ length: 6 }, () => "complete"),
        "input_required",
        "complete",
        "complete",
      ])
      for (const result of results) {
        expect(result._meta).toMatchObject({
          "io.modelcontextprotocol/serverInfo": { name: "secrets", version: expect.any(String) },
        })
      }
    },
  )

  it("S7/I5: tools/list shows a client with MCP Apps exactly the four tools (no reveal tool); run takes command, env, cwd, timeout; secret_submit is app-only", async () => {
    const server = await startServer({ apps: true })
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
    // C3: closed, as the server refuses any other argument (run-prompt.test.ts).
    expect(run?.inputSchema.additionalProperties).toBe(false)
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

  it("I5: a client without MCP Apps is offered neither the App nor secret_submit, which answers a call as ever", async () => {
    const server = await startServer()
    const { tools } = await server.client.listTools()
    expect(tools.map((t) => t.name).sort()).toEqual(["run", "secret_request", "secrets_list"])
    expect(tools.find((t) => t.name === "secret_request")?._meta).toBeUndefined()
    expect((await server.client.listResources()).resources).toEqual([])
    const submitted = await server.callTool("secret_submit", {
      token: "t".repeat(43),
      cancel: true,
    })
    expect(submitted.structuredContent).toEqual({ error: "gone" })
  })

  it("I5 S7: a client that gives the model only structuredContent loses none of the text, and never the token", async () => {
    const server = await startServer({
      apps: true,
      elicitation: { answers: [APPROVE] },
      seed: { vaults: { Agents: [canaryItem("TAKEN").item] } },
    })
    // The official client then checks each result against the tool's output schema.
    await server.client.listTools()
    const results = {
      list: await server.callTool("secrets_list"),
      run: await server.callTool("run", { command: js("console.log(1)") }),
    }
    for (const [tool, result] of Object.entries(results)) {
      expect(result.structuredContent, tool).toBeDefined()
      expect(JSON.parse(resultText(result)), tool).toEqual(result.structuredContent)
    }
    const asked = await server.callTool("secret_request", { name: "NEW", reason: "t" })
    expect(asked.structuredContent).toEqual({
      status: "pending",
      message: resultText(asked),
      name: "NEW",
      fields: ["value"],
      expiresAt: expect.any(String),
    })
    const { token, submitKey } = (asked._meta as Record<string, Record<string, string>>)[
      "secrets/intake"
    ]!
    expect(JSON.stringify([asked.content, asked.structuredContent])).not.toContain(token)
    expect(JSON.stringify([asked.content, asked.structuredContent])).not.toContain(submitKey)
  })

  // A session says once what the client supports.
  it.runIf(isStateless)(
    "I5: in MCP 2026-07-28 the lists follow the capabilities of each request, and no list may be kept for another",
    async () => {
      const server = await startServer()
      const names = async (method: string, capabilities: object) => {
        const id = `${method}-${JSON.stringify(capabilities)}`
        await server.transport.writeRaw(
          `${JSON.stringify({ jsonrpc: "2.0", id, method, params: { _meta: statelessMeta(capabilities) } })}\n`,
        )
        const answer = () => server.transcript.jsonLines().find((frame) => frame.id === id)
        expect(await waitFor(() => answer() !== undefined), id).toBe(true)
        const result = answer()?.result as Record<string, ReadonlyArray<{ name: string }>>
        expect(result).toMatchObject({ ttlMs: 0, cacheScope: "private" })
        return (result.tools ?? result.resources ?? []).map(({ name }) => name)
      }
      const apps = {
        extensions: { [MCP_APPS_EXTENSION]: { mimeTypes: [MCP_APP_MIME_TYPE] } },
      }
      const three = ["secrets_list", "run", "secret_request"]
      expect(await names("tools/list", { elicitation: {} })).toEqual(three)
      expect(await names("tools/list", apps)).toEqual([...three, "secret_submit"])
      expect(await names("resources/list", apps)).toEqual(["secret-intake-form"])
      expect(await names("tools/list", {})).toEqual(three)
      expect(await names("resources/list", {})).toEqual([])
    },
  )

  it("I9: resources/list has exactly the intake App, with the MCP App MIME type", async () => {
    const server = await startServer({ apps: true })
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
          provider: "onepassword",
        },
        {
          name: "db-login",
          fields: [
            { name: "password", sensitive: true },
            { name: "username", sensitive: false },
          ],
          updatedAt: "2026-01-02T03:04:05Z",
          provider: "onepassword",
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
    const ids = [{ marker: "objectid-marker" }, ["arrayid-marker"]]
    /** The frames that answered `method` with `params`, asked once with each id, in order. */
    const answers = async (method: string, params: object) => {
      const before = server.transcript.jsonLines().length
      for (const id of ids) {
        await server.transport.writeRaw(
          `${JSON.stringify({ jsonrpc: "2.0", id, method, params })}\n`,
        )
      }
      const all = () => server.transcript.jsonLines().slice(before)
      expect(await waitFor(() => all().length >= ids.length), method).toBe(true)
      return all()
    }
    // A request that would be served gets a fixed error, for no id.
    for (const [method, params] of [
      ["tools/list", rawMeta()],
      ["tools/call", { ...rawMeta(), name: "secrets_list", arguments: {} }],
    ] as const) {
      expect(await answers(method, params)).toEqual(
        ids.map(() => ({
          jsonrpc: "2.0",
          id: null,
          error: { code: -32603, message: "Internal error" },
        })),
      )
    }
    // One that is refused before that has its id back as it was, which is no
    // valid id, and nothing else of the request but the method or the revision.
    const version = "io.modelcontextprotocol/protocolVersion"
    for (const [method, params, error] of [
      ["nope", rawMeta(), { code: -32601, message: "Method not found: nope" }],
      [
        "tools/call",
        { ...rawMeta(), arguments: "argument-marker" },
        { code: -32602, message: "Invalid method parameters" },
      ],
      [
        "tools/list",
        { _meta: { [version]: 5, "metadata-marker": 1 } },
        { code: -32602, message: "Invalid request metadata" },
      ],
      [
        "tools/list",
        { _meta: { [version]: "1999-01-01", "metadata-marker": 1 } },
        {
          code: -32022,
          message: expect.stringMatching(/^Unsupported protocol version '1999-01-01'; supported/),
          data: { requested: "1999-01-01", supported: expect.any(Array) },
        },
      ],
    ] as const) {
      expect(await answers(method, params)).toEqual(
        ids.map((id) => ({ jsonrpc: "2.0", id, error })),
      )
    }
    await server.transport.writeRaw(
      `${JSON.stringify({ jsonrpc: "1.0", id: "v1-marker", method: "ping" })}\n`,
    )
    await server.client.ping()
    expect(resultText(await server.callTool("secrets_list"))).toBeDefined()
    await server.close()
    // The harness takes an id that is an object only as the echo of one that was sent.
    expect(server.transcript.frameProblems()).toEqual([])
    for (const f of server.transcript.frames()) expect(f.jsonrpc).toBe("2.0")
    const stderr = server.transcript.stderr()
    for (const marker of ["objectid", "arrayid", "v1", "argument", "metadata"]) {
      expect(stderr).not.toContain(`${marker}-marker`)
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
    expect(resultText(result)).toMatch(
      /^1Password unavailable \(failed\): the 1Password CLI \(op\) failed with exit code 1;/,
    )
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

  // -------------------------------------------------------------------------
  // Links (S7, P1, L4)
  // -------------------------------------------------------------------------

  it("S7 P1: secrets_list says a field is linked, or an invalid link, and never where it points; no link vault is touched", async () => {
    const server = await startServer({
      linkVaults: ["Personal"],
      logLevel: "all",
      seed: {
        vaults: {
          Agents: [
            linkedItem("NPM", { value: "op://Personal/npm-secret-item/token" }),
            {
              title: "MIXED",
              category: "SECURE_NOTE",
              fields: [],
              tags: [
                linkTag("api", "op://Personal/npm-secret-item/api"),
                linkTag("bad", "op://Private/bank-secret-item/password"),
              ],
            },
          ],
          Personal: [{ title: "npm-secret-item", fields: { token: makeCanary("t") } }],
        },
      },
    })
    const result = await server.callTool("secrets_list")
    expect(result.isError ?? false).toBe(false)
    expect(result.structuredContent).toEqual({
      secrets: [
        {
          name: "MIXED",
          fields: [
            { name: "api", sensitive: true, linked: true },
            { name: "bad", sensitive: true, linked: true, invalidLink: true },
          ],
          updatedAt: "2026-01-02T03:04:05Z",
          provider: "onepassword",
        },
        {
          name: "NPM",
          fields: [{ name: "value", sensitive: true, linked: true }],
          updatedAt: "2026-01-02T03:04:05Z",
          provider: "onepassword",
        },
      ],
    })
    // Neither the reference, nor its parts, nor its tag, anywhere the server wrote.
    const wrote = server.transcript.stdout() + server.transcript.stderr()
    for (const part of [
      "op://",
      "npm-secret-item",
      "bank-secret-item",
      "Private",
      "secrets/link",
    ]) {
      expect(wrote, part).not.toContain(part)
    }
    for (const rec of server.opLog()) {
      expect(isMetadataOnlyOpCall(rec.argv), rec.argv.join(" ")).toBe(true)
      if (rec.argv[0] === "item") expect(vaultOf(rec.argv)).toBe("Agents")
    }
  })

  const refusedLinkVaults: ReadonlyArray<readonly [string, string]> = [
    [
      "Personal,-x",
      "SECRETS_LINK_VAULTS: entry 2 is not a vault name a link can use (1 to 100 letters, digits, " +
        'spaces, "_", "." or "-", not starting with "-" or a space, without two spaces in a row; ' +
        "use comma-separated vault names)",
    ],
    ["Personal,a/b", "SECRETS_LINK_VAULTS: entry 2 is not a vault name a link can use"],
    ["Personal,Personal", "SECRETS_LINK_VAULTS: entry 2 repeats an earlier entry"],
    [
      "Personal,agents",
      "SECRETS_LINK_VAULTS: entry 2 is the configured vault (SECRETS_VAULT), which links may never point into",
    ],
    [
      Array.from({ length: 17 }, (_, i) => `V${i}`).join(","),
      "SECRETS_LINK_VAULTS may list at most 16 vaults",
    ],
  ]

  for (const [linkVaults, text] of refusedLinkVaults) {
    it(`L4: SECRETS_LINK_VAULTS=${linkVaults.slice(0, 20)}... stops the server from starting (exit 78, fixed text)`, () => {
      const token = makeCanary("sa")
      const [cmd, ...rest] = secretsCommand()
      const r = spawnSync(cmd as string, rest, {
        encoding: "utf8",
        input: "",
        timeout: 20_000,
        cwd: tmpdir(),
        env: {
          PATH: process.env.PATH ?? "",
          HOME: tmpdir(),
          ...isolatedProcessEnv(),
          SECRETS_VAULT: "Agents",
          SECRETS_LINK_VAULTS: linkVaults,
          OP_SERVICE_ACCOUNT_TOKEN: token,
        },
      })
      expect(r.status, r.stderr).toBe(78)
      expect(r.stdout).toBe("")
      expect(r.stderr).toContain(text)
      expect(r.stderr).not.toContain(token)
    })
  }

  it("L4: startServer with an invalid SECRETS_LINK_VAULTS rejects (the server never serves)", async () => {
    await expect(startServer({ linkVaults: ["Agents"] })).rejects.toThrow()
  })

  /** Start `secrets mcp` with exactly `env` (plus PATH and HOME) and no input; it must refuse. */
  const refusedStart = (env: Record<string, string>) => {
    const [cmd, ...rest] = secretsCommand()
    return spawnSync(cmd as string, rest, {
      encoding: "utf8",
      input: "",
      timeout: 20_000,
      cwd: tmpdir(),
      env: { PATH: process.env.PATH ?? "", HOME: tmpdir(), ...isolatedProcessEnv(), ...env },
    })
  }

  const MIGRATION =
    "secrets keeps secrets in a local store by default, and this environment is set up " +
    "for 1Password; set SECRETS_PROVIDERS to choose: onepassword, local, or local,onepassword"
  const STORES = "(use a comma-separated list of local and onepassword)"
  const refusedStores: ReadonlyArray<readonly [string, Record<string, string>, string]> = [
    ["P6: SECRETS_VAULT without SECRETS_PROVIDERS", { SECRETS_VAULT: "Agents" }, MIGRATION],
    [
      "P6: SECRETS_LINK_VAULTS without SECRETS_PROVIDERS",
      { SECRETS_LINK_VAULTS: "Personal" },
      MIGRATION,
    ],
    [
      "P6: a 1Password credential without SECRETS_PROVIDERS",
      { OP_SERVICE_ACCOUNT_TOKEN: "TOKEN" },
      MIGRATION,
    ],
    [
      "P4: an unknown store",
      { SECRETS_PROVIDERS: "local,memory" },
      `SECRETS_PROVIDERS: entry 2 is not a store ${STORES}`,
    ],
    [
      "P4: an empty entry",
      { SECRETS_PROVIDERS: "local," },
      `SECRETS_PROVIDERS: entry 2 is empty ${STORES}`,
    ],
    [
      "P4: a repeated store",
      { SECRETS_PROVIDERS: "onepassword,onepassword" },
      "SECRETS_PROVIDERS: entry 2 repeats an earlier entry",
    ],
    [
      "P6: a default store that is not enabled",
      { SECRETS_PROVIDERS: "local", SECRETS_DEFAULT_PROVIDER: "onepassword" },
      "SECRETS_DEFAULT_PROVIDER must name one of the stores enabled in SECRETS_PROVIDERS",
    ],
    [
      "P6: SECRETS_VAULT while 1Password is not enabled",
      { SECRETS_PROVIDERS: "local", SECRETS_VAULT: "Agents" },
      "SECRETS_VAULT is set but 1Password is not enabled; add onepassword to SECRETS_PROVIDERS or unset SECRETS_VAULT",
    ],
    [
      "P6: SECRETS_LINK_VAULTS while 1Password is not enabled",
      { SECRETS_PROVIDERS: "local", SECRETS_LINK_VAULTS: "Personal" },
      "SECRETS_LINK_VAULTS is set but 1Password is not enabled; add onepassword to SECRETS_PROVIDERS or unset SECRETS_LINK_VAULTS",
    ],
  ]

  for (const [title, env, text] of refusedStores) {
    it(`${title} stops the server from starting (exit 78, fixed text)`, () => {
      const token = makeCanary("sa")
      const r = refusedStart(
        Object.fromEntries(Object.entries(env).map(([k, v]) => [k, v === "TOKEN" ? token : v])),
      )
      expect(r.status, r.stderr).toBe(78)
      expect(r.stdout).toBe("")
      expect(r.stderr).toContain(text)
      expect(r.stderr).not.toContain(token)
    })
  }

  it("P6: startServer with 1Password settings but only the local store rejects (the server never serves)", async () => {
    await expect(startServer({ providers: ["local"], vault: "Agents" })).rejects.toThrow()
  })

  it("P4 P6: with only the local store enabled the server serves without ever invoking op", async () => {
    const server = await startServer({
      providers: ["local"],
      // A credential in the environment, with the stores chosen explicitly, is fine.
      env: { OP_SERVICE_ACCOUNT_TOKEN: makeCanary("sa") },
    })
    expect(server.client.getServerVersion()?.name).toBe("secrets")
    const result = await server.callTool("secrets_list")
    if (result.isError === true) {
      // The local store's fixed error (while its directory cannot be used).
      expect(resultText(result)).toMatch(/local store/)
    } else {
      expect(result.structuredContent).toEqual({ secrets: [] })
    }
    // X3: OP_* stays reserved although 1Password is off.
    const injected = await server.callTool("run", {
      command: ["true"],
      env: { OP_FORMAT: "API_KEY" },
    })
    expect(injected.isError).toBe(true)
    expect(resultText(injected)).toBe(
      "Invalid run request: an environment variable name is reserved for the password manager. Nothing was run.",
    )
    expect(server.elicitations).toEqual([])
    expect(server.opLog()).toEqual([])
    expect(server.storeDir.startsWith(server.dir)).toBe(true)
  })
})

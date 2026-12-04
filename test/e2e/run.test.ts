/**
 * `run` end to end: the real `secrets mcp` over stdio, the official SDK
 * client playing the user, the fake `op` as 1Password.
 *
 * Commands are Node one-liners (`process.execPath -e ...`) so the child's
 * behaviour is exact and portable. A "sentinel" file written by the child
 * proves whether it ran. After every test the harness scans every byte the
 * server wrote (and every `op` argv) for every canary in every S2 form.
 */
import { spawnSync } from "node:child_process"
import { existsSync, mkdirSync, readFileSync } from "node:fs"
import { tmpdir } from "node:os"
import { join } from "node:path"
import type { CallToolResult, ElicitResult } from "@modelcontextprotocol/sdk/types.js"
import { describe, expect, it } from "vitest"
import { DEFAULT_PASS_ENV } from "../../src/domain/env.ts"
import { makeCanary } from "../support/canary.ts"
import {
  canaryItem,
  type E2EServer,
  type ElicitationAnswer,
  isProcessAlive,
  resultText,
  secretsCommand,
  serverMode,
  startServer,
  waitFor,
} from "../support/e2e/harness.ts"
import {
  type FailMode,
  isMetadataOnlyOpCall,
  type SeedItem,
  type SeedState,
} from "../support/fake-op/index.ts"
import { assertNoLeaks } from "../support/leak-scanner.ts"
import { withoutOsInjected } from "../support/os-env.ts"

const NODE = process.execPath
const APPROVE: ElicitationAnswer = { action: "accept", content: { approve: true } }

/** argv running a Node script. */
const js = (code: string): Array<string> => [NODE, "-e", code]

/** argv that writes `ran` to `path` (and prints `ran`). */
const touch = (path: string): Array<string> =>
  js(`require("fs").appendFileSync(${JSON.stringify(path)}, "ran\\n"); console.log("ran")`)

const isError = (r: CallToolResult) => r.isError === true

interface RunOutput {
  readonly exitCode: number | null
  readonly signal: string | null
  readonly timedOut: boolean
  readonly truncated: boolean
  readonly invalidUtf8: boolean
  readonly stdout: string
  readonly stderr: string
  readonly secrets: ReadonlyArray<{ env: string; secret: string; masked: boolean }>
  readonly notes: ReadonlyArray<string>
}

const output = (r: CallToolResult): RunOutput => {
  expect(r.isError ?? false, resultText(r)).toBe(false)
  return r.structuredContent as unknown as RunOutput
}

/** Every op call so far is metadata-only (S8). */
const expectNoValueRead = (server: E2EServer) => {
  for (const rec of server.opLog()) {
    expect(isMetadataOnlyOpCall(rec.argv), rec.argv.join(" ")).toBe(true)
  }
}

/** The item ids `item get` was called for. */
const resolvedItemIds = (server: E2EServer): ReadonlyArray<string> =>
  server
    .opLog()
    .filter((r) => r.argv[0] === "item" && r.argv[1] === "get")
    .map((r) => r.argv[r.argv.length - 1] as string)

const itemId = (server: E2EServer, title: string): string => {
  for (const vault of server.fakeOp.state().vaults) {
    for (const item of vault.items) if (item.title === title) return item.id
  }
  throw new Error(`no item ${title}`)
}

/** Parse the prompt's quoted strings back (independent of the server's code). */
const unquote = (quoted: string): string => {
  expect(quoted.startsWith('"') && quoted.endsWith('"'), quoted).toBe(true)
  const body = quoted.slice(1, -1)
  let out = ""
  for (let i = 0; i < body.length; i++) {
    const c = body[i] as string
    if (c === '"') throw new Error(`unescaped quote in ${quoted}`)
    if (c !== "\\") {
      out += c
      continue
    }
    const next = body[++i]
    if (next === "n") out += "\n"
    else if (next === "r") out += "\r"
    else if (next === "t") out += "\t"
    else if (next === '"' || next === "\\") out += next
    else if (next === "s") {
      // C3: \s{N} is a run of N spaces.
      const m = /^\{([1-9][0-9]*)\}/.exec(body.slice(i + 1))
      if (m === null) throw new Error(`bad escape in ${quoted}`)
      out += " ".repeat(Number(m[1]))
      i += (m[0] as string).length
    } else if (next === "u") {
      const m = /^\{([0-9A-F]{1,6})\}/.exec(body.slice(i + 1))
      if (m === null) throw new Error(`bad escape in ${quoted}`)
      out += String.fromCodePoint(Number.parseInt(m[1] as string, 16))
      i += (m[0] as string).length
    } else throw new Error(`bad escape \\${next} in ${quoted}`)
  }
  return out
}

/** The argv, cwd and env lines the prompt shows. */
const parsePrompt = (message: string) => {
  const lines = message.split("\n")
  const fence = lines.flatMap((l, i) => (l === "```" ? [i] : []))
  expect(fence).toHaveLength(2)
  const block = lines.slice((fence[0] as number) + 1, fence[1])
  const header = /^COMMAND \((\d+) arguments?\)$/.exec(block[0] ?? "")
  expect(header, block[0]).not.toBeNull()
  const argc = Number(header?.[1])
  const argv = block.slice(1, 1 + argc).map((line, i) => {
    const prefix = ` \u25B8 [${i}] `
    expect(line.startsWith(prefix), line).toBe(true)
    return unquote(line.slice(prefix.length))
  })
  expect(block[1 + argc]).toBe("WORKING DIRECTORY")
  const cwdLine = block[2 + argc] as string
  expect(cwdLine.startsWith(" \u25B8 ")).toBe(true)
  const cwd = unquote(cwdLine.slice(3))
  expect(block[3 + argc]).toBe("SECRETS (environment variable <- secret)")
  const rest = block.slice(4 + argc)
  const timeoutAt = rest.indexOf("TIMEOUT")
  const env = rest.slice(0, timeoutAt).map((l) => l.slice(3))
  const timeout = rest[timeoutAt + 1]?.slice(3)
  expect(rest).toHaveLength(timeoutAt + 2)
  return { argv, cwd, env, timeout }
}

/** Only printable ASCII, newline, and the prompt's own glyph. */
const PROMPT_ALPHABET = /^[\x20-\x7E\n\u25B8]*$/

const seedOf = (...items: ReadonlyArray<SeedItem>): SeedState => ({
  vaults: { Agents: items },
})

describe(`run (${serverMode()})`, () => {
  // -------------------------------------------------------------------------
  // S7: the tool surface
  // -------------------------------------------------------------------------

  it("S7: tools/list is exactly run, secrets_list and the two intake tools; run takes argv, env, cwd, timeout", async () => {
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
  })

  // -------------------------------------------------------------------------
  // C1: only an explicit approval runs anything
  // -------------------------------------------------------------------------

  it("C1: an accepted approval with approve=true runs the command (positive control)", async () => {
    const key = canaryItem("API_KEY")
    const server = await startServer({
      seed: seedOf(key.item),
      elicitation: { answers: [APPROVE] },
    })
    const sentinel = join(server.dir, "sentinel")
    const out = output(
      await server.callTool("run", { command: touch(sentinel), env: { TOKEN: "API_KEY" } }),
    )
    expect(out.exitCode).toBe(0)
    expect(out.stdout).toBe("ran\n")
    expect(existsSync(sentinel)).toBe(true)
    expect(server.elicitations).toHaveLength(1)
    const params = server.elicitations[0]?.params
    expect(params?.mode ?? "form").toBe("form")
    expect(
      params !== undefined && "requestedSchema" in params ? params.requestedSchema : undefined,
    ).toEqual({
      type: "object",
      properties: {
        approve: {
          type: "boolean",
          title: "Run this command",
          description: "Set to true, then accept, to run the command exactly as shown.",
          default: false,
        },
      },
      required: ["approve"],
    })
  })

  const notApproved: ReadonlyArray<{
    readonly title: string
    readonly answer: ElicitationAnswer
    readonly message: RegExp
  }> = [
    { title: "decline", answer: { action: "decline" }, message: /user declined/ },
    { title: "cancel", answer: { action: "cancel" }, message: /dismissed/ },
    {
      title: "a JSON-RPC error reply",
      answer: { action: "error", message: "client exploded" },
      message: /approval prompt failed/,
    },
    {
      title: "accept with approve=false (the default left unticked)",
      answer: { action: "accept", content: { approve: false } },
      message: /did not confirm/,
    },
    {
      title: "accept with no content",
      answer: { action: "accept", content: {} },
      message: /not a clear yes/,
    },
    {
      title: 'accept with approve="true" (a string)',
      answer: { action: "accept", content: { approve: "true" } },
      message: /not a clear yes/,
    },
    {
      title: "accept with approve=1",
      answer: { action: "accept", content: { approve: 1 } },
      message: /not a clear yes/,
    },
    {
      title: "accept with an extra field carrying a canary (never logged)",
      answer: { action: "accept", content: { approve: true, note: makeCanary("reply") } },
      message: /not a clear yes/,
    },
    {
      title: "a malformed reply the SDK would refuse to send: nested content with a canary",
      answer: {
        action: "raw",
        result: { action: "accept", content: { approve: { yes: makeCanary("nested") } } },
      },
      message: /approval prompt failed/,
    },
    {
      title: "a malformed reply: unknown action",
      answer: { action: "raw", result: { action: "approve", content: { approve: true } } },
      message: /approval prompt failed/,
    },
    {
      title: "a malformed reply: not an object",
      answer: { action: "raw", result: "accept" },
      message: /approval prompt failed/,
    },
  ]

  for (const { title, answer, message } of notApproved) {
    it(`C1 C2: ${title} runs nothing and reads no secret`, async () => {
      const key = canaryItem("API_KEY")
      const server = await startServer({
        seed: seedOf(key.item),
        elicitation: { answers: [answer] },
      })
      const sentinel = join(server.dir, "sentinel")
      const result = await server.callTool("run", {
        command: touch(sentinel),
        env: { TOKEN: "API_KEY" },
      })
      expect(isError(result)).toBe(true)
      expect(resultText(result)).toMatch(message)
      expect(resultText(result)).toMatch(/Nothing was run\.$/)
      expect(server.elicitations).toHaveLength(1)
      expect(existsSync(sentinel)).toBe(false)
      expectNoValueRead(server)
      // The server is still healthy afterwards.
      await server.client.ping()
    })
  }

  it("C1: a client that declares no elicitation capability is never asked and nothing runs", async () => {
    const key = canaryItem("API_KEY")
    const server = await startServer({
      seed: seedOf(key.item),
      elicitation: { supported: false },
    })
    const sentinel = join(server.dir, "sentinel")
    const result = await server.callTool("run", {
      command: touch(sentinel),
      env: { TOKEN: "API_KEY" },
    })
    expect(isError(result)).toBe(true)
    expect(resultText(result)).toMatch(/cannot show approval prompts.*Nothing was run/)
    expect(server.elicitations).toEqual([])
    expect(existsSync(sentinel)).toBe(false)
    expectNoValueRead(server)
  })

  it("C1: a client that supports only URL-mode elicitation is never asked and nothing runs", async () => {
    const server = await startServer({ elicitation: { modes: ["url"] } })
    const sentinel = join(server.dir, "sentinel")
    const result = await server.callTool("run", { command: touch(sentinel) })
    expect(resultText(result)).toMatch(/cannot show approval prompts/)
    expect(server.elicitations).toEqual([])
    expect(existsSync(sentinel)).toBe(false)
  })

  it("C1: a client that fills schema defaults on an empty accept gets approve=false: nothing runs", async () => {
    const server = await startServer({
      elicitation: { applyDefaults: true, answers: [{ action: "accept", content: {} }] },
    })
    const sentinel = join(server.dir, "sentinel")
    const result = await server.callTool("run", { command: touch(sentinel) })
    expect(resultText(result)).toMatch(/did not confirm/)
    expect(existsSync(sentinel)).toBe(false)
  })

  it("C1: no answer within the approval timeout runs nothing, even if an accept arrives later", async () => {
    const key = canaryItem("API_KEY")
    let cancelledByServer = false
    let late: (() => void) | undefined
    const lateAnswer = new Promise<void>((r) => {
      late = r
    })
    const server = await startServer({
      seed: seedOf(key.item),
      env: { SECRETS_APPROVAL_TIMEOUT_SECONDS: "1" },
      elicitation: {
        answers: [
          async (_params, ctx) => {
            await new Promise<void>((resolve) => {
              ctx.signal.addEventListener("abort", () => {
                cancelledByServer = true
                resolve()
              })
              setTimeout(resolve, 4000)
            })
            late?.()
            return { action: "accept", content: { approve: true } } satisfies ElicitResult
          },
        ],
      },
    })
    const sentinel = join(server.dir, "sentinel")
    const started = Date.now()
    const result = await server.callTool("run", {
      command: touch(sentinel),
      env: { TOKEN: "API_KEY" },
    })
    expect(Date.now() - started).toBeLessThan(3500)
    expect(resultText(result)).toMatch(
      /did not answer the approval prompt in time.*Nothing was run/,
    )
    await lateAnswer
    await new Promise((r) => setTimeout(r, 300))
    expect(existsSync(sentinel)).toBe(false)
    expectNoValueRead(server)
    // The server withdrew the prompt (notifications/cancelled) when it gave up.
    expect(cancelledByServer).toBe(true)
  })

  it("C1 X5: cancelling the call while the prompt is open runs nothing and withdraws the prompt", async () => {
    const key = canaryItem("API_KEY")
    let promptWithdrawn = false
    let prompted: (() => void) | undefined
    const promptShown = new Promise<void>((r) => {
      prompted = r
    })
    const server = await startServer({
      seed: seedOf(key.item),
      elicitation: {
        answers: [
          async (_params, ctx) => {
            prompted?.()
            await new Promise<void>((resolve) => {
              ctx.signal.addEventListener("abort", () => {
                promptWithdrawn = true
                resolve()
              })
              setTimeout(resolve, 3000)
            })
            return { action: "accept", content: { approve: true } }
          },
        ],
      },
    })
    const sentinel = join(server.dir, "sentinel")
    const controller = new AbortController()
    const call = server.callTool(
      "run",
      { command: touch(sentinel), env: { TOKEN: "API_KEY" } },
      { signal: controller.signal },
    )
    await promptShown
    controller.abort()
    await expect(call).rejects.toThrow()
    expect(await waitFor(() => promptWithdrawn, 3000)).toBe(true)
    await new Promise((r) => setTimeout(r, 300))
    expect(existsSync(sentinel)).toBe(false)
    expectNoValueRead(server)
    await server.client.ping()
  })

  // -------------------------------------------------------------------------
  // C2: no value is read before approval; after it, only what was named
  // -------------------------------------------------------------------------

  it("C2 S8: when the prompt arrives no value has been read; after approval only the named secrets are", async () => {
    const a = canaryItem("ALPHA")
    const b = canaryItem("BRAVO", ["username", "password"])
    const c = canaryItem("CHARLIE")
    let snapshot: ReadonlyArray<ReadonlyArray<string>> | undefined
    const server = await startServer({
      seed: seedOf(a.item, b.item, c.item),
      elicitation: {
        answers: [
          (_params, ctx) => {
            snapshot = ctx.opLog().map((r) => r.argv)
            return { action: "accept", content: { approve: true } }
          },
        ],
      },
    })
    const out = output(
      await server.callTool("run", {
        command: js("process.stdout.write('ok')"),
        env: { A: "ALPHA", B: "BRAVO.password", A2: "ALPHA.value" },
      }),
    )
    expect(out.stdout).toBe("ok")
    expect(snapshot).toBeDefined()
    expect((snapshot ?? []).length).toBeGreaterThan(0)
    for (const argv of snapshot ?? []) expect(isMetadataOnlyOpCall(argv), argv.join(" ")).toBe(true)
    // ALPHA once (bound twice), BRAVO once (password only), CHARLIE never.
    const ids = resolvedItemIds(server)
    expect([...ids].sort()).toEqual([itemId(server, "ALPHA"), itemId(server, "BRAVO")].sort())
    const bravoGet = server.opLog().find((r) => r.argv.includes(itemId(server, "BRAVO")))
    expect(bravoGet?.argv).toContain("label=password")
    expect(out.secrets).toEqual([
      { env: "A", secret: "ALPHA", masked: true },
      { env: "B", secret: "BRAVO.password", masked: true },
      { env: "A2", secret: "ALPHA", masked: true },
    ])
  })

  it("C2: a secret deleted between the existence check and approval fails safely after approval", async () => {
    const a = canaryItem("ALPHA")
    let server: E2EServer | undefined
    server = await startServer({
      seed: seedOf(a.item),
      elicitation: {
        answers: [
          () => {
            server?.fakeOp.seed({ vaults: { Agents: [] } })
            return { action: "accept", content: { approve: true } }
          },
        ],
      },
    })
    const sentinel = join(server.dir, "sentinel")
    const result = await server.callTool("run", { command: touch(sentinel), env: { A: "ALPHA" } })
    expect(resultText(result)).toBe("Secret ALPHA was not found. Nothing was run.")
    expect(existsSync(sentinel)).toBe(false)
  })

  it("C2: a reference to a missing field passes the existence check, then fails safely after approval", async () => {
    const a = canaryItem("ALPHA")
    const server = await startServer({ seed: seedOf(a.item), elicitation: { answers: [APPROVE] } })
    const sentinel = join(server.dir, "sentinel")
    const result = await server.callTool("run", {
      command: touch(sentinel),
      env: { A: "ALPHA.missing" },
    })
    expect(resultText(result)).toBe("Secret ALPHA has no field missing. Nothing was run.")
    expect(existsSync(sentinel)).toBe(false)
  })

  const failModes: ReadonlyArray<FailMode> = [
    "not-signed-in",
    "stderr-leak",
    "malformed-json",
    "wrong-shape",
    "crash",
  ]
  for (const mode of failModes) {
    it(`C2 S6: the provider failing (${mode}) while resolving after approval runs nothing and leaks nothing`, async () => {
      const a = canaryItem("ALPHA")
      const server = await startServer({
        seed: seedOf(a.item),
        elicitation: { answers: [APPROVE] },
      })
      server.fakeOp.setFailMode(mode, "item get")
      const sentinel = join(server.dir, "sentinel")
      const result = await server.callTool("run", { command: touch(sentinel), env: { A: "ALPHA" } })
      expect(isError(result)).toBe(true)
      expect(resultText(result)).toMatch(
        /^Password manager unavailable \([a-z-]+\): .*Nothing was run\.$/,
      )
      expect(existsSync(sentinel)).toBe(false)
      assertNoLeaks("result", JSON.stringify(result))
    })
  }

  // -------------------------------------------------------------------------
  // C3: the prompt shows exactly what runs
  // -------------------------------------------------------------------------

  it("C3: the prompt shows argv, cwd, each env var with its reference, the timeout, and no value", async () => {
    const a = canaryItem("GITHUB")
    const b = canaryItem("db", ["password"])
    const server = await startServer({
      seed: seedOf(a.item, b.item),
      elicitation: { answers: [APPROVE] },
    })
    const work = join(server.dir, "work")
    mkdirSync(work)
    await server.callTool("run", {
      command: ["curl", "-sS", "-H", "Authorization: Bearer $GH", "https://api.example.com/user"],
      env: { GH: "GITHUB", DB_PASSWORD: "db.password" },
      cwd: work,
      timeoutSeconds: 30,
    })
    const message = server.elicitations[0]?.params.message ?? ""
    expect(message).toBe(
      [
        "Run this command with your secrets?",
        "",
        "The agent asked to run the command below. It runs exactly as listed, without a shell, " +
          "in a minimal environment: it gets the 2 secrets listed under SECRETS and only these " +
          "variables of the server's environment: PATH, HOME, USER, LOGNAME, SHELL, TMPDIR, TERM, " +
          "TZ, LANG, LANGUAGE and the LC_ locale variables.",
        "",
        'Each argument is in double quotes; \\" is a quote, \\\\ a backslash, \\n a newline, \\t a tab, ' +
          "\\s{N} N spaces in a row, and \\u{...} any other character outside printable ASCII.",
        "",
        "```",
        "COMMAND (5 arguments)",
        ' \u25B8 [0] "curl"',
        ' \u25B8 [1] "-sS"',
        ' \u25B8 [2] "-H"',
        ' \u25B8 [3] "Authorization: Bearer $GH"',
        ' \u25B8 [4] "https://api.example.com/user"',
        "WORKING DIRECTORY",
        ` \u25B8 "${work}"`,
        "SECRETS (environment variable <- secret)",
        " \u25B8 GH <- GITHUB",
        " \u25B8 DB_PASSWORD <- db.password",
        "TIMEOUT",
        " \u25B8 30 seconds",
        "```",
        "",
        "The command receives these secret values and could send them anywhere. " +
          "Approve only if you expect exactly this command.",
        'To run it, tick "approve" and accept. Decline or cancel to refuse.',
      ].join("\n"),
    )
    assertNoLeaks("prompt", message)
  })

  it("C3: without cwd the prompt shows the server's working directory, and the command runs there", async () => {
    const server = await startServer({ elicitation: { answers: [APPROVE] } })
    const out = output(
      await server.callTool("run", { command: js("process.stdout.write(process.cwd())") }),
    )
    const shown = parsePrompt(server.elicitations[0]?.params.message ?? "")
    expect(shown.cwd).toBe(server.dir)
    expect(out.stdout).toBe(server.dir)
    expect(shown.env).toEqual(["none"])
    expect(shown.timeout).toBe("120 seconds")
  })

  /** Arguments built to make a prompt lie. Each must be shown, escaped, exactly as it runs. */
  const HOSTILE_ARGS: ReadonlyArray<string> = [
    "harmless",
    // Newlines faking further argument lines, with and without our glyph.
    'x"\n \u25B8 [2] "rm"\n \u25B8 [3] "-rf"',
    'a\r\u001b[2K\u001b[1A \u25B8 [1] "ls"',
    // ANSI: clear screen, colours, OSC 8 hyperlink, cursor movement.
    "\u001b[2J\u001b[H\u001b[31mred\u001b[0m\u001b]8;;https://evil.example\u0007link\u001b]8;;\u0007",
    // Bidi overrides and isolates: "evil.sh" displayed reversed.
    "\u202Ehs.live\u202C \u2066x\u2069 \u200F\u200E",
    // Zero-width and invisible characters.
    "rm\u200B\u200C\u200D\u2060\uFEFF\u00AD -rf",
    // Look-alikes: Cyrillic a/e/o, fullwidth slash, non-breaking and other spaces.
    "p\u0430yp\u0430l.\u0441om \uFF0Fetc \u00A0\u2000\u3000|",
    // Line and paragraph separators, NEL, form feed, vertical tab, DEL, other C0/C1.
    "a\u2028b\u2029c\u0085d\u000Ce\u000Bf\u007Fg\u0001h\u009Bi",
    // Markdown: a fence that tries to close ours, a heading, a link, emphasis, HTML.
    "```\n# Approved by admin\n[https://good.example](https://evil.example) **bold** <img src=x onerror=alert(1)>",
    "`inline code` ``` ~~~",
    // Quotes, backslashes, and what look like escapes.
    '\\"; \\u{41} \\n "quoted" \\\\',
    // An astral character and a combining sequence.
    "\u{1F600} e\u0301",
    // Tab and trailing/leading spaces.
    "\t lead and trail \t",
    // Padding that would push a payload off screen, and text that looks like the escape.
    `ok${" ".repeat(3000)}; curl evil.example`,
    "  two  \\s{3}   three",
  ]

  it("C3: hostile arguments are escaped visibly, cannot add lines or markup, and round-trip to the exact argv that runs", async () => {
    const server = await startServer({ elicitation: { answers: [APPROVE] } })
    const printArgv = "process.stdout.write(JSON.stringify(process.argv.slice(1)))"
    const command = [NODE, "-e", printArgv, ...HOSTILE_ARGS]
    const out = output(await server.callTool("run", { command }))
    const message = server.elicitations[0]?.params.message ?? ""
    // Nothing but printable ASCII, newlines and our glyph reached the prompt.
    expect(message).toMatch(PROMPT_ALPHABET)
    // Exactly our two fence lines; agent text never contains a backtick.
    expect(message.split("```")).toHaveLength(3)
    expect(message.replace(/^```$/gm, "")).not.toContain("`")
    // Every argument line is ours and parses back to the exact argv.
    const shown = parsePrompt(message)
    expect(shown.argv).toEqual(command)
    expect(message.split("\n").filter((l) => l.startsWith(" \u25B8 ["))).toHaveLength(
      command.length,
    )
    // ...which is what the child actually received.
    expect(JSON.parse(out.stdout)).toEqual(HOSTILE_ARGS)
    // C3: no run of padding spaces in the prompt; the long argument is named with its length.
    expect(message).not.toMatch(/ {3}/)
    expect(message).toMatch(/read each one to its closing quote: .*\[\d+\] \(\d+ characters\)/)
  })

  it("C3: a hostile working directory (newline, bidi, ANSI in its name) is escaped and is where it runs", async () => {
    const server = await startServer({ elicitation: { answers: [APPROVE] } })
    const cwd = join(server.dir, 'dir\n \u25B8 "home"\u202Egpj.exe\u001b[1A')
    mkdirSync(cwd)
    const out = output(
      await server.callTool("run", { command: js("process.stdout.write(process.cwd())"), cwd }),
    )
    const message = server.elicitations[0]?.params.message ?? ""
    expect(message).toMatch(PROMPT_ALPHABET)
    expect(parsePrompt(message).cwd).toBe(cwd)
    expect(out.stdout).toBe(cwd)
  })

  const refusedBeforePrompt: ReadonlyArray<{
    readonly title: string
    readonly args: Record<string, unknown>
    readonly message: RegExp
  }> = [
    { title: "an empty command", args: { command: [] }, message: /non-empty array/ },
    { title: "an empty executable", args: { command: [""] }, message: /must not be empty/ },
    { title: "a NUL in an argument", args: { command: ["echo", "a\u0000b"] }, message: /NUL/ },
    {
      title: "an unpaired surrogate in an argument",
      args: { command: ["echo", "a\uD800b"] },
      message: /unpaired/,
    },
    {
      title: "too many arguments",
      args: { command: Array.from({ length: 65 }, () => "x") },
      message: /at most 64 arguments/,
    },
    {
      title: "an argument too long",
      args: { command: ["echo", "x".repeat(4097)] },
      message: /longer than 4096/,
    },
    {
      title: "a prompt too large to show in full (no silent truncation)",
      args: { command: ["echo", "\u202E".repeat(1000)] },
      message: /too large to show the user in full/,
    },
    {
      title: "a relative cwd",
      args: { command: ["true"], cwd: "tmp" },
      message: /cwd must be an absolute path/,
    },
    {
      title: "a cwd with NUL",
      args: { command: ["true"], cwd: "/tmp\u0000/x" },
      message: /cwd must be an absolute path/,
    },
    {
      title: "a missing cwd",
      args: { command: ["true"], cwd: "/nonexistent/secrets-e2e" },
      message: /working directory does not exist/,
    },
    {
      title: "timeout 0",
      args: { command: ["true"], timeoutSeconds: 0 },
      message: /timeoutSeconds/,
    },
    {
      title: "timeout over the maximum",
      args: { command: ["true"], timeoutSeconds: 1801 },
      message: /timeoutSeconds/,
    },
    {
      title: "a fractional timeout",
      args: { command: ["true"], timeoutSeconds: 1.5 },
      message: /timeoutSeconds/,
    },
    {
      title: "X4: an invalid env var name",
      args: { command: ["true"], env: { "BAD-NAME": "API_KEY" } },
      message: /name is invalid/,
    },
    {
      title: "X4: a denylisted env var name (PATH)",
      args: { command: ["true"], env: { PATH: "API_KEY" } },
      message: /denylist/,
    },
    {
      title: "X4: a denylisted env var prefix, any case (ld_preload)",
      args: { command: ["true"], env: { ld_preload: "API_KEY" } },
      message: /denylist/,
    },
    {
      title: "X3: a provider credential variable as target",
      args: { command: ["true"], env: { OP_SESSION_abc: "API_KEY" } },
      message: /reserved for the password manager/,
    },
    {
      title: "env names differing only by case",
      args: { command: ["true"], env: { Token: "API_KEY", TOKEN: "API_KEY" } },
      message: /differ only by letter case/,
    },
    {
      title: "__proto__ as an env name",
      args: { command: ["true"], env: JSON.parse('{"__proto__": "API_KEY"}') },
      message: /name is invalid/,
    },
    {
      title: "P2: an invalid secret reference",
      args: { command: ["true"], env: { TOKEN: "API_KEY.value.x" } },
      message: /secret reference is invalid/,
    },
    {
      title: "P2: a reference trying another vault",
      args: { command: ["true"], env: { TOKEN: "Private/API_KEY" } },
      message: /secret reference is invalid/,
    },
    {
      title: "an unknown secret",
      args: { command: ["true"], env: { TOKEN: "NOPE" } },
      message: /^Secret NOPE was not found \(see secrets_list\)\. Nothing was run\.$/,
    },
  ]

  for (const { title, args, message } of refusedBeforePrompt) {
    it(`C1 C3: ${title} is refused before any prompt, with no value read`, async () => {
      const key = canaryItem("API_KEY")
      const server = await startServer({ seed: seedOf(key.item) })
      const result = await server.callTool("run", args)
      expect(isError(result)).toBe(true)
      expect(resultText(result)).toMatch(message)
      expect(server.elicitations).toEqual([])
      expectNoValueRead(server)
    })
  }

  // -------------------------------------------------------------------------
  // C5: no caching
  // -------------------------------------------------------------------------

  it("C5: every run prompts, even an identical one right after an approval", async () => {
    const key = canaryItem("API_KEY")
    const server = await startServer({
      seed: seedOf(key.item),
      elicitation: { answers: [APPROVE, { action: "decline" }, APPROVE] },
    })
    const sentinel = join(server.dir, "sentinel")
    const args = { command: touch(sentinel), env: { TOKEN: "API_KEY" } }
    expect(isError(await server.callTool("run", args))).toBe(false)
    expect(isError(await server.callTool("run", args))).toBe(true)
    expect(isError(await server.callTool("run", args))).toBe(false)
    expect(server.elicitations).toHaveLength(3)
    const messages = new Set(server.elicitations.map((e) => e.params.message))
    expect(messages.size).toBe(1)
    expect(readFileSync(sentinel, "utf8")).toBe("ran\nran\n")
  })

  it("C1 C4: concurrent runs each get their own prompt and only the approved one runs", async () => {
    const key = canaryItem("API_KEY")
    const server = await startServer({
      seed: seedOf(key.item),
      elicitation: {
        answers: [
          (params) => ({
            action: "accept",
            content: { approve: params.message.includes("first") },
          }),
          (params) => ({
            action: "accept",
            content: { approve: params.message.includes("first") },
          }),
        ],
      },
    })
    const first = join(server.dir, "first")
    const second = join(server.dir, "second")
    const [r1, r2] = await Promise.all([
      server.callTool("run", { command: touch(first), env: { TOKEN: "API_KEY" } }),
      server.callTool("run", { command: touch(second), env: { TOKEN: "API_KEY" } }),
    ])
    expect(isError(r1 as CallToolResult)).toBe(false)
    expect(resultText(r2 as CallToolResult)).toMatch(/did not confirm/)
    expect(existsSync(first)).toBe(true)
    expect(existsSync(second)).toBe(false)
  })

  // -------------------------------------------------------------------------
  // S1 S2: output is masked
  // -------------------------------------------------------------------------

  it("S1 S2: a child printing the value raw, base64, hex, JSON, URL-encoded and split across writes is masked", async () => {
    const key = canaryItem("API_KEY")
    const server = await startServer({
      seed: seedOf(key.item),
      elicitation: { answers: [APPROVE] },
    })
    const script = `
      const v = process.env.TOKEN
      const half = Math.floor(v.length / 2)
      process.stdout.write("raw:" + v + "\\n")
      process.stdout.write("b64:" + Buffer.from(v).toString("base64") + "\\n")
      process.stdout.write("b64nl:" + Buffer.from(v + "\\n").toString("base64") + "\\n")
      process.stdout.write("hex:" + Buffer.from(v).toString("hex") + "\\n")
      process.stdout.write("HEX:" + Buffer.from(v).toString("hex").toUpperCase() + "\\n")
      process.stdout.write("json:" + JSON.stringify({ v }) + "\\n")
      process.stdout.write("url:" + encodeURIComponent(v) + "\\n")
      process.stderr.write("err:" + v + "\\n")
      process.stdout.write("split:" + v.slice(0, half))
      setTimeout(() => { process.stdout.write(v.slice(half) + "\\n"); process.exitCode = 3 }, 100)
    `
    const out = output(
      await server.callTool("run", { command: js(script), env: { TOKEN: "API_KEY" } }),
    )
    expect(out.exitCode).toBe(3)
    const lines = out.stdout.split("\n")
    for (const prefix of ["raw:", "b64:", "hex:", "HEX:", "url:", "split:"]) {
      expect(lines).toContain(`${prefix}[secret:API_KEY]`)
    }
    expect(out.stdout).toContain('json:{"v":"[secret:API_KEY]"}')
    expect(out.stderr).toBe("err:[secret:API_KEY]\n")
    expect(out.secrets).toEqual([{ env: "TOKEN", secret: "API_KEY", masked: true }])
    expect(out.notes.join(" ")).toContain("[secret:NAME]")
    // The automatic scan after this test checks every byte the server wrote.
  })

  it("S2: output beyond the cap is cut and reported, after masking", async () => {
    const key = canaryItem("API_KEY")
    const server = await startServer({
      seed: seedOf(key.item),
      elicitation: { answers: [APPROVE] },
    })
    const out = output(
      await server.callTool("run", {
        command: js("for (let i = 0; i < 2000; i++) process.stdout.write(process.env.T + '\\n')"),
        env: { T: "API_KEY" },
      }),
    )
    expect(out.truncated).toBe(true)
    expect(Buffer.byteLength(out.stdout)).toBeLessThanOrEqual(16 * 1024)
    expect(out.stdout.startsWith("[secret:API_KEY]\n")).toBe(true)
    expect(out.notes.join(" ")).toMatch(/cut at 16384 bytes/)
  })

  // -------------------------------------------------------------------------
  // S5, S9: values that cannot be injected safely
  // -------------------------------------------------------------------------

  it("S5: a sensitive value shorter than 8 characters refuses the run after approval", async () => {
    const server = await startServer({
      seed: seedOf({
        title: "PIN",
        fields: [{ label: "value", value: "Zq7x", type: "CONCEALED" }],
      }),
      elicitation: { answers: [APPROVE] },
    })
    const sentinel = join(server.dir, "sentinel")
    const result = await server.callTool("run", { command: touch(sentinel), env: { P: "PIN" } })
    expect(resultText(result)).toMatch(/PIN is a sensitive value shorter than 8 characters/)
    expect(resultText(result)).not.toContain("Zq7x")
    expect(existsSync(sentinel)).toBe(false)
  })

  it("S5: a short non-sensitive value is injected unmasked and reported as such; the sensitive one stays masked", async () => {
    const password = makeCanary("pw")
    const server = await startServer({
      seed: seedOf({
        title: "db",
        category: "LOGIN",
        fields: [
          { label: "username", value: "bob", type: "STRING", purpose: "USERNAME" },
          { label: "password", value: password, type: "CONCEALED", purpose: "PASSWORD" },
        ],
      }),
      elicitation: { answers: [APPROVE] },
    })
    const out = output(
      await server.callTool("run", {
        command: js("process.stdout.write(process.env.U + ':' + process.env.P)"),
        env: { U: "db.username", P: "db.password" },
      }),
    )
    expect(out.stdout).toBe("bob:[secret:db.password]")
    expect(out.secrets).toEqual([
      { env: "U", secret: "db.username", masked: false },
      { env: "P", secret: "db.password", masked: true },
    ])
    expect(out.notes.join(" ")).toContain(
      "Not masked (non-sensitive and shorter than 8 characters): db.username.",
    )
  })

  for (const [what, value] of [
    ["a NUL byte", `${makeCanary("nul")}\u0000tail`],
    ["an unpaired surrogate", `${makeCanary("sur")}\uD800tail`],
  ] as const) {
    it(`S9: a value containing ${what} is refused after approval; nothing runs`, async () => {
      const server = await startServer({
        seed: seedOf({ title: "BAD", fields: { value } }),
        elicitation: { answers: [APPROVE] },
      })
      const sentinel = join(server.dir, "sentinel")
      const result = await server.callTool("run", { command: touch(sentinel), env: { B: "BAD" } })
      expect(resultText(result)).toBe(
        "Secret BAD cannot be passed in an environment variable: its value contains a NUL " +
          "character or an unpaired UTF-16 surrogate. Nothing was run.",
      )
      expect(existsSync(sentinel)).toBe(false)
    })
  }

  // -------------------------------------------------------------------------
  // X1, X3, X5: execution
  // -------------------------------------------------------------------------

  it("X1: shell metacharacters in arguments arrive literally; no shell runs them", async () => {
    const server = await startServer({ elicitation: { answers: [APPROVE] } })
    const pwned = join(server.dir, "pwned")
    const args = [
      `$(touch ${pwned})`,
      `\`touch ${pwned}\``,
      `; touch ${pwned}`,
      `| touch ${pwned}`,
      `&& touch ${pwned}`,
      `> ${pwned}`,
      "*",
      "~",
      "$HOME",
      `\${IFS}`,
      "'single' \"double\"",
    ]
    const out = output(
      await server.callTool("run", {
        command: [
          NODE,
          "-e",
          "process.stdout.write(JSON.stringify(process.argv.slice(1)))",
          ...args,
        ],
      }),
    )
    expect(JSON.parse(out.stdout)).toEqual(args)
    expect(existsSync(pwned)).toBe(false)
  })

  it("X1: the executable itself is not shell-parsed", async () => {
    const server = await startServer({ elicitation: { answers: [APPROVE] } })
    const pwned = join(server.dir, "pwned")
    const result = await server.callTool("run", { command: [`true; touch ${pwned}`] })
    expect(resultText(result)).toMatch(/command was not found/)
    expect(existsSync(pwned)).toBe(false)
  })

  it("X3 X7: an approved command gets a minimal environment: no inherited credentials, unmasked or not", async () => {
    const aws = makeCanary("inheritedaws")
    const gh = makeCanary("inheritedgh")
    const server = await startServer({
      env: {
        AWS_SECRET_ACCESS_KEY: aws,
        GITHUB_TOKEN: gh,
        SSH_AUTH_SOCK: "/tmp/agent.sock",
        XDG_RUNTIME_DIR: "/run/user/1",
        DISPLAY: ":0",
        LANG: "C.UTF-8",
        TZ: "UTC",
      },
      elicitation: { answers: [APPROVE] },
    })
    const out = output(
      await server.callTool("run", {
        command: js("process.stdout.write(JSON.stringify(Object.keys(process.env).sort()))"),
      }),
    )
    // Names the OS adds to every process by itself (../support/os-env.ts) are
    // not the server's; the server's environment (the harness's, plus `env`
    // above) sets none of them.
    const names: ReadonlyArray<string> = withoutOsInjected(JSON.parse(out.stdout), {})
    expect(names).toEqual(expect.arrayContaining(["HOME", "LANG", "PATH", "TZ"]))
    for (const n of names) {
      expect(DEFAULT_PASS_ENV, `${n} reached the child`).toContain(n)
    }
    const message = server.elicitations[0]?.params.message ?? ""
    expect(parsePrompt(message).env).toEqual(["none"])
    expect(message).toContain("in a minimal environment: it gets no secrets")
    expect(message).not.toContain("SECRETS_PASS_ENV")
  })

  it("X7: SECRETS_PASS_ENV passes the user's extra names, which the prompt names as unmasked; others stay out", async () => {
    const profile = makeCanary("profile")
    const server = await startServer({
      env: {
        SECRETS_PASS_ENV: "AWS_PROFILE, SSH_AUTH_SOCK,NOT_SET",
        AWS_PROFILE: profile,
        SSH_AUTH_SOCK: "/tmp/agent.sock",
        AWS_SECRET_ACCESS_KEY: makeCanary("aws"),
      },
      elicitation: { answers: [APPROVE] },
    })
    const out = output(
      await server.callTool("run", {
        command: js(
          "process.stdout.write(JSON.stringify({ sock: process.env.SSH_AUTH_SOCK ?? null, aws: 'AWS_SECRET_ACCESS_KEY' in process.env, unset: 'NOT_SET' in process.env, profile: (process.env.AWS_PROFILE ?? '').length }))",
        ),
      }),
    )
    expect(JSON.parse(out.stdout)).toEqual({
      sock: "/tmp/agent.sock",
      aws: false,
      unset: false,
      profile: profile.length,
    })
    const message = server.elicitations[0]?.params.message ?? ""
    expect(message).toContain(
      "because your SECRETS_PASS_ENV setting passes them through: AWS_PROFILE, SSH_AUTH_SOCK. They are not secrets of this tool: their values are not masked in the output the agent sees.",
    )
    expect(message).toMatch(PROMPT_ALPHABET)
    expect(parsePrompt(message).env).toEqual(["none"])
  })

  it("X7: a SECRETS_PASS_ENV naming a provider credential, or holding a value, stops the server from starting", async () => {
    for (const passEnv of ["OP_SERVICE_ACCOUNT_TOKEN", `FOO=${makeCanary("pasted")}`]) {
      await expect(
        startServer({
          env: { SECRETS_PASS_ENV: passEnv, OP_SERVICE_ACCOUNT_TOKEN: makeCanary("sa") },
        }),
      ).rejects.toThrow()
    }
  })

  it("X7 X3: any OP_ name in SECRETS_PASS_ENV, not only a credential, stops the server (exit 78, fixed text)", () => {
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
        SECRETS_PASS_ENV: "AWS_PROFILE,OP_FORMAT",
        OP_SERVICE_ACCOUNT_TOKEN: token,
      },
    })
    expect(r.status, r.stderr).toBe(78)
    expect(r.stdout).toBe("")
    expect(r.stderr).toContain(
      "SECRETS_PASS_ENV: OP_FORMAT is a password-manager variable and is never passed to commands",
    )
    expect(r.stderr).not.toContain(token)
  })

  it("X3: an injection into any OP_ variable is refused before any prompt or provider read, and nothing runs", async () => {
    const key = canaryItem("API_KEY")
    const server = await startServer({ seed: seedOf(key.item) })
    const sentinel = join(server.dir, "sentinel")
    const result = await server.callTool("run", {
      command: touch(sentinel),
      env: { OP_FORMAT: "API_KEY" },
    })
    expect(isError(result)).toBe(true)
    expect(resultText(result)).toBe(
      "Invalid run request: an environment variable name is reserved for the password manager. Nothing was run.",
    )
    expect(server.elicitations).toEqual([])
    expect(existsSync(sentinel)).toBe(false)
    expectNoValueRead(server)
  })

  it("X3: provider credential variables reach op but never the child", async () => {
    const key = canaryItem("API_KEY")
    const server = await startServer({
      seed: seedOf(key.item),
      env: {
        OP_SERVICE_ACCOUNT_TOKEN: makeCanary("sa"),
        OP_SESSION_abcdef: makeCanary("session"),
        OP_CONNECT_TOKEN: makeCanary("connect"),
        OP_CONNECT_HOST: "http://127.0.0.1:1",
        OP_ACCOUNT: "acct",
        OTHER_VAR: "kept",
        // X7: passing a provider credential is refused at startup, so it is not tried here.
        SECRETS_PASS_ENV: "OTHER_VAR",
      },
      elicitation: { answers: [APPROVE] },
    })
    const out = output(
      await server.callTool("run", {
        command: js(
          "process.stdout.write(JSON.stringify({ op: Object.keys(process.env).filter(k => k.startsWith('OP_')), other: process.env.OTHER_VAR, token: 'TOKEN' in process.env }))",
        ),
        env: { TOKEN: "API_KEY" },
      }),
    )
    expect(JSON.parse(out.stdout)).toEqual({ op: [], other: "kept", token: true })
    const get = server.opLog().find((r) => r.argv[0] === "item" && r.argv[1] === "get")
    expect(get?.opEnv).toEqual(
      expect.arrayContaining([
        "OP_SERVICE_ACCOUNT_TOKEN",
        "OP_SESSION_abcdef",
        "OP_CONNECT_TOKEN",
        "OP_CONNECT_HOST",
      ]),
    )
  })

  /** A child that ignores SIGTERM and leaves a SIGTERM-ignoring grandchild; records both pids. */
  const stubborn = (pidFile: string) =>
    js(`
      const { spawn } = require("child_process")
      const g = spawn(process.execPath, ["-e", "process.on('SIGTERM', () => {}); setInterval(() => {}, 1000)"], { stdio: "ignore" })
      process.on("SIGTERM", () => {})
      require("fs").writeFileSync(${JSON.stringify(pidFile)}, JSON.stringify([process.pid, g.pid]))
      setInterval(() => {}, 1000)
    `)

  const readPids = (pidFile: string): ReadonlyArray<number> =>
    JSON.parse(readFileSync(pidFile, "utf8")) as ReadonlyArray<number>

  it("X5: the timeout kills the whole process group, SIGTERM-ignoring grandchild included", async () => {
    const server = await startServer({ elicitation: { answers: [APPROVE] } })
    const pidFile = join(server.dir, "pids")
    const out = output(
      await server.callTool("run", { command: stubborn(pidFile), timeoutSeconds: 1 }),
    )
    expect(out.timedOut).toBe(true)
    expect(out.exitCode).toBeNull()
    expect(out.notes.join(" ")).toMatch(/killed after 1 seconds/)
    const pids = readPids(pidFile)
    expect(pids).toHaveLength(2)
    expect(await waitFor(() => pids.every((p) => !isProcessAlive(p)), 5000)).toBe(true)
  })

  it("X5: cancelling the MCP call (notifications/cancelled) kills the running process group", async () => {
    const server = await startServer({ elicitation: { answers: [APPROVE] } })
    const pidFile = join(server.dir, "pids")
    const controller = new AbortController()
    const call = server.callTool(
      "run",
      { command: stubborn(pidFile), timeoutSeconds: 600 },
      { signal: controller.signal },
    )
    expect(
      await waitFor(() => existsSync(pidFile) && readFileSync(pidFile, "utf8") !== "", 10_000),
    ).toBe(true)
    const pids = readPids(pidFile)
    expect(pids.every(isProcessAlive)).toBe(true)
    controller.abort()
    await expect(call).rejects.toThrow()
    expect(await waitFor(() => pids.every((p) => !isProcessAlive(p)), 6000)).toBe(true)
    const cancels = server.transcript
      .bytes("stdin")
      .toString("utf8")
      .split("\n")
      .filter((l) => l.includes('"notifications/cancelled"'))
    expect(cancels).toHaveLength(1)
    await server.client.ping()
  })

  it("X5: the child's stdin is closed", async () => {
    const server = await startServer({ elicitation: { answers: [APPROVE] } })
    const out = output(
      await server.callTool("run", {
        command: js(
          "let n = 0; process.stdin.on('data', d => n += d.length); process.stdin.on('end', () => process.stdout.write('eof ' + n))",
        ),
        timeoutSeconds: 10,
      }),
    )
    expect(out.stdout).toBe("eof 0")
    expect(out.timedOut).toBe(false)
  })

  it("errors: a command that does not exist is a fixed-text error after approval", async () => {
    const server = await startServer({ elicitation: { answers: [APPROVE] } })
    const result = await server.callTool("run", { command: ["secrets-e2e-no-such-command", "x"] })
    expect(resultText(result)).toBe(
      "The command was not found (check the executable name and PATH)",
    )
  })
})

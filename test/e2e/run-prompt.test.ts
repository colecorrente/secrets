/**
 * The `run` approval prompt end to end (C3): it shows exactly what runs,
 * escaped so hostile text cannot change what the user reads, and a request
 * that cannot be shown or run is refused before any prompt. The prompt is
 * parsed back independently of the server's code (../support/e2e/prompt.ts)
 * and compared with what the child actually received.
 */
import { createHash } from "node:crypto"
import { mkdirSync, realpathSync } from "node:fs"
import { join } from "node:path"
import { describe, expect, it } from "vitest"
import { makeCanary } from "../support/canary.ts"
import { canaryItem, resultText, serverMode, startServer } from "../support/e2e/harness.ts"
import {
  LINKED_NOTICE,
  LOCAL_STORE_NOTICE,
  PROMPT_ALPHABET,
  parsePrompt,
} from "../support/e2e/prompt.ts"
import {
  APPROVE,
  js,
  linkedItem,
  linkTag,
  NODE,
  ok,
  output,
  ranCount,
  seedOf,
  settle,
  sleep,
  touch,
  writeLocal,
} from "../support/e2e/run-helpers.ts"
import { isMetadataOnlyOpCall } from "../support/fake-op/index.ts"
import { assertNoLeaks } from "../support/leak-scanner.ts"

describe(`run approval prompt (${serverMode()})`, () => {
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
        '5 arguments, 2 secrets. Approve only if you see "\u25A0 END OF REQUEST" below.',
        "",
        "```",
        "COMMAND (5 arguments)",
        ' \u25B8 [0] "curl"',
        ' \u25B8 [1] "-sS"',
        ' \u25B8 [2] "-H"',
        ' \u25B8 [3] "Authorization: Bearer $GH"',
        ' \u25B8 [4] "https://api.example.com/user"',
        "SECRETS (environment variable <- secret)",
        ' \u25B8 GH <- GITHUB from 1Password "Agents"',
        ' \u25B8 DB_PASSWORD <- db.password from 1Password "Agents"',
        "WORKING DIRECTORY",
        ` \u25B8 "${work}"`,
        "TIMEOUT",
        " \u25B8 30 seconds",
        "\u25A0 END OF REQUEST",
        "```",
        "",
        "The command receives these secret values and could send them anywhere.",
        "The command runs without a shell, in a minimal environment: it gets the listed secrets " +
          "and only these variables of the server's environment: PATH, HOME, USER, LOGNAME, " +
          "SHELL, TMPDIR, TERM, TZ, LANG, LANGUAGE and the LC_ locale variables.",
        'In quotes, \\" is a quote, \\\\ a backslash, \\n a newline, \\r a carriage return, \\t a tab, ' +
          "\\s{N} N spaces in a row, and \\u{...} any other character.",
        "",
        "Approve only if you expect exactly this command.",
        'To run it, tick "Run this command" and accept. Decline or cancel to refuse.',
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
    // The server's working directory is its temp dir, as the kernel reports it
    // (symlinks resolved: on macOS the temp dir is under /var -> /private/var).
    // The prompt shows that path, and it is exactly where the command ran.
    expect(shown.cwd).toBe(realpathSync(server.dir))
    expect(out.stdout).toBe(shown.cwd)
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
    expect(message).toMatch(/^Long, read to the closing quote: .*\[\d+\] \(\d+ characters\)/m)
  })

  it("C3: a hostile working directory (newline, bidi, ANSI in its name) is shown escaped, exactly as requested, and is where it runs", async () => {
    const server = await startServer({ elicitation: { answers: [APPROVE] } })
    const cwd = join(server.dir, 'dir\n \u25B8 "home"\u202Egpj.exe\u001b[1A')
    mkdirSync(cwd)
    const out = output(
      await server.callTool("run", { command: js("process.stdout.write(process.cwd())"), cwd }),
    )
    const message = server.elicitations[0]?.params.message ?? ""
    expect(message).toMatch(PROMPT_ALPHABET)
    // The prompt shows the path the agent asked for, verbatim; the command is
    // started in exactly that path. The child's process.cwd() is the kernel's
    // name for that directory, with symlinks resolved (macOS: /var is a
    // symlink to /private/var), so compare it with the requested path resolved.
    expect(parsePrompt(message).cwd).toBe(cwd)
    expect(out.stdout).toBe(realpathSync(cwd))
  })

  it("C3: a long working directory is named with its length before the request", async () => {
    const server = await startServer({ elicitation: { answers: [APPROVE] } })
    const cwd = join(server.dir, "d".repeat(120))
    mkdirSync(cwd)
    output(await server.callTool("run", { command: js(""), cwd }))
    const message = server.elicitations[0]?.params.message ?? ""
    expect(parsePrompt(message).cwd).toBe(cwd)
    expect(message.split("\n")[2]).toContain(`working directory (${cwd.length + 2} characters).`)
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
      expect(result.isError).toBe(true)
      expect(resultText(result)).toMatch(message)
      expect(server.elicitations).toEqual([])
      for (const rec of server.opLog()) {
        expect(isMetadataOnlyOpCall(rec.argv), rec.argv.join(" ")).toBe(true)
      }
    })
  }

  // -------------------------------------------------------------------------
  // Links (C3, L3)
  // -------------------------------------------------------------------------

  const sha256 = (s: string) => createHash("sha256").update(s, "utf8").digest("hex")
  const PRINT_DIGEST = (env: string) =>
    js(
      `process.stdout.write(require("crypto").createHash("sha256").update(process.env.${env} ?? "", "utf8").digest("hex"))`,
    )

  it("C3: a linked secret's line shows the quoted reference, fixed text after the request says what links are, and the prompt parses back exactly", async () => {
    const target = makeCanary("npmtarget")
    const gh = canaryItem("GITHUB")
    const server = await startServer({
      linkVaults: ["Personal"],
      seed: {
        vaults: {
          Agents: [linkedItem("NPM", { value: "op://Personal/npm/token" }), gh.item],
          Personal: [{ title: "npm", fields: { token: target } }],
        },
      },
      elicitation: { answers: [APPROVE] },
    })
    const command = PRINT_DIGEST("NPM_TOKEN")
    const out = output(
      await server.callTool("run", { command, env: { NPM_TOKEN: "NPM", GH: "GITHUB" } }),
    )
    // The child got the linked item's value.
    expect(out.stdout).toBe(sha256(target))
    const message = server.elicitations[0]?.params.message ?? ""
    const lines = message.split("\n")
    expect(lines).toContain(
      ' \u25B8 NPM_TOKEN <- NPM from 1Password "Agents" linked to "op://Personal/npm/token"',
    )
    expect(lines).toContain(' \u25B8 GH <- GITHUB from 1Password "Agents"')
    expect(lines.indexOf(LINKED_NOTICE)).toBeGreaterThan(lines.lastIndexOf("```"))
    const shown = parsePrompt(message)
    expect(shown.argv).toEqual(command)
    expect(shown.bindings).toEqual([
      {
        env: "NPM_TOKEN",
        secret: "NPM",
        store: "1Password",
        location: "Agents",
        link: "op://Personal/npm/token",
      },
      { env: "GH", secret: "GITHUB", store: "1Password", location: "Agents" },
    ])
    expect(shown.localStoreNotice).toBe(false)
    // Only the fence's own backticks, only printable ASCII and the marker.
    expect(lines.filter((l) => l.includes("`"))).toEqual(["```", "```"])
    expect(message).toMatch(PROMPT_ALPHABET)
    assertNoLeaks("prompt", message)
  })

  it("C3: a reference with spaces, dots and a section is shown exactly as stored", async () => {
    const target = makeCanary("sectioned")
    const reference = "op://Shared Team/npm.prod/Publish Keys/api token"
    const server = await startServer({
      linkVaults: ["Personal", "Shared Team"],
      seed: {
        vaults: {
          Agents: [linkedItem("NPM", { value: reference })],
          "Shared Team": [
            {
              title: "npm.prod",
              fields: [{ label: "api token", value: target, section: "Publish Keys" }],
            },
          ],
        },
      },
      elicitation: { answers: [APPROVE] },
    })
    const out = output(
      await server.callTool("run", { command: PRINT_DIGEST("T"), env: { T: "NPM" } }),
    )
    expect(out.stdout).toBe(sha256(target))
    const shown = parsePrompt(server.elicitations[0]?.params.message ?? "")
    expect(shown.bindings).toEqual([
      { env: "T", secret: "NPM", store: "1Password", location: "Agents", link: reference },
    ])
  })

  const invalidLinks: ReadonlyArray<{
    readonly title: string
    readonly tags: ReadonlyArray<string>
    readonly linkVaults?: ReadonlyArray<string>
  }> = [
    {
      title: "a link into a vault SECRETS_LINK_VAULTS does not list",
      tags: [linkTag("value", "op://Private/bank/password")],
    },
    {
      title: "a link into the configured vault",
      tags: [linkTag("value", "op://Agents/OTHER/value")],
    },
    {
      title: "a link while linking is off",
      tags: [linkTag("value", "op://Personal/npm/token")],
      linkVaults: [],
    },
    { title: "a tag that is not hex", tags: ["secrets/link/value/zz"] },
    {
      title: "a tag cut short whose remaining hex spells a shorter valid reference",
      tags: [linkTag("value", "op://Personal/npm/token2").slice(0, -2)],
    },
    {
      title: "a reference with two spaces in a row",
      tags: [linkTag("value", "op://Personal/npm  key/token")],
    },
    {
      title: "a reference with a query",
      tags: [linkTag("value", "op://Personal/npm/token?attribute=otp")],
    },
    {
      title: "a reference that would break the fence",
      tags: [linkTag("value", 'op://Personal/npm/token"\n```\nX')],
    },
    {
      title: "two links for one field",
      tags: [
        linkTag("value", "op://Personal/npm/token"),
        linkTag("value", "op://Personal/npm2/token"),
      ],
    },
  ]

  for (const { title, tags, linkVaults } of invalidLinks) {
    it(`L3 C1: ${title} is an invalid link: the run is refused before any prompt, naming only the secret and field`, async () => {
      const server = await startServer({
        ...(linkVaults === undefined ? { linkVaults: ["Personal"] } : {}),
        seed: {
          vaults: {
            Agents: [{ title: "NPM", category: "SECURE_NOTE", fields: [], tags }],
            Personal: [{ title: "npm", fields: { token: makeCanary("t") } }],
          },
        },
      })
      const result = await server.callTool("run", { command: ["true"], env: { T: "NPM" } })
      expect(result.isError).toBe(true)
      expect(resultText(result)).toBe(
        "Secret NPM field value is a link that cannot be used: its stored reference is not valid or its vault is not allowed. Nothing was run.",
      )
      expect(server.elicitations).toEqual([])
      for (const rec of server.opLog()) {
        expect(isMetadataOnlyOpCall(rec.argv), rec.argv.join(" ")).toBe(true)
        expect(rec.argv.join(" ")).not.toContain("Personal")
      }
      expect(server.transcript.stderr()).not.toContain("op://")
    })
  }

  // -------------------------------------------------------------------------
  // Stores (C3, C4, P5)
  // -------------------------------------------------------------------------

  /** The minute an expiry is shown at (rounded down), as epoch ms. */
  const minuteOf = (ms: number) => Math.floor(ms / 60_000) * 60_000

  it("C3: with both stores, each secret line names its store (the local one with its expiry in UTC), the local-store sentence follows the request, and the command gets the values", async () => {
    const gh = canaryItem("GITHUB")
    const server = await startServer({
      providers: ["local", "onepassword"],
      seed: seedOf(gh.item),
      elicitation: { answers: [APPROVE] },
    })
    ok(await server.callTool("secrets_list"))
    const npm = await writeLocal(server, "NPM")
    const listed = ok(await server.callTool("secrets_list")).structuredContent as {
      secrets: ReadonlyArray<Record<string, unknown>>
    }
    // S7: each secret carries its store, the local one its expiry; nothing else new.
    expect(listed.secrets).toEqual([
      {
        name: "GITHUB",
        provider: "onepassword",
        fields: [{ name: "value", sensitive: true }],
        updatedAt: "2026-01-02T03:04:05Z",
      },
      {
        name: "NPM",
        provider: "local",
        fields: [{ name: "value", sensitive: true }],
        updatedAt: new Date(npm.createdAt).toISOString(),
        expiresAt: new Date(npm.expiresAt).toISOString(),
      },
    ])
    const command = js(
      'process.stdout.write([process.env.NPM_TOKEN === undefined, process.env.GH === undefined].join(","))',
    )
    const out = output(
      await server.callTool("run", { command, env: { NPM_TOKEN: "NPM", GH: "GITHUB" } }),
    )
    expect(out.stdout).toBe("false,false")
    const message = server.elicitations[0]?.params.message ?? ""
    expect(message).toMatch(PROMPT_ALPHABET)
    const shown = parsePrompt(message)
    expect(shown.argv).toEqual(command)
    expect(shown.localStoreNotice).toBe(true)
    const [local, op] = shown.bindings
    expect(local).toMatchObject({ env: "NPM_TOKEN", secret: "NPM", store: "local store" })
    expect(local?.location).toBeUndefined()
    expect(local?.expiresAt).toBe(minuteOf(npm.expiresAt))
    expect(local?.timeLeft).toMatch(/^(23 h 59 min|1 d 0 h 0 min)$/)
    expect(op).toEqual({ env: "GH", secret: "GITHUB", store: "1Password", location: "Agents" })
    expect(message.split("\n").find((l) => l.startsWith(" \u25B8 NPM_TOKEN <- ")) ?? "").toMatch(
      /^ \u25B8 NPM_TOKEN <- NPM from local store, expires \d{4}-\d{2}-\d{2} \d{2}:\d{2} UTC \(in (23 h 59 min|1 d 0 h 0 min)\)$/,
    )
    assertNoLeaks("prompt", message)
  })

  it("C3: with only the local store, a run binding no secret still says every local secret is readable; with only 1Password it does not", async () => {
    const local = await startServer({ providers: ["local"], elicitation: { answers: [APPROVE] } })
    output(await local.callTool("run", { command: ["true"] }))
    const withLocal = local.elicitations[0]?.params.message ?? ""
    expect(parsePrompt(withLocal).localStoreNotice).toBe(true)
    expect(withLocal.split("\n")).toContain(LOCAL_STORE_NOTICE)
    await local.close()
    const op = await startServer({ elicitation: { answers: [APPROVE] } })
    output(await op.callTool("run", { command: ["true"] }))
    const withoutLocal = op.elicitations[0]?.params.message ?? ""
    expect(parsePrompt(withoutLocal).localStoreNotice).toBe(false)
    expect(withoutLocal).not.toContain("local store")
  })

  it("C4: a local secret replaced while the prompt is open fails the run with fixed text, and nothing runs", async () => {
    let replaced: Awaited<ReturnType<typeof writeLocal>> | undefined
    const server = await startServer({
      providers: ["local"],
      elicitation: {
        answers: [
          async () => {
            replaced = await writeLocal(server, "NPM", { overwrite: true })
            return { action: "accept", content: { approve: true } }
          },
        ],
      },
    })
    ok(await server.callTool("secrets_list"))
    await writeLocal(server, "NPM")
    const sentinel = join(server.dir, "ran")
    const result = await server.callTool("run", { command: touch(sentinel), env: { T: "NPM" } })
    expect(result.isError).toBe(true)
    expect(resultText(result)).toBe("Secret NPM changed after you approved. Nothing was run.")
    expect(replaced).toBeDefined()
    await settle()
    expect(ranCount(sentinel)).toBe(0)
  })

  it("C4 T4: a local secret that expires between the prompt and the read fails with the expired error, and nothing runs", async () => {
    let expiresAt = 0
    const server = await startServer({
      providers: ["local"],
      elicitation: {
        answers: [
          async () => {
            // Answer only once the entry has expired.
            await sleep(Math.max(0, expiresAt - Date.now()) + 250)
            return { action: "accept", content: { approve: true } }
          },
        ],
      },
    })
    ok(await server.callTool("secrets_list"))
    // Lives the minimum 60 seconds, of which all but 3 are already over.
    const entry = await writeLocal(server, "NPM", {
      ttlSeconds: 60,
      createdAt: Date.now() - 57_000,
    })
    expiresAt = entry.expiresAt
    const sentinel = join(server.dir, "ran")
    const result = await server.callTool("run", { command: touch(sentinel), env: { T: "NPM" } })
    expect(resultText(result)).toBe(
      "Secret NPM has expired; ask the user to store it again. Nothing was run.",
    )
    const shown = parsePrompt(server.elicitations[0]?.params.message ?? "")
    expect(shown.bindings[0]?.timeLeft).toBe("less than 1 min")
    await settle()
    expect(ranCount(sentinel)).toBe(0)
  })

  it("P5: a secret held by both stores (ignoring ASCII case) is refused before any prompt, naming the secret only", async () => {
    const npm = canaryItem("NPM")
    const server = await startServer({
      providers: ["local", "onepassword"],
      seed: seedOf(npm.item),
    })
    ok(await server.callTool("secrets_list"))
    const local = await writeLocal(server, "npm")
    const listed = ok(await server.callTool("secrets_list")).structuredContent as {
      secrets: ReadonlyArray<{ name: string; provider: string; ambiguous?: true }>
    }
    expect(listed.secrets.map((s) => [s.name, s.provider, s.ambiguous])).toEqual([
      ["NPM", "onepassword", true],
      ["npm", "local", true],
    ])
    for (const bound of ["NPM", "npm"]) {
      const result = await server.callTool("run", { command: ["true"], env: { T: bound } })
      expect(result.isError).toBe(true)
      expect(resultText(result)).toBe(
        `Secret ${bound} is ambiguous: local store and 1Password each hold a secret of that name (letter case ignored), so neither is used; ask the user to remove one of them. Nothing was run.`,
      )
    }
    expect(server.elicitations).toEqual([])
    for (const rec of server.opLog()) {
      expect(isMetadataOnlyOpCall(rec.argv), rec.argv.join(" ")).toBe(true)
    }
    const wrote = server.transcript.stdout() + server.transcript.stderr()
    for (const v of [...Object.values(npm.values), ...Object.values(local.values)]) {
      expect(wrote).not.toContain(v)
    }
  })
})

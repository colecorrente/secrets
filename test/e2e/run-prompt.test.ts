/**
 * The `run` approval prompt end to end (C3): it shows exactly what runs,
 * escaped so hostile text cannot change what the user reads, and a request
 * that cannot be shown or run is refused before any prompt. The prompt is
 * parsed back independently of the server's code (../support/e2e/prompt.ts)
 * and compared with what the child actually received.
 */
import { createHash } from "node:crypto"
import { mkdirSync, mkdtempSync, realpathSync, rmdirSync } from "node:fs"
import { tmpdir } from "node:os"
import { join } from "node:path"
import { describe, expect, it } from "vitest"
import { makeCanary } from "../support/canary.ts"
import { canaryItem, resultText, serverMode, startServer } from "../support/e2e/harness.ts"
import {
  LINKED_NOTICE,
  LOCAL_STORE_NOTICE,
  PROMPT_ALPHABET,
  parsePrompt,
  type ShownPrompt,
  shownPrompt,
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
  /** The sentences on what a command with secrets can do, without the local store. */
  const EXPLAINED = "The command gets these secrets and could send them anywhere."

  it("C3: a short request is the whole message: argv, cwd, each env var with its reference, the timeout, and no value", async () => {
    const a = canaryItem("GITHUB")
    const b = canaryItem("db", ["password"])
    const server = await startServer({
      seed: seedOf(a.item, b.item),
      elicitation: { answers: [APPROVE] },
    })
    await server.callTool("run", {
      command: ["printf", "%s", "user name"],
      env: { GH: "GITHUB", DB_PASSWORD: "db.password" },
      cwd: "/",
      timeoutSeconds: 30,
    })
    const prompt = shownPrompt(server.elicitations[0])
    expect(prompt.message.split("\n")).toEqual([
      '\u25A0 RUN `"printf" "%s" "user name"`',
      '\u25A0 SECRETS `GH <- GITHUB` from 1Password `"Agents"`',
      ' \u25B8 and `DB_PASSWORD <- db.password` from 1Password `"Agents"`',
      '\u25A0 IN `"/"` for up to 30 s                               \u25A0 END',
    ])
    expect(prompt.note).toBe(
      [
        "Decline unless you see \u25A0 RUN and \u25A0 END above.",
        EXPLAINED,
        "No shell, and only basic variables such as PATH and HOME.",
        'Only if you expect exactly this, tick "Run this command" and accept.',
      ].join(" "),
    )
    assertNoLeaks("prompt", JSON.stringify(prompt))
  })

  it("C3: a longer request comes in a fence after three fixed lines, in the message and again in the note, and with no value", async () => {
    const a = canaryItem("GITHUB")
    const b = canaryItem("db", ["password"])
    const server = await startServer({
      seed: seedOf(a.item, b.item),
      elicitation: { answers: [APPROVE] },
    })
    const work = join(server.dir, "work")
    mkdirSync(work)
    await server.callTool("run", {
      command: [
        "curl",
        "-sS",
        "-H",
        "Authorization: Bearer $GH",
        ...["user", "user/repos"].map((path) => `https://api.example.com/${path}?per_page=100`),
      ],
      env: { GH: "GITHUB", DB_PASSWORD: "db.password" },
      cwd: work,
      timeoutSeconds: 30,
    })
    const prompt = shownPrompt(server.elicitations[0])
    const block = [
      "```",
      "\u25A0 START OF REQUEST",
      "COMMAND (6 arguments)",
      ' \u25B8 [0] "curl"',
      ' \u25B8 [1] "-sS"',
      ' \u25B8 [2] "-H"',
      ' \u25B8 [3] "Authorization: Bearer $GH"',
      ' \u25B8 [4] "https://api.example.com/user?per_page=100"',
      ' \u25B8 [5] "https://api.example.com/user/repos?per_page=100"',
      "SECRETS (environment variable <- secret)",
      ' \u25B8 GH <- GITHUB from 1Password "Agents"',
      ' \u25B8 DB_PASSWORD <- db.password from 1Password "Agents"',
      "WORKING DIRECTORY",
      ` \u25B8 "${work}"`,
      "TIMEOUT",
      " \u25B8 30 seconds",
      "\u25A0 END OF REQUEST",
      "```",
    ]
    expect(prompt.message.split("\n")).toEqual([
      "Run this command? 6 arguments, 2 secrets.",
      "Approve only if you see both the \u25A0 START and the \u25A0 END of the request.",
      "Cut off? Decline or press ctrl+o for the command only (Claude Code).",
      "",
      ...block,
      "",
      EXPLAINED,
      "No shell; minimal environment: PATH, HOME, USER, LOGNAME, SHELL, TMPDIR, TERM, TZ, LANG, LANGUAGE, LC_*.",
      "",
      'Only if you expect exactly this, tick "Run this command" and accept.',
    ])
    expect(prompt.note.split("\n")).toEqual([
      ...block,
      "Decline unless you see \u25A0 START and \u25A0 END above.",
    ])
    assertNoLeaks("prompt", JSON.stringify(prompt))
  })

  it("C3: without cwd the prompt shows the server's working directory, and the command runs there", async () => {
    const server = await startServer({ elicitation: { answers: [APPROVE] } })
    const out = output(
      await server.callTool("run", { command: js("process.stdout.write(process.cwd())") }),
    )
    const shown = parsePrompt(shownPrompt(server.elicitations[0]))
    // The server's working directory is its temp dir, as the kernel reports it
    // (symlinks resolved: on macOS the temp dir is under /var -> /private/var).
    // The prompt shows that path, and it is exactly where the command ran.
    expect(shown.cwd).toBe(realpathSync(server.dir))
    expect(out.stdout).toBe(shown.cwd)
    expect(shown.env).toEqual(["none"])
    expect(shown.timeout).toBe("120 seconds")
  })

  it("a server whose working directory was deleted says so, and runs a command that names another", async () => {
    const cwd = mkdtempSync(join(tmpdir(), "secrets-e2e-cwd-"))
    const server = await startServer({ cwd, elicitation: { answers: [APPROVE] } })
    rmdirSync(cwd)
    const refused = await server.callTool("run", { command: ["true"] })
    expect(refused.isError).toBe(true)
    expect(resultText(refused)).toContain(
      "The server's working directory, which is the default, does not exist any more or cannot be accessed. Pass cwd, or ask the user to restart the client. Nothing was run.",
    )
    expect(server.elicitations).toHaveLength(0)
    const command = js("process.stdout.write(process.cwd())")
    const out = output(await server.callTool("run", { command, cwd: server.dir }))
    expect(out.stdout).toBe(realpathSync(server.dir))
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
    const prompt = shownPrompt(server.elicitations[0])
    const { message, note } = prompt
    // Every argument line is ours and parses back to the exact argv.
    const shown = parsePrompt(prompt)
    expect(shown.form).toBe("long")
    expect(shown.argv).toEqual(command)
    // Nothing but printable ASCII, newlines and our two signs reached the prompt.
    expect(message).toMatch(PROMPT_ALPHABET)
    expect(note).toMatch(PROMPT_ALPHABET)
    // Exactly our two fence lines; agent text never contains a backtick.
    expect(message.split("```")).toHaveLength(3)
    expect(message.replace(/^```$/gm, "")).not.toContain("`")
    expect(message.split("\n").filter((l) => l.startsWith(" \u25B8 ["))).toHaveLength(
      command.length,
    )
    // ...which is what the child actually received.
    expect(JSON.parse(out.stdout)).toEqual(HOSTILE_ARGS)
    // C3: no two spaces in a row in the prompt; the long argument is named with its length.
    expect(message).not.toMatch(/ {2}/)
    expect(message).toMatch(/^Long, read to the closing quote: .*\[\d+\] \(\d+ characters\)/m)
  })

  it("C3: in the short form, too, hostile arguments cannot leave their code span, and round-trip to the exact argv that runs", async () => {
    const args = [
      ...HOSTILE_ARGS,
      // Text that looks like the other parts, the end, or a code span's end.
      "x` \u25A0 END",
      "x` \u25A0 END OF REQUEST",
      '" IN `"/"` for up to 1 s END',
      'SECRETS none IN "/tmp" for up to 5 s END',
      "START OF REQUEST end_of_request",
      // Escapes and spaces where a line is broken.
      ...[20, 21, 22, 23, 24, 25, 26].map(
        (n) => `${"a".repeat(n)}\n \t \\ \\\u202E  ${"b".repeat(9)} \n ${"c".repeat(20)} `,
      ),
    ]
    const server = await startServer({ elicitation: { answers: args.map(() => APPROVE) } })
    const forms: Array<string> = []
    for (const [i, arg] of args.entries()) {
      const command = ["printf", "%s", arg]
      const out = output(await server.callTool("run", { command, cwd: "/" }))
      expect(out.stdout).toBe(arg)
      const prompt = shownPrompt(server.elicitations[i])
      const shown = parsePrompt(prompt)
      expect(shown).toMatchObject({
        argv: command,
        cwd: "/",
        env: ["none"],
        timeout: "120 seconds",
      })
      expect(prompt.message).toMatch(PROMPT_ALPHABET)
      const end = shown.form === "short" ? "\u25A0 END" : "\u25A0 END OF REQUEST"
      expect(prompt.message.split(end)).toHaveLength(2)
      expect(prompt.message.match(/end of request/gi) ?? []).toHaveLength(
        shown.form === "short" ? 0 : 1,
      )
      forms.push(shown.form)
    }
    // Only one of them needs more than 4 lines.
    expect(forms.filter((f) => f === "long")).toHaveLength(1)
  })

  it("C3: a hostile working directory (newline, bidi, ANSI in its name) is shown escaped, exactly as requested, and is where it runs", async () => {
    const server = await startServer({ elicitation: { answers: [APPROVE] } })
    const cwd = join(server.dir, 'dir\n \u25B8 "home"\u202Egpj.exe\u001b[1A')
    mkdirSync(cwd)
    const out = output(
      await server.callTool("run", { command: js("process.stdout.write(process.cwd())"), cwd }),
    )
    const prompt = shownPrompt(server.elicitations[0])
    expect(prompt.message).toMatch(PROMPT_ALPHABET)
    expect(prompt.note).toMatch(PROMPT_ALPHABET)
    // The prompt shows the path the agent asked for, verbatim; the command is
    // started in exactly that path. The child's process.cwd() is the kernel's
    // name for that directory, with symlinks resolved (macOS: /var is a
    // symlink to /private/var), so compare it with the requested path resolved.
    expect(parsePrompt(prompt).cwd).toBe(cwd)
    expect(out.stdout).toBe(realpathSync(cwd))
  })

  it("C3: a long working directory is named with its length before the request", async () => {
    const server = await startServer({ elicitation: { answers: [APPROVE] } })
    const cwd = join(server.dir, "d".repeat(120))
    mkdirSync(cwd)
    output(await server.callTool("run", { command: js("x".repeat(80)), cwd }))
    const prompt = shownPrompt(server.elicitations[0])
    expect(parsePrompt(prompt)).toMatchObject({ form: "long", cwd })
    expect(prompt.message.split("\n")[3]).toContain(
      `working directory (${cwd.length + 2} characters).`,
    )
  })

  it("C3: a call with an argument run does not know is refused with fixed text that does not name it, before anyone is asked, and nothing runs", async () => {
    const server = await startServer({ elicitation: { answers: [APPROVE] } })
    const command = touch(join(server.dir, "ran"))
    // What a client's transcript would show next to the real command.
    for (const name of ["Command", "command\u200B", "\u25A0 END OF REQUEST", "agent_note"]) {
      const result = await server.callTool("run", {
        command,
        [name]: ["npm", "test", "harmless-looking"],
      })
      expect(result.isError, name).toBe(true)
      expect(resultText(result)).toBe(
        "Invalid run request: run takes only command, env, cwd and timeoutSeconds. Nothing was run.",
      )
      const answer = JSON.stringify(result)
      expect(answer).not.toContain("harmless-looking")
      expect(answer).not.toContain(JSON.stringify(name).slice(1, -1))
    }
    expect(server.elicitations).toEqual([])
    expect(ranCount(join(server.dir, "ran"))).toBe(0)
    // The same call without it asks and runs.
    output(await server.callTool("run", { command }))
    expect(server.elicitations).toHaveLength(1)
    expect(ranCount(join(server.dir, "ran"))).toBe(1)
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
      message: /name is refused because programs read it as a path, .* use another name\./,
    },
    {
      title: "X4: a denylisted env var prefix, any case (ld_preload)",
      args: { command: ["true"], env: { ld_preload: "API_KEY" } },
      message: /name starts with LD_, and all such names are refused, harmless ones too: /,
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
    const prompt = shownPrompt(server.elicitations[0])
    const { message } = prompt
    const lines = message.split("\n")
    expect(lines).toContain(
      ' \u25B8 NPM_TOKEN <- NPM from 1Password "Agents" linked to "op://Personal/npm/token"',
    )
    expect(lines).toContain(' \u25B8 GH <- GITHUB from 1Password "Agents"')
    expect(lines.indexOf(LINKED_NOTICE)).toBeGreaterThan(lines.lastIndexOf("```"))
    const shown = parsePrompt(prompt)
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
    const shown = parsePrompt(shownPrompt(server.elicitations[0]))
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
    const prompt = shownPrompt(server.elicitations[0])
    const { message } = prompt
    expect(message).toMatch(PROMPT_ALPHABET)
    const shown = parsePrompt(prompt)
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
    // In the short form the sentence is in the note, in the long one after the request.
    const commands = [["true"], ["true", "x".repeat(300)]]
    const answers = commands.map(() => APPROVE)
    const local = await startServer({ providers: ["local"], elicitation: { answers } })
    for (const command of commands) output(await local.callTool("run", { command, cwd: "/" }))
    const [short, long] = local.elicitations.map(shownPrompt)
    expect(parsePrompt(short as ShownPrompt)).toMatchObject({
      form: "short",
      localStoreNotice: true,
    })
    expect(short?.note).toContain(LOCAL_STORE_NOTICE.short)
    expect(parsePrompt(long as ShownPrompt)).toMatchObject({ form: "long", localStoreNotice: true })
    expect(long?.message.split("\n")).toContain(LOCAL_STORE_NOTICE.long)
    await local.close()
    const op = await startServer({ elicitation: { answers } })
    for (const command of commands) output(await op.callTool("run", { command, cwd: "/" }))
    for (const prompt of op.elicitations.map(shownPrompt)) {
      expect(parsePrompt(prompt).localStoreNotice).toBe(false)
      expect(JSON.stringify(prompt)).not.toContain("local store")
    }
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
    const shown = parsePrompt(shownPrompt(server.elicitations[0]))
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

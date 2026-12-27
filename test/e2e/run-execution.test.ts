/**
 * What an approved `run` does end to end: output masking and the output cap
 * (S1 S2), values that cannot be injected safely (S5 S9), no shell (X1), the
 * child's minimal environment and provider credentials (X3 X7), timeout,
 * cancellation and stdin (X5). The real `secrets mcp` over stdio; after every
 * test the harness scans every byte it wrote for every canary.
 */
import { spawnSync } from "node:child_process"
import { existsSync, readFileSync, writeFileSync } from "node:fs"
import { tmpdir } from "node:os"
import { join } from "node:path"
import { describe, expect, it } from "vitest"
import { DEFAULT_PASS_ENV } from "../../src/domain/env.ts"
import { makeCanary } from "../support/canary.ts"
import {
  canaryItem,
  isProcessAlive,
  resultText,
  secretsCommand,
  serverMode,
  startServer,
  waitFor,
  isolatedProcessEnv,
} from "../support/e2e/harness.ts"
import {
  ENVIRONMENT_NOTICE,
  PASSED_THROUGH_NOTICE,
  PROMPT_ALPHABET,
  parsePrompt,
  shownPrompt,
} from "../support/e2e/prompt.ts"
import {
  APPROVE,
  isLinux,
  js,
  linkedItem,
  NODE,
  output,
  seedOf,
  touch,
} from "../support/e2e/run-helpers.ts"
import { isMetadataOnlyOpCall } from "../support/fake-op/index.ts"
import { withoutOsInjected } from "../support/os-env.ts"

describe(`run execution (${serverMode()})`, () => {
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
  // S6: the example the server teaches agents
  // -------------------------------------------------------------------------

  it("S6: the example run in the server's instructions passes the value on standard input, never in the arguments of any process", async () => {
    const token = canaryItem("GITHUB_TOKEN")
    const server = await startServer({
      seed: seedOf(token.item),
      elicitation: { answers: [APPROVE] },
    })
    const example = /for example (\{.*?\}\})/.exec(server.client.getInstructions() ?? "")?.[1] ?? ""
    const args = JSON.parse(example) as { command: Array<string>; env: Record<string, string> }
    expect(args.env).toEqual({ TOKEN: "GITHUB_TOKEN" })
    // In place of the real curl, ahead of it on PATH: says what it was given,
    // and whether any process has the value in its arguments; never the value.
    const program = (name: string, code: string) =>
      writeFileSync(join(server.fakeOp.binDir, name), `#!${NODE}\n${code}`, { mode: 0o755 })
    program(
      "curl",
      `
      const fs = require("fs")
      const value = process.env.TOKEN
      const stdin = fs.readFileSync(0, "utf8")
      const processes = fs.existsSync("/proc/self/cmdline")
        ? fs.readdirSync("/proc").filter((p) => /^[0-9]+$/.test(p))
        : []
      const holds = (p) => {
        try { return fs.readFileSync("/proc/" + p + "/cmdline", "utf8").includes(value) } catch { return false }
      }
      console.log(JSON.stringify({
        args: process.argv.slice(2).map((a) => a.split(value).join("THE VALUE")),
        header: stdin === "Authorization: Bearer " + value,
        inArguments: processes.filter(holds).length,
      }))
      `,
    )
    // A shell without a built-in printf would start this one, with the value in its arguments.
    const external = join(server.dir, "printf-started")
    program("printf", `require("fs").writeFileSync(${JSON.stringify(external)}, "")`)
    const out = output(await server.callTool("run", args))
    expect(JSON.parse(out.stdout), out.stderr).toEqual({
      args: ["-H", "@-", "https://api.github.com/user"],
      header: true,
      inArguments: 0,
    })
    expect(existsSync(external)).toBe(false)
  })

  // -------------------------------------------------------------------------
  // X1: no shell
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

  it("X1: a command that does not exist is a fixed-text error after approval", async () => {
    const server = await startServer({ elicitation: { answers: [APPROVE] } })
    const result = await server.callTool("run", { command: ["secrets-e2e-no-such-command", "x"] })
    expect(resultText(result)).toBe(
      "The command was not found (check the executable name and PATH)",
    )
  })

  // -------------------------------------------------------------------------
  // X3, X7: the child's environment
  // -------------------------------------------------------------------------

  it("X3 X7: an approved command gets a minimal environment: no inherited credentials, unmasked or not", async () => {
    const aws = makeCanary("inheritedaws")
    const gh = makeCanary("inheritedgh")
    const server = await startServer({
      env: {
        AWS_SECRET_ACCESS_KEY: aws,
        GITHUB_TOKEN: gh,
        SSH_AUTH_SOCK: "/tmp/agent.sock",
        // XDG_RUNTIME_DIR is set too: the harness gives every server a private one.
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
    const prompt = shownPrompt(server.elicitations[0])
    const { form, ...shown } = parsePrompt(prompt)
    expect(shown).toMatchObject({ env: ["none"], passedThrough: [] })
    const texts = prompt.message + prompt.note
    expect(texts).toContain("The command gets no secrets.")
    expect(texts).toContain(ENVIRONMENT_NOTICE[form])
    expect(texts).not.toContain("SECRETS_PASS_ENV")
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
    const prompt = shownPrompt(server.elicitations[0])
    expect(prompt.message.split("\n")).toContain(PASSED_THROUGH_NOTICE.long)
    expect(prompt.message).toMatch(PROMPT_ALPHABET)
    const shown = parsePrompt(prompt)
    expect(shown.env).toEqual(["none"])
    expect(shown.passedThrough).toEqual(["AWS_PROFILE", "SSH_AUTH_SOCK"])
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
        ...isolatedProcessEnv(),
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
    expect(result.isError).toBe(true)
    expect(resultText(result)).toBe(
      "Invalid run request: an environment variable name is reserved for the password manager. Nothing was run.",
    )
    expect(server.elicitations).toEqual([])
    expect(existsSync(sentinel)).toBe(false)
    for (const rec of server.opLog()) {
      expect(isMetadataOnlyOpCall(rec.argv), rec.argv.join(" ")).toBe(true)
    }
  })

  it("X3: provider credential variables reach op but never the child", async () => {
    const key = canaryItem("API_KEY")
    const server = await startServer({
      seed: seedOf(key.item),
      env: {
        OP_SERVICE_ACCOUNT_TOKEN: makeCanary("sa"),
        OP_SESSION_abcdef: makeCanary("session"),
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
      expect.arrayContaining(["OP_ACCOUNT", "OP_SERVICE_ACCOUNT_TOKEN", "OP_SESSION_abcdef"]),
    )
  })

  // -------------------------------------------------------------------------
  // X5: timeout, cancellation, stdin
  // -------------------------------------------------------------------------

  /**
   * A child that ignores SIGTERM and leaves a SIGTERM-ignoring grandchild; records both pids.
   * In `sh`: on a busy machine Node may not even have started when the run ends after a second.
   */
  const stubborn = (pidFile: string) => [
    "sh",
    "-c",
    `trap '' TERM; sleep 600 </dev/null >/dev/null 2>&1 & echo "[$$,$!]" > "$1"; wait`,
    "sh",
    pidFile,
  ]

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

  // The tool's description and the troubleshooting page say so.
  it.runIf(isLinux)(
    "a command cannot open /dev/stdout or /dev/stderr, and can write to both",
    async () => {
      const server = await startServer({ elicitation: { answers: [APPROVE] } })
      const script = `for f in /dev/stdout /dev/stderr /dev/fd/1; do (echo opened > $f) || echo "not $f"; done; echo err >&2`
      const out = output(await server.callTool("run", { command: ["/bin/sh", "-c", script] }))
      expect(out.stdout).toBe("not /dev/stdout\nnot /dev/stderr\nnot /dev/fd/1\n")
      expect(out.stderr).toMatch(/\nerr\n$/)
    },
  )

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

  it("S5 S2: a linked field is always sensitive: its value is masked even when the target field is plain text", async () => {
    const target = makeCanary("plaintarget")
    const server = await startServer({
      linkVaults: ["Personal"],
      seed: {
        vaults: {
          Agents: [linkedItem("NPM", { value: "op://Personal/npm/username" })],
          Personal: [
            { title: "npm", fields: [{ label: "username", value: target, type: "STRING" }] },
          ],
        },
      },
      elicitation: { answers: [APPROVE] },
    })
    const out = output(
      await server.callTool("run", {
        command: js(
          "const v = process.env.T ?? ''; process.stdout.write(v + ' ' + Buffer.from(v).toString('base64') + ' ' + Buffer.from(v).toString('hex'))",
        ),
        env: { T: "NPM" },
      }),
    )
    expect(out.stdout).toBe("[secret:NPM] [secret:NPM] [secret:NPM]")
    expect(out.secrets).toEqual([{ env: "T", secret: "NPM", masked: true }])
  })
})

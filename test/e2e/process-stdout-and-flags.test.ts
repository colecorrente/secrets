/**
 * Stdout ownership of the real `secrets mcp` (source entrypoint, or the
 * compiled binary with SECRETS_BIN): an approved command never gets the
 * protocol's stdout (X2 S1), the CLI flags that would print are refused or
 * sent to stderr, and no log level puts a value or provider credential on
 * stderr (S1).
 */
import { spawnSync } from "node:child_process"
import { describe, expect, it } from "vitest"
import {
  canaryItem,
  secretsCommand,
  serverMode,
  startServer,
  isolatedProcessEnv,
} from "../support/e2e/harness.ts"
import { APPROVE, credentials, hasPython, isLinux, js, output } from "../support/e2e/run-helpers.ts"

describe(`the approved command's descriptors (${serverMode()})`, () => {
  it.runIf(isLinux && hasPython)(
    "X2 S1: an approved command inherits only /dev/null and two output pipes, never the protocol's stdout",
    async () => {
      const server = await startServer({ elicitation: { answers: [APPROVE] } })
      // Python opens no descriptors of its own at startup (Node opens ~20).
      const script = [
        "import json, os",
        "fds = sorted(int(f) for f in os.listdir('/proc/self/fd'))",
        "out = []",
        "for fd in fds:",
        "    try:",
        "        os.fstat(fd)",
        "        out.append([fd, os.readlink('/proc/self/fd/%d' % fd)])",
        "    except OSError:",
        "        pass",
        "print(json.dumps(out))",
      ].join("\n")
      const out = output(
        await server.callTool("run", { command: ["python3", "-I", "-S", "-c", script] }),
      )
      const fds = JSON.parse(out.stdout) as Array<[number, string]>
      // The listing's own directory descriptor is closed by the time fstat runs.
      expect(fds.map(([fd]) => fd)).toEqual([0, 1, 2])
      expect(fds[0]?.[1]).toBe("/dev/null")
      expect(fds[1]?.[1]).toMatch(/^(pipe|socket):/)
      expect(fds[2]?.[1]).toMatch(/^(pipe|socket):/)
    },
  )
})

describe(`CLI flags under secrets mcp (${serverMode()})`, () => {
  const runCli = (args: ReadonlyArray<string>) => {
    const [cmd, ...rest] = secretsCommand()
    return spawnSync(cmd as string, [...rest, ...args], {
      encoding: "utf8",
      input: "",
      timeout: 20_000,
      env: { PATH: process.env.PATH ?? "", HOME: process.env.HOME ?? "", ...isolatedProcessEnv() },
    })
  }

  it.each([["--wizard"], ["--completions", "bash"], ["--completions=zsh"]])(
    "S1: `secrets mcp %s` is refused without touching stdout",
    (...flags) => {
      const r = runCli(flags)
      expect(r.status).toBe(64)
      expect(r.stdout).toBe("")
      expect(r.stderr).toMatch(/cannot be used with `secrets mcp`/)
    },
  )

  it.each([["--help"], ["--version"]])(
    "S1: `secrets mcp %s` prints to stderr, never stdout",
    (flag) => {
      const r = runCli([flag])
      expect(r.status).toBe(0)
      expect(r.stdout).toBe("")
      expect(r.stderr.length).toBeGreaterThan(0)
    },
  )

  it.each([["all"], ["trace"], ["debug"]])(
    "S1: at --log-level %s no value or provider credential reaches stderr, including provider failures",
    async (level) => {
      const key = canaryItem("API_KEY")
      const [cmd, ...rest] = secretsCommand()
      const server = await startServer({
        command: [cmd as string, ...rest, "--log-level", level],
        seed: { vaults: { Agents: [key.item] } },
        env: credentials(),
        elicitation: { answers: [APPROVE, APPROVE] },
      })
      await server.callTool("secrets_list")
      const ok = output(
        await server.callTool("run", {
          command: js("console.log(process.env.TOKEN); console.error(process.env.TOKEN)"),
          env: { TOKEN: "API_KEY" },
        }),
      )
      expect(ok.stdout).toContain("[secret:API_KEY]")
      // A provider that prints every value on stderr while resolving.
      server.fakeOp.setFailMode("stderr-leak", "item get")
      const failed = await server.callTool("run", { command: ["true"], env: { TOKEN: "API_KEY" } })
      expect(failed.isError).toBe(true)
      // Something was logged at this level (the check below is not vacuous).
      expect(server.transcript.stderr()).toMatch(/starting MCP server/)
    },
  )
})

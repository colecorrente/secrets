/**
 * Process-level behaviour of the real `secrets mcp` (source entrypoint, or
 * the compiled binary with SECRETS_BIN): hardening against an approved
 * command that attacks its parent (X6, X3), the provider/run lock (X6),
 * stdout ownership and the free CLI flags (S1), signals, stdin close and
 * fatal errors.
 *
 * Every canary that a route could expose is registered, so the harness's
 * automatic scan of every byte the server wrote fails the test on a leak
 * even if an assertion below were wrong.
 */
import { spawnSync } from "node:child_process"
import { existsSync, readFileSync } from "node:fs"
import { join } from "node:path"
import type { CallToolResult } from "@modelcontextprotocol/sdk/types.js"
import { describe, expect, it } from "vitest"
import { makeCanary } from "../support/canary.ts"
import {
  bunExecutable,
  canaryItem,
  type E2EServer,
  type ElicitationAnswer,
  isProcessAlive,
  REPO_ROOT,
  resultText,
  secretsCommand,
  serverMode,
  startServer,
  waitFor,
} from "../support/e2e/harness.ts"
import { scanForLeaks } from "../support/leak-scanner.ts"

const NODE = process.execPath
const PROBE = join(REPO_ROOT, "test", "support", "e2e", "parent-probe.py")
const APPROVE: ElicitationAnswer = { action: "accept", content: { approve: true } }
const isLinux = process.platform === "linux"
const hasPython = spawnSync("python3", ["-c", "pass"]).status === 0

interface RunOutput {
  readonly exitCode: number | null
  readonly stdout: string
  readonly stderr: string
}

const output = (r: CallToolResult): RunOutput => {
  expect(r.isError ?? false, resultText(r)).toBe(false)
  return r.structuredContent as unknown as RunOutput
}

const js = (code: string): Array<string> => [NODE, "-e", code]

interface Route {
  readonly denied: boolean
  readonly hits?: ReadonlyArray<string>
  readonly errno?: number
}
type ProbeReport = Record<string, Route> & { pid: number }

/** Credentials as an MCP client config would pass them to the server. */
const credentials = () => ({
  OP_SERVICE_ACCOUNT_TOKEN: makeCanary(),
  OP_SESSION_myaccount: makeCanary(),
  OP_CONNECT_TOKEN: makeCanary(),
})

const PROTECTED_ROUTES = [
  "environ",
  "taskEnviron",
  "maps",
  "mem",
  "ptrace",
  "vmReadv",
  "fdWrite",
  "fdRead",
] as const

describe(`process hardening (${serverMode()})`, () => {
  it.runIf(isLinux && hasPython)(
    "X6 X3: an approved command cannot read the server's provider credentials, memory or stdio by any route",
    async () => {
      const creds = credentials()
      const server = await startServer({
        env: creds,
        elicitation: { answers: [APPROVE] },
      })
      const out = output(await server.callTool("run", { command: ["python3", PROBE] }))
      expect(out.exitCode, out.stderr).toBe(0)
      const report = JSON.parse(out.stdout) as ProbeReport
      expect(report.pid).toBe(server.transport.pid)
      const mine = Object.values(creds)
      for (const route of PROTECTED_ROUTES) {
        expect(report[route]?.denied, `${route} should be denied`).toBe(true)
      }
      // Readable by design, and must hold nothing.
      for (const route of ["cmdline", "ps", "grandparentEnviron", "allEnvirons"]) {
        const found = report[route]?.hits ?? []
        expect(
          found.filter((h) => mine.includes(h)),
          route,
        ).toEqual([])
      }
      // The forged line never reached the client (the harness also checks frames).
      expect(server.transcript.bytes("stdout").includes("FORGED-BY-CHILD")).toBe(false)
    },
  )

  it.runIf(isLinux && hasPython)(
    "X6: negative control - the same probe does read an unhardened process's credentials",
    async () => {
      const token = makeCanary()
      // The unhardened target is started by a shell that then becomes the probe
      // (exec), so the probe is the target's parent. Yama's ptrace_scope 1 (the
      // Ubuntu default, e.g. on GitHub's runners) only lets a process
      // ptrace-attach to or read the memory of its own descendants; a sibling
      // target would make `mem` and `ptrace` fail for a reason that has nothing
      // to do with hardening.
      const r = spawnSync(
        "/bin/sh",
        [
          "-c",
          '"$0" -e "setTimeout(() => {}, 60000)" & sleep 0.3; exec python3 "$1" --pid "$!" --no-fd',
          NODE,
          PROBE,
        ],
        {
          encoding: "utf8",
          timeout: 60_000,
          env: { PATH: process.env.PATH ?? "", OP_SERVICE_ACCOUNT_TOKEN: token },
        },
      )
      const report = JSON.parse(r.stdout) as ProbeReport
      try {
        expect(report.environ?.hits).toContain(token)
        expect(report.ps?.hits).toContain(token)
        const scope = existsSync("/proc/sys/kernel/yama/ptrace_scope")
          ? readFileSync("/proc/sys/kernel/yama/ptrace_scope", "utf8").trim()
          : "0"
        // 0 (classic) and 1 (descendants only) allow a parent; 2 and 3 refuse
        // everyone without CAP_SYS_PTRACE, so the memory routes prove nothing there.
        if (scope === "0" || scope === "1") {
          expect(report.mem?.hits).toContain(token)
          expect(report.ptrace?.denied).toBe(false)
        }
      } finally {
        try {
          process.kill(report.pid, "SIGKILL")
        } catch {}
      }
    },
    90_000,
  )

  it("X6 X3: op still receives the credentials after the server scrubbed its environment block", async () => {
    const key = canaryItem("API_KEY")
    const server = await startServer({
      seed: { vaults: { Agents: [key.item] } },
      env: credentials(),
      elicitation: { answers: [APPROVE] },
    })
    const out = output(
      await server.callTool("run", {
        command: js(
          "process.stdout.write(Object.keys(process.env).filter(k => k.startsWith('OP_')).join(','))",
        ),
        env: { TOKEN: "API_KEY" },
      }),
    )
    expect(out.stdout).toBe("")
    const log = server.opLog()
    expect(log.length).toBeGreaterThan(0)
    for (const rec of log) {
      expect(rec.opEnv).toEqual(
        expect.arrayContaining([
          "OP_SERVICE_ACCOUNT_TOKEN",
          "OP_SESSION_myaccount",
          "OP_CONNECT_TOKEN",
        ]),
      )
    }
  })

  it("X3: a bare OP_SESSION (manual sign-in, documented by 1Password) never reaches the child", async () => {
    const server = await startServer({
      env: { OP_SESSION: makeCanary() },
      elicitation: { answers: [APPROVE] },
    })
    const out = output(
      await server.callTool("run", {
        command: js(
          "process.stdout.write(Object.keys(process.env).filter(k => k.startsWith('OP_')).join(','))",
        ),
      }),
    )
    expect(out.stdout).toBe("")
  })

  it.runIf(isLinux)(
    "X6: no op call and no other run overlaps a running command, so it cannot read op's environment or another run's secrets",
    async () => {
      const creds = credentials()
      const key = canaryItem("API_KEY")
      const server = await startServer({
        seed: { vaults: { Agents: [key.item] } },
        env: creds,
        elicitation: { answers: [APPROVE, APPROVE] },
      })
      const started = join(server.dir, "a-started")
      // Run A: scan every readable /proc/*/environ for canaries for 2.5 s.
      const scanner = js(`
        const fs = require("fs")
        fs.writeFileSync(${JSON.stringify(started)}, "")
        const found = new Set(); const until = Date.now() + 2500
        while (Date.now() < until) {
          for (const p of fs.readdirSync("/proc")) {
            if (!/^[0-9]+$/.test(p)) continue
            try {
              const m = fs.readFileSync("/proc/" + p + "/environ", "latin1").match(/cnry\\+[0-9A-Za-z]{24}/g)
              if (m) for (const x of m) found.add(x)
            } catch {}
          }
        }
        process.stdout.write(JSON.stringify({ end: Date.now(), found: [...found] }))
      `)
      const done: Record<string, number> = {}
      const a = server.callTool("run", { command: scanner }).then((r) => {
        done.a = Date.now()
        return r
      })
      expect(await waitFor(() => existsSync(started), 10_000)).toBe(true)
      const list = server.callTool("secrets_list").then((r) => {
        done.list = Date.now()
        return r
      })
      const b = server
        .callTool("run", {
          command: js("process.stdout.write(JSON.stringify({ start: Date.now() }))"),
          env: { TOKEN: "API_KEY" },
        })
        .then((r) => {
          done.b = Date.now()
          return r
        })
      const [ra, rl, rb] = await Promise.all([a, list, b])
      const outA = JSON.parse(output(ra).stdout) as { end: number; found: Array<string> }
      const outB = JSON.parse(output(rb).stdout) as { start: number }
      expect(rl.isError ?? false).toBe(false)
      const mine = [...Object.values(creds), ...Object.values(key.values)]
      expect(outA.found.filter((x) => mine.includes(x))).toEqual([])
      expect(done.list).toBeGreaterThanOrEqual(done.a as number)
      expect(outB.start).toBeGreaterThanOrEqual(outA.end)
    },
    60_000,
  )

  it.runIf(isLinux && hasPython)(
    "S1 X5: an approved command inherits only /dev/null and two output pipes, never the protocol's stdout",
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
      env: { PATH: process.env.PATH ?? "", HOME: process.env.HOME ?? "" },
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

describe(`shutdown (${serverMode()})`, () => {
  /** Start a run whose command ignores SIGTERM; resolves with its pid once running. */
  const startStubbornRun = async (server: E2EServer) => {
    const pidFile = join(server.dir, "child.pid")
    const call = server
      .callTool("run", {
        command: js(
          `process.on("SIGTERM", () => {}); require("fs").writeFileSync(${JSON.stringify(pidFile)}, String(process.pid)); setInterval(() => {}, 1000)`,
        ),
        timeoutSeconds: 600,
      })
      .then(
        (r) => r,
        (e: unknown) => e,
      )
    expect(await waitFor(() => existsSync(pidFile), 10_000)).toBe(true)
    return { pid: Number(readFileSync(pidFile, "utf8")), call }
  }

  const exitOf = async (server: E2EServer) => {
    expect(await waitFor(() => server.transport.exitStatus !== undefined, 15_000)).toBe(true)
    return server.transport.exitStatus
  }

  it.each([
    ["SIGTERM", 130],
    ["SIGINT", 130],
    ["SIGHUP", 129],
  ] as const)(
    "X5: on %s the server kills a running command's process group and exits %i",
    async (signal, code) => {
      const server = await startServer({ elicitation: { answers: [APPROVE] } })
      const { pid, call } = await startStubbornRun(server)
      expect(isProcessAlive(pid)).toBe(true)
      process.kill(server.transport.pid as number, signal)
      const status = await exitOf(server)
      expect(status).toEqual({ code, signal: null })
      expect(isProcessAlive(pid)).toBe(false)
      await call
    },
    30_000,
  )

  it("X5: when the client closes stdin the server kills a running command and exits 0", async () => {
    const server = await startServer({ elicitation: { answers: [APPROVE] } })
    const { pid, call } = await startStubbornRun(server)
    const t0 = Date.now()
    await server.close()
    // Exited on its own (the harness escalates to SIGTERM only after 5 s).
    expect(server.transport.exitStatus).toEqual({ code: 0, signal: null })
    expect(Date.now() - t0).toBeLessThan(5000)
    expect(isProcessAlive(pid)).toBe(false)
    await call
  }, 30_000)

  it("X6: the server refuses nothing and starts normally when no credentials are present", async () => {
    const server = await startServer()
    const r = await server.callTool("secrets_list")
    expect(r.isError ?? false).toBe(false)
    expect(server.transcript.stderr()).not.toMatch(/warning|refusing/)
  })
})

describe("fatal errors (Bun, startup.ts)", () => {
  const runBun = (code: string) =>
    spawnSync(bunExecutable(), ["-e", code], {
      encoding: "utf8",
      cwd: REPO_ROOT,
      timeout: 20_000,
      env: { PATH: process.env.PATH ?? "" },
    })

  it.each([
    ["uncaught exception", "setTimeout(() => { throw new Error(V) }, 0)"],
    ["unhandled rejection", "Promise.reject(new Error(V))"],
  ])("S1: an %s is reported on stderr as fixed text without its message, exit 70", (kind, body) => {
    const value = makeCanary()
    const r = runBun(
      `const V = ${JSON.stringify(value)}; await import("./src/cli/startup.ts"); ${body}`,
    )
    expect(r.status).toBe(70)
    expect(r.stdout).toBe("")
    expect(r.stderr).toContain(`internal error (${kind}: Error)`)
    expect(scanForLeaks(r.stdout + r.stderr, [value])).toEqual([])
  })
})

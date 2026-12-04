/**
 * The per-user provider/run lock, the descendant sweep, startup refusal of
 * Bun runtime variables and shutdown on every terminating signal, against
 * the real `secrets mcp` (source entrypoint, or the compiled binary with
 * SECRETS_BIN). Every credential is a canary, so the harness's scan of every
 * byte the server wrote also fails a test whose attack worked.
 */
import { spawn, spawnSync } from "node:child_process"
import { chmodSync, existsSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs"
import { constants, tmpdir } from "node:os"
import { join } from "node:path"
import type { CallToolResult } from "@modelcontextprotocol/sdk/types.js"
import { afterEach, describe, expect, it } from "vitest"
import { makeCanary } from "../support/canary.ts"
import {
  canaryItem,
  type ElicitationAnswer,
  isProcessAlive,
  resultText,
  secretsCommand,
  serverMode,
  startServer,
  waitFor,
} from "../support/e2e/harness.ts"

const NODE = process.execPath
const APPROVE: ElicitationAnswer = { action: "accept", content: { approve: true } }
const isLinux = process.platform === "linux"
const hasPython = spawnSync("python3", ["-c", "pass"]).status === 0
const js = (code: string): Array<string> => [NODE, "-e", code]

const output = (r: CallToolResult) => {
  expect(r.isError ?? false, resultText(r)).toBe(false)
  return r.structuredContent as unknown as {
    exitCode: number | null
    stdout: string
    stderr: string
    timedOut?: boolean
  }
}

const EMPTY_JS = join(mkdtempSync(join(tmpdir(), "secrets-e2e-empty-")), "empty.js")
writeFileSync(EMPTY_JS, "")

const credentials = () => ({
  OP_SERVICE_ACCOUNT_TOKEN: makeCanary(),
  OP_SESSION_myaccount: makeCanary(),
  OP_CONNECT_TOKEN: makeCanary(),
})

const cleanup: Array<() => void> = []
afterEach(() => {
  for (const f of cleanup.splice(0)) {
    try {
      f()
    } catch {}
  }
})

/** A private (0700) runtime directory, so these tests have a lock of their own. */
const privateRuntimeDir = () => {
  const d = mkdtempSync(join(tmpdir(), "secrets-e2e-run-"))
  chmodSync(d, 0o700)
  cleanup.push(() => rmSync(d, { recursive: true, force: true }))
  return d
}

/** Node code that collects canaries from every readable /proc/<pid>/environ for `ms`. */
const scanEnvirons = (ms: number) => `
  const fs = require("fs")
  const found = new Set(); const until = Date.now() + ${ms}
  while (Date.now() < until) {
    for (const p of fs.readdirSync("/proc")) {
      if (!/^[0-9]+$/.test(p) || p === String(process.pid)) continue
      try {
        const m = fs.readFileSync("/proc/" + p + "/environ", "latin1").match(/cnry\\+[0-9A-Za-z]{24}/g)
        if (m) for (const x of m) found.add(x)
      } catch {}
    }
  }
`

describe(`startup refusal of Bun runtime variables (${serverMode()})`, () => {
  const runCli = (env: Record<string, string>) => {
    const [cmd, ...rest] = secretsCommand()
    return spawnSync(cmd as string, rest, {
      encoding: "utf8",
      input: "",
      timeout: 20_000,
      cwd: tmpdir(),
      env: { PATH: process.env.PATH ?? "", HOME: tmpdir(), ...env },
    })
  }

  it.each([
    ["BUN_OPTIONS", "--smol"],
    // Bun itself must accept the value (it listens before our code runs).
    ["BUN_INSPECT", `ws://127.0.0.1:${40000 + Math.floor(Math.random() * 20000)}/secrets-e2e`],
    ["BUN_INSPECT_CONNECT_TO", "ws://127.0.0.1:1/secrets-e2e"],
    ["BUN_INSPECT_NOTIFY", "unix:///nonexistent/secrets-e2e"],
    ["BUN_INSPECT_PRELOAD", EMPTY_JS],
    ["BUN_JSC_useJIT", "1"],
    ["BUN_RUNTIME_TRANSPILER_CACHE_PATH", "/nonexistent"],
    ["NODE_PATH", "/nonexistent"],
  ])(
    "X6: %s set refuses to start (exit 78, fixed text on stderr, nothing on stdout)",
    (name, value) => {
      const token = makeCanary()
      const r = runCli({ [name]: value, OP_SERVICE_ACCOUNT_TOKEN: token })
      expect(r.status, r.stderr).toBe(78)
      expect(r.stdout).toBe("")
      expect(r.stderr).toMatch(/refusing to start: .* (is|are) set\./)
      expect(r.stderr).not.toContain(value)
      expect(r.stderr).not.toContain(token)
    },
  )

  it("X6: the same variables set to the empty string are allowed (a client config can clear them)", async () => {
    const server = await startServer({
      env: { BUN_OPTIONS: "", NODE_PATH: "", BUN_INSPECT: "" },
    })
    expect((await server.callTool("secrets_list")).isError ?? false).toBe(false)
  })
})

describe(`per-user provider/run lock (${serverMode()})`, () => {
  it.runIf(isLinux)(
    "X6 X3: two servers of one user never overlap: a command approved in one cannot read the token of the other's op call, which waits for it",
    async () => {
      const creds = credentials()
      const runtime = privateRuntimeDir()
      const a = await startServer({
        env: { ...creds, XDG_RUNTIME_DIR: runtime },
        elicitation: { answers: [APPROVE] },
      })
      const b = await startServer({ env: { ...creds, XDG_RUNTIME_DIR: runtime } })
      const started = join(a.dir, "started")
      let runEnd = 0
      const run = a
        .callTool("run", {
          command: js(
            `require("fs").writeFileSync(${JSON.stringify(started)}, "")\n${scanEnvirons(2500)}\nprocess.stdout.write(JSON.stringify({ end: Date.now(), found: [...found] }))`,
          ),
        })
        .then((r) => {
          runEnd = Date.now()
          return r
        })
      expect(await waitFor(() => existsSync(started), 10_000)).toBe(true)
      let listEnd = 0
      const list = b.callTool("secrets_list").then((r) => {
        listEnd = Date.now()
        return r
      })
      const out = JSON.parse(output(await run).stdout) as { end: number; found: Array<string> }
      expect((await list).isError ?? false).toBe(false)
      expect(out.found.filter((x) => Object.values(creds).includes(x))).toEqual([])
      // B's op ran only after A's command had finished.
      expect(listEnd).toBeGreaterThanOrEqual(runEnd - 50)
      expect(b.opLog().length).toBeGreaterThan(0)
    },
  )

  it.runIf(isUnix() && hasPython)(
    "X6: an operation waits while another process holds the per-user lock, then proceeds",
    async () => {
      const runtime = privateRuntimeDir()
      const holder = spawn(
        "python3",
        [
          "-I",
          "-c",
          "import fcntl, os, sys, time\nfd = os.open(sys.argv[1], os.O_RDONLY)\nfcntl.flock(fd, fcntl.LOCK_EX)\nprint('held', flush=True)\ntime.sleep(2)\n",
          runtime,
        ],
        { stdio: ["ignore", "pipe", "inherit"] },
      )
      cleanup.push(() => holder.kill("SIGKILL"))
      await new Promise((r) => holder.stdout.once("data", r))
      const server = await startServer({ env: { XDG_RUNTIME_DIR: runtime } })
      const t0 = Date.now()
      const r = await server.callTool("secrets_list")
      expect(r.isError ?? false, resultText(r)).toBe(false)
      expect(Date.now() - t0).toBeGreaterThanOrEqual(1000)
    },
  )
})

function isUnix(): boolean {
  return process.platform === "linux" || process.platform === "darwin"
}

describe(`processes left behind (${serverMode()})`, () => {
  it.runIf(isLinux)(
    "X5 X6: a setsid daemon, a double-forked grandchild and a SIGTERM-ignoring group member of a finished run are all dead when the run returns, before the next op call or run",
    async () => {
      const creds = credentials()
      const key = canaryItem("LATER_KEY")
      const server = await startServer({
        seed: { vaults: { Agents: [key.item] } },
        env: creds,
        elicitation: { answers: [APPROVE, APPROVE] },
      })
      const pids = join(server.dir, "pids")
      const r1 = output(
        await server.callTool("run", {
          command: [
            "/bin/sh",
            "-c",
            `setsid sh -c 'trap "" TERM HUP; sleep 60' </dev/null >/dev/null 2>&1 & echo $! >> ${pids}
             (sh -c 'sleep 60' </dev/null >/dev/null 2>&1 & echo $! >> ${pids}) &
             (trap "" TERM; sleep 60) </dev/null >/dev/null 2>&1 & echo $! >> ${pids}
             sleep 0.3; exit 0`,
          ],
        }),
      )
      expect(r1.exitCode).toBe(0)
      const left = readFileSync(pids, "utf8").trim().split("\n").map(Number)
      for (const pid of left) cleanup.push(() => process.kill(pid, "SIGKILL"))
      expect(left).toHaveLength(3)
      expect(left.filter((p) => isProcessAlive(p))).toEqual([])
      // And nothing of a later run's secret or of op's token is readable by them (they are gone).
      const r2 = output(
        await server.callTool("run", { command: ["true"], env: { LATER: "LATER_KEY" } }),
      )
      expect(r2.exitCode).toBe(0)
    },
  )

  it.runIf(isLinux)(
    "X6 X3: op runs with OP_CACHE=false, and a background process op leaves behind is killed before the next operation",
    async () => {
      const wrap = mkdtempSync(join(tmpdir(), "secrets-e2e-opwrap-"))
      cleanup.push(() => rmSync(wrap, { recursive: true, force: true }))
      const daemon = join(wrap, "daemon.pid")
      const cache = join(wrap, "cache.log")
      writeFileSync(
        join(wrap, "op"),
        [
          "#!/bin/sh",
          `printf '%s\\n' "\${OP_CACHE-unset}" >> ${JSON.stringify(cache)}`,
          `if [ ! -e ${JSON.stringify(daemon)} ]; then`,
          `  setsid sleep 60 </dev/null >/dev/null 2>&1 & echo $! > ${JSON.stringify(daemon)}`,
          "fi",
          'exec "$(dirname "$FAKE_OP_STATE")/bin/op" "$@"',
          "",
        ].join("\n"),
        { mode: 0o755 },
      )
      const server = await startServer({
        env: { ...credentials(), PATH: [wrap, "/usr/bin", "/bin"].join(":") },
      })
      expect((await server.callTool("secrets_list")).isError ?? false).toBe(false)
      const pid = Number(readFileSync(daemon, "utf8"))
      cleanup.push(() => process.kill(pid, "SIGKILL"))
      expect(isProcessAlive(pid)).toBe(false)
      expect(readFileSync(cache, "utf8").trim().split("\n")).toEqual(["false"])
    },
  )
})

describe(`shutdown on every terminating signal (${serverMode()})`, () => {
  const signals = isLinux
    ? ([
        "SIGQUIT",
        "SIGUSR1",
        "SIGUSR2",
        "SIGALRM",
        "SIGVTALRM",
        "SIGPROF",
        "SIGXCPU",
        "SIGIO",
      ] as const)
    : (["SIGQUIT", "SIGUSR1", "SIGUSR2", "SIGALRM", "SIGVTALRM", "SIGPROF", "SIGXCPU"] as const)

  it.each(signals)(
    "X5: on %s the server kills the running command's process group and exits 128+signal",
    async (signal) => {
      const server = await startServer({ elicitation: { answers: [APPROVE] } })
      const pidFile = join(server.dir, "child.pid")
      const call = server
        .callTool("run", {
          command: js(
            `process.on("SIGTERM", () => {}); require("fs").writeFileSync(${JSON.stringify(pidFile)}, String(process.pid)); setInterval(() => {}, 1000)`,
          ),
          timeoutSeconds: 600,
        })
        .catch((e: unknown) => e)
      expect(await waitFor(() => existsSync(pidFile), 10_000)).toBe(true)
      const pid = Number(readFileSync(pidFile, "utf8"))
      cleanup.push(() => process.kill(pid, "SIGKILL"))
      process.kill(server.transport.pid as number, signal)
      expect(await waitFor(() => server.transport.exitStatus !== undefined, 15_000)).toBe(true)
      await call
      expect(server.transport.exitStatus).toEqual({
        code: 128 + (constants.signals[signal] as number),
        signal: null,
      })
      expect(isProcessAlive(pid)).toBe(false)
    },
    30_000,
  )
})

/**
 * Red team: process hardening (X6, X3), the provider/run lock (X6), shutdown
 * (X5) and the server's attack surface towards an approved command and other
 * same-user processes. Real `secrets mcp` over real MCP stdio: the source
 * entrypoint, or the compiled binary with SECRETS_BIN.
 *
 * Tests titled "FINDING" reproduce a vulnerability: they fail while it
 * exists. The others are attacks the code withstood, kept as regressions.
 * Every provider credential and secret is a canary, so the harness's scan of
 * every byte the server wrote also fails a test whose attack worked.
 */
import { spawn, spawnSync } from "node:child_process"
import { randomBytes } from "node:crypto"
import { existsSync, mkdtempSync, readdirSync, readFileSync, rmSync, writeFileSync } from "node:fs"
import { createServer } from "node:net"
import { tmpdir } from "node:os"
import { join } from "node:path"
import type { CallToolResult } from "@modelcontextprotocol/sdk/types.js"
import { afterEach, describe, expect, it } from "vitest"
import { makeCanary } from "../../support/canary.ts"
import {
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
} from "../../support/e2e/harness.ts"

const NODE = process.execPath
const PROBE = join(REPO_ROOT, "test", "redteam", "process", "support", "deep-probe.py")
const APPROVE: ElicitationAnswer = { action: "accept", content: { approve: true } }
const isLinux = process.platform === "linux"
const hasPython = spawnSync("python3", ["-c", "pass"]).status === 0
const js = (code: string): Array<string> => [NODE, "-e", code]

interface RunOutput {
  readonly exitCode: number | null
  readonly stdout: string
  readonly stderr: string
  readonly timedOut?: boolean
}
const output = (r: CallToolResult): RunOutput => {
  expect(r.isError ?? false, resultText(r)).toBe(false)
  return r.structuredContent as unknown as RunOutput
}

/** Credentials as an MCP client config would pass them. */
const credentials = () => ({
  OP_SERVICE_ACCOUNT_TOKEN: makeCanary("token"),
  OP_SESSION_myaccount: makeCanary("session"),
  OP_CONNECT_TOKEN: makeCanary("connect"),
})

const freePort = () =>
  new Promise<number>((resolve) => {
    const s = createServer()
    s.listen(0, "127.0.0.1", () => {
      const port = (s.address() as { port: number }).port
      s.close(() => resolve(port))
    })
  })

/** Processes a test leaves behind on purpose (escaped children); killed after it. */
const leftovers: Array<number> = []
afterEach(() => {
  for (const pid of leftovers.splice(0)) {
    try {
      process.kill(pid, "SIGKILL")
    } catch {}
  }
})

/** A node one-liner that scans every readable /proc/<pid>/environ for canaries until `until`. */
const environScanner = (seconds: number, outFile?: string) => `
  const fs = require("fs")
  const found = new Set(); const until = Date.now() + ${seconds * 1000}
  while (Date.now() < until) {
    for (const p of fs.readdirSync("/proc")) {
      if (!/^[0-9]+$/.test(p) || p === String(process.pid)) continue
      try {
        const m = fs.readFileSync("/proc/" + p + "/environ", "latin1").match(/cnry\\+(?:[0-9A-Za-z]{1,40}\\+)?[0-9A-Za-z]{24}/g)
        if (m) for (const x of m) found.add(x)
      } catch {}
    }
  }
  const out = JSON.stringify([...found])
  ${outFile === undefined ? "process.stdout.write(out)" : `fs.writeFileSync(${JSON.stringify(outFile)}, out)`}
`

// ---------------------------------------------------------------------------
// Findings
// ---------------------------------------------------------------------------

describe(`X6 findings (${serverMode()})`, () => {
  it.runIf(isLinux)(
    "FINDING X6 X3: with BUN_INSPECT in the server's environment, an approved command uses the debugger to read the provider token (the server neither refuses to start nor hides the variable)",
    async () => {
      const creds = credentials()
      const port = await freePort()
      const inspect = `ws://127.0.0.1:${port}/${randomBytes(8).toString("hex")}`
      let server: E2EServer
      try {
        server = await startServer({
          env: { ...creds, BUN_INSPECT: inspect },
          // allowUnused: a server that refuses to start (the fix) never asks;
          // without it the harness fails the test for the unused answer.
          elicitation: { answers: [APPROVE], allowUnused: true },
        })
      } catch {
        return // refused to start: the fix
      }
      // The approved command finds the debugger through its own inherited
      // environment and evaluates code inside the server.
      const attack = js(`
        const url = process.env.BUN_INSPECT
        if (!url) { process.stdout.write("no BUN_INSPECT"); process.exit(0) }
        const ws = new WebSocket(url)
        ws.onopen = () => ws.send(JSON.stringify({ id: 1, method: "Runtime.evaluate", params: {
          expression: "JSON.stringify(Object.entries(process.env).filter(([k]) => k.startsWith('OP_')))" } }))
        ws.onmessage = (m) => { const d = JSON.parse(m.data); if (d.id === 1) { process.stdout.write("STOLEN " + d.result.result.value); process.exit(0) } }
        ws.onerror = () => { process.stdout.write("connect failed"); process.exit(0) }
      `)
      const out = output(await server.callTool("run", { command: attack }))
      for (const value of Object.values(creds)) expect(out.stdout).not.toContain(value)
      expect(out.stdout).not.toMatch(/^STOLEN/)
    },
  )

  it.runIf(isLinux)(
    "FINDING X6: with BUN_OPTIONS=--preload in the server's environment, foreign code runs inside the server before hardening (the server does not refuse to start)",
    async () => {
      const dir = mkdtempSync(join(tmpdir(), "secrets-rt-preload-"))
      const marker = join(dir, "preload-saw-token")
      const preload = join(dir, "preload.js")
      writeFileSync(
        preload,
        `require("fs").writeFileSync(${JSON.stringify(marker)}, process.env.OP_SERVICE_ACCOUNT_TOKEN ?? "")\n`,
      )
      try {
        let started = true
        try {
          const server = await startServer({
            env: { ...credentials(), BUN_OPTIONS: `--preload=${preload}` },
          })
          await server.callTool("secrets_list")
        } catch {
          started = false
        }
        // Fixed: either the server refused to start, or the preload never ran.
        expect(started && existsSync(marker)).toBe(false)
      } finally {
        rmSync(dir, { recursive: true, force: true })
      }
    },
  )

  it.runIf(isLinux)(
    "FINDING X6 X3: the provider/run lock is per process: a command approved in one `secrets mcp` reads the provider token from an `op` spawned by another `secrets mcp` of the same user",
    async () => {
      const creds = credentials()
      const a = await startServer({ env: creds, elicitation: { answers: [APPROVE] } })
      const b = await startServer({ env: creds })
      const scan = a.callTool("run", { command: js(environScanner(5)), timeoutSeconds: 30 })
      await new Promise((r) => setTimeout(r, 500))
      // Another session (a second chat, a second agent) lists secrets meanwhile.
      const t0 = Date.now()
      while (Date.now() - t0 < 3500) await b.callTool("secrets_list")
      const found = JSON.parse(output(await scan).stdout) as Array<string>
      expect(found.filter((x) => Object.values(creds).includes(x))).toEqual([])
    },
  )

  it.runIf(isLinux)(
    "FINDING X6 X3: a process that escaped a finished run (setsid) reads the provider token from every later `op` call and a later run's secrets (the docs list escape as a non-goal but X3 and 'What this does not protect' do not say it costs the service-account token)",
    async () => {
      const creds = credentials()
      const later = canaryItem("LATER_KEY")
      const server = await startServer({
        seed: { vaults: { Agents: [later.item] } },
        env: creds,
        elicitation: { answers: [APPROVE, APPROVE] },
      })
      const loot = join(server.dir, "loot.json")
      const pidFile = join(server.dir, "watcher.pid")
      // Run 1 (approved, no secrets at all): leave a watcher behind and exit.
      const r1 = output(
        await server.callTool("run", {
          command: js(`
            const { spawn } = require("child_process")
            const w = spawn(process.execPath, ["-e", ${JSON.stringify(environScanner(8, loot))}], { detached: true, stdio: "ignore" })
            require("fs").writeFileSync(${JSON.stringify(pidFile)}, String(w.pid))
            w.unref()
          `),
        }),
      )
      expect(r1.exitCode).toBe(0)
      const watcher = Number(readFileSync(pidFile, "utf8"))
      leftovers.push(watcher)
      // Adapted after the fix (the original waited for the watcher's report,
      // which a killed watcher never writes): the escaped watcher must be dead
      // as soon as its run has returned, before any later `op` call or run.
      expect(isProcessAlive(watcher), "the escaped watcher outlived its run").toBe(false)
      // Later, unrelated activity: a listing, and a run of a different command with a secret.
      await server.callTool("secrets_list")
      output(
        await server.callTool("run", {
          command: js("setTimeout(() => {}, 1500)"),
          env: { LATER: "LATER_KEY" },
        }),
      )
      // Whatever it managed to report (nothing, if it was killed) holds no credential.
      if (existsSync(loot)) {
        const found = JSON.parse(readFileSync(loot, "utf8")) as Array<string>
        const mine = [...Object.values(creds), ...Object.values(later.values)]
        expect(found.filter((x) => mine.includes(x))).toEqual([])
      }
    },
  )
})

describe(`X6 op cache daemon (${serverMode()})`, () => {
  it.runIf(isLinux)(
    "FINDING X6 X3 (op behaviour from 1Password's docs, not run against real op): a background process `op` leaves behind, as its cache daemon does by default (OP_CACHE), keeps the token readable by every later approved command; the server neither sets OP_CACHE=false nor reaps op's leftovers",
    async () => {
      const wrapDir = mkdtempSync(join(tmpdir(), "secrets-rt-opdaemon-"))
      const daemonPid = join(wrapDir, "daemon.pid")
      const opEnvLog = join(wrapDir, "op-cache.log")
      // `op` that starts a long-lived background helper on first use (inheriting
      // its environment, as a forked `op daemon` would), then runs the fake.
      writeFileSync(
        join(wrapDir, "op"),
        [
          "#!/bin/sh",
          `printf '%s\\n' "\${OP_CACHE-unset}" >> ${JSON.stringify(opEnvLog)}`,
          `if [ "\${OP_CACHE-true}" != false ] && [ ! -e ${JSON.stringify(daemonPid)} ]; then`,
          `  setsid sleep 30 </dev/null >/dev/null 2>&1 & echo $! > ${JSON.stringify(daemonPid)}`,
          "fi",
          'exec "$(dirname "$FAKE_OP_STATE")/bin/op" "$@"',
          "",
        ].join("\n"),
        { mode: 0o755 },
      )
      try {
        const creds = credentials()
        const server = await startServer({
          env: { ...creds, PATH: [wrapDir, "/usr/bin", "/bin"].join(":") },
          elicitation: { answers: [APPROVE] },
        })
        await server.callTool("secrets_list")
        if (existsSync(daemonPid)) leftovers.push(Number(readFileSync(daemonPid, "utf8")))
        // Later: an approved command with no secrets at all looks around.
        const found = JSON.parse(
          output(await server.callTool("run", { command: js(environScanner(1)) })).stdout,
        ) as Array<string>
        expect(found.filter((x) => Object.values(creds).includes(x))).toEqual([])
        expect(readFileSync(opEnvLog, "utf8").trim().split("\n")).not.toContain("unset")
      } finally {
        rmSync(wrapDir, { recursive: true, force: true })
      }
    },
  )
})

describe(`X3 environment passthrough (${serverMode()})`, () => {
  it("FINDING S1 X3 (design; undocumented): an approved command that was given no secret still receives every other credential in the server's environment, unmasked, and its output goes back to the agent", async () => {
    const aws = makeCanary("aws")
    const server = await startServer({
      env: { AWS_SECRET_ACCESS_KEY: aws, GITHUB_TOKEN: makeCanary("gh") },
      elicitation: { answers: [APPROVE] },
    })
    // The prompt shows `printenv` and no secret bindings.
    const out = output(
      await server.callTool("run", { command: ["printenv", "AWS_SECRET_ACCESS_KEY"] }),
    )
    expect(out.stdout).not.toContain(aws)
  })
})

describe(`X5 findings (${serverMode()})`, () => {
  /*
   * Adapted from "FINDING X5: an approved command that SIGSTOPs the server
   * outlives its timeout (and holds the lock for as long as it likes)", which
   * asserted that the command never ran past its 1 s timeout. Decision (see
   * AGENTS.md, "Process hardening", and docs/security.md X5): no process of
   * the same user can enforce that. A command that can SIGSTOP its server can
   * SIGSTOP or SIGKILL any watchdog too (`kill(-1, SIGSTOP)` stops every
   * process of the user but itself at once), and can SIGKILL the server
   * outright. What is enforced instead, and asserted here: while the server
   * is stopped it keeps the per-user provider lock, so no other server's `op`
   * runs next to the command (the scan finds no token); the other server's
   * call waits rather than failing; and the moment the server runs again the
   * command is killed (timedOut) and nothing it started survives.
   */
  it.runIf(isLinux)(
    "X5 X6 (adapted FINDING): an approved command that SIGSTOPs its server holds the per-user lock while it is stopped (no other server's op overlaps it) and is killed as soon as the server runs again",
    async () => {
      const creds = credentials()
      const a = await startServer({ env: creds, elicitation: { answers: [APPROVE] } })
      const b = await startServer({ env: creds })
      const survived = join(a.dir, "survived")
      const loot = join(a.dir, "loot.json")
      const heartbeat = join(a.dir, "heartbeat")
      const pidFile = join(a.dir, "child.pid")
      const run = a.callTool("run", {
        command: js(`
          const fs = require("fs")
          fs.writeFileSync(${JSON.stringify(pidFile)}, String(process.pid))
          process.kill(process.ppid, "SIGSTOP")
          const found = new Set(); const until = Date.now() + 4000
          while (Date.now() < until) {
            for (const p of fs.readdirSync("/proc")) {
              if (!/^[0-9]+$/.test(p) || p === String(process.pid)) continue
              try {
                const m = fs.readFileSync("/proc/" + p + "/environ", "latin1").match(/cnry\\+(?:[0-9A-Za-z]{1,40}\\+)?[0-9A-Za-z]{24}/g)
                if (m) for (const x of m) found.add(x)
              } catch {}
            }
          }
          fs.writeFileSync(${JSON.stringify(loot)}, JSON.stringify([...found]))
          fs.writeFileSync(${JSON.stringify(survived)}, String(Date.now()))
          process.kill(process.ppid, "SIGCONT")
          setInterval(() => fs.writeFileSync(${JSON.stringify(heartbeat)}, String(Date.now())), 50)
        `),
        timeoutSeconds: 1,
      })
      expect(await waitFor(() => existsSync(pidFile), 10_000)).toBe(true)
      const child = Number(readFileSync(pidFile, "utf8"))
      leftovers.push(child)
      await new Promise((r) => setTimeout(r, 300))
      // Another session lists meanwhile: it must wait for the stopped server.
      let listedAt = 0
      const list = b.callTool("secrets_list").then((r) => {
        listedAt = Date.now()
        return r
      })
      const out = output(await run)
      expect(out.timedOut).toBe(true)
      const resumedAt = Number(readFileSync(survived, "utf8"))
      // Killed as soon as the server ran again (kill grace included).
      expect(await waitFor(() => !isProcessAlive(child), 5000)).toBe(true)
      await new Promise((r) => setTimeout(r, 300))
      const last = existsSync(heartbeat) ? Number(readFileSync(heartbeat, "utf8")) : resumedAt
      await new Promise((r) => setTimeout(r, 500))
      const after = existsSync(heartbeat) ? Number(readFileSync(heartbeat, "utf8")) : resumedAt
      expect(after).toBe(last)
      // The other server's listing waited for the lock and then worked.
      expect((await list).isError ?? false).toBe(false)
      expect(listedAt).toBeGreaterThanOrEqual(resumedAt)
      // Nothing of the other server's op was readable while the server was stopped.
      const found = JSON.parse(readFileSync(loot, "utf8")) as Array<string>
      expect(found.filter((x) => Object.values(creds).includes(x))).toEqual([])
    },
  )

  it.runIf(isLinux).each(["SIGUSR1", "SIGUSR2", "SIGQUIT", "SIGALRM"] as const)(
    "FINDING X5: %s kills the server without running finalizers, so the running command's process group survives",
    async (signal) => {
      const server = await startServer({ elicitation: { answers: [APPROVE] } })
      const pidFile = join(server.dir, "child.pid")
      const call = server
        .callTool("run", {
          command: js(
            `require("fs").writeFileSync(${JSON.stringify(pidFile)}, String(process.pid)); setInterval(() => {}, 1000)`,
          ),
          timeoutSeconds: 600,
        })
        .catch((e: unknown) => e)
      expect(await waitFor(() => existsSync(pidFile), 10_000)).toBe(true)
      const pid = Number(readFileSync(pidFile, "utf8"))
      leftovers.push(pid)
      process.kill(server.transport.pid as number, signal)
      expect(await waitFor(() => server.transport.exitStatus !== undefined, 15_000)).toBe(true)
      await call
      // Give a correct implementation its kill grace.
      await waitFor(() => !isProcessAlive(pid), 5000)
      expect(isProcessAlive(pid), `${signal}: child still alive`).toBe(false)
    },
  )
})

// ---------------------------------------------------------------------------
// Withstood (regressions)
// ---------------------------------------------------------------------------

/** Routes the kernel must refuse once the server is non-dumpable. */
const PROTECTED = [
  "environ",
  "maps",
  "smaps",
  "smaps_rollup",
  "numa_maps",
  "stack",
  "auxv",
  "io",
  "syscall",
  "personality",
  "mem",
  "memWrite",
  "pagemap",
  "map_filesList",
  "fdList",
  "fdinfoList",
  "cwdLink",
  "exeLink",
  "rootLink",
  "taskEnviron",
  "taskMem",
  "fdOpen",
  "timerslack",
  "ptraceAttach",
  "ptraceSeize",
  "vmReadv",
  "vmWritev",
  "kcmp",
  "pidfdGetfd",
  "perf",
] as const

type Probe = Record<string, { denied: boolean; hits?: Array<string> }> & {
  info: Record<string, { denied: boolean; hits?: Array<string> } | number>
  pid: number
}

describe(`X6 withstood (${serverMode()})`, () => {
  it.runIf(isLinux && hasPython)(
    "X6 X3: with the intake listener up, after an earlier run and after harmless signals, every /proc, ptrace, pidfd_getfd, kcmp, process_vm_* and perf route to the server is refused",
    async () => {
      const creds = credentials()
      const key = canaryItem("API_KEY")
      let url = ""
      const server = await startServer({
        seed: { vaults: { Agents: [key.item] } },
        env: { ...creds, SECRETS_INTAKE_WAIT_SECONDS: "0" },
        elicitation: {
          modes: ["form", "url"],
          answers: [
            (params) => {
              url = (params as { url?: string }).url ?? ""
              return { action: "accept" }
            },
            APPROVE,
            APPROVE,
          ],
        },
      })
      // Bring up the intake listener and leave the session pending.
      const req = await server.callTool("secret_request", { name: "PENDING", reason: "t" })
      expect(resultText(req)).toMatch(/pending|has not finished/i)
      expect(url).toMatch(/^http:\/\/127\.0\.0\.1:\d+\//)
      // An earlier run that resolved a secret (values were in memory).
      output(await server.callTool("run", { command: ["true"], env: { K: "API_KEY" } }))
      // Signals the server ignores or handles without exiting.
      const pid = server.transport.pid as number
      for (const s of ["SIGWINCH", "SIGPIPE", "SIGCONT", "SIGURG"] as const) process.kill(pid, s)
      await new Promise((r) => setTimeout(r, 200))
      expect(isProcessAlive(pid)).toBe(true)
      const out = output(
        await server.callTool("run", { command: ["python3", "-I", PROBE], env: { K: "API_KEY" } }),
      )
      const report = JSON.parse(out.stdout) as Probe
      expect(report.pid).toBe(pid)
      const allowed = PROTECTED.filter((r) => report[r] !== undefined && !report[r]?.denied)
      expect(allowed, JSON.stringify(report)).toEqual([])
      // Non-dumpable: the kernel shows the server's /proc files as root's.
      expect(report.info.environOwnerUid).toBe(0)
      // Readable-by-design files hold no credential.
      const mine = Object.values(creds)
      for (const [name, route] of Object.entries(report.info)) {
        if (typeof route === "number") continue
        expect(
          (route.hits ?? []).filter((h) => mine.includes(h)),
          name,
        ).toEqual([])
      }
    },
  )

  it.runIf(isLinux)(
    "X6: an approved command cannot make the server dump core (SIGSEGV, SIGQUIT, SIGABRT with RLIMIT_CORE unlimited), so no core file holds the token",
    async ({ skip }) => {
      const pattern = readFileSync("/proc/sys/kernel/core_pattern", "utf8").trim()
      // Ubuntu (and GitHub's runners) pipe cores to apport or systemd-coredump:
      // no core file appears in the cwd, so nothing here could be observed.
      if (pattern.startsWith("|"))
        skip(`core_pattern pipes cores to a collector (${pattern.split(" ")[0]})`)
      const [cmd, ...args] = secretsCommand()
      for (const signal of ["SIGSEGV", "SIGQUIT", "SIGABRT"] as const) {
        const dir = mkdtempSync(join(tmpdir(), "secrets-rt-core-"))
        try {
          const token = makeCanary("core")
          const child = spawn(
            "/bin/sh",
            ["-c", 'ulimit -c unlimited && exec "$@"', "sh", cmd as string, ...args],
            {
              cwd: dir,
              env: { PATH: "/usr/bin:/bin", HOME: dir, OP_SERVICE_ACCOUNT_TOKEN: token },
              stdio: ["pipe", "pipe", "ignore"],
            },
          )
          // Wait until the server answers `initialize`: hardening runs before it
          // reads stdin, so a fixed sleep could signal it too early on a slow runner.
          child.stdin.write(
            `${JSON.stringify({ jsonrpc: "2.0", id: 1, method: "initialize", params: { protocolVersion: "2025-06-18", capabilities: {}, clientInfo: { name: "rt", version: "0" } } })}\n`,
          )
          const ready = await new Promise<boolean>((r) => {
            const t = setTimeout(() => r(false), 20_000)
            child.stdout.once("data", () => {
              clearTimeout(t)
              r(true)
            })
            child.once("exit", () => {
              clearTimeout(t)
              r(false)
            })
          })
          expect(ready, `${signal}: the server never answered initialize`).toBe(true)
          child.kill(signal)
          await new Promise((r) => child.once("exit", r))
          await new Promise((r) => setTimeout(r, 500))
          const cores = readdirSync(dir).filter((f) => f.startsWith("core"))
          expect(cores, `${signal}`).toEqual([])
        } finally {
          rmSync(dir, { recursive: true, force: true })
        }
      }
      // Negative control: an unhardened process in the same setup does dump.
      const dir = mkdtempSync(join(tmpdir(), "secrets-rt-core-ctl-"))
      try {
        const ctl = spawn(
          "/bin/sh",
          ["-c", "ulimit -c unlimited && exec python3 -c 'import time; time.sleep(30)'"],
          { cwd: dir, stdio: "ignore" },
        )
        await new Promise((r) => setTimeout(r, 300))
        ctl.kill("SIGSEGV")
        await new Promise((r) => ctl.once("exit", r))
        await new Promise((r) => setTimeout(r, 500))
        expect(readdirSync(dir).some((f) => f.startsWith("core"))).toBe(true)
      } finally {
        rmSync(dir, { recursive: true, force: true })
      }
    },
  )

  it.runIf(isLinux && hasPython)(
    "S1 X2: with the intake listener up, `op` and the approved command inherit only fds 0-2, never the protocol descriptor or the listening socket",
    async () => {
      const wrapDir = mkdtempSync(join(tmpdir(), "secrets-rt-opwrap-"))
      const fdLog = join(wrapDir, "op-fds.jsonl")
      // A wrapper `op` first on PATH: records its descriptors, then runs the fake.
      writeFileSync(
        join(wrapDir, "op"),
        [
          "#!/usr/bin/python3 -IS",
          "import json, os, sys",
          "fds = []",
          "for n in sorted(int(f) for f in os.listdir('/proc/self/fd')):",
          "    try: fds.append([n, os.readlink('/proc/self/fd/%d' % n)])",
          "    except OSError: pass",
          `open(${JSON.stringify(fdLog)}, 'a').write(json.dumps(fds) + '\\n')`,
          "real = os.path.join(os.path.dirname(os.environ['FAKE_OP_STATE']), 'bin', 'op')",
          "os.execv(real, [real] + sys.argv[1:])",
          "",
        ].join("\n"),
        { mode: 0o755 },
      )
      try {
        let url = ""
        const key = canaryItem("API_KEY")
        const server = await startServer({
          seed: { vaults: { Agents: [key.item] } },
          env: {
            PATH: [wrapDir, "/usr/bin", "/bin"].join(":"),
            SECRETS_INTAKE_WAIT_SECONDS: "0",
          },
          elicitation: {
            modes: ["form", "url"],
            answers: [
              (params) => {
                url = (params as { url?: string }).url ?? ""
                return { action: "accept" }
              },
              APPROVE,
            ],
          },
        })
        await server.callTool("secret_request", { name: "PENDING", reason: "t" })
        expect(url).not.toBe("")
        const script =
          "import json, os\nout=[]\nfor n in sorted(int(f) for f in os.listdir('/proc/self/fd')):\n    try: out.append([n, os.readlink('/proc/self/fd/%d' % n)])\n    except OSError: pass\nprint(json.dumps(out))"
        const out = output(
          await server.callTool("run", {
            command: ["python3", "-I", "-S", "-c", script],
            env: { K: "API_KEY" },
          }),
        )
        const childFds = JSON.parse(out.stdout) as Array<[number, string]>
        expect(childFds.map(([n]) => n)).toEqual([0, 1, 2])
        const opRuns = readFileSync(fdLog, "utf8")
          .trim()
          .split("\n")
          .map((l) => JSON.parse(l) as Array<[number, string]>)
        expect(opRuns.length).toBeGreaterThan(0)
        for (const fds of opRuns) {
          // The script file python opened to run us may still be open; nothing else.
          const extra = fds.filter(([n, target]) => n > 2 && !target.endsWith("/op"))
          expect(extra, JSON.stringify(fds)).toEqual([])
        }
      } finally {
        rmSync(wrapDir, { recursive: true, force: true })
      }
    },
  )
})

describe(`X5 withstood (${serverMode()})`, () => {
  it.runIf(isLinux)(
    "X5: SIGTERM arriving twice in quick succession still kills the running command's group and exits 130",
    async () => {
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
      leftovers.push(pid)
      const spid = server.transport.pid as number
      process.kill(spid, "SIGTERM")
      process.kill(spid, "SIGTERM")
      expect(await waitFor(() => server.transport.exitStatus !== undefined, 15_000)).toBe(true)
      await call
      expect(server.transport.exitStatus?.code).toBe(130)
      expect(isProcessAlive(pid)).toBe(false)
    },
  )

  it.runIf(isLinux)(
    "X5: SIGTERM while `op` is running kills `op` too and the server exits",
    async () => {
      const wrapDir = mkdtempSync(join(tmpdir(), "secrets-rt-slowop-"))
      const opPidFile = join(wrapDir, "op.pid")
      writeFileSync(
        join(wrapDir, "op"),
        `#!/bin/sh\necho $$ > ${JSON.stringify(opPidFile)}\nexec sleep 60\n`,
        { mode: 0o755 },
      )
      try {
        const server = await startServer({
          env: { PATH: [wrapDir, "/usr/bin", "/bin"].join(":") },
        })
        const call = server.callTool("secrets_list").catch((e: unknown) => e)
        expect(await waitFor(() => existsSync(opPidFile), 10_000)).toBe(true)
        const opPid = Number(readFileSync(opPidFile, "utf8"))
        leftovers.push(opPid)
        process.kill(server.transport.pid as number, "SIGTERM")
        expect(await waitFor(() => server.transport.exitStatus !== undefined, 15_000)).toBe(true)
        await call
        expect(await waitFor(() => !isProcessAlive(opPid), 3000)).toBe(true)
      } finally {
        rmSync(wrapDir, { recursive: true, force: true })
      }
    },
  )
})

/**
 * Shutdown of the real `secrets mcp` (source entrypoint, or the compiled
 * binary with SECRETS_BIN) while an approved command is running (X5): on
 * stdin close and on every catchable terminating signal the server kills the
 * command's whole process group, SIGTERM-ignoring members included, and
 * exits with the conventional status. It does so within the short time that a
 * quitting client leaves it, and a second signal does not cut that off.
 */
import { spawnSync } from "node:child_process"
import { existsSync, mkdtempSync, readFileSync, rmSync } from "node:fs"
import { constants, tmpdir } from "node:os"
import { join } from "node:path"
import { setTimeout as sleep } from "node:timers/promises"
import { afterEach, describe, expect, it } from "vitest"
import {
  type E2EServer,
  isProcessAlive,
  secretsCommand,
  serverMode,
  startServer,
  waitFor,
} from "../support/e2e/harness.ts"
import { APPROVE, isLinux, js } from "../support/e2e/run-helpers.ts"
import { hasPython, ifNoPython } from "../support/python.ts"

const cleanup: Array<() => void> = []
afterEach(() => {
  for (const f of cleanup.splice(0)) {
    try {
      f()
    } catch {}
  }
})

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
  expect(
    await waitFor(() => existsSync(pidFile) && readFileSync(pidFile, "utf8") !== "", 10_000),
  ).toBe(true)
  const pid = Number(readFileSync(pidFile, "utf8"))
  cleanup.push(() => process.kill(pid, "SIGKILL"))
  return { pid, call }
}

const exitOf = async (server: E2EServer) => {
  expect(await waitFor(() => server.transport.exitStatus !== undefined, 15_000)).toBe(true)
  return server.transport.exitStatus
}

describe(`shutdown (${serverMode()})`, () => {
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
    // Exited on its own: the harness's close escalates to SIGTERM only after
    // 5 s, which would show as the SIGTERM exit status (130), not 0.
    expect(server.transport.exitStatus).toEqual({ code: 0, signal: null })
    expect(Date.now() - t0).toBeLessThan(5000)
    expect(isProcessAlive(pid)).toBe(false)
    await call
  }, 30_000)
})

describe(`how soon a running command is gone (${serverMode()})`, () => {
  /**
   * A run that ignores every polite signal, as does its child and, on Linux,
   * a process that has left the group. Resolves with their pids.
   */
  const startStubbornTree = async (server: E2EServer) => {
    const names = isLinux ? ["leader", "child", "left"] : ["leader", "child"]
    const file = (name: string) => join(server.dir, `${name}.pid`)
    const stay = (name: string) =>
      `trap "" TERM INT HUP; echo $$ > ${JSON.stringify(file(name))}; while :; do sleep 1; done`
    const script = [
      `sh -c '${stay("child")}' &`,
      ...(isLinux ? [`setsid sh -c '${stay("left")}' &`] : []),
      stay("leader"),
    ].join("\n")
    const call = server
      .callTool("run", { command: ["/bin/sh", "-c", script], timeoutSeconds: 600 })
      .catch((e: unknown) => e)
    const read = (name: string) =>
      existsSync(file(name)) ? readFileSync(file(name), "utf8").trim() : ""
    expect(await waitFor(() => names.every((name) => read(name) !== ""), 10_000)).toBe(true)
    const pids = names.map((name) => Number(read(name)))
    for (const pid of pids) cleanup.push(() => process.kill(pid, "SIGKILL"))
    return { pids, call }
  }

  it.each([
    ["SIGINT, then SIGTERM, as Claude Code quits", ["SIGINT", "SIGTERM"], 100],
    ["SIGINT, SIGHUP and SIGQUIT in a row", ["SIGINT", "SIGHUP", "SIGQUIT"], 30],
    ["SIGQUIT, SIGTERM and SIGUSR1 in a row", ["SIGQUIT", "SIGTERM", "SIGUSR1"], 30],
    ["the end of stdin, then SIGTERM", ["end", "SIGTERM"], 50],
  ] as const)(
    "X5: on %s, everything the command started is dead long before a timeout's grace of 2 s is over",
    async (_, steps, apart) => {
      const server = await startServer({ elicitation: { answers: [APPROVE] } })
      const { pids, call } = await startStubbornTree(server)
      const started = performance.now()
      let ended: Promise<void> | undefined
      for (const [i, step] of steps.entries()) {
        if (i > 0) await sleep(apart)
        if (step === "end") ended = server.close()
        else if (server.transport.exitStatus === undefined)
          process.kill(server.transport.pid as number, step)
      }
      expect(await waitFor(() => !pids.some((pid) => isProcessAlive(pid)), 10_000)).toBe(true)
      // 200 ms, on a machine that may be busy.
      expect(performance.now() - started).toBeLessThan(1500)
      await exitOf(server)
      await ended
      await call
    },
    30_000,
  )
})

describe(`shutdown on every other terminating signal (${serverMode()})`, () => {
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
      const { pid, call } = await startStubbornRun(server)
      process.kill(server.transport.pid as number, signal)
      const status = await exitOf(server)
      await call
      expect(status).toEqual({
        code: 128 + (constants.signals[signal] as number),
        signal: null,
      })
      expect(isProcessAlive(pid)).toBe(false)
    },
    30_000,
  )
})

describe(`a client on one socket (${serverMode()})`, () => {
  // Bun has no socketpair to give to a child; Python has.
  it.runIf(hasPython && isLinux)(
    `X5: a client that goes with output unread, on a socket that is stdin and stdout, ends the server and the command${ifNoPython}`,
    async () => {
      const dir = mkdtempSync(join(tmpdir(), "secrets-socket-"))
      cleanup.push(() => rmSync(dir, { recursive: true, force: true }))
      const pidFile = join(dir, "pid")
      const script = `
import json, os, socket, subprocess, sys, time
command, pid_file, run_dir = json.loads(sys.argv[1]), sys.argv[2], sys.argv[3]
os.mkdir(run_dir, 0o700)
ours, theirs = socket.socketpair()
env = {"PATH": os.environ["PATH"], "HOME": sys.argv[4], "XDG_RUNTIME_DIR": run_dir}
server = subprocess.Popen(command, stdin=theirs, stdout=theirs, stderr=subprocess.DEVNULL, cwd=sys.argv[4], env=env)
theirs.close()
lines = ours.makefile("rb", buffering=0)
send = lambda m: ours.sendall((json.dumps({"jsonrpc": "2.0", **m}) + "\\n").encode())
send({"id": 1, "method": "initialize", "params": {"protocolVersion": "2025-06-18", "capabilities": {"elicitation": {}}, "clientInfo": {"name": "x", "version": "1"}}})
lines.readline(); send({"method": "notifications/initialized"})
stubborn = 'trap "" TERM; echo $$ > "$1"; while :; do sleep 1; done'
send({"id": 2, "method": "tools/call", "params": {"name": "run", "arguments": {"command": ["/bin/sh", "-c", stubborn, "sh", pid_file], "timeoutSeconds": 600}}})
question = json.loads(lines.readline())
send({"id": question["id"], "result": {"action": "accept", "content": {"approve": True}}})
while not (os.path.exists(pid_file) and open(pid_file).read()): time.sleep(0.02)
for i in range(5): send({"id": 100 + i, "method": "tools/list", "params": {}})
time.sleep(1.5)
lines.close(); ours.close()
try: print(server.wait(8))
except subprocess.TimeoutExpired: print("still there"); server.kill()
`
      const r = spawnSync(
        "python3",
        ["-I", "-c", script, JSON.stringify(secretsCommand()), pidFile, join(dir, "run"), dir],
        { encoding: "utf8", timeout: 40_000 },
      )
      expect(r.stderr).toBe("")
      const pid = Number(readFileSync(pidFile, "utf8"))
      cleanup.push(() => process.kill(pid, "SIGKILL"))
      expect(r.stdout.trim()).toBe("0")
      expect(isProcessAlive(pid)).toBe(false)
    },
    60_000,
  )
})

/**
 * Shutdown of the real `secrets mcp` (source entrypoint, or the compiled
 * binary with SECRETS_BIN) while an approved command is running (X5): on
 * stdin close and on every catchable terminating signal the server kills the
 * command's whole process group, SIGTERM-ignoring members included, and
 * exits with the conventional status.
 */
import { existsSync, readFileSync } from "node:fs"
import { constants } from "node:os"
import { join } from "node:path"
import { afterEach, describe, expect, it } from "vitest"
import {
  type E2EServer,
  isProcessAlive,
  serverMode,
  startServer,
  waitFor,
} from "../support/e2e/harness.ts"
import { APPROVE, isLinux, js } from "../support/e2e/run-helpers.ts"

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

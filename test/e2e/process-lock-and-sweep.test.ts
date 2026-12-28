/**
 * The per-user provider/run lock and the descendant sweep (X6, X5) of the
 * real `secrets mcp` (source entrypoint, or the compiled binary with
 * SECRETS_BIN): no `op` call and no other run overlaps a running command, in
 * this server or another of the same user; nothing a run or `op` leaves
 * behind survives until the next operation.
 *
 * The harness gives the servers of each test a private lock directory of
 * their own (`XDG_RUNTIME_DIR`); the cross-server tests below pass theirs
 * explicitly so that the sharing they depend on is visible. Every credential
 * is a canary, so the harness's scan of every byte the server wrote also
 * fails a test whose attack worked.
 */
import { spawn } from "node:child_process"
import {
  chmodSync,
  existsSync,
  mkdirSync,
  mkdtempSync,
  readFileSync,
  renameSync,
  rmSync,
  symlinkSync,
  writeFileSync,
} from "node:fs"
import { tmpdir } from "node:os"
import { join } from "node:path"
import { afterEach, describe, expect, it } from "vitest"
import {
  canaryItem,
  isProcessAlive,
  resultText,
  serverMode,
  startServer,
  waitFor,
} from "../support/e2e/harness.ts"
import {
  APPROVE,
  credentials,
  isLinux,
  js,
  output,
  sleep,
  writeLocal,
} from "../support/e2e/run-helpers.ts"
import { hasPython, ifNoPython } from "../support/python.ts"

const isUnix = process.platform === "linux" || process.platform === "darwin"

const cleanup: Array<() => void> = []
afterEach(() => {
  for (const f of cleanup.splice(0)) {
    try {
      f()
    } catch {}
  }
})

/** A private (0700) runtime directory, for tests that share one lock between servers explicitly. */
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

describe(`provider/run lock (${serverMode()})`, () => {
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
      // Run A: scan every readable /proc/*/environ (its own included) for canaries for 2.5 s.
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

  it.runIf(hasPython)(
    `X6: an operation waits while another process holds the per-user lock, then proceeds${ifNoPython}`,
    async () => {
      const runtime = privateRuntimeDir()
      const holder = spawn(
        "python3",
        [
          "-I",
          "-c",
          "import fcntl, os, sys\nfd = os.open(sys.argv[1], os.O_RDONLY)\nfcntl.flock(fd, fcntl.LOCK_EX)\nprint('held', flush=True)\nsys.stdin.read()\n",
          runtime,
        ],
        { stdio: ["pipe", "pipe", "inherit"] },
      )
      cleanup.push(() => holder.kill("SIGKILL"))
      await new Promise((r) => holder.stdout.once("data", r))
      const server = await startServer({ env: { XDG_RUNTIME_DIR: runtime } })
      let answered = false
      const call = server.callTool("secrets_list").finally(() => {
        answered = true
      })
      await sleep(1000)
      expect(answered).toBe(false)
      // The holder keeps the lock until its stdin closes.
      holder.stdin.end()
      const r = await call
      expect(r.isError ?? false, resultText(r)).toBe(false)
    },
  )

  it.runIf(isUnix)(
    "X6: after the runtime directory was replaced, as by a logout and a login, a server that ran before and one started since do not overlap, and the old one finds no secret",
    async () => {
      // `now` leads to one of two directories. Moving it is one step: at no
      // moment is there none, which would lead the servers to the real one.
      const parent = privateRuntimeDir()
      for (const name of ["before", "after"]) {
        mkdirSync(join(parent, name, "run"), { recursive: true, mode: 0o700 })
        chmodSync(join(parent, name, "run"), 0o700)
      }
      const point = (name: string) => {
        symlinkSync(name, join(parent, "next"))
        renameSync(join(parent, "next"), join(parent, "now"))
      }
      point("before")
      const env = { XDG_RUNTIME_DIR: join(parent, "now", "run") }
      const start = () =>
        startServer({ env, providers: ["local"], elicitation: { answers: [APPROVE] } })
      const old = await start()
      await writeLocal(old, "KEPT")
      expect(resultText(await old.callTool("secrets_list"))).toContain("KEPT")
      point("after")
      const late = await start()
      const log = join(parent, "log")
      const turn = (who: string) => ({
        command: ["/bin/sh", "-c", `echo ${who} >> ${log}; sleep 1.5; echo ${who} >> ${log}`],
      })
      const first = late.callTool("run", turn("late"))
      expect(await waitFor(() => existsSync(log), 10_000)).toBe(true)
      const second = old.callTool("run", turn("old"))
      expect(output(await first).exitCode).toBe(0)
      expect(output(await second).exitCode).toBe(0)
      expect(readFileSync(log, "utf8").trim().split("\n")).toEqual(["late", "late", "old", "old"])
      expect(resultText(await old.callTool("secrets_list"))).not.toContain("KEPT")
      const gone = await old.callTool("run", { command: ["true"], env: { KEY: "KEPT" } })
      expect(gone.isError).toBe(true)
      expect(resultText(gone)).toContain("Secret KEPT was not found")
    },
    60_000,
  )
})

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
    "X5: a run that leaves a background process answers when it is dead, not after the grace before SIGKILL",
    async () => {
      const server = await startServer({ elicitation: { answers: [APPROVE, APPROVE, APPROVE] } })
      const took: Array<number> = []
      for (let i = 0; i < 3; i++) {
        const started = performance.now()
        const r = output(
          await server.callTool("run", {
            command: ["/bin/sh", "-c", "sleep 60 </dev/null >/dev/null 2>&1 & exit 3"],
          }),
        )
        took.push(performance.now() - started)
        expect(r.exitCode).toBe(3)
      }
      // The grace is 2 seconds. The fastest of three, so that a busy machine does not count.
      expect(Math.min(...took)).toBeLessThan(2000)
    },
  )

  it.runIf(isUnix)(
    "X5: the result says when something left running was stopped, without naming it, and only then",
    async () => {
      const quiet = "</dev/null >/dev/null 2>&1 &"
      const left = [
        `sleep 61.5 ${quiet} exit 0`,
        // Holds the output open.
        "sleep 61.5 & echo done",
        ...(isLinux ? [`setsid sleep 61.5 ${quiet} exit 0`, `(sleep 61.5 ${quiet}) ; exit 0`] : []),
      ]
      const nothing = ["exit 0", "true & true & exit 0", "sleep 0.1 & wait"]
      const server = await startServer({
        elicitation: { answers: [...left, ...nothing].map(() => APPROVE) },
      })
      const notesOf = async (script: string) =>
        output(await server.callTool("run", { command: ["/bin/sh", "-c", script] })).notes
      for (const script of left) {
        expect(await notesOf(script), script).toEqual([
          "What the command left running in the background was stopped when it ended, as after every run. To use such a process, start it and use it in the same command.",
        ])
      }
      for (const script of nothing) expect(await notesOf(script), script).toEqual([])
    },
    60_000,
  )

  it.runIf(isLinux)(
    "X6 S6: op runs with nothing cached, no debug output and no archived items, whatever the server's environment says, and a background process it leaves behind is killed before the next operation",
    async () => {
      const wrap = mkdtempSync(join(tmpdir(), "secrets-e2e-opwrap-"))
      cleanup.push(() => rmSync(wrap, { recursive: true, force: true }))
      const daemon = join(wrap, "daemon.pid")
      const settings = join(wrap, "settings.log")
      writeFileSync(
        join(wrap, "op"),
        [
          "#!/bin/sh",
          `echo "$OP_CACHE $OP_DEBUG $OP_INCLUDE_ARCHIVE" >> ${JSON.stringify(settings)}`,
          `if [ ! -e ${JSON.stringify(daemon)} ]; then`,
          `  setsid sleep 60 </dev/null >/dev/null 2>&1 & echo $! > ${JSON.stringify(daemon)}`,
          "fi",
          'exec "$(dirname "$FAKE_OP_STATE")/bin/op" "$@"',
          "",
        ].join("\n"),
        { mode: 0o755 },
      )
      const server = await startServer({
        env: {
          ...credentials(),
          PATH: [wrap, "/usr/bin", "/bin"].join(":"),
          OP_CACHE: "true",
          OP_DEBUG: "true",
          OP_INCLUDE_ARCHIVE: "true",
        },
      })
      expect((await server.callTool("secrets_list")).isError ?? false).toBe(false)
      const pid = Number(readFileSync(daemon, "utf8"))
      cleanup.push(() => process.kill(pid, "SIGKILL"))
      expect(isProcessAlive(pid)).toBe(false)
      const each = readFileSync(settings, "utf8").trim().split("\n")
      expect(new Set(each)).toEqual(new Set(["false false false"]))
    },
  )
})

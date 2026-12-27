import { spawnSync } from "node:child_process"
import { join } from "node:path"
import { describe, expect, it } from "vitest"
import { bunExecutable } from "../../test/support/bun.ts"
import { hasPython, ifNoPython } from "../../test/support/python.ts"
import {
  type ClearOps,
  clearWith,
  killPendingFromStatus,
  type ProcInfo,
  parseStat,
} from "./reaper.ts"

const REPO = join(import.meta.dirname, "..", "..")

describe("descendant sweep (X5 X6)", () => {
  it("parses /proc/<pid>/stat with spaces and parentheses in comm", () => {
    expect(parseStat("123 (a b) c)) S 77 123 123 0 -1")).toEqual({ pid: 123, state: "S", ppid: 77 })
    expect(parseStat("9 (x) Z 1 9 9")).toEqual({ pid: 9, state: "Z", ppid: 1 })
    expect(parseStat("garbage")).toBeUndefined()
  })

  it("sees a pending SIGKILL in SigPnd or ShdPnd", () => {
    expect(
      killPendingFromStatus("Name:\tx\nSigPnd:\t0000000000000000\nShdPnd:\t0000000000000100\n"),
    ).toBe(true)
    expect(killPendingFromStatus("SigPnd:\t0000000000000100\n")).toBe(true)
    expect(killPendingFromStatus("SigPnd:\t0000000000000000\nShdPnd:\t0000000000004000\n")).toBe(
      false,
    )
  })

  interface FakeProc {
    readonly pid: number
    ppid: number
    readonly forkOnKill?: number
    readonly unkillable?: boolean
    /** How long it takes to die once killed; until then its children stay its own. */
    readonly diesAfterMs?: number
    /** Forks a copy of itself and exits this many times, each time just after a pass listed it. */
    readonly generations?: number
    /** The scan never lists it. */
    readonly hidden?: boolean
  }

  /**
   * A fake process tree: killing a process makes it a zombie and re-parents
   * its children to the server (pid 1 here); reaping removes a zombie.
   */
  const fakeTree = (initial: Array<FakeProc>) => {
    const procs = new Map<number, FakeProc & { state: string; diesAt?: number }>(
      initial.map((p) => [p.pid, { ...p, state: "S" }]),
    )
    let nextPid = 1000
    let now = 0
    const killed: Array<number> = []
    const die = (p: { readonly pid: number; state: string }) => {
      p.state = "Z"
      for (const c of procs.values()) if (c.ppid === p.pid) c.ppid = 1
    }
    const ops: ClearOps = {
      hasChild: () => {
        for (const p of procs.values()) if ((p.diesAt ?? Infinity) <= now) die(p)
        return [...procs.values()].some((p) => p.ppid === 1)
      },
      children: () => {
        const listed = [...procs.values()].filter((p) => p.ppid === 1 && p.hidden !== true)
        for (const p of listed) {
          if (p.state !== "S" || (p.generations ?? 0) === 0) continue
          die(p)
          const pid = nextPid++
          procs.set(pid, { pid, ppid: 1, state: "S", generations: (p.generations ?? 0) - 1 })
        }
        return listed.map((p): ProcInfo => ({
          pid: p.pid,
          ppid: 1,
          state: p.state,
          killPending: p.state === "S" && p.diesAt !== undefined,
        }))
      },
      kill: (pid) => {
        const p = procs.get(pid)
        if (p === undefined || p.unkillable === true || p.state === "Z") return
        killed.push(pid)
        // A fork that raced the kill: the new child appears under the dying process.
        for (let i = 0; i < (p.forkOnKill ?? 0); i++)
          procs.set(nextPid, { pid: nextPid++, ppid: pid, state: "S" })
        if (p.diesAfterMs === undefined) die(p)
        else p.diesAt = now + p.diesAfterMs
      },
      reap: (pid) => {
        if (procs.get(pid)?.state === "Z") procs.delete(pid)
      },
      sleep: async (ms) => {
        now += ms
      },
      now: () => now,
    }
    return { ops, procs, killed }
  }

  it("X5 X6: peels the tree from the top until nothing is left (double fork, setsid daemons, fork races)", async () => {
    const t = fakeTree([
      { pid: 10, ppid: 1 },
      { pid: 11, ppid: 10, forkOnKill: 2 },
      { pid: 12, ppid: 11 },
      { pid: 13, ppid: 12 },
      { pid: 20, ppid: 1, forkOnKill: 1 },
    ])
    const r = await clearWith(t.ops, 3000)
    expect(r.ok).toBe(true)
    expect(t.procs.size).toBe(0)
    expect(t.killed).toEqual(expect.arrayContaining([10, 11, 12, 13, 20, 1000, 1001, 1002]))
  })

  it("X5 X6: an unkillable descendant makes the sweep fail (the caller then refuses)", async () => {
    const t = fakeTree([
      { pid: 10, ppid: 1 },
      { pid: 11, ppid: 10, unkillable: true },
    ])
    expect(await clearWith(t.ops, 200)).toEqual({ ok: false })
  })

  it("X5 X6: a killed process that is slow to die is waited for, and its children are then killed", async () => {
    const t = fakeTree([
      { pid: 10, ppid: 1, diesAfterMs: 500 },
      { pid: 11, ppid: 10 },
    ])
    expect(await clearWith(t.ops, 3000)).toEqual({ ok: true, killed: 2 })
    expect(t.procs.size).toBe(0)
    // One that outlasts the sweep makes it fail.
    const slower = fakeTree([
      { pid: 10, ppid: 1, diesAfterMs: 5000 },
      { pid: 11, ppid: 10 },
    ])
    expect(await clearWith(slower.ops, 3000)).toEqual({ ok: false })
  })

  it("X5 X6: a killed process that never dies makes the sweep fail, whether or not a scan sees anything under it", async () => {
    const t = fakeTree([{ pid: 10, ppid: 1, diesAfterMs: Infinity }])
    expect(await clearWith(t.ops, 200)).toEqual({ ok: false })
  })

  it("X5 X6: a scan that finds nothing does not end the sweep while the kernel says there is a child", async () => {
    const t = fakeTree([{ pid: 10, ppid: 1, hidden: true }])
    expect(await clearWith(t.ops, 200)).toEqual({ ok: false })
  })

  it("X5 X6: a process that forks and exits before it can be killed is never taken for gone", async () => {
    const t = fakeTree([{ pid: 10, ppid: 1, generations: 5 }])
    expect((await clearWith(t.ops, 3000)).ok).toBe(true)
    expect(t.procs.size).toBe(0)
    const endless = fakeTree([{ pid: 10, ppid: 1, generations: Infinity }])
    expect(await clearWith(endless.ops, 3000)).toEqual({ ok: false })
  })

  it("X5: nothing to do is ok at once", async () => {
    const t = fakeTree([])
    expect(await clearWith(t.ops, 0)).toEqual({ ok: true, killed: 0 })
  })

  /**
   * Runs `code` in a Bun that is hardened as the server is, and returns the
   * JSON it prints. `ends(pid)` waits, without another sweep, until a process
   * is dead: a killed one gets there by itself, one the sweep missed does not.
   * `ranOnAfterOk(start)` says, for a few rounds, whether what `start(file)`
   * started, which writes to `file` for as long as it runs, still did so after
   * a sweep that said that nothing is left.
   */
  const inServer = (code: string, options: { readonly ignoreSigchld?: boolean } = {}) => {
    const r = spawnSync(
      "env",
      [
        ...(options.ignoreSigchld === true ? ["--ignore-signal=CHLD"] : []),
        bunExecutable(),
        "-e",
        `
        const { hardenProcess } = await import("./src/process/harden.ts")
        const op = await import("./src/provider/onepassword/env.ts")
        const { clearDescendants, directChildren, parseStat } = await import("./src/process/reaper.ts")
        const { spawn, spawnSync } = await import("node:child_process")
        const { mkdtempSync, readFileSync, rmSync, statSync, writeFileSync } = await import("node:fs")
        const { tmpdir } = await import("node:os")
        const { join } = await import("node:path")
        const { childSubreaper } = hardenProcess({ isVariable: op.isOnePasswordVariable, isCredential: op.isOnePasswordCredential })
        if (childSubreaper !== true) throw new Error("not a child subreaper")
        const sleep = (ms) => new Promise((r) => setTimeout(r, ms))
        const until = async (done) => {
          for (const end = Date.now() + 10_000; !done(); await sleep(20)) if (Date.now() > end) return false
          return true
        }
        const ends = (pid) => until(() => {
          try { return "ZX".includes(parseStat(readFileSync("/proc/" + pid + "/stat", "latin1")).state) } catch { return true }
        })
        const ranOnAfterOk = async (start) => {
          const out = []
          for (let round = 0; round < 5; round++) {
            const dir = mkdtempSync(join(tmpdir(), "secrets-sweep-"))
            try {
              const file = join(dir, "alive")
              const size = () => statSync(file).size
              writeFileSync(file, "")
              start(file)
              if (!(await until(() => size() > 1))) throw new Error("not started")
              const { ok } = await clearDescendants(1000)
              const before = size()
              await sleep(300)
              out.push(ok && size() !== before)
            } finally {
              // What it started ends without its file.
              rmSync(dir, { recursive: true, force: true })
              await clearDescendants(3000)
            }
          }
          return out
        }
        ${code}
        process.exit(0)
      `,
      ],
      { cwd: REPO, encoding: "utf8", timeout: 60_000 },
    )
    expect(r.status, r.stderr).toBe(0)
    return JSON.parse(r.stdout) as unknown
  }

  describe.runIf(process.platform === "linux")(
    "in Bun, on real processes",
    { timeout: 60_000 },
    () => {
      it("X5 X6 (Bun, Linux): as a child subreaper the real sweep kills a setsid daemon and a double-forked grandchild that left the tree", () => {
        const out = inServer(`
        // A child that starts a setsid daemon and a double-forked grandchild, then exits.
        const out = spawnSync("/bin/sh", ["-c", "setsid sleep 60 </dev/null >/dev/null 2>&1 & echo $!; (sleep 60 </dev/null >/dev/null 2>&1 & echo $!) ; exit 0"], { encoding: "utf8" })
        const pids = out.stdout.trim().split("\\n").map(Number)
        // Both escapees are re-parented to the subreaper.
        const adopted = await until(() => pids.every((pid) => directChildren(process.pid).some((p) => p.pid === pid)))
        const { ok } = await clearDescendants(3000)
        const ended = await Promise.all(pids.map(ends))
        await clearDescendants(3000)
        console.log(JSON.stringify({ adopted, ok, ended, left: directChildren(process.pid).length }))
      `)
        expect(out).toEqual({ adopted: true, ok: true, ended: [true, true], left: 0 })
      })

      it("X5 X6 (Bun, Linux): the child of a process that takes long to die does not outlive the real sweep", () => {
        const out = inServer(`
        // 400 MiB take the kernel a while to free; the parent is not dead before.
        const code = 'const c = require("node:child_process").spawn("sleep", ["60"], { stdio: "ignore" });'
          + 'globalThis.big = Buffer.alloc(400 << 20, 1); console.log(c.pid); setInterval(() => {}, 1000)'
        const parent = spawn(${JSON.stringify(process.execPath)}, ["-e", code], { detached: true, stdio: ["ignore", "pipe", "inherit"] })
        const child = await new Promise((r) => parent.stdout.once("data", (d) => r(Number(String(d)))))
        const { ok } = await clearDescendants(10_000)
        console.log(JSON.stringify({ ok, ended: await ends(child) }))
      `)
        expect(out).toEqual({ ok: true, ended: true })
      })

      it("X5 X6 (Bun, Linux): started with SIGCHLD ignored, the server still learns how its children end and reaps them itself", () => {
        const out = inServer(
          `
        const child = spawn("/bin/sh", ["-c", "sleep 0.1 & exit 3"], { stdio: "ignore" })
        const status = await new Promise((r) => child.once("exit", (code) => r(code)).once("error", () => r("lost")))
        const orphanStays = await until(() => directChildren(process.pid).some((p) => p.state === "Z"))
        const { ok } = await clearDescendants(3000)
        console.log(JSON.stringify({ status, orphanStays, ok }))
      `,
          { ignoreSigchld: true },
        )
        expect(out).toEqual({ status: 3, orphanStays: true, ok: true })
      })

      describe.runIf(hasPython)(`that try to slip past it${ifNoPython}`, () => {
        const never = Array.from({ length: 5 }, () => false)
        // Each process makes the next one and exits, until its file is gone or for 30 s.
        const chain = (next: string) =>
          `import ctypes, mmap, os, signal, sys, time
def alive():
  fd = os.open(sys.argv[1], os.O_WRONLY | os.O_APPEND); os.write(fd, b"."); os.close(fd)
def chain():
  n = 0
  end = time.time() + 30
  while time.time() < end:
    if ${next}: os._exit(0)
    n += 1
    if n % 20 == 0: alive()
  os._exit(0)
`
        const python = (code: string) =>
          `(file) => spawn("python3", ["-c", ${JSON.stringify(code)}, file], { detached: true, stdio: "ignore" }).on("error", () => {})`

        it("X5 X6 (Bun, Linux): a process that forks and exits all the time is dead when the real sweep says so", () => {
          const start = python(`${chain("os.fork()")}chain()`)
          expect(inServer(`console.log(JSON.stringify(await ranOnAfterOk(${start})))`)).toEqual(
            never,
          )
        })

        it("X5 X6 (Bun, Linux): the same under a parent that takes long to die and leaves no zombies", () => {
          // CLONE_PARENT: every process of the chain is a child of the big
          // one, which ignores SIGCHLD, so a scan finds nothing under it.
          const start = python(`${chain("clone(0x8000 | signal.SIGCHLD, 0, 0, 0, 0)")}
libc = ctypes.CDLL(None)
def clone(*args): return libc.syscall({"x86_64": 56, "aarch64": 220}[os.uname().machine], *args)
signal.signal(signal.SIGCHLD, signal.SIG_IGN)
# Small pages, all used, and not the child's: these take the kernel a while to free.
big = mmap.mmap(-1, 400 << 20, flags=mmap.MAP_PRIVATE | mmap.MAP_ANONYMOUS)
big.madvise(mmap.MADV_NOHUGEPAGE)
big.madvise(mmap.MADV_DONTFORK)
for i in range(0, len(big), 4096): big[i] = 1
if os.fork() == 0: chain()
time.sleep(30)`)
          expect(inServer(`console.log(JSON.stringify(await ranOnAfterOk(${start})))`)).toEqual(
            never,
          )
        })

        it("X5 X6 (Bun, Linux): a process whose first thread has ended is killed", () => {
          const start = python(`import ctypes, os, sys, threading, time
def beat():
  for i in range(600):
    fd = os.open(sys.argv[1], os.O_WRONLY | os.O_APPEND); os.write(fd, b"."); os.close(fd)
    time.sleep(0.05)
threading.Thread(target=beat).start()
ctypes.CDLL(None).syscall({"x86_64": 60, "aarch64": 93}[os.uname().machine], 0)`)
          const out = inServer(`
          const file = join(mkdtempSync(join(tmpdir(), "secrets-sweep-")), "alive")
          writeFileSync(file, "")
          const child = (${start})(file)
          const looksDead = await until(() => statSync(file).size > 1 && directChildren(process.pid).some((p) => p.state === "Z"))
          const { ok } = await clearDescendants(3000)
          rmSync(join(file, ".."), { recursive: true, force: true })
          console.log(JSON.stringify({ looksDead, ok }))
        `)
          expect(out).toEqual({ looksDead: true, ok: true })
        })
      })
    },
  )
})

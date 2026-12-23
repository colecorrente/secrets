import { spawnSync } from "node:child_process"
import { join } from "node:path"
import { describe, expect, it } from "vitest"
import { bunExecutable } from "../../test/support/bun.ts"
import {
  type ClearOps,
  clearWith,
  killPendingFromStatus,
  type ProcInfo,
  parseStat,
} from "./reaper.ts"

const REPO = join(import.meta.dirname, "..", "..")
const hasPython = spawnSync("python3", ["-c", "pass"]).status === 0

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
      children: () => {
        for (const p of procs.values()) if ((p.diesAt ?? Infinity) <= now) die(p)
        const parents = new Set([...procs.values()].map((p) => p.ppid))
        const listed = [...procs.values()].filter((p) => p.ppid === 1)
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
          hasChildren: parents.has(p.pid),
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

  it("X5 X6: a killed process that is slow to die is waited for while it has children, which are then killed", async () => {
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

  it("X5: a killed process that never dies and has no children counts as gone", async () => {
    const t = fakeTree([{ pid: 10, ppid: 1, diesAfterMs: Infinity }])
    expect(await clearWith(t.ops, 200)).toEqual({ ok: true, killed: 1 })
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
   */
  const inServer = (code: string) => {
    const r = spawnSync(
      bunExecutable(),
      [
        "-e",
        `
        const { hardenProcess } = await import("./src/process/harden.ts")
        const op = await import("./src/provider/onepassword/env.ts")
        const { clearDescendants, directChildren, parseStat } = await import("./src/process/reaper.ts")
        const { spawn, spawnSync } = await import("node:child_process")
        const { existsSync, mkdtempSync, readFileSync, rmSync } = await import("node:fs")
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

      it.runIf(hasPython)(
        "X5 X6 (Bun, Linux): a process that forks and exits all the time is dead when the real sweep says so",
        () => {
          const out = inServer(`
        // Each generation forks the next and exits. It ends without its directory, or after 30 s.
        const code = 'import os, sys, time\\nn = 0\\nend = time.time() + 30\\nwhile time.time() < end:\\n  if os.fork(): os._exit(0)\\n  n += 1\\n  if n % 20 == 0: open(sys.argv[1], "w").write(str(n))'
        const ranOnAfterOk = []
        // A few times: now and then one is killed even by a sweep that would miss it.
        for (let round = 0; round < 5; round++) {
          const dir = mkdtempSync(join(tmpdir(), "secrets-chain-"))
          try {
            const count = join(dir, "count")
            spawn("python3", ["-c", code, count], { detached: true, stdio: "ignore" })
            if (!(await until(() => existsSync(count)))) throw new Error("not started")
            const { ok } = await clearDescendants(500)
            const before = readFileSync(count, "utf8")
            await sleep(300)
            ranOnAfterOk.push(ok && readFileSync(count, "utf8") !== before)
          } finally {
            rmSync(dir, { recursive: true, force: true })
          }
        }
        console.log(JSON.stringify(ranOnAfterOk))
      `)
          expect(out).toEqual(Array.from({ length: 5 }, () => false))
        },
      )
    },
  )
})

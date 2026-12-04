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

  /**
   * A fake process tree: killing a process makes it a zombie and re-parents
   * its children to the server (pid 1 here); reaping removes a zombie.
   */
  const fakeTree = (
    initial: Array<{ pid: number; ppid: number; forkOnKill?: number; unkillable?: boolean }>,
  ) => {
    const procs = new Map(initial.map((p) => [p.pid, { ...p, state: "S" }]))
    let nextPid = 1000
    let now = 0
    const killed: Array<number> = []
    const ops: ClearOps = {
      children: () =>
        [...procs.values()]
          .filter((p) => p.ppid === 1)
          .map((p): ProcInfo => ({ pid: p.pid, ppid: 1, state: p.state, killPending: false })),
      kill: (pid) => {
        const p = procs.get(pid)
        if (p === undefined || p.unkillable === true) return
        killed.push(pid)
        // A fork that raced the kill: the new child appears under the dying process.
        for (let i = 0; i < (p.forkOnKill ?? 0); i++)
          procs.set(nextPid, { pid: nextPid++, ppid: pid, state: "S" })
        p.state = "Z"
        for (const c of procs.values()) if (c.ppid === pid) c.ppid = 1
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

  it("X5: nothing to do is ok at once", async () => {
    const t = fakeTree([])
    expect(await clearWith(t.ops, 0)).toEqual({ ok: true, killed: 0 })
  })

  it.runIf(process.platform === "linux")(
    "X5 X6 (Bun, Linux): as a child subreaper the real sweep kills a setsid daemon and a double-forked grandchild that left the tree",
    () => {
      const code = `
        const { hardenProcess } = await import("./src/process/harden.ts")
        const op = await import("./src/provider/onepassword/env.ts")
        const { clearDescendants, directChildren } = await import("./src/process/reaper.ts")
        const { spawnSync } = await import("node:child_process")
        const report = hardenProcess({ isVariable: op.isOnePasswordVariable, isCredential: op.isOnePasswordCredential })
        // A child that starts a setsid daemon and a double-forked grandchild, then exits.
        const out = spawnSync("/bin/sh", ["-c", "setsid sleep 60 </dev/null >/dev/null 2>&1 & echo $!; (sleep 60 </dev/null >/dev/null 2>&1 & echo $!) ; exit 0"], { encoding: "utf8" })
        const pids = out.stdout.trim().split("\\n").map(Number)
        await new Promise((r) => setTimeout(r, 200))
        const adopted = directChildren(process.pid).map((p) => p.pid)
        const alive = (pid) => { try { process.kill(pid, 0); return true } catch { return false } }
        const result = await clearDescendants(3000)
        console.log(JSON.stringify({ subreaper: report.childSubreaper, pids, adopted, result, after: pids.filter(alive), left: directChildren(process.pid).length }))
      `
      const r = spawnSync(bunExecutable(), ["-e", code], {
        cwd: REPO,
        encoding: "utf8",
        timeout: 30_000,
      })
      expect(r.status, r.stderr).toBe(0)
      const out = JSON.parse(r.stdout) as {
        subreaper: boolean
        pids: Array<number>
        adopted: Array<number>
        result: { ok: boolean }
        after: Array<number>
        left: number
      }
      expect(out.subreaper).toBe(true)
      expect(out.pids).toHaveLength(2)
      // Both escapees were re-parented to the subreaper...
      expect(out.adopted).toEqual(expect.arrayContaining(out.pids))
      // ...and are gone afterwards, reaped (no zombie children left).
      expect(out.result.ok).toBe(true)
      expect(out.after).toEqual([])
      expect(out.left).toBe(0)
    },
    // A Bun start-up, a 200 ms settle and a sweep bounded at 3 s.
    30_000,
  )
})

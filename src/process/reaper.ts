/**
 * Descendants of the server that outlive a run (X5, X6), Linux.
 *
 * A command can leave processes behind that escape its process group
 * (`setsid`, a double fork, a daemon such as `op`'s cache helper). Without
 * this, such a process keeps running as the same user and reads the provider
 * token from the environment of every later `op` call, and the secrets of
 * every later run.
 *
 * - `harden.ts` makes the server a child subreaper (`PR_SET_CHILD_SUBREAPER`):
 *   an orphaned descendant is re-parented to the server instead of init, so
 *   every process started under the server stays in its tree for as long as
 *   the server lives.
 * - `clearDescendants` runs (under the provider/run lock, `guard/Exclusive.ts`)
 *   before and after every `op` call and every run, when the server has no
 *   legitimate child. It SIGKILLs the server's direct children, reaps them,
 *   and repeats: the children of a killed process are re-parented to the
 *   server, so the tree is peeled top down until it is empty. Only direct
 *   children are ever signalled: a child's PID cannot be reused until the
 *   server reaps it, so there is no PID-reuse race, and a fork in the middle
 *   of a pass only adds a process that a later pass finds.
 * - It is done when a pass finds no child at all. Every descendant has a
 *   direct child above it, and a child that exits stays, as a zombie, until
 *   it is reaped here, so such a pass missed nothing. One that finds only
 *   zombies says less: a process that forks and exits before it can be killed
 *   leaves a zombie where the pass looked and a child where it did not.
 * - A process with SIGKILL pending can no longer run user code (it never
 *   returns to user space), so one in uninterruptible sleep counts as gone,
 *   but only once it has no children: they are re-parented when it is dead,
 *   not when it is killed, and freeing a large memory alone takes a while.
 * - Bounded (`timeoutMs`); if children remain (for example a set-uid
 *   descendant that refuses SIGKILL with EPERM, or a fork bomb that outruns
 *   the passes) the result is `stuck` and the caller refuses to proceed.
 *
 * Not covered: processes outside the server's tree (started through another
 * daemon: `systemd-run --user`, a tmux/screen server, `at`, D-Bus
 * activation), and everything after the server itself is SIGKILLed. On macOS
 * there is no subreaper: only the process group is killed (by the spawner)
 * and this is a no-op.
 */
import { readdirSync, readFileSync } from "node:fs"
import { native, WNOHANG } from "./native.ts"

export interface ProcInfo {
  readonly pid: number
  readonly ppid: number
  /** One-letter state from /proc/<pid>/stat (`Z` zombie, `X` dead, ...). */
  readonly state: string
  /** SIGKILL is pending (it can never run user code again). */
  readonly killPending: boolean
  /** It has children of its own, dead or alive. */
  readonly hasChildren: boolean
}

/** Parse `/proc/<pid>/stat` (comm may contain spaces and parentheses). */
export const parseStat = (
  text: string,
): { pid: number; state: string; ppid: number } | undefined => {
  const open = text.indexOf(" (")
  const close = text.lastIndexOf(")")
  if (open <= 0 || close < open) return undefined
  const pid = Number(text.slice(0, open))
  const rest = text.slice(close + 2).split(" ")
  const state = rest[0] ?? ""
  const ppid = Number(rest[1])
  if (!Number.isSafeInteger(pid) || !Number.isSafeInteger(ppid) || state.length !== 1) {
    return undefined
  }
  return { pid, state, ppid }
}

const SIGKILL_BIT = 1n << 8n // signal 9

/** `SigPnd`/`ShdPnd` in /proc/<pid>/status include SIGKILL. */
export const killPendingFromStatus = (status: string): boolean => {
  for (const line of status.split("\n")) {
    const m = /^(?:SigPnd|ShdPnd):\s*([0-9a-f]+)$/.exec(line)
    if (m?.[1] !== undefined && (BigInt(`0x${m[1]}`) & SIGKILL_BIT) !== 0n) return true
  }
  return false
}

/** Direct children of `parent`, from a scan of /proc. */
export const directChildren = (parent: number): Array<ProcInfo> => {
  const out: Array<Omit<ProcInfo, "hasChildren">> = []
  const parents = new Set<number>()
  let entries: Array<string>
  try {
    entries = readdirSync("/proc")
  } catch {
    return []
  }
  for (const entry of entries) {
    if (!/^[0-9]+$/.test(entry)) continue
    let stat: ReturnType<typeof parseStat>
    try {
      stat = parseStat(readFileSync(`/proc/${entry}/stat`, "latin1"))
    } catch {
      continue // exited meanwhile
    }
    if (stat === undefined) continue
    parents.add(stat.ppid)
    if (stat.ppid !== parent) continue
    let killPending = false
    try {
      killPending = killPendingFromStatus(readFileSync(`/proc/${entry}/status`, "latin1"))
    } catch {}
    out.push({ pid: stat.pid, ppid: stat.ppid, state: stat.state, killPending })
  }
  return out.map((p) => ({ ...p, hasChildren: parents.has(p.pid) }))
}

export type ClearResult = { readonly ok: true; readonly killed: number } | { readonly ok: false }

export interface ClearOps {
  readonly children: () => ReadonlyArray<ProcInfo>
  readonly kill: (pid: number) => void
  readonly reap: (pid: number) => void
  readonly sleep: (ms: number) => Promise<void>
  readonly now: () => number
}

/** The peeling loop, with its effects injected (unit-tested with a fake tree). */
export const clearWith = async (ops: ClearOps, timeoutMs: number): Promise<ClearResult> => {
  const deadline = ops.now() + timeoutMs
  let killed = 0
  for (;;) {
    const kids = ops.children()
    const dead = kids.filter((k) => k.state === "Z" || k.state === "X")
    const dying = kids.filter((k) => !dead.includes(k) && k.killPending)
    const live = kids.filter((k) => !dead.includes(k) && !k.killPending)
    for (const k of live) {
      ops.kill(k.pid)
      killed++
    }
    // The dying too: they may have died meanwhile.
    for (const k of kids) ops.reap(k.pid)
    // Nothing is left, or only processes that can never run again and have
    // nothing under them that could.
    if (live.length + dead.length === 0 && !dying.some((k) => k.hasChildren)) {
      return { ok: true, killed }
    }
    if (ops.now() >= deadline) return { ok: false }
    await ops.sleep(live.length + dead.length > 0 ? 5 : 20)
  }
}

/**
 * Kill and reap every descendant of this process (Linux); `{ok: true}` once
 * none can run any more. A no-op elsewhere.
 */
export const clearDescendants = (timeoutMs = 3000): Promise<ClearResult> => {
  const n = native()
  if (process.platform !== "linux" || n === undefined || n.platform !== "linux") {
    return Promise.resolve({ ok: true, killed: 0 })
  }
  const self = process.pid
  return clearWith(
    {
      children: () => directChildren(self),
      kill: (pid) => {
        try {
          process.kill(pid, "SIGKILL")
        } catch {}
      },
      reap: (pid) => {
        try {
          n.libc.waitpid(pid, null, WNOHANG)
        } catch {}
      },
      sleep: (ms) => new Promise((r) => setTimeout(r, ms)),
      now: () => Date.now(),
    },
    timeoutMs,
  )
}

/**
 * Descendants of the server that outlive a run (X5, X6), Linux.
 *
 * A command can leave processes behind that escape its process group
 * (`setsid`, a double fork, a daemon such as `op daemon`). Without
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
 *   server reaps it, so there is no PID-reuse race.
 * - Whom to kill comes from a scan of /proc, which takes milliseconds and can
 *   miss a process that is forked meanwhile, or hidden (`hidepid`). That
 *   nothing is left therefore never comes from the scan but from the kernel:
 *   `waitid` fails with ECHILD exactly when the server has no child, running,
 *   dying or dead. It is one look at the process tree, under the lock that
 *   every fork, exit and re-parenting takes, and every descendant has a child
 *   of the server above it, so then there is none.
 * - So a killed process is waited for until it is dead. It runs no user code
 *   any more, but what is under it does, and no number of scans that see
 *   nothing there proves that nothing is.
 * - Bounded (`timeoutMs`); if a child remains (a set-uid descendant that
 *   refuses SIGKILL with EPERM, a fork bomb that outruns the passes, a killed
 *   process stuck in the kernel on a dead network mount) or the kernel's
 *   answer is any other, the result is `{ok: false}` and the caller refuses
 *   to proceed.
 *
 * Not covered: processes outside the server's tree (started through another
 * daemon: `systemd-run --user`, a tmux/screen server, `at`, D-Bus
 * activation), and everything after the server itself is SIGKILLed. On macOS
 * there is no subreaper: only the process group is killed (by the spawner)
 * and this is a no-op.
 */
import { readdirSync, readFileSync } from "node:fs"
import {
  ECHILD,
  errno,
  type Native,
  native,
  P_ALL,
  WALL,
  WEXITED,
  WNOHANG,
  WNOWAIT,
} from "./native.ts"

export interface ProcInfo {
  readonly pid: number
  readonly ppid: number
  /** One-letter state from /proc/<pid>/stat (`Z` zombie, `X` dead, ...). */
  readonly state: string
  /** SIGKILL is pending (it can never run user code again). */
  readonly killPending: boolean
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

/** Direct children of `parent` that a scan of /proc finds; it can miss some. */
export const directChildren = (parent: number): Array<ProcInfo> => {
  const out: Array<ProcInfo> = []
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
    if (stat?.ppid !== parent) continue
    let killPending = false
    try {
      killPending = killPendingFromStatus(readFileSync(`/proc/${entry}/status`, "latin1"))
    } catch {}
    out.push({ pid: stat.pid, ppid: stat.ppid, state: stat.state, killPending })
  }
  return out
}

const sigkill = (pid: number): void => {
  try {
    process.kill(pid, "SIGKILL")
  } catch {}
}

/**
 * SIGKILL the direct children that one scan finds, without reaping any (Linux;
 * a no-op elsewhere). For `shutdown.ts`, which has no time to wait.
 */
export const killChildren = (): void => {
  if (native()?.platform !== "linux") return
  for (const child of directChildren(process.pid)) if (!child.killPending) sigkill(child.pid)
}

/**
 * Whether something that a command started still runs once the command itself
 * has ended (`pgid`: the process group it led). On Linux any child of this
 * process that is not dead: what a command leaves is one, or is below one,
 * since only one command runs at a time (X6). Elsewhere what is left of the
 * group, all that can be found there.
 */
export const isLeftRunning = (pgid: number): boolean => {
  if (native()?.platform === "linux") {
    return directChildren(process.pid).some((child) => child.state !== "Z" && child.state !== "X")
  }
  try {
    process.kill(-pgid, 0)
    return true
  } catch {
    return false
  }
}

/** Whether this process has any child, dead or alive; true when in doubt. */
const hasChild = (n: Extract<Native, { platform: "linux" }>): boolean => {
  const info = new Uint8Array(128) // siginfo_t
  const r = n.libc.waitid(P_ALL, 0, info, WEXITED | WNOHANG | WNOWAIT | WALL)
  return !(r === -1 && errno(n) === ECHILD)
}

export type ClearResult = { readonly ok: true; readonly killed: number } | { readonly ok: false }

export interface ClearOps {
  /** The kernel's answer, not a scan's. */
  readonly hasChild: () => boolean
  readonly children: () => ReadonlyArray<ProcInfo>
  readonly kill: (pid: number) => void
  readonly reap: (pid: number) => void
  readonly sleep: (ms: number) => Promise<void>
  /** Milliseconds that only ever go forward, unlike the calendar's. */
  readonly now: () => number
}

/** The peeling loop, with its effects injected (unit-tested with a fake tree). */
export const clearWith = async (ops: ClearOps, timeoutMs: number): Promise<ClearResult> => {
  const deadline = ops.now() + timeoutMs
  let killed = 0
  while (ops.hasChild()) {
    for (const k of ops.children()) {
      if (!k.killPending) {
        // The dead too: a process whose first thread has ended looks dead
        // while its other threads run. For one that is dead it does nothing.
        ops.kill(k.pid)
        if (k.state !== "Z" && k.state !== "X") killed++
      }
      ops.reap(k.pid)
    }
    if (ops.now() >= deadline) return { ok: false }
    await ops.sleep(5)
  }
  return { ok: true, killed }
}

/**
 * Kill and reap every descendant of this process (Linux); `{ok: true}` once
 * there is none. A no-op elsewhere.
 */
export const clearDescendants = (timeoutMs = 3000): Promise<ClearResult> => {
  const n = native()
  if (process.platform !== "linux" || n === undefined || n.platform !== "linux") {
    return Promise.resolve({ ok: true, killed: 0 })
  }
  const self = process.pid
  return clearWith(
    {
      hasChild: () => hasChild(n),
      children: () => directChildren(self),
      kill: sigkill,
      reap: (pid) => {
        try {
          n.libc.waitpid(pid, null, WNOHANG)
        } catch {}
      },
      sleep: (ms) => new Promise((r) => setTimeout(r, ms)),
      now: () => performance.now(),
    },
    timeoutMs,
  )
}

/**
 * Reap the dead children of this process that are in process group `pgid`
 * (Linux; a no-op elsewhere): orphans of a command that led the group. Only
 * once the command itself has been reaped, or its exit status is lost.
 */
export const reapGroup = (pgid: number): void => {
  const n = native()
  if (n === undefined || n.platform !== "linux") return
  while (n.libc.waitpid(-pgid, null, WNOHANG) > 0) {
    // the next one
  }
}

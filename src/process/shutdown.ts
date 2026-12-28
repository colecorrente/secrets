/**
 * What the server started, stopped at once when the server itself ends (X5).
 *
 * A client that closes gives its servers little time. Claude Code 2.1.357
 * sends SIGINT, SIGTERM after 100 ms, and has killed the server about 400 ms
 * after the first signal. What still runs then has no timeout any more, and
 * keeps its secrets. So the grace that a command gets when its own time is up
 * (seconds, `runner/Runner.ts`) is far too long here:
 *
 * - `beginShutdown` sends SIGTERM to the process group of everything that runs
 *   (commands and `op` calls) in the signal's own handler, and SIGKILL
 *   `SHUTDOWN_KILL_MS` later from a plain timer, whatever the server's
 *   finalizers do meanwhile. Only the first call counts: a second signal
 *   neither shortens nor prolongs anything.
 * - Whatever way the process then exits, the groups still there get SIGKILL
 *   in an exit handler.
 *
 * On Linux a process that left its group becomes the server's child when what
 * is above it dies (`reaper.ts`). The sweep that follows every command kills
 * it, but only when the finalizers get there. So from SIGKILL on, all children
 * are killed here too, again and again, since each can leave more. That
 * nothing is left is still the sweep's to say.
 *
 * `cli/spawner.ts` holds every group for as long as it has a member; its
 * number cannot be another's until then.
 */

import { killChildren } from "./reaper.ts"

/** Time between SIGTERM and SIGKILL when the server ends. */
export const SHUTDOWN_KILL_MS = 200

/** After SIGKILL: how often to look for children that were left, and how many times. */
const CHILDREN_EVERY_MS = 10
const CHILDREN_LOOKS = 50

/** The process groups that are running, and those of them that got SIGKILL. */
const running = new Set<number>()
const killed = new Set<number>()
/** When SIGKILL is due (`performance.now()`); set once, when the server begins to end. */
let killAt: number | undefined
let exitHandler = false

const signal = (pgid: number, name: NodeJS.Signals): void => {
  try {
    process.kill(-pgid, name)
  } catch {
    // Gone already, or not ours to signal.
  }
}

const killOrphans = (looks: number): void => {
  killChildren()
  if (looks > 1) setTimeout(() => killOrphans(looks - 1), CHILDREN_EVERY_MS).unref()
}

const killGroup = (pgid: number): void => {
  if (!running.has(pgid)) return
  killed.add(pgid)
  signal(pgid, "SIGKILL")
  killOrphans(CHILDREN_LOOKS)
}

const stopGroup = (pgid: number, due: number): void => {
  signal(pgid, "SIGTERM")
  setTimeout(() => killGroup(pgid), Math.max(0, due - performance.now()))
}

/** Whether the server ends: nothing new is started then. */
export const isEnding = (): boolean => killAt !== undefined

/** The server ends: stop everything it started. Later calls do nothing. */
export const beginShutdown = (): void => {
  if (killAt !== undefined) return
  killAt = performance.now() + SHUTDOWN_KILL_MS
  for (const pgid of running) stopGroup(pgid, killAt)
}

export interface HeldGroup {
  /** `beginShutdown` has sent SIGTERM, and SIGKILL is still to come. */
  readonly isStopping: () => boolean
  /** No process is left in the group, not even a dead one. */
  readonly isGone: () => boolean
  /** The group is gone, or somebody else has ended it. */
  readonly release: () => void
}

/**
 * Hold the process group `pgid` (of a child that leads it) until `release`:
 * it is stopped when the server ends, at once if it is ending already.
 */
export const holdGroup = (pgid: number): HeldGroup => {
  if (!exitHandler) {
    exitHandler = true
    process.on("exit", () => {
      for (const one of running) signal(one, "SIGKILL")
    })
  }
  running.add(pgid)
  if (killAt !== undefined) stopGroup(pgid, killAt)
  return {
    isStopping: () => killAt !== undefined && running.has(pgid) && !killed.has(pgid),
    isGone: () => {
      try {
        process.kill(-pgid, 0)
        return false
      } catch (e) {
        return (e as { readonly code?: unknown }).code === "ESRCH"
      }
    },
    release: () => {
      running.delete(pgid)
      killed.delete(pgid)
    },
  }
}

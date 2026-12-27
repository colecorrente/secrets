/**
 * T9, X6: what a store command says while another `secrets` process holds the
 * per-user lock, which can be for as long as a command runs. The guard
 * (`guard/Exclusive.ts`) does the waiting; this only watches its attempts.
 */
import type { CrossProcessLock } from "../../guard/Exclusive.ts"

/** A shorter wait goes unmentioned. */
const NOTICE_AFTER_MS = 1000

/** Fixed text: neither the command that runs nor a secret is known here, and none is named. */
export const WAITING_TEXT =
  "another secrets process is running a command or using a store; waiting for it to finish " +
  "(Ctrl-C to stop waiting)"

export interface WatchedLock extends CrossProcessLock {
  /** Whether the last attempt found the lock taken: the wait before it was given up. */
  readonly wasBusy: () => boolean
}

/** `lock`, which calls `notice` once for each wait that lasts longer than a second. */
export const watchLock = (
  lock: CrossProcessLock,
  notice: () => void,
  now: () => number = () => performance.now(),
): WatchedLock => {
  /** When the present wait began, and whether `notice` was called for it. */
  let wait: { readonly since: number; told: boolean } | undefined
  return {
    tryLock: () => {
      const result = lock.tryLock()
      if (result !== "busy") {
        wait = undefined
        return result
      }
      wait ??= { since: now(), told: false }
      if (!wait.told && now() - wait.since >= NOTICE_AFTER_MS) {
        wait.told = true
        notice()
      }
      return result
    },
    unlock: () => lock.unlock(),
    wasBusy: () => wait !== undefined,
  }
}

/**
 * The provider/run lock, per user across processes (X6).
 *
 * Every `secrets mcp` of one user (two chats, two agents) must take the same
 * lock around every `op` call and every run, because a command approved in
 * one server could otherwise read `op`'s environment (the provider token)
 * or another run's secrets while the other server runs them. An in-process
 * semaphore (`guard/Exclusive.ts`) orders fibers of one server; this orders
 * servers.
 *
 * Mechanism: `flock(2)` on a private per-user **directory** (not a file in
 * it). A lock file in a directory the user can write can be deleted or
 * replaced by any process of the user, including an approved command, after
 * which the next server would lock a different inode and run `op` alongside
 * it. The runtime directory `/run/user/<uid>` sits in a root-owned parent, so
 * no process of the user can rename, remove or replace it.
 *
 * The anchor directory is the first of:
 * 1. `$XDG_RUNTIME_DIR`, then (Linux) `/run/user/<uid>`, when it is a real
 *    directory (not a symlink) owned by this user with no group/other
 *    permissions (mode 0700).
 * 2. Otherwise a 0700 directory this module creates under the home directory
 *    from the user database (not `$HOME`, so servers started with different
 *    environments agree): `~/.local/state/secrets` (Linux) or
 *    `~/Library/Application Support/secrets` (macOS). A process of the user
 *    can rename that one away (see docs/design.md, "Process lifecycle").
 *
 * The descriptor is opened read-only with O_DIRECTORY | O_NOFOLLOW,
 * close-on-exec (checked), and checked again with `fstat` (owner, mode,
 * directory). The kernel releases the lock when the process dies, however it
 * dies. Waiting is done by polling with LOCK_NB (`guard/Exclusive.ts` bounds it): a
 * blocking `flock` would stop the event loop. A hostile process of the same
 * user can hold the lock forever; that denies service (every server reports
 * the fixed "busy" error after the bounded wait) and nothing else.
 */
import { chmodSync, closeSync, constants, fstatSync, lstatSync, mkdirSync, openSync } from "node:fs"
import { dirname, join } from "node:path"
import {
  EINTR,
  EWOULDBLOCK,
  errno,
  LOCK_EX,
  LOCK_NB,
  LOCK_UN,
  type Native,
  native,
  passwdHome,
  setCloexec,
} from "./native.ts"

export type TryLock = "acquired" | "busy" | "error"

export interface UserLock {
  /** The anchor directory (diagnostics only; never shown to the agent). */
  readonly path: string
  /** Whether the anchor is the runtime directory (cannot be replaced by the user). */
  readonly runtimeDir: boolean
  /** One non-blocking attempt. */
  readonly tryLock: () => TryLock
  readonly unlock: () => void
}

interface DirInfo {
  readonly isDirectory: boolean
  readonly isSymbolicLink: boolean
  readonly uid: number
  readonly mode: number
}

/** A directory we may lock: real directory, ours, no group/other bits. */
export const isPrivateDir = (info: DirInfo | undefined, uid: number): boolean =>
  info?.isDirectory === true &&
  !info.isSymbolicLink &&
  info.uid === uid &&
  (info.mode & 0o077) === 0

const lstatInfo = (path: string): DirInfo | undefined => {
  try {
    const s = lstatSync(path)
    return {
      isDirectory: s.isDirectory(),
      isSymbolicLink: s.isSymbolicLink(),
      uid: s.uid,
      mode: s.mode,
    }
  } catch {
    return undefined
  }
}

/** Runtime-directory candidates, in order (absolute paths only). */
export const runtimeDirCandidates = (
  env: Readonly<Record<string, string | undefined>>,
  platform: NodeJS.Platform,
  uid: number,
): ReadonlyArray<string> => {
  const out: Array<string> = []
  const xdg = env.XDG_RUNTIME_DIR
  if (xdg?.startsWith("/") === true) out.push(xdg)
  if (platform === "linux") {
    const run = `/run/user/${uid}`
    if (!out.includes(run)) out.push(run)
  }
  return out
}

/** The fallback directory under the user database's home directory. */
export const fallbackDir = (home: string, platform: NodeJS.Platform): string =>
  platform === "darwin"
    ? join(home, "Library", "Application Support", "secrets")
    : join(home, ".local", "state", "secrets")

const ensureFallback = (home: string | undefined, uid: number): string | undefined => {
  if (home === undefined) return undefined
  const h = lstatInfo(home)
  if (h === undefined || !h.isDirectory || h.isSymbolicLink || h.uid !== uid) return undefined
  const dir = fallbackDir(home, process.platform)
  try {
    mkdirSync(dirname(dir), { recursive: true, mode: 0o700 })
    mkdirSync(dir, { mode: 0o700 })
  } catch {
    // exists, or cannot be created: checked below
  }
  const info = lstatInfo(dir)
  if (info?.isDirectory === true && !info.isSymbolicLink && info.uid === uid) {
    if ((info.mode & 0o077) !== 0) {
      try {
        chmodSync(dir, 0o700)
      } catch {
        return undefined
      }
    }
    return isPrivateDir(lstatInfo(dir), uid) ? dir : undefined
  }
  return undefined
}

const openAnchor = (n: Native, path: string, uid: number): number | undefined => {
  let fd: number | undefined
  try {
    fd = openSync(path, constants.O_RDONLY | constants.O_DIRECTORY | constants.O_NOFOLLOW)
    const s = fstatSync(fd)
    const before = lstatSync(path)
    const ok =
      setCloexec(n, fd) &&
      s.isDirectory() &&
      s.uid === uid &&
      (s.mode & 0o077) === 0 &&
      s.dev === before.dev &&
      s.ino === before.ino
    if (ok) return fd
  } catch {
    // fall through
  }
  if (fd !== undefined) {
    try {
      closeSync(fd)
    } catch {}
  }
  return undefined
}

const makeLock = (n: Native, fd: number, path: string, runtimeDir: boolean): UserLock => ({
  path,
  runtimeDir,
  tryLock: () => {
    if (n.libc.flock(fd, LOCK_EX | LOCK_NB) === 0) return "acquired"
    const e = errno(n)
    return e === EWOULDBLOCK || e === EINTR ? "busy" : "error"
  },
  unlock: () => {
    n.libc.flock(fd, LOCK_UN)
  },
})

/** Where the lock may be anchored. */
export interface LockPlaces {
  /** Runtime directories, tried in order. */
  readonly runtimeDirs: ReadonlyArray<string>
  /** The home directory for the fallback; `undefined` when there is none. */
  readonly home: string | undefined
}

/**
 * Open the per-user lock. Fails (returns a fixed-text problem) when no
 * suitable directory exists or the platform has no `flock` (not Bun on
 * Linux/macOS). `places` is for tests, which must not fall back to the
 * developer's own directories.
 */
export const openUserLock = (
  places?: LockPlaces,
): { readonly lock: UserLock } | { readonly problem: string } => {
  const n = native()
  const uid = process.getuid?.()
  if (n === undefined || uid === undefined) {
    return { problem: "no cross-process lock on this platform or runtime" }
  }
  const { runtimeDirs, home } = places ?? {
    runtimeDirs: runtimeDirCandidates(process.env, process.platform, uid),
    home: passwdHome(n),
  }
  for (const dir of runtimeDirs) {
    if (!isPrivateDir(lstatInfo(dir), uid)) continue
    const fd = openAnchor(n, dir, uid)
    if (fd !== undefined) return { lock: makeLock(n, fd, dir, true) }
  }
  const dir = ensureFallback(home, uid)
  if (dir !== undefined) {
    const fd = openAnchor(n, dir, uid)
    if (fd !== undefined) return { lock: makeLock(n, fd, dir, false) }
  }
  return {
    problem:
      "no private per-user directory for the provider lock (XDG_RUNTIME_DIR or /run/user/<uid> " +
      "owned by you with mode 0700, or ~/.local/state/secrets)",
  }
}

let current: UserLock | undefined

/** The lock opened at startup (`cli/startup.ts`), if any. */
export const userLock = (): UserLock | undefined => current

/** Open the lock once (`cli/startup.ts`, `secrets mcp`). Later calls return the first result. */
let opened: ReturnType<typeof openUserLock> | undefined
export const initUserLock = (): ReturnType<typeof openUserLock> => {
  if (opened !== undefined) return opened
  opened = openUserLock()
  if ("lock" in opened) current = opened.lock
  return opened
}

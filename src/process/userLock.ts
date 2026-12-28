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
 *
 * The place can change while a server runs. systemd removes
 * `/run/user/<uid>` when the user's last session ends, and makes a new one at
 * the next login; a server in tmux or an editor's daemon lives on. A lock on
 * a directory that is no longer there excludes nobody who came later. So:
 *
 * - Every `tryLock` chooses and opens the place anew, by the rules above: the
 *   lock is taken where a process started now would take it.
 * - The places used before stay open and are locked too. A process that has
 *   not noticed the change yet still holds only those, and an approved command
 *   can make a runtime directory look unsuitable (it may change its mode).
 * - With the lock in hand it chooses once more, and starts over if the answer
 *   is another one: the place may have changed between opening and locking.
 * - While the lock is held, `tryLock` says whether it still is the one that
 *   counts, and the guard keeps asking (`guard/Exclusive.ts`). It then takes
 *   the lock at a new place as well. If somebody has that one already, this
 *   process no longer has the lock, and the guard stops what it runs.
 *
 * Places are told apart by device and inode, and an open descriptor keeps its
 * inode from being used again.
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
  /**
   * The anchor directory when the process started: the local store stays in
   * it (`cli/layers.ts`), wherever the lock goes (never shown to the agent).
   */
  readonly path: string
  /** Whether that is a runtime directory (cannot be replaced by the user). */
  readonly runtimeDir: boolean
  /**
   * One non-blocking attempt; `error` when no directory can be locked. With
   * the lock held already: whether it still excludes a process started now.
   */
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

/** An anchor directory, open. */
interface Place {
  readonly fd: number
  readonly dev: number
  readonly ino: number
  readonly path: string
  readonly runtimeDir: boolean
  locked: boolean
}

const closeQuietly = (fd: number): void => {
  try {
    closeSync(fd)
  } catch {}
}

/** This process or the system has no room for another open file now. */
const isOutOfFiles = (e: unknown): boolean =>
  ["EMFILE", "ENFILE", "ENOMEM"].includes(String((e as { readonly code?: unknown }).code))

/**
 * Open and check one directory. Throws when there is no descriptor for it:
 * that says nothing against the directory, and passing it over would lead to
 * another place than everybody else's.
 */
const openAnchor = (
  n: Native,
  path: string,
  uid: number,
  runtimeDir: boolean,
): Place | undefined => {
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
    if (ok) return { fd, dev: s.dev, ino: s.ino, path, runtimeDir, locked: false }
  } catch (e) {
    if (fd === undefined && isOutOfFiles(e)) throw e
  }
  if (fd !== undefined) closeQuietly(fd)
  return undefined
}

/** Where the lock may be anchored. */
export interface LockPlaces {
  /** Runtime directories, tried in order. */
  readonly runtimeDirs: ReadonlyArray<string>
  /** The home directory for the fallback; `undefined` when there is none. */
  readonly home: string | undefined
}

/** The place where a process started now takes the lock, opened. */
const openPlace = (n: Native, uid: number, { runtimeDirs, home }: LockPlaces) => {
  for (const dir of runtimeDirs) {
    if (!isPrivateDir(lstatInfo(dir), uid)) continue
    const place = openAnchor(n, dir, uid, true)
    if (place !== undefined) return place
  }
  const dir = ensureFallback(home, uid)
  return dir === undefined ? undefined : openAnchor(n, dir, uid, false)
}

const isSame = (a: Place, b: Place): boolean => a.dev === b.dev && a.ino === b.ino

/** How often one `tryLock` starts over because the place changed under it. */
const MAX_CHANGES = 10

/** How many places stay open: one more for every login while the server runs. */
const MAX_PLACES = 32

const makeLock = (n: Native, start: Place, open: () => Place | undefined): UserLock => {
  /** Every place used so far, the latest last. */
  const places = [start]
  let held = false

  const unlock = (): void => {
    for (const place of places) {
      if (place.locked) n.libc.flock(place.fd, LOCK_UN)
      place.locked = false
    }
    held = false
    while (places.length > MAX_PLACES) closeQuietly((places.shift() as Place).fd)
  }

  /** The place that counts now, among `places`; `undefined` when there is none. */
  const currentPlace = (): Place | undefined => {
    const now = open()
    if (now === undefined) return undefined
    const known = places.find((p) => isSame(p, now))
    if (known === undefined) places.push(now)
    else closeQuietly(now.fd)
    return known ?? now
  }

  /** Lock every place not locked yet. */
  const lockAll = (): TryLock => {
    for (const place of places) {
      if (place.locked) continue
      if (n.libc.flock(place.fd, LOCK_EX | LOCK_NB) !== 0) {
        const e = errno(n)
        return e === EWOULDBLOCK || e === EINTR ? "busy" : "error"
      }
      place.locked = true
    }
    return "acquired"
  }

  const attempt = (): TryLock => {
    for (let i = 0; i < MAX_CHANGES; i++) {
      const place = currentPlace()
      // Nowhere to lock, for a process started now either: it does not start.
      if (place === undefined) return held ? "acquired" : "error"
      const locked = lockAll()
      if (locked !== "acquired" || currentPlace() === place) return locked
    }
    return "error"
  }

  const tryLock = (): TryLock => {
    let result: TryLock
    try {
      result = attempt()
    } catch {
      // No descriptor to look with (`openAnchor`). What is held stays held,
      // and the guard asks again.
      result = held ? "acquired" : "error"
    }
    if (result === "acquired") held = true
    else if (!held) unlock()
    return result
  }

  return { path: start.path, runtimeDir: start.runtimeDir, tryLock, unlock }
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
  const chosen = places ?? {
    runtimeDirs: runtimeDirCandidates(process.env, process.platform, uid),
    home: passwdHome(n),
  }
  const open = () => openPlace(n, uid, chosen)
  let start: Place | undefined
  try {
    start = open()
  } catch {
    return { problem: "too many open files to open the provider lock" }
  }
  if (start === undefined) {
    return {
      problem:
        "no private per-user directory for the provider lock (XDG_RUNTIME_DIR or /run/user/<uid> " +
        "owned by you with mode 0700, or ~/.local/state/secrets)",
    }
  }
  return { lock: makeLock(n, start, open) }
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

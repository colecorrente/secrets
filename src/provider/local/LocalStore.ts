/**
 * The local store: owner-only entry files in one private directory, every
 * entry expiring (T1-T8; the file format is in `./format.ts`).
 *
 * - T1: before every operation the directory is checked with `lstat`, opened
 *   `O_RDONLY|O_DIRECTORY|O_NOFOLLOW` and checked again with `fstat` (same
 *   device and inode, a directory, owned by `uid`, no group or other bits).
 *   Otherwise the store is unavailable with fixed text and nothing is read
 *   or written; a directory that is in order but cannot be used now (no
 *   permission, no free descriptor) has a text of its own, since nothing is
 *   wrong with what is in it. It is never chmodded. A missing directory (or its missing
 *   parent) is created 0700, but only inside a directory that itself passes
 *   the same check.
 * - T2: an entry is opened `O_RDONLY|O_NOFOLLOW|O_NONBLOCK` (a FIFO cannot
 *   hang the open) and must be a regular file owned by `uid`, mode 0600, one
 *   link, within the size bounds, before a byte is read. Anything else is
 *   `unusable`.
 * - T3: a write goes to `.tmp-<32 hex>` (`O_WRONLY|O_CREAT|O_EXCL|O_NOFOLLOW`,
 *   0600), is written and `fsync`ed, renamed into place, and the directory is
 *   `fsync`ed. Any failure before the rename removes the temporary file and
 *   says nothing was changed; a failed directory `fsync` after the rename
 *   says the change was written but not confirmed as saved to disk.
 * - T4: entries expire; an expired entry is deleted when seen.
 * - T6: at most `maxEntries` entries; more than twice that many entry-named
 *   files make the store unavailable.
 * - T8: deletion is `unlink` plus a directory `fsync` (a failed `fsync`
 *   after the unlink says the removal was not confirmed, not that nothing
 *   was changed).
 * - S8: `list`, `exists`, `put`, `remove` and `sweep` read only the prefix
 *   and header of an entry; only `resolve` reads its values section, and only
 *   after the lifetime and the revision the prompt showed were checked (C4).
 * - P5: names are unique ignoring ASCII case. Two entry files whose names
 *   differ only by case (planted) are both unusable.
 * - S6: values stay `Redacted`; the bytes read or written are zeroed after
 *   use. The strings decoded from them cannot be zeroed.
 *
 * The store does not lock: every call is wrapped by the guard (X6), which
 * holds the per-user lock. Each call does its file work in one synchronous
 * block, so fibers of one process cannot interleave inside it.
 *
 * File access goes through `StoreIo` (synchronous `node:fs`, the same on Node
 * and Bun, verified on both), so tests can inject failures.
 */
import {
  closeSync,
  constants,
  fstatSync,
  fsyncSync,
  lstatSync,
  mkdirSync,
  openSync,
  readdirSync,
  readSync,
  renameSync,
  unlinkSync,
  writeSync,
} from "node:fs"
import { dirname, isAbsolute, join } from "node:path"
import { Clock, Effect, Layer, Redacted, Result } from "effect"
import {
  FieldNotFound,
  InvalidInput,
  ProviderUnavailable,
  type ProviderError,
  SecretAlreadyExists,
  SecretChanged,
  SecretExpired,
  SecretNotFound,
  SecretUnusable,
} from "../../domain/errors.ts"
import {
  LOCAL_MAX_ENTRIES,
  LOCAL_MAX_ENTRY_BYTES,
  LOCAL_TTL_MAX_SECONDS,
  LOCAL_TTL_MIN_SECONDS,
  MAX_FIELDS,
} from "../../domain/limits.ts"
import { byName, FieldMetadata, SecretMetadata } from "../../domain/metadata.ts"
import type { SecretName, SecretRef } from "../../domain/names.ts"
import { type ExpiryPolicy, isExpiryPolicy, PROVIDER_LABELS } from "../../domain/storage.ts"
import {
  checkExpectation,
  checkName,
  checkPutContent,
  checkRef,
  checkTtlSeconds,
  type ProviderInfo,
  type PutField,
  type PutOptions,
  type ResolveExpectation,
  SecretProvider,
  type SecretProviderService,
} from "../SecretProvider.ts"
import {
  decodeEntry,
  decodeHeader,
  type EntryHeader,
  encodeEntry,
  fileNameFor,
  headerLength,
  isEntryFileName,
  isTempFileName,
  lifetime,
  nameFromFileName,
  PREFIX_BYTES,
} from "./format.ts"

export interface LocalStoreConfig {
  /** Absolute; chosen by cli from the per-user lock directory (T1). */
  readonly dir: string
  /** The owner every file must have (T1, T2). */
  readonly uid: number
  /** T4: the lifetime bounds and default. */
  readonly ttl: ExpiryPolicy
  /** T6: tests only; default `LOCAL_MAX_ENTRIES`. */
  readonly maxEntries?: number
}

/** T1: the fixed error when the store cannot be used. Names no path. */
export const storeUnavailable = (): ProviderUnavailable =>
  new ProviderUnavailable({
    reason: "store-unavailable",
    detail: "the local store's directory is missing or not private to you",
  })

/**
 * T1: the directory, or a file in it, cannot be opened or created now, for a
 * reason that says nothing against what is stored (no permission, a full
 * disk, too many open files). Names no path.
 */
const storeUnreachable = (): ProviderUnavailable =>
  new ProviderUnavailable({
    reason: "store-unavailable",
    detail:
      "the local store could not open or create its directory or a file in it; " +
      "the secrets in it are left as they are",
  })

/** T6: the directory holds more entry-named files than the store allows. */
const storeFlooded = (): ProviderUnavailable =>
  new ProviderUnavailable({
    reason: "store-unavailable",
    detail: "the local store's directory holds too many files",
  })

/** T6: no room for another entry. */
const storeFull = (): ProviderUnavailable =>
  new ProviderUnavailable({
    reason: "store-full",
    detail: `the local store already holds its maximum number of secrets; remove one with \`secrets remove\``,
  })

/** T3, T8: a write or delete failed; the old entry is untouched. */
const storeFailed = (): ProviderUnavailable =>
  new ProviderUnavailable({
    reason: "store-failed",
    detail: "the local store could not write the change; nothing was changed",
  })

/** T3: the new entry is in place (renamed), but the directory `fsync` after it failed. */
export const WRITE_UNCONFIRMED_TEXT =
  "the local store wrote the change but could not confirm that it is saved to disk; " +
  "a crash now could undo it"

/** T8: the entry is unlinked, but the directory `fsync` after it failed. */
export const REMOVE_UNCONFIRMED_TEXT =
  "the local store removed the secret but could not confirm that the removal is saved to disk; " +
  "a crash now could bring it back"

/**
 * T3, T8: the change was made (the rename or unlink succeeded) but could not
 * be confirmed as durable. Same reason code as `storeFailed` (callers and
 * the wire know no other), a text that does not claim nothing changed.
 */
const storeUnconfirmed = (detail: string): ProviderUnavailable =>
  new ProviderUnavailable({ reason: "store-failed", detail })

/** What the store needs from a file status. `node:fs` `Stats` satisfies it. */
export interface StoreStats {
  readonly dev: number
  readonly ino: number
  readonly mode: number
  readonly uid: number
  readonly nlink: number
  readonly size: number
  isFile(): boolean
  isDirectory(): boolean
  isSymbolicLink(): boolean
}

/**
 * The file system seam: synchronous `node:fs` in production, wrapped in
 * tests to inject failures and count bytes read. Every call throws on error,
 * like `node:fs`.
 */
export interface StoreIo {
  readonly lstat: (path: string) => StoreStats
  readonly open: (path: string, flags: number, mode?: number) => number
  readonly fstat: (fd: number) => StoreStats
  readonly read: (
    fd: number,
    buffer: Uint8Array,
    offset: number,
    length: number,
    position: number,
  ) => number
  readonly write: (fd: number, buffer: Uint8Array, offset: number, length: number) => number
  readonly fsync: (fd: number) => void
  readonly close: (fd: number) => void
  readonly rename: (from: string, to: string) => void
  readonly unlink: (path: string) => void
  readonly readdir: (path: string) => ReadonlyArray<string>
  readonly mkdir: (path: string, mode: number) => void
}

export const nodeIo: StoreIo = {
  lstat: (path) => lstatSync(path),
  open: (path, flags, mode) => openSync(path, flags, mode),
  fstat: (fd) => fstatSync(fd),
  read: (fd, buffer, offset, length, position) => readSync(fd, buffer, offset, length, position),
  write: (fd, buffer, offset, length) => writeSync(fd, buffer, offset, length),
  fsync: (fd) => fsyncSync(fd),
  close: (fd) => closeSync(fd),
  rename: (from, to) => renameSync(from, to),
  unlink: (path) => unlinkSync(path),
  readdir: (path) => readdirSync(path),
  mkdir: (path, mode) => mkdirSync(path, { mode }),
}

const O_DIR = constants.O_RDONLY | constants.O_DIRECTORY | constants.O_NOFOLLOW
const O_ENTRY = constants.O_RDONLY | constants.O_NOFOLLOW | constants.O_NONBLOCK
const O_TEMP = constants.O_WRONLY | constants.O_CREAT | constants.O_EXCL | constants.O_NOFOLLOW

/** T4: the bounds every entry's lifetime must be within, whatever is configured now. */
const LIFETIME_BOUNDS: ExpiryPolicy = {
  minSeconds: LOCAL_TTL_MIN_SECONDS,
  defaultSeconds: LOCAL_TTL_MIN_SECONDS,
  maxSeconds: LOCAL_TTL_MAX_SECONDS,
}

/** A refusal raised inside the synchronous file work, turned into a typed failure. */
class Refusal {
  readonly error: ProviderError
  constructor(error: ProviderError) {
    this.error = error
  }
}
const refuse = (error: ProviderError): never => {
  throw new Refusal(error)
}

const errorCode = (e: unknown): unknown =>
  typeof e === "object" && e !== null ? (e as { readonly code?: unknown }).code : undefined

/** C4: a fresh 128-bit revision (also the temporary file's suffix), lowercase hex. */
const randomHex = (): string =>
  Array.from(crypto.getRandomValues(new Uint8Array(16)), (b) =>
    b.toString(16).padStart(2, "0"),
  ).join("")

/** The path is not there, or is not the directory or file it should be. */
const isWrongFile = (e: unknown): boolean =>
  ["ENOENT", "ENOTDIR", "ELOOP"].includes(String(errorCode(e)))

/** The process or the system has no room for another open file now. */
const isOutOfFiles = (e: unknown): boolean =>
  ["EMFILE", "ENFILE", "ENOMEM"].includes(String(errorCode(e)))

const lowerAscii = (s: string): string => s.replace(/[A-Z]/g, (c) => c.toLowerCase())

/** What an entry is, from its prefix and header only. */
type Inspected =
  | { readonly kind: "absent" }
  | { readonly kind: "unusable" }
  | { readonly kind: "expired" }
  | { readonly kind: "live"; readonly header: EntryHeader }

/**
 * The local store as a provider. Creates `dir` (and a missing parent) 0700
 * when absent, inside a directory that passes T1's checks; fails with
 * `store-unavailable` when `dir` is not private (T1) or the configuration is
 * not usable.
 */
export const make = (
  config: LocalStoreConfig,
): Effect.Effect<SecretProviderService, ProviderUnavailable> => makeWithIo(config, nodeIo)

/** `make` over a given file system seam (tests). */
export const makeWithIo = (
  config: LocalStoreConfig,
  io: StoreIo,
): Effect.Effect<SecretProviderService, ProviderUnavailable> =>
  Effect.suspend(() => {
    const { dir, uid, ttl } = config
    const maxEntries = config.maxEntries ?? LOCAL_MAX_ENTRIES
    if (
      typeof dir !== "string" ||
      !isAbsolute(dir) ||
      !Number.isSafeInteger(uid) ||
      uid < 0 ||
      !isExpiryPolicy(ttl) ||
      !Number.isSafeInteger(maxEntries) ||
      maxEntries < 1 ||
      maxEntries > LOCAL_MAX_ENTRIES
    ) {
      return Effect.fail(storeUnavailable())
    }

    // --- T1: the directory ---------------------------------------------------

    const lstatOrUndefined = (path: string): StoreStats | undefined => {
      try {
        return io.lstat(path)
      } catch (e) {
        return isWrongFile(e) ? undefined : refuse(storeUnreachable())
      }
    }

    const cannotOpen = (e: unknown): ProviderUnavailable =>
      isWrongFile(e) ? storeUnavailable() : storeUnreachable()

    const isPrivateDir = (s: StoreStats | undefined): s is StoreStats =>
      s !== undefined &&
      s.isDirectory() &&
      !s.isSymbolicLink() &&
      s.uid === uid &&
      (s.mode & 0o077) === 0

    /** Create `path` 0700 if it is missing and its parent is private. Never repairs. */
    const createIn = (path: string): void => {
      if (lstatOrUndefined(path) !== undefined) return
      if (!isPrivateDir(lstatOrUndefined(dirname(path)))) return
      try {
        io.mkdir(path, 0o700)
      } catch (e) {
        // If it exists now, the check decides.
        if (errorCode(e) !== "EEXIST") refuse(storeUnreachable())
      }
    }

    /** T1: open the checked directory; the descriptor is for `fsync` and the re-check. */
    const openDir = (): { readonly fd: number; readonly stat: StoreStats } => {
      if (lstatOrUndefined(dir) === undefined) {
        createIn(dirname(dir))
        createIn(dir)
      }
      const before = lstatOrUndefined(dir)
      if (!isPrivateDir(before)) return refuse(storeUnavailable())
      // Without the owner's own read and search bits every entry would look damaged.
      if ((before.mode & 0o500) !== 0o500) return refuse(storeUnreachable())
      let fd: number
      try {
        fd = io.open(dir, O_DIR)
      } catch (e) {
        return refuse(cannotOpen(e))
      }
      try {
        const s = io.fstat(fd)
        if (isPrivateDir(s) && s.dev === before.dev && s.ino === before.ino) return { fd, stat: s }
      } catch {
        // fall through
      }
      closeQuietly(fd)
      return refuse(storeUnavailable())
    }

    /** T1: after a read, the path must still be the directory that was checked. */
    const stillSameDir = (stat: StoreStats): void => {
      const now = lstatOrUndefined(dir)
      if (!isPrivateDir(now) || now.dev !== stat.dev || now.ino !== stat.ino) {
        refuse(storeUnavailable())
      }
    }

    const closeQuietly = (fd: number): void => {
      try {
        io.close(fd)
      } catch {}
    }

    // --- T2, T6: entries -----------------------------------------------------

    /** Fill `buffer` from `position`; false on a short read. */
    const readExactly = (fd: number, buffer: Uint8Array, position: number): boolean => {
      let done = 0
      while (done < buffer.length) {
        const n = io.read(fd, buffer, done, buffer.length - done, position + done)
        if (n <= 0) return false
        done += n
      }
      return true
    }

    /** T2: open an entry and check it before reading; `undefined` when it does not exist. */
    const openEntry = (
      path: string,
    ): { readonly fd: number; readonly size: number } | "unusable" | undefined => {
      let fd: number
      try {
        fd = io.open(path, O_ENTRY)
      } catch (e) {
        // Not the entry's fault: a good one must not be reported as damaged.
        if (isOutOfFiles(e)) return refuse(storeUnreachable())
        return errorCode(e) === "ENOENT" ? undefined : "unusable"
      }
      try {
        const s = io.fstat(fd)
        if (
          s.isFile() &&
          s.uid === uid &&
          (s.mode & 0o7777) === 0o600 &&
          s.nlink === 1 &&
          s.size > PREFIX_BYTES &&
          s.size <= LOCAL_MAX_ENTRY_BYTES
        ) {
          return { fd, size: s.size }
        }
      } catch {
        // unusable
      }
      closeQuietly(fd)
      return "unusable"
    }

    /** S8: read exactly the prefix and H header bytes; T6 bounds before allocating H. */
    const readHeader = (fd: number, size: number, name: SecretName): EntryHeader | undefined => {
      const prefix = new Uint8Array(PREFIX_BYTES)
      if (!readExactly(fd, prefix, 0)) return undefined
      const h = headerLength(prefix)
      if (h === undefined || PREFIX_BYTES + h + 4 > size) return undefined
      const bytes = new Uint8Array(h)
      if (!readExactly(fd, bytes, PREFIX_BYTES)) return undefined
      const header = decodeHeader(bytes, name)
      return Result.isSuccess(header) ? header.success : undefined
    }

    /**
     * T8: unlink, then `fsync` the directory: `failed` when the unlink
     * failed (the entry is still there), `unconfirmed` when only the `fsync`
     * did (the entry is gone, perhaps not durably).
     */
    const unlinkEntry = (dirFd: number, path: string): "done" | "failed" | "unconfirmed" => {
      try {
        io.unlink(path)
      } catch (e) {
        if (errorCode(e) !== "ENOENT") return "failed"
      }
      try {
        io.fsync(dirFd)
        return "done"
      } catch {
        return "unconfirmed"
      }
    }

    /**
     * S8, T2, T4, T7: what an entry is, from its header. An expired entry is
     * deleted (best effort: a failure leaves it for the next sweep, and it is
     * still absent).
     */
    const inspect = (dirFd: number, name: SecretName, nowMs: number): Inspected => {
      const path = join(dir, fileNameFor(name))
      const opened = openEntry(path)
      if (opened === undefined) return { kind: "absent" }
      if (opened === "unusable") return { kind: "unusable" }
      let header: EntryHeader | undefined
      try {
        header = readHeader(opened.fd, opened.size, name)
      } catch {
        header = undefined
      } finally {
        closeQuietly(opened.fd)
      }
      if (header === undefined) return { kind: "unusable" }
      const life = lifetime(header, nowMs, LIFETIME_BOUNDS)
      if (life === "corrupt") return { kind: "unusable" }
      if (life === "expired") {
        unlinkEntry(dirFd, path)
        return { kind: "expired" }
      }
      return { kind: "live", header }
    }

    /**
     * T6: the entry names in the directory, and the names that clash with
     * another ignoring ASCII case (P5). More than twice `maxEntries`
     * entry-named files make the store unavailable.
     */
    const scan = (): {
      readonly names: ReadonlyArray<SecretName>
      readonly clashing: ReadonlySet<SecretName>
      readonly temps: ReadonlyArray<string>
    } => {
      let files: ReadonlyArray<string>
      try {
        files = io.readdir(dir)
      } catch (e) {
        return refuse(cannotOpen(e))
      }
      let entryFiles = 0
      const names: Array<SecretName> = []
      const temps: Array<string> = []
      for (const file of files) {
        if (isTempFileName(file)) temps.push(file)
        if (!isEntryFileName(file)) continue
        entryFiles += 1
        const name = nameFromFileName(file)
        if (name !== undefined) names.push(name)
      }
      if (entryFiles > 2 * maxEntries) refuse(storeFlooded())
      const byLower = new Map<string, number>()
      for (const n of names) byLower.set(lowerAscii(n), (byLower.get(lowerAscii(n)) ?? 0) + 1)
      const clashing = new Set(names.filter((n) => (byLower.get(lowerAscii(n)) ?? 0) > 1))
      return { names, clashing, temps }
    }

    /** Every entry's state; expired ones are deleted and left out. */
    const inspectAll = (dirFd: number, nowMs: number) => {
      const { names, clashing, temps } = scan()
      const entries: Array<{ readonly name: SecretName; readonly state: Inspected }> = []
      for (const name of names) {
        const state = inspect(dirFd, name, nowMs)
        if (state.kind === "absent" || state.kind === "expired") continue
        entries.push({ name, state: clashing.has(name) ? { kind: "unusable" } : state })
      }
      return { entries, temps }
    }

    /**
     * Run synchronous file work with the directory checked (T1). A `Refusal`
     * becomes its typed error; anything else unexpected is `failure()`.
     */
    const withDir = <A>(
      work: (dirFd: number, stat: StoreStats) => A,
      failure: () => ProviderError,
    ): Effect.Effect<A, ProviderError> =>
      Effect.suspend(() => {
        try {
          const { fd, stat } = openDir()
          try {
            return Effect.succeed(work(fd, stat))
          } finally {
            closeQuietly(fd)
          }
        } catch (e) {
          return Effect.fail(e instanceof Refusal ? e.error : failure())
        }
      })

    // --- the provider --------------------------------------------------------

    const info: ProviderInfo = {
      id: "local",
      label: PROVIDER_LABELS.local,
      location: undefined,
      expiry: ttl,
      removable: true,
    }

    const iso = (ms: number) => new Date(ms).toISOString()

    const list: SecretProviderService["list"] = Effect.flatMap(Clock.currentTimeMillis, (nowMs) =>
      withDir((dirFd, stat) => {
        const { entries } = inspectAll(dirFd, nowMs)
        stillSameDir(stat)
        return entries
          .map(({ name, state }) =>
            state.kind === "live"
              ? new SecretMetadata({
                  name,
                  fields: state.header.fields
                    .map((f) => new FieldMetadata({ name: f.name, sensitive: f.sensitive }))
                    .sort(byName),
                  updatedAt: iso(state.header.createdAt),
                  expiresAt: iso(state.header.expiresAt),
                  revision: state.header.rev,
                })
              : new SecretMetadata({ name, fields: [], unusable: true }),
          )
          .sort(byName)
      }, storeUnreachable),
    )

    /** One entry's state; a name clash ignoring case makes it unusable (P5). */
    const stateOf = (dirFd: number, name: SecretName, nowMs: number): Inspected => {
      const { names, clashing } = scan()
      // T5: an entry is the file named exactly the lowercase hex of the
      // secret's name. Where the file system ignores letter case (macOS),
      // opening that name also opens a file named in another case; such a
      // file is not listed and is not an entry here either.
      if (!names.includes(name)) return { kind: "absent" }
      const state = inspect(dirFd, name, nowMs)
      return clashing.has(name) && state.kind === "live" ? { kind: "unusable" } : state
    }

    const exists: SecretProviderService["exists"] = (input) =>
      Effect.gen(function* () {
        const name = yield* checkName(input)
        const nowMs = yield* Clock.currentTimeMillis
        return yield* withDir((dirFd, stat) => {
          const state = stateOf(dirFd, name, nowMs)
          stillSameDir(stat)
          return state.kind === "live" || state.kind === "unusable"
        }, storeUnreachable)
      })

    const resolve: SecretProviderService["resolve"] = (
      input: SecretRef,
      inputExpect: ResolveExpectation,
    ) =>
      Effect.gen(function* () {
        const ref = yield* checkRef(input)
        const expect = yield* checkExpectation(inputExpect)
        const nowMs = yield* Clock.currentTimeMillis
        const secret = ref.name
        return yield* withDir((dirFd, stat) => {
          const state = stateOf(dirFd, secret, nowMs)
          if (state.kind === "absent") return refuse(new SecretNotFound({ secret }))
          if (state.kind === "expired") return refuse(new SecretExpired({ secret }))
          if (state.kind === "unusable") return refuse(new SecretUnusable({ secret }))
          // C4: the revision the prompt showed, and no link (the local store has none).
          if (expect.revision !== state.header.rev || expect.link !== null) {
            return refuse(new SecretChanged({ secret }))
          }
          if (!state.header.fields.some((f) => f.name === ref.field)) {
            return refuse(new FieldNotFound({ secret, field: ref.field }))
          }
          // C2: only now are the values read, then checked against the header seen above.
          const opened = openEntry(join(dir, fileNameFor(secret)))
          if (opened === undefined) return refuse(new SecretChanged({ secret }))
          if (opened === "unusable") return refuse(new SecretUnusable({ secret }))
          const bytes = new Uint8Array(opened.size)
          try {
            if (!readExactly(opened.fd, bytes, 0)) return refuse(new SecretUnusable({ secret }))
            const decoded = decodeEntry(bytes, secret)
            if (Result.isFailure(decoded)) return refuse(new SecretUnusable({ secret }))
            const h = decoded.success.header
            if (h.rev !== state.header.rev || lifetime(h, nowMs, LIFETIME_BOUNDS) !== "live") {
              return refuse(new SecretChanged({ secret }))
            }
            const field = h.fields.find((f) => f.name === ref.field)
            const value = decoded.success.values.get(ref.field)
            if (field === undefined || value === undefined) {
              return refuse(new FieldNotFound({ secret, field: ref.field }))
            }
            stillSameDir(stat)
            // Fields not bound are dropped here; only this one leaves (C2).
            return { value, sensitive: field.sensitive }
          } finally {
            bytes.fill(0)
            closeQuietly(opened.fd)
          }
        }, storeUnreachable)
      })

    /** T3: write `bytes` as the entry at `path`, atomically. */
    const writeAtomically = (dirFd: number, path: string, bytes: Uint8Array): void => {
      const temp = join(dir, `.tmp-${randomHex()}`)
      let fd: number | undefined
      let renamed = false
      try {
        fd = io.open(temp, O_TEMP, 0o600)
        let done = 0
        while (done < bytes.length) {
          const n = io.write(fd, bytes, done, bytes.length - done)
          if (n <= 0) refuse(storeFailed())
          done += n
        }
        io.fsync(fd)
        io.close(fd)
        fd = undefined
        io.rename(temp, path)
        renamed = true
        io.fsync(dirFd)
      } catch {
        if (fd !== undefined) closeQuietly(fd)
        // After the rename the new entry is in place: never "nothing was changed".
        if (renamed) refuse(storeUnconfirmed(WRITE_UNCONFIRMED_TEXT))
        try {
          io.unlink(temp)
        } catch {}
        refuse(storeFailed())
      }
    }

    const put: SecretProviderService["put"] = (
      input: SecretName,
      inputFields: ReadonlyArray<PutField>,
      options: PutOptions,
    ) =>
      Effect.gen(function* () {
        const name = yield* checkName(input)
        // No local links in this version: any link is refused (`references` is undefined).
        const { fields } = yield* checkPutContent(inputFields, options.links ?? [], undefined)
        const ttlSeconds = (yield* checkTtlSeconds(ttl, options.ttlSeconds)) as number
        if (fields.length > MAX_FIELDS) {
          return yield* new InvalidInput({ kind: "fields", reason: "too many fields" })
        }
        const nowMs = yield* Clock.currentTimeMillis
        const sorted = [...fields].sort(byName)
        const header: EntryHeader = {
          v: 1,
          name,
          rev: randomHex(),
          createdAt: nowMs,
          expiresAt: nowMs + ttlSeconds * 1000,
          fields: sorted.map((f) => ({ name: f.name, sensitive: f.sensitive })),
        }
        const encoded = Redacted.value(
          encodeEntry(header, new Map(sorted.map((f) => [f.name, f.value] as const))),
        )
        if (encoded.length > LOCAL_MAX_ENTRY_BYTES) {
          encoded.fill(0)
          return yield* new InvalidInput({
            kind: "fields",
            reason: "the secret is too large to store",
          })
        }
        const overwrite = options.overwrite === true
        return yield* withDir((dirFd) => {
          try {
            const { entries } = inspectAll(dirFd, nowMs)
            const lower = lowerAscii(name)
            // P5: never a second name that differs only by case, overwrite or not.
            if (entries.some((e) => e.name !== name && lowerAscii(e.name) === lower)) {
              refuse(new SecretAlreadyExists({ secret: name }))
            }
            const existing = entries.some((e) => e.name === name)
            if (existing && !overwrite) refuse(new SecretAlreadyExists({ secret: name }))
            if (!existing && entries.length >= maxEntries) refuse(storeFull())
            writeAtomically(dirFd, join(dir, fileNameFor(name)), encoded)
          } finally {
            encoded.fill(0)
          }
        }, storeFailed)
      })

    const remove: NonNullable<SecretProviderService["remove"]> = (input) =>
      Effect.gen(function* () {
        const name = yield* checkName(input)
        const nowMs = yield* Clock.currentTimeMillis
        return yield* withDir((dirFd) => {
          // T6: a flooded directory is unavailable for every call. T5: only a
          // file with the entry's exact name is the entry (see `stateOf`).
          const { names } = scan()
          const state: Inspected = names.includes(name)
            ? inspect(dirFd, name, nowMs)
            : { kind: "absent" }
          if (state.kind === "absent" || state.kind === "expired") {
            return refuse(new SecretNotFound({ secret: name }))
          }
          // An unusable entry is removable: that is how the user clears it (T2).
          const unlinked = unlinkEntry(dirFd, join(dir, fileNameFor(name)))
          if (unlinked === "failed") refuse(storeFailed())
          if (unlinked === "unconfirmed") refuse(storeUnconfirmed(REMOVE_UNCONFIRMED_TEXT))
        }, storeFailed)
      })

    /** T3, T4: delete expired entries and temporary files a crash left. Reads headers only. */
    const sweep: Effect.Effect<void, ProviderError> = Effect.flatMap(
      Clock.currentTimeMillis,
      (nowMs) =>
        withDir((dirFd) => {
          const { temps } = inspectAll(dirFd, nowMs)
          // Under the per-user lock (X6) no write is in progress, so every temporary file is a leftover.
          for (const t of temps) {
            try {
              io.unlink(join(dir, t))
            } catch {}
          }
          if (temps.length > 0) {
            try {
              io.fsync(dirFd)
            } catch {}
          }
        }, storeFailed),
    )

    // T1: the directory is created and checked once now, and again before every call.
    return withDir(() => void scan(), storeUnreachable).pipe(
      Effect.mapError((e) => (e._tag === "ProviderUnavailable" ? e : storeUnreachable())),
      Effect.as(
        SecretProvider.of({
          info,
          list,
          exists,
          resolve,
          put,
          remove,
          sweep,
          childEnvDenylist: [],
          references: undefined,
        }),
      ),
    )
  })

export const layer = (config: LocalStoreConfig): Layer.Layer<SecretProvider, ProviderUnavailable> =>
  Layer.effect(SecretProvider, make(config))

/**
 * The local store against a real directory (under Node), for what the
 * provider contract cannot show: planted files, a hostile directory,
 * injected write failures, exact read sizes and the flags every open uses.
 * The same store under Bun: `LocalStore.bun.test.ts`.
 */
import { execFileSync } from "node:child_process"
import {
  chmodSync,
  constants,
  existsSync,
  linkSync,
  mkdirSync,
  mkdtempSync,
  readdirSync,
  readFileSync,
  renameSync,
  rmSync,
  statSync,
  symlinkSync,
  writeFileSync,
} from "node:fs"
import { tmpdir } from "node:os"
import { join } from "node:path"
import { afterEach, describe, expect, it } from "@effect/vitest"
import { Effect, Redacted } from "effect"
import { TestClock } from "effect/testing"
import { makeCanary } from "../../../test/support/canary.ts"
import { assertNoLeaks } from "../../../test/support/leak-scanner.ts"
import { fieldName, secretName } from "../../../test/support/provider-contract.ts"
import { resolveOne } from "../../../test/support/resolve.ts"
import { LOCAL_MAX_ENTRY_BYTES, MAX_VALUE_LENGTH } from "../../domain/limits.ts"
import { SecretRef } from "../../domain/names.ts"
import { LOCAL_EXPIRY_POLICY } from "../../domain/storage.ts"
import type { PutField, SecretProviderService } from "../SecretProvider.ts"
import { type EntryHeader, encodeEntry, fileNameFor, PREFIX_BYTES } from "./format.ts"
import * as LocalStore from "./LocalStore.ts"

const uid = process.getuid?.() ?? -1
const isUnix = uid >= 0
const DAY = 86_400_000
const MIN = 60_000

const work: Array<string> = []
afterEach(() => {
  for (const d of work.splice(0)) {
    try {
      chmodSync(d, 0o700)
    } catch {}
    rmSync(d, { recursive: true, force: true })
  }
})

/** A private parent (mkdtemp makes it 0700); the store goes in `store` inside it. */
const freshParent = () => {
  const d = mkdtempSync(join(tmpdir(), "secrets-local-test-"))
  work.push(d)
  return d
}

const enospc = () => {
  throw Object.assign(new Error("ENOSPC: no space left on device"), { code: "ENOSPC" })
}

interface Faults {
  write?: () => void
  rename?: () => void
  unlink?: () => void
  fsync?: (path: string) => void
  open?: (path: string, flags: number) => number | undefined
  fstat?: (path: string, s: LocalStore.StoreStats) => LocalStore.StoreStats
}

/** The real file system, recording what the store does, with optional faults. */
const recordingIo = (faults: Faults = {}) => {
  const paths = new Map<number, string>()
  const opens: Array<{ path: string; flags: number; mode: number | undefined }> = []
  const reads: Array<{ path: string; bytes: number; buffer: Uint8Array }> = []
  const writes: Array<Uint8Array> = []
  const fsyncs: Array<string> = []
  const io: LocalStore.StoreIo = {
    ...LocalStore.nodeIo,
    open: (path, flags, mode) => {
      opens.push({ path, flags, mode })
      const fd = faults.open?.(path, flags) ?? LocalStore.nodeIo.open(path, flags, mode)
      paths.set(fd, path)
      return fd
    },
    fstat: (fd) => {
      const s = LocalStore.nodeIo.fstat(fd)
      return faults.fstat?.(paths.get(fd) ?? "", s) ?? s
    },
    read: (fd, buffer, offset, length, position) => {
      const n = LocalStore.nodeIo.read(fd, buffer, offset, length, position)
      reads.push({ path: paths.get(fd) ?? "", bytes: n, buffer })
      return n
    },
    write: (fd, buffer, offset, length) => {
      faults.write?.()
      writes.push(buffer)
      return LocalStore.nodeIo.write(fd, buffer, offset, length)
    },
    fsync: (fd) => {
      faults.fsync?.(paths.get(fd) ?? "")
      fsyncs.push(paths.get(fd) ?? "")
      LocalStore.nodeIo.fsync(fd)
    },
    rename: (from, to) => {
      faults.rename?.()
      LocalStore.nodeIo.rename(from, to)
    },
    unlink: (path) => {
      faults.unlink?.()
      LocalStore.nodeIo.unlink(path)
    },
  }
  const bytesRead = (path: string) =>
    reads.filter((r) => r.path === path).reduce((sum, r) => sum + r.bytes, 0)
  return { io, opens, reads, writes, fsyncs, bytesRead }
}

interface Setup {
  readonly parent?: string
  readonly faults?: Faults
  readonly maxEntries?: number
  readonly uid?: number
}

const setup = (options: Setup = {}) => {
  const parent = options.parent ?? freshParent()
  const dir = join(parent, "store")
  const rec = recordingIo(options.faults)
  const make = () =>
    LocalStore.makeWithIo(
      {
        dir,
        uid: options.uid ?? uid,
        ttl: LOCAL_EXPIRY_POLICY,
        ...(options.maxEntries === undefined ? {} : { maxEntries: options.maxEntries }),
      },
      rec.io,
    )
  return { parent, dir, rec, make }
}

const field = (name: string, value: string, sensitive = true): PutField => ({
  name: fieldName(name),
  sensitive,
  value: Redacted.make(value),
})
const ref = (name: string, f = "value") =>
  new SecretRef({ name: secretName(name), field: fieldName(f) })
const putNew = (p: SecretProviderService, name: string, value: string, ttlSeconds = 3600) =>
  p.put(secretName(name), [field("value", value)], { overwrite: false, ttlSeconds })
const revisionOf = (p: SecretProviderService, name: string) =>
  Effect.map(p.list, (l) => l.find((m) => m.name === name)?.revision ?? null)
const tagOf = <E extends { readonly _tag: string }>(e: Effect.Effect<unknown, E>) =>
  Effect.map(Effect.flip(e), (x) => x._tag)
const reasonOf = (e: Effect.Effect<unknown, unknown>) =>
  Effect.map(Effect.flip(e), (x) => {
    const err = x as { readonly _tag: string; readonly reason?: string }
    return `${err._tag}:${err.reason ?? ""}`
  })

const randomRev = () =>
  Array.from(crypto.getRandomValues(new Uint8Array(16)), (b) =>
    b.toString(16).padStart(2, "0"),
  ).join("")

/** Write an entry file by hand (as a same-user process could), then set its mode. */
const plant = (
  dir: string,
  name: string,
  over: Partial<EntryHeader> = {},
  value = makeCanary("planted"),
  mode = 0o600,
) => {
  const h: EntryHeader = {
    v: 1,
    name: secretName(name),
    rev: randomRev(),
    createdAt: 0,
    expiresAt: DAY,
    fields: [{ name: fieldName("value"), sensitive: true }],
    ...over,
  }
  const path = join(dir, fileNameFor(h.name))
  writeFileSync(
    path,
    Redacted.value(encodeEntry(h, new Map([[fieldName("value"), Redacted.make(value)]]))),
  )
  chmodSync(path, mode)
  return { header: h, path, value }
}

const listedState = (p: SecretProviderService) =>
  Effect.map(p.list, (l) => l.map((m) => [m.name, m.unusable === true ? "unusable" : "live"]))

/** The header length of a file written by `plant` or `put`. */
const headerBytes = (path: string) => {
  const prefix = readFileSync(path).subarray(0, PREFIX_BYTES)
  return parseInt(new TextDecoder().decode(prefix.subarray(16, 24)), 16)
}

describe.runIf(isUnix)("local store: the directory (T1)", () => {
  it.effect("T1: the store directory is created 0700 inside a private parent", () =>
    Effect.gen(function* () {
      const s = setup()
      yield* s.make()
      const st = statSync(s.dir)
      expect(st.isDirectory()).toBe(true)
      expect(st.mode & 0o777).toBe(0o700)
    }),
  )

  it.effect("T1: a missing parent is created too, but only inside a private directory", () =>
    Effect.gen(function* () {
      const anchor = freshParent()
      const deep = setup({ parent: join(anchor, "secrets") })
      yield* deep.make()
      expect(statSync(deep.dir).mode & 0o777).toBe(0o700)
      expect(statSync(join(anchor, "secrets")).mode & 0o777).toBe(0o700)
      // A loose anchor: nothing is created and the store is unavailable.
      const loose = freshParent()
      chmodSync(loose, 0o755)
      const refused = setup({ parent: join(loose, "secrets") })
      expect(yield* reasonOf(refused.make())).toBe("ProviderUnavailable:store-unavailable")
      expect(existsSync(join(loose, "secrets"))).toBe(false)
    }),
  )

  it.effect(
    "T1: a store directory with group or other permissions is unavailable and never chmodded",
    () =>
      Effect.gen(function* () {
        for (const mode of [0o750, 0o701, 0o770, 0o707]) {
          const s = setup()
          mkdirSync(s.dir, { mode: 0o700 })
          chmodSync(s.dir, mode)
          expect(yield* reasonOf(s.make())).toBe("ProviderUnavailable:store-unavailable")
          expect(statSync(s.dir).mode & 0o777).toBe(mode)
        }
        // Loosened after start: every call refuses, nothing is read or written.
        const s = setup()
        const p = yield* s.make()
        yield* putNew(p, "NPM", makeCanary())
        chmodSync(s.dir, 0o755)
        const readsBefore = s.rec.reads.length
        const filesBefore = readdirSync(s.dir)
        for (const e of [
          p.list,
          p.exists(secretName("NPM")),
          resolveOne(p, ref("NPM"), { link: null, revision: null }),
          putNew(p, "OTHER", makeCanary()),
          p.put(secretName("NPM"), [field("value", makeCanary())], {
            overwrite: true,
            ttlSeconds: 3600,
          }),
          p.remove?.(secretName("NPM")) ?? Effect.void,
          p.sweep ?? Effect.void,
        ]) {
          expect(yield* reasonOf(e)).toBe("ProviderUnavailable:store-unavailable")
        }
        expect(s.rec.reads.length).toBe(readsBefore)
        expect(readdirSync(s.dir)).toEqual(filesBefore)
        expect(statSync(s.dir).mode & 0o777).toBe(0o755)
      }),
  )

  it.effect(
    "T1: a symbolic link in place of the store directory is unavailable; its target is not touched",
    () =>
      Effect.gen(function* () {
        const elsewhere = freshParent()
        const planted = plant(elsewhere, "NPM")
        const s = setup()
        symlinkSync(elsewhere, s.dir)
        expect(yield* reasonOf(s.make())).toBe("ProviderUnavailable:store-unavailable")
        // Swapped for a symlink after start.
        const t = setup()
        const p = yield* t.make()
        renameSync(t.dir, `${t.dir}.moved`)
        symlinkSync(elsewhere, t.dir)
        expect(yield* reasonOf(p.list)).toBe("ProviderUnavailable:store-unavailable")
        expect(yield* reasonOf(putNew(p, "OTHER", makeCanary()))).toBe(
          "ProviderUnavailable:store-unavailable",
        )
        expect(t.rec.bytesRead(planted.path)).toBe(0)
        expect(readdirSync(elsewhere)).toEqual([fileNameFor(secretName("NPM"))])
      }),
  )

  it.effect("T1: a store directory owned by another user is unavailable", () =>
    Effect.gen(function* () {
      const s = setup({ uid: uid + 1 })
      expect(yield* reasonOf(s.make())).toBe("ProviderUnavailable:store-unavailable")
    }),
  )

  it.effect(
    "T1: a store whose runtime directory is removed is unavailable, and in the one made next it is empty",
    () =>
      Effect.gen(function* () {
        const run = join(freshParent(), "run")
        mkdirSync(run, { mode: 0o700 })
        const s = setup({ parent: join(run, "secrets") })
        const p = yield* s.make()
        yield* putNew(p, "NPM", makeCanary("gone"))
        const revision = yield* revisionOf(p, "NPM")
        const read = resolveOne(p, ref("NPM"), { link: null, revision })
        rmSync(run, { recursive: true })
        for (const call of [p.list, read, putNew(p, "OTHER", makeCanary("lost"))])
          expect(yield* reasonOf(call)).toBe("ProviderUnavailable:store-unavailable")
        expect(existsSync(run)).toBe(false)
        mkdirSync(run, { mode: 0o700 })
        expect(yield* p.list).toEqual([])
        expect(yield* tagOf(read)).toBe("SecretNotFound")
        yield* putNew(p, "OTHER", makeCanary("kept"))
        expect((yield* p.list).map((m) => m.name)).toEqual(["OTHER"])
      }),
  )

  it.effect(
    "T1: the directory is opened O_DIRECTORY|O_NOFOLLOW and refused when fstat shows another inode",
    () =>
      Effect.gen(function* () {
        const other = freshParent()
        let swap = false
        const s = setup({
          faults: {
            open: (path, flags) =>
              swap && path.endsWith("/store") ? LocalStore.nodeIo.open(other, flags) : undefined,
          },
        })
        const p = yield* s.make()
        const dirOpens = s.rec.opens.filter((o) => o.path === s.dir)
        expect(dirOpens.length).toBeGreaterThan(0)
        for (const o of dirOpens) {
          expect(o.flags & constants.O_DIRECTORY).toBe(constants.O_DIRECTORY)
          expect(o.flags & constants.O_NOFOLLOW).toBe(constants.O_NOFOLLOW)
        }
        swap = true
        expect(yield* reasonOf(p.list)).toBe("ProviderUnavailable:store-unavailable")
      }),
  )

  it.effect(
    "T1: a store directory exchanged for another private one while a call reads it is unavailable: what was read counts for nothing",
    () =>
      Effect.gen(function* () {
        for (const call of ["list", "exists", "resolve"] as const) {
          let exchange = false
          const s = setup({
            faults: {
              // At the first entry's open: the directory itself has passed its checks.
              open: (path) => {
                if (exchange && path !== s.dir) {
                  exchange = false
                  renameSync(s.dir, `${s.dir}.was`)
                  renameSync(`${s.dir}.other`, s.dir)
                }
                return undefined
              },
            },
          })
          const p: SecretProviderService = yield* s.make()
          const { header } = plant(s.dir, "NPM")
          mkdirSync(`${s.dir}.other`, { mode: 0o700 })
          // The same revision, so only the directory tells the two apart.
          plant(`${s.dir}.other`, "NPM", header)
          exchange = true
          const result: Effect.Effect<unknown, unknown> = {
            list: p.list,
            exists: p.exists(secretName("NPM")),
            resolve: resolveOne(p, ref("NPM"), { link: null, revision: header.rev }),
          }[call]
          expect(yield* reasonOf(result), call).toBe("ProviderUnavailable:store-unavailable")
          expect(exchange, call).toBe(false)
        }
      }),
  )

  const NOT_PRIVATE =
    "Local store unavailable (store-unavailable): the local store's directory is missing or not private to you"
  const UNREACHABLE =
    "Local store unavailable (store-unavailable): the local store could not open or create its " +
    "directory or a file in it; the secrets in it are left as they are"
  const messageOf = (e: Effect.Effect<unknown, { readonly message: string }>) =>
    Effect.map(Effect.flip(e), (x) => x.message)

  // Permission bits do not stop root.
  describe.runIf(uid !== 0)("as an ordinary user", () => {
    it.effect(
      "T1: a private directory that cannot be read, entered or created is not reported as not private, and is left alone",
      () =>
        Effect.gen(function* () {
          // The parent may not be written to: the store cannot be created in it.
          const anchor = setup()
          chmodSync(anchor.parent, 0o500)
          expect(yield* messageOf(anchor.make())).toBe(UNREACHABLE)
          // Not even looked into.
          chmodSync(anchor.parent, 0o600)
          expect(yield* messageOf(anchor.make())).toBe(UNREACHABLE)
          chmodSync(anchor.parent, 0o700)
          for (const mode of [0o000, 0o300, 0o400, 0o600]) {
            const s = setup()
            const p = yield* s.make()
            yield* putNew(p, "NPM", makeCanary())
            chmodSync(s.dir, mode)
            for (const e of [p.list, s.make(), p.remove?.(secretName("NPM")) ?? Effect.void]) {
              expect(yield* messageOf(e), mode.toString(8)).toBe(UNREACHABLE)
            }
            expect(statSync(s.dir).mode & 0o777).toBe(mode)
            chmodSync(s.dir, 0o700)
            expect(yield* listedState(p)).toEqual([["NPM", "live"]])
          }
          // Read-only: what is there can be used, and a write says that it failed.
          const s = setup()
          const p = yield* s.make()
          yield* putNew(p, "NPM", makeCanary())
          chmodSync(s.dir, 0o500)
          expect(yield* listedState(p)).toEqual([["NPM", "live"]])
          expect(yield* messageOf(putNew(p, "OTHER", makeCanary()))).toBe(
            "Local store unavailable (store-failed): the local store could not write the change; nothing was changed",
          )
          chmodSync(s.dir, 0o700)
        }),
    )
  })

  it.effect(
    "T1 T2: with too few file descriptors neither the directory nor a good entry is reported as at fault",
    () =>
      Effect.gen(function* () {
        let full: (path: string) => boolean = () => false
        const s = setup({
          faults: {
            open: (path) => {
              if (full(path)) {
                throw Object.assign(new Error("EMFILE: too many open files"), { code: "EMFILE" })
              }
              return undefined
            },
          },
        })
        const p = yield* s.make()
        yield* putNew(p, "NPM", makeCanary())
        const revision = yield* revisionOf(p, "NPM")
        for (const at of [
          (path: string) => path === s.dir,
          (path: string) => path.endsWith(".secret"),
        ]) {
          full = at
          for (const e of [
            p.list,
            p.exists(secretName("NPM")),
            resolveOne(p, ref("NPM"), { link: null, revision }),
            p.remove?.(secretName("NPM")) ?? Effect.void,
          ]) {
            expect(yield* messageOf(e)).toBe(UNREACHABLE)
          }
          full = () => false
          expect(yield* listedState(p)).toEqual([["NPM", "live"]])
        }
        // A directory that is not private is still reported as that.
        chmodSync(s.dir, 0o750)
        expect(yield* messageOf(p.list)).toBe(NOT_PRIVATE)
      }),
  )

  it.effect("T1: the directory is checked before every call, and its error names no path", () =>
    Effect.gen(function* () {
      const s = setup()
      const p = yield* s.make()
      const before = s.rec.opens.filter((o) => o.path === s.dir).length
      yield* p.list
      yield* p.exists(secretName("NPM"))
      yield* putNew(p, "NPM", makeCanary())
      yield* resolveOne(p, ref("NPM"), { link: null, revision: yield* revisionOf(p, "NPM") })
      yield* p.sweep ?? Effect.void
      yield* p.remove?.(secretName("NPM")) ?? Effect.void
      // list, exists, put, list (revisionOf), resolve, sweep, remove
      expect(s.rec.opens.filter((o) => o.path === s.dir).length - before).toBe(7)
      rmSync(s.dir, { recursive: true })
      writeFileSync(s.dir, "not a directory")
      const error = yield* Effect.flip(p.list)
      expect(error.message).not.toContain(s.parent)
      expect(error.message).not.toContain("store/")
    }),
  )
})

describe.runIf(isUnix)("local store: entry files (T2, T5, T6, T7)", () => {
  it.effect(
    "T5: an entry's file is the lowercase hex of its name, mode 0600, one link; no temporary file remains",
    () =>
      Effect.gen(function* () {
        const s = setup()
        const p = yield* s.make()
        yield* putNew(p, "NPM", makeCanary())
        yield* putNew(p, "db-login", makeCanary())
        expect(readdirSync(s.dir).sort()).toEqual(["4e504d.secret", "64622d6c6f67696e.secret"])
        for (const f of readdirSync(s.dir)) {
          const st = statSync(join(s.dir, f))
          expect([st.mode & 0o7777, st.nlink, st.uid]).toEqual([0o600, 1, uid])
        }
      }),
  )

  it.effect("T2: every entry open is O_RDONLY|O_NOFOLLOW|O_NONBLOCK", () =>
    Effect.gen(function* () {
      const s = setup()
      const p = yield* s.make()
      yield* putNew(p, "NPM", makeCanary())
      yield* resolveOne(p, ref("NPM"), { link: null, revision: yield* revisionOf(p, "NPM") })
      const entryOpens = s.rec.opens.filter((o) => o.path.endsWith(".secret"))
      expect(entryOpens.length).toBeGreaterThan(2)
      for (const o of entryOpens) {
        expect(o.flags & (constants.O_WRONLY | constants.O_RDWR)).toBe(0)
        expect(o.flags & constants.O_NOFOLLOW).toBe(constants.O_NOFOLLOW)
        expect(o.flags & constants.O_NONBLOCK).toBe(constants.O_NONBLOCK)
      }
    }),
  )

  /** Plant something at NPM's file name; it must be listed unusable and never read. */
  const unusable = (
    title: string,
    plantIt: (dir: string) => string,
    options: {
      /** Faults active until the overwrite. */
      readonly faults?: (path: string, active: () => boolean) => Faults
      /** False when nothing can be renamed over it (a directory). */
      readonly replaceable?: boolean
    } = {},
  ) =>
    it.effect(title, () =>
      Effect.gen(function* () {
        const parent = freshParent()
        const dir = join(parent, "store")
        mkdirSync(dir, { mode: 0o700 })
        const path = join(dir, fileNameFor(secretName("NPM")))
        const target = plantIt(dir)
        let active = true
        const s = setup({ parent, faults: options.faults?.(path, () => active) ?? {} })
        const p = yield* s.make()
        expect(yield* listedState(p)).toEqual([["NPM", "unusable"]])
        const listed = (yield* p.list)[0]
        expect(Object.keys(listed ?? {}).sort()).toEqual(["fields", "name", "unusable"])
        expect(yield* p.exists(secretName("NPM"))).toBe(true)
        expect(yield* tagOf(resolveOne(p, ref("NPM"), { link: null, revision: randomRev() }))).toBe(
          "SecretUnusable",
        )
        expect(s.rec.bytesRead(path)).toBe(0)
        if (target !== path) expect(s.rec.bytesRead(target)).toBe(0)
        // Replaced only by an overwrite; never repaired.
        expect(yield* tagOf(putNew(p, "NPM", makeCanary()))).toBe("SecretAlreadyExists")
        const replacement = makeCanary("replacement")
        active = false
        const overwrite = p.put(secretName("NPM"), [field("value", replacement)], {
          overwrite: true,
          ttlSeconds: 3600,
        })
        if (options.replaceable === false) {
          expect(yield* reasonOf(overwrite)).toBe("ProviderUnavailable:store-failed")
          expect(readdirSync(dir)).toEqual([fileNameFor(secretName("NPM"))])
          return
        }
        yield* overwrite
        const r = yield* resolveOne(p, ref("NPM"), {
          link: null,
          revision: yield* revisionOf(p, "NPM"),
        })
        expect(Redacted.value(r.value)).toBe(replacement)
      }),
    )

  unusable(
    "T2: a symbolic link in place of an entry is unusable and its target is not read",
    (dir) => {
      const outside = join(freshParent(), "target")
      const planted = plant(dir, "NPM")
      renameSync(planted.path, outside)
      symlinkSync(outside, planted.path)
      return outside
    },
  )

  unusable("T2: an entry with loose permissions is unusable and not chmodded", (dir) => {
    const planted = plant(dir, "NPM", {}, makeCanary(), 0o644)
    return planted.path
  })

  unusable("T2: a hard-linked entry is unusable", (dir) => {
    const planted = plant(dir, "NPM")
    linkSync(planted.path, join(dir, "elsewhere"))
    return planted.path
  })

  unusable("T2: a FIFO in place of an entry is unusable and does not hang", (dir) => {
    const path = join(dir, fileNameFor(secretName("NPM")))
    execFileSync("mkfifo", ["-m", "600", path])
    return path
  })

  unusable(
    "T2: a directory in place of an entry is unusable, and an overwrite fails without touching it",
    (dir) => {
      const path = join(dir, fileNameFor(secretName("NPM")))
      mkdirSync(path, { mode: 0o700 })
      return path
    },
    { replaceable: false },
  )

  unusable(
    "T2: an entry owned by another user is unusable (owner faked at the fstat seam)",
    (dir) => plant(dir, "NPM").path,
    {
      faults: (path, active) => ({
        fstat: (p, s) =>
          p === path && active()
            ? {
                ...s,
                uid: uid + 1,
                isFile: () => true,
                isDirectory: () => false,
                isSymbolicLink: () => false,
              }
            : s,
      }),
    },
  )

  unusable("T6: an entry over 1 MiB is unusable and not read", (dir) => {
    const planted = plant(dir, "NPM")
    writeFileSync(planted.path, Buffer.alloc(LOCAL_MAX_ENTRY_BYTES + 1, 0x41))
    return planted.path
  })

  it.effect("T6: a header claiming a huge length is unusable after reading only the prefix", () =>
    Effect.gen(function* () {
      const s = setup()
      mkdirSync(s.dir, { mode: 0o700 })
      const planted = plant(s.dir, "NPM")
      const bytes = readFileSync(planted.path)
      bytes.write("00004000", 16, "ascii") // 16 KiB, longer than the file
      writeFileSync(planted.path, bytes)
      const p = yield* s.make()
      expect(yield* listedState(p)).toEqual([["NPM", "unusable"]])
      expect(s.rec.bytesRead(planted.path)).toBe(PREFIX_BYTES)
      bytes.write("ffffffff", 16, "ascii")
      writeFileSync(planted.path, bytes)
      expect(yield* listedState(p)).toEqual([["NPM", "unusable"]])
      expect(s.rec.bytesRead(planted.path)).toBe(2 * PREFIX_BYTES)
    }),
  )

  it.effect("T7: a file holding another secret's content under this name is unusable", () =>
    Effect.gen(function* () {
      const s = setup()
      const p = yield* s.make()
      yield* putNew(p, "OTHER", makeCanary("other"))
      const copy = join(s.dir, fileNameFor(secretName("NPM")))
      writeFileSync(copy, readFileSync(join(s.dir, fileNameFor(secretName("OTHER")))))
      chmodSync(copy, 0o600)
      expect(yield* listedState(p)).toEqual([
        ["NPM", "unusable"],
        ["OTHER", "live"],
      ])
    }),
  )

  it.effect(
    "T7: an inconsistent entry (body revision or fields differ from the header) is unusable at resolve",
    () =>
      Effect.gen(function* () {
        const s = setup()
        const p = yield* s.make()
        const canary = makeCanary()
        yield* putNew(p, "NPM", canary)
        const path = join(s.dir, fileNameFor(secretName("NPM")))
        const text = readFileSync(path, "latin1")
        const rev = yield* revisionOf(p, "NPM")
        const bodyAt = PREFIX_BYTES + headerBytes(path) + 1
        writeFileSync(
          path,
          Buffer.from(
            text.slice(0, bodyAt) + text.slice(bodyAt).replace(rev ?? "", randomRev()),
            "latin1",
          ),
        )
        // The header still lists; the values section does not match it.
        expect(yield* listedState(p)).toEqual([["NPM", "live"]])
        const error = yield* Effect.flip(resolveOne(p, ref("NPM"), { link: null, revision: rev }))
        expect(error._tag).toBe("SecretUnusable")
        assertNoLeaks("unusable error", `${JSON.stringify(error)}\n${error.message}`)
      }),
  )

  it.effect("T6: other files in the directory are ignored", () =>
    Effect.gen(function* () {
      const s = setup()
      const p = yield* s.make()
      writeFileSync(join(s.dir, "README"), "x")
      writeFileSync(join(s.dir, "4e504d.secret.bak"), "x")
      writeFileSync(join(s.dir, "30.secret"), "x") // named like an entry, but "0" is not a name
      expect(yield* p.list).toEqual([])
      yield* putNew(p, "NPM", makeCanary())
      expect(yield* listedState(p)).toEqual([["NPM", "live"]])
    }),
  )
})

describe.runIf(isUnix)("local store: bounds (T6) and names (P5)", () => {
  it.effect(
    "T5: where the file system ignores letter case, a file named in upper-case hex is not the entry: not listed, absent to exists, resolve and remove, and left in place",
    () =>
      Effect.gen(function* () {
        const parent = freshParent()
        const dir = join(parent, "store")
        const lower = join(dir, fileNameFor(secretName("NPM")))
        const upper = join(dir, fileNameFor(secretName("NPM")).replace("4e504d", "4E504D"))
        // What macOS does: opening the lower-case name opens the upper-case file.
        const s = setup({
          parent,
          faults: {
            open: (path, flags) =>
              path === lower && existsSync(upper) && !existsSync(lower)
                ? LocalStore.nodeIo.open(upper, flags)
                : undefined,
          },
        })
        const p = yield* s.make()
        const planted = plant(dir, "NPM")
        renameSync(planted.path, upper)
        expect(yield* p.list).toEqual([])
        expect(yield* p.exists(secretName("NPM"))).toBe(false)
        expect(
          yield* tagOf(resolveOne(p, ref("NPM"), { revision: planted.header.rev, link: null })),
        ).toBe("SecretNotFound")
        expect(yield* tagOf(p.remove!(secretName("NPM")))).toBe("SecretNotFound")
        expect(existsSync(upper)).toBe(true)
        // The values section of the file was never read.
        expect(s.rec.bytesRead(lower)).toBe(0)
      }),
  )

  it.effect(
    "T6: the 257th entry is refused with store-full; overwriting an existing one still works",
    () =>
      Effect.gen(function* () {
        const s = setup()
        mkdirSync(s.dir, { mode: 0o700 })
        for (let i = 0; i < 256; i++) plant(s.dir, `K${i}`, {}, "planted-value")
        const p = yield* s.make()
        expect((yield* p.list).length).toBe(256)
        expect(yield* reasonOf(putNew(p, "ONE_MORE", makeCanary()))).toBe(
          "ProviderUnavailable:store-full",
        )
        expect(existsSync(join(s.dir, fileNameFor(secretName("ONE_MORE"))))).toBe(false)
        yield* p.put(secretName("K7"), [field("value", makeCanary())], {
          overwrite: true,
          ttlSeconds: 3600,
        })
        // An expired entry frees its slot.
        plant(s.dir, "K8", { createdAt: 0, expiresAt: MIN })
        yield* TestClock.adjust("2 minutes")
        yield* putNew(p, "ONE_MORE", makeCanary())
        expect((yield* p.list).length).toBe(256)
      }),
  )

  it.effect("T6: more than 512 entry-named files make the store unavailable", () =>
    Effect.gen(function* () {
      const s = setup()
      mkdirSync(s.dir, { mode: 0o700 })
      // Named like entries ("0..."), which decode to no valid name.
      for (let i = 0; i < 512; i++)
        writeFileSync(join(s.dir, `30${i.toString(16).padStart(4, "0")}.secret`), "")
      const p = yield* s.make()
      expect(yield* p.list).toEqual([])
      writeFileSync(join(s.dir, "30ffff.secret"), "")
      for (const e of [p.list, p.exists(secretName("NPM")), putNew(p, "NPM", makeCanary())]) {
        expect(yield* reasonOf(e)).toBe("ProviderUnavailable:store-unavailable")
      }
      expect(yield* reasonOf(s.make())).toBe("ProviderUnavailable:store-unavailable")
    }),
  )

  it.effect(
    "T6: a put larger than 1 MiB, or with more than 16 fields, is refused before writing",
    () =>
      Effect.gen(function* () {
        const s = setup()
        const p = yield* s.make()
        const big = p.put(secretName("BIG"), [field("value", "x".repeat(LOCAL_MAX_ENTRY_BYTES))], {
          overwrite: false,
          ttlSeconds: 3600,
        })
        expect(yield* tagOf(big)).toBe("InvalidInput")
        const many = p.put(
          secretName("MANY"),
          Array.from({ length: 17 }, (_, i) => field(`f${i}`, makeCanary())),
          { overwrite: false, ttlSeconds: 3600 },
        )
        expect(yield* tagOf(many)).toBe("InvalidInput")
        expect(readdirSync(s.dir)).toEqual([])
      }),
  )

  it.effect(
    "P5: NPM then npm is refused, with or without overwrite; planted case twins are both unusable",
    () =>
      Effect.gen(function* () {
        const s = setup()
        const p = yield* s.make()
        yield* putNew(p, "NPM", makeCanary())
        expect(yield* tagOf(putNew(p, "npm", makeCanary()))).toBe("SecretAlreadyExists")
        expect(
          yield* tagOf(
            p.put(secretName("npm"), [field("value", makeCanary())], {
              overwrite: true,
              ttlSeconds: 3600,
            }),
          ),
        ).toBe("SecretAlreadyExists")
        expect(yield* p.exists(secretName("npm"))).toBe(false)
        plant(s.dir, "Npm")
        expect(yield* listedState(p)).toEqual([
          ["NPM", "unusable"],
          ["Npm", "unusable"],
        ])
        expect(yield* tagOf(resolveOne(p, ref("NPM"), { link: null, revision: randomRev() }))).toBe(
          "SecretUnusable",
        )
      }),
  )
})

describe.runIf(isUnix)("local store: writes (T3) and deletion (T8)", () => {
  const failedWrite = (title: string, faults: (state: { armed: boolean }) => Faults) =>
    it.effect(title, () =>
      Effect.gen(function* () {
        const state = { armed: false }
        const s = setup({ faults: faults(state) })
        const p = yield* s.make()
        const original = makeCanary("original")
        yield* putNew(p, "NPM", original)
        const revision = yield* revisionOf(p, "NPM")
        const files = readdirSync(s.dir)
        state.armed = true
        const error = yield* Effect.flip(
          p.put(secretName("NPM"), [field("value", makeCanary("new"))], {
            overwrite: true,
            ttlSeconds: 3600,
          }),
        )
        state.armed = false
        expect(`${error._tag}:${(error as { reason?: string }).reason}`).toBe(
          "ProviderUnavailable:store-failed",
        )
        assertNoLeaks("write error", `${JSON.stringify(error)}\n${error.message}`)
        expect(error.message).not.toContain(s.parent)
        // The old entry is untouched and no temporary file is left.
        expect(readdirSync(s.dir)).toEqual(files)
        expect(yield* revisionOf(p, "NPM")).toBe(revision)
        const r = yield* resolveOne(p, ref("NPM"), { link: null, revision })
        expect(Redacted.value(r.value)).toBe(original)
        // A new name that fails leaves nothing either.
        state.armed = true
        yield* Effect.flip(putNew(p, "OTHER", makeCanary()))
        state.armed = false
        expect(readdirSync(s.dir)).toEqual(files)
      }),
    )

  failedWrite(
    "T3: a full disk during the write leaves the old entry and removes the temporary file",
    (st) => ({
      write: () => {
        if (st.armed) enospc()
      },
    }),
  )
  failedWrite("T3: a failed rename leaves the old entry and removes the temporary file", (st) => ({
    rename: () => {
      if (st.armed) enospc()
    },
  }))
  failedWrite(
    "T3: a failed fsync of the new file leaves the old entry and removes the temporary file",
    (st) => ({
      fsync: (path) => {
        if (st.armed && path.includes(".tmp-")) enospc()
      },
    }),
  )

  it.effect(
    "T3: a failed directory fsync after the rename says the change was written but not confirmed, never that nothing was changed",
    () =>
      Effect.gen(function* () {
        const state = { armed: false }
        const s = setup({
          faults: {
            fsync: (path) => {
              if (state.armed && !path.includes(".tmp-")) enospc()
            },
          },
        })
        const p = yield* s.make()
        yield* putNew(p, "NPM", makeCanary("original"))
        const files = readdirSync(s.dir)
        const replacement = makeCanary("new")
        state.armed = true
        const error = yield* Effect.flip(
          p.put(secretName("NPM"), [field("value", replacement)], {
            overwrite: true,
            ttlSeconds: 3600,
          }),
        )
        state.armed = false
        expect(`${error._tag}:${(error as { reason?: string }).reason}`).toBe(
          "ProviderUnavailable:store-failed",
        )
        expect(error.message).toContain(LocalStore.WRITE_UNCONFIRMED_TEXT)
        expect(error.message).not.toContain("nothing was changed")
        assertNoLeaks("write error", `${JSON.stringify(error)}\n${error.message}`)
        // The new entry is in place and no temporary file is left.
        expect(readdirSync(s.dir)).toEqual(files)
        const r = yield* resolveOne(p, ref("NPM"), {
          link: null,
          revision: yield* revisionOf(p, "NPM"),
        })
        expect(Redacted.value(r.value)).toBe(replacement)
      }),
  )

  it.effect(
    "T8: remove says nothing was changed only when the unlink failed; a failed directory fsync after it says the removal was not confirmed",
    () =>
      Effect.gen(function* () {
        const state = { unlink: false, fsync: false }
        const s = setup({
          faults: {
            unlink: () => {
              if (state.unlink) enospc()
            },
            fsync: (path) => {
              if (state.fsync && !path.includes(".tmp-")) enospc()
            },
          },
        })
        const p = yield* s.make()
        yield* putNew(p, "NPM", makeCanary())
        const remove = p.remove?.(secretName("NPM")) ?? Effect.void
        state.unlink = true
        const failed = yield* Effect.flip(remove)
        state.unlink = false
        expect((failed as { reason?: string }).reason).toBe("store-failed")
        expect(failed.message).toContain("nothing was changed")
        expect(yield* listedState(p)).toEqual([["NPM", "live"]])
        state.fsync = true
        const unconfirmed = yield* Effect.flip(remove)
        state.fsync = false
        expect((unconfirmed as { reason?: string }).reason).toBe("store-failed")
        expect(unconfirmed.message).toContain(LocalStore.REMOVE_UNCONFIRMED_TEXT)
        expect(unconfirmed.message).not.toContain("nothing was changed")
        expect(readdirSync(s.dir)).toEqual([])
      }),
  )

  it.effect(
    "T3: the temporary file is created O_CREAT|O_EXCL|O_NOFOLLOW 0600, fsynced, renamed, then the directory is fsynced",
    () =>
      Effect.gen(function* () {
        const s = setup()
        const p = yield* s.make()
        yield* putNew(p, "NPM", makeCanary())
        const temp = s.rec.opens.find((o) => o.path.includes("/.tmp-"))
        expect(temp?.path).toMatch(/\/\.tmp-[0-9a-f]{32}$/)
        const want =
          constants.O_WRONLY | constants.O_CREAT | constants.O_EXCL | constants.O_NOFOLLOW
        expect((temp?.flags ?? 0) & want).toBe(want)
        expect(temp?.mode).toBe(0o600)
        expect(s.rec.fsyncs).toEqual([temp?.path, s.dir])
      }),
  )

  it.effect("S6: the bytes written and the bytes read are zeroed after use", () =>
    Effect.gen(function* () {
      const s = setup()
      const p = yield* s.make()
      yield* putNew(p, "NPM", makeCanary())
      expect(s.rec.writes.length).toBeGreaterThan(0)
      for (const w of s.rec.writes) expect(w.every((b) => b === 0)).toBe(true)
      yield* resolveOne(p, ref("NPM"), { link: null, revision: yield* revisionOf(p, "NPM") })
      const whole = s.rec.reads.filter(
        (r) => r.buffer.length > PREFIX_BYTES + headerBytes(join(s.dir, "4e504d.secret")),
      )
      expect(whole.length).toBe(1)
      for (const r of whole) expect(r.buffer.every((b) => b === 0)).toBe(true)
    }),
  )

  it.effect("T3: a temporary file left by a crash is ignored, then removed by the sweep", () =>
    Effect.gen(function* () {
      const s = setup()
      const p = yield* s.make()
      const leftover = join(s.dir, `.tmp-${randomRev()}`)
      writeFileSync(leftover, "half-written", { mode: 0o600 })
      yield* putNew(p, "NPM", makeCanary())
      expect(yield* listedState(p)).toEqual([["NPM", "live"]])
      expect(existsSync(leftover)).toBe(true)
      yield* p.sweep ?? Effect.void
      expect(existsSync(leftover)).toBe(false)
      expect(yield* listedState(p)).toEqual([["NPM", "live"]])
    }),
  )

  it.effect(
    "T8: remove and expiry unlink the file and fsync the directory; an unusable entry can be removed",
    () =>
      Effect.gen(function* () {
        const s = setup()
        const p = yield* s.make()
        yield* putNew(p, "NPM", makeCanary(), 60)
        s.rec.fsyncs.length = 0
        yield* p.remove?.(secretName("NPM")) ?? Effect.void
        expect(readdirSync(s.dir)).toEqual([])
        expect(s.rec.fsyncs).toEqual([s.dir])
        plant(s.dir, "OLD", { createdAt: 0, expiresAt: MIN })
        yield* TestClock.adjust("1 minute")
        s.rec.fsyncs.length = 0
        expect(yield* p.list).toEqual([])
        expect(readdirSync(s.dir)).toEqual([])
        expect(s.rec.fsyncs).toEqual([s.dir])
        plant(s.dir, "LOOSE", {}, makeCanary(), 0o644)
        yield* p.remove?.(secretName("LOOSE")) ?? Effect.void
        expect(readdirSync(s.dir)).toEqual([])
      }),
  )
})

describe.runIf(isUnix)("local store: lifetimes (T4) and revisions (C4)", () => {
  it.effect(
    "T4: put without a lifetime, or outside the bounds, is refused before anything is written",
    () =>
      Effect.gen(function* () {
        const s = setup()
        const p = yield* s.make()
        for (const ttlSeconds of [undefined, 59, 604_801, 3600.5]) {
          const e = yield* Effect.flip(
            p.put(secretName("NPM"), [field("value", makeCanary())], {
              overwrite: false,
              ...(ttlSeconds === undefined ? {} : { ttlSeconds }),
            }),
          )
          expect([e._tag, (e as { kind?: string }).kind]).toEqual(["InvalidInput", "storage"])
        }
        expect(readdirSync(s.dir)).toEqual([])
      }),
  )

  it.effect(
    "C4: resolve needs the exact revision: missing or wrong is SecretChanged and reads no value",
    () =>
      Effect.gen(function* () {
        const s = setup()
        const p = yield* s.make()
        yield* putNew(p, "NPM", makeCanary())
        const path = join(s.dir, fileNameFor(secretName("NPM")))
        const headerOnly = PREFIX_BYTES + headerBytes(path)
        for (const expect_ of [
          { link: null },
          { link: null, revision: null },
          { link: null, revision: randomRev() },
          { link: "op://x/y/z" as never, revision: yield* revisionOf(p, "NPM") },
        ]) {
          const before = s.rec.bytesRead(path)
          expect(yield* tagOf(resolveOne(p, ref("NPM"), expect_))).toBe("SecretChanged")
          expect(s.rec.bytesRead(path) - before).toBe(headerOnly)
        }
      }),
  )

  it.effect(
    "C4 C2: an entry replaced between the check of its header and the read of its values is SecretChanged",
    () =>
      Effect.gen(function* () {
        yield* TestClock.adjust("1 minute")
        const rev = randomRev()
        for (const [what, over] of [
          ["another revision", {}],
          ["the same revision, expired", { rev, expiresAt: MIN }],
        ] as const) {
          let opens = 0
          const s = setup({
            faults: {
              open: (path) => {
                if (path !== s.dir && ++opens === 2) renameSync(other.path, path)
                return undefined
              },
            },
          })
          const p: SecretProviderService = yield* s.make()
          const elsewhere = freshParent()
          const other = plant(elsewhere, "NPM", over)
          plant(s.dir, "NPM", { rev })
          const read = resolveOne(p, ref("NPM"), { link: null, revision: rev })
          expect(yield* tagOf(read), what).toBe("SecretChanged")
          expect([opens, readdirSync(elsewhere)], what).toEqual([2, []])
        }
      }),
  )

  it.effect(
    "T4: an entry created more than 5 minutes in the future is unusable; within 5 minutes it is live",
    () =>
      Effect.gen(function* () {
        const s = setup()
        mkdirSync(s.dir, { mode: 0o700 })
        plant(s.dir, "SOON", { createdAt: 5 * MIN, expiresAt: 5 * MIN + DAY })
        plant(s.dir, "FUTURE", { createdAt: 5 * MIN + 1, expiresAt: 5 * MIN + 1 + DAY })
        const p = yield* s.make()
        expect(yield* listedState(p)).toEqual([
          ["FUTURE", "unusable"],
          ["SOON", "live"],
        ])
        expect(
          yield* tagOf(resolveOne(p, ref("FUTURE"), { link: null, revision: randomRev() })),
        ).toBe("SecretUnusable")
      }),
  )

  it.effect(
    "T4: an entry whose lifetime exceeds the maximum is unusable, and is not deleted as expired",
    () =>
      Effect.gen(function* () {
        const s = setup()
        mkdirSync(s.dir, { mode: 0o700 })
        const forever = plant(s.dir, "FOREVER", { createdAt: 0, expiresAt: 7 * DAY + 1 })
        plant(s.dir, "BLINK", { createdAt: 0, expiresAt: MIN - 1 })
        const p = yield* s.make()
        expect(yield* listedState(p)).toEqual([
          ["BLINK", "unusable"],
          ["FOREVER", "unusable"],
        ])
        yield* TestClock.adjust("8 days")
        yield* p.sweep ?? Effect.void
        expect(existsSync(forever.path)).toBe(true)
        expect(yield* listedState(p)).toEqual([
          ["BLINK", "unusable"],
          ["FOREVER", "unusable"],
        ])
      }),
  )

  it.effect("T4: a planted expired entry is deleted when seen, and resolve says it expired", () =>
    Effect.gen(function* () {
      const s = setup()
      mkdirSync(s.dir, { mode: 0o700 })
      const old = plant(s.dir, "OLD", { createdAt: 0, expiresAt: MIN })
      const p = yield* s.make()
      yield* TestClock.adjust("1 minute")
      expect(
        yield* tagOf(resolveOne(p, ref("OLD"), { link: null, revision: old.header.rev })),
      ).toBe("SecretExpired")
      expect(existsSync(old.path)).toBe(false)
    }),
  )
})

describe.runIf(isUnix)("local store: metadata only (S8, C2) and values (S6)", () => {
  it.effect("S8: an entry whose values section is garbage still lists and exists", () =>
    Effect.gen(function* () {
      const s = setup()
      const p = yield* s.make()
      yield* putNew(p, "NPM", makeCanary())
      const path = join(s.dir, fileNameFor(secretName("NPM")))
      const bytes = readFileSync(path)
      const bodyAt = PREFIX_BYTES + headerBytes(path) + 1
      bytes.fill(0xff, bodyAt)
      writeFileSync(path, bytes)
      expect(yield* listedState(p)).toEqual([["NPM", "live"]])
      expect(yield* p.exists(secretName("NPM"))).toBe(true)
      expect(
        yield* tagOf(
          resolveOne(p, ref("NPM"), { link: null, revision: yield* revisionOf(p, "NPM") }),
        ),
      ).toBe("SecretUnusable")
    }),
  )

  it.effect(
    "S8 C2: list, exists, put, remove and sweep read exactly the prefix and header; only resolve reads the rest",
    () =>
      Effect.gen(function* () {
        const s = setup()
        const p = yield* s.make()
        yield* putNew(p, "NPM", makeCanary("x".repeat(500)))
        yield* putNew(p, "OTHER", makeCanary())
        const path = join(s.dir, fileNameFor(secretName("NPM")))
        const size = statSync(path).size
        const headerOnly = PREFIX_BYTES + headerBytes(path)
        expect(size).toBeGreaterThan(headerOnly + 500)
        const reads = (e: Effect.Effect<unknown, unknown>) =>
          Effect.gen(function* () {
            const before = s.rec.bytesRead(path)
            yield* e
            return s.rec.bytesRead(path) - before
          })
        expect(yield* reads(p.list)).toBe(headerOnly)
        expect(yield* reads(p.exists(secretName("NPM")))).toBe(headerOnly)
        expect(yield* reads(putNew(p, "THIRD", makeCanary()))).toBe(headerOnly)
        expect(yield* reads(p.sweep ?? Effect.void)).toBe(headerOnly)
        const third = join(s.dir, fileNameFor(secretName("THIRD")))
        const thirdHeader = PREFIX_BYTES + headerBytes(third)
        const beforeRemove = s.rec.bytesRead(third)
        yield* p.remove?.(secretName("THIRD")) ?? Effect.void
        expect(s.rec.bytesRead(third) - beforeRemove).toBe(thirdHeader)
        const rev = yield* revisionOf(p, "NPM")
        expect(yield* reads(resolveOne(p, ref("NPM"), { link: null, revision: rev }))).toBe(
          headerOnly + size,
        )
      }),
  )

  it.effect("S6: resolve returns only the bound field, Redacted and labelled NAME.field", () =>
    Effect.gen(function* () {
      const s = setup()
      const p = yield* s.make()
      const user = makeCanary("user")
      const pass = makeCanary("pass")
      yield* p.put(secretName("db"), [field("username", user, false), field("password", pass)], {
        overwrite: false,
        ttlSeconds: 3600,
      })
      const r = yield* resolveOne(p, ref("db", "password"), {
        link: null,
        revision: yield* revisionOf(p, "db"),
      })
      expect(Redacted.isRedacted(r.value)).toBe(true)
      expect(String(r.value)).toBe("<redacted:db.password>")
      expect(Object.keys(r).sort()).toEqual(["sensitive", "value"])
      assertNoLeaks("resolved field", `${String(r.value)}\n${JSON.stringify(r)}`)
      // On disk only in the entry file (S6): the listing carries no value.
      assertNoLeaks("list", JSON.stringify(yield* p.list))
    }),
  )
})

describe.runIf(isUnix)("local store: values of several lines", () => {
  /** A canonical multi-line value of exactly `length` UTF-16 units: one canary per line. */
  const linesOf = (length: number) => {
    const lines: Array<string> = []
    let size = 0
    while (length - size >= 60) {
      const line = makeCanary()
      lines.push(line)
      size += line.length + 1
    }
    // The last line is padded so the value ends exactly at `length` with its final LF.
    const last = `${makeCanary()}${"x".repeat(length - size - 30)}`
    lines.push(last)
    return `${lines.join("\n")}\n`
  }

  it.effect(
    "S6 I9 T9: a canonical value of several lines goes in and out byte for byte (put, list, resolve), at the largest length the intake takes too; the listing carries none of it",
    () =>
      Effect.gen(function* () {
        const s = setup()
        const p = yield* s.make()
        const small = `${makeCanary()}\n\n ${makeCanary()}\t\n${makeCanary()}\n`
        const largest = linesOf(MAX_VALUE_LENGTH)
        expect(largest.length).toBe(MAX_VALUE_LENGTH)
        expect(largest.endsWith("\n") && !largest.endsWith("\n\n")).toBe(true)
        for (const [name, value] of [
          ["PEM", small],
          ["BIG", largest],
        ] as const) {
          yield* putNew(p, name, value)
          const listed = (yield* p.list).find((m) => m.name === name)
          expect(listed?.fields.map((f) => [f.name, f.sensitive])).toEqual([["value", true]])
          const r = yield* resolveOne(p, ref(name), {
            link: null,
            revision: yield* revisionOf(p, name),
          })
          expect(
            Buffer.from(Redacted.value(r.value), "utf8").equals(Buffer.from(value, "utf8")),
          ).toBe(true)
        }
        assertNoLeaks("list", JSON.stringify(yield* p.list))
      }),
  )
})

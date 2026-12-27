/**
 * Red-team support for attacking the local store (T1-T8) in-process: an
 * independent writer of entry files (not `src/provider/local/format.ts`), a
 * recording file-system seam with injectable faults, and helpers to run the
 * store at a chosen time. Written by the independent reviewer.
 */
import { chmodSync, mkdtempSync, realpathSync, rmSync, writeFileSync } from "node:fs"
import { tmpdir } from "node:os"
import { join } from "node:path"
import { Effect, Redacted, Result } from "effect"
import { TestClock } from "effect/testing"
import type { FieldName, SecretName } from "../../../src/domain/names.ts"
import { SecretRef } from "../../../src/domain/names.ts"
import { LOCAL_EXPIRY_POLICY } from "../../../src/domain/storage.ts"
import * as LocalStore from "../../../src/provider/local/LocalStore.ts"
import type { SecretProviderService } from "../../../src/provider/SecretProvider.ts"
import { resolveOne } from "../../support/resolve.ts"

export const UID = process.getuid?.() ?? -1
export const MIN = 60_000
export const HOUR = 3_600_000
export const DAY = 86_400_000

const dirs: Array<string> = []

/** A fresh private (0700) parent directory; the store goes in `store` inside it. */
export const freshParent = (): string => {
  const d = realpathSync(mkdtempSync(join(tmpdir(), "secrets-redteam-local-")))
  dirs.push(d)
  return d
}

/** Remove every directory made by `freshParent` (call from `afterEach`). */
export const cleanupParents = (): void => {
  for (const d of dirs.splice(0)) {
    try {
      chmodSync(d, 0o700)
    } catch {}
    rmSync(d, { recursive: true, force: true })
  }
}

// ---------------------------------------------------------------------------
// An independent entry writer (the format as docs/design.md and format.ts's
// header describe it, written again here)
// ---------------------------------------------------------------------------

export const fileOf = (name: string): string =>
  `${Buffer.from(name, "latin1").toString("hex")}.secret`

export const newRev = (): string =>
  Array.from(crypto.getRandomValues(new Uint8Array(16)), (b) =>
    b.toString(16).padStart(2, "0"),
  ).join("")

export interface HeaderSpec {
  readonly name: string
  readonly rev: string
  readonly createdAt: number
  readonly expiresAt: number
  readonly fields: ReadonlyArray<{ readonly name: string; readonly sensitive: boolean }>
}

export const headerText = (h: HeaderSpec): string =>
  `{"v":1,"name":${JSON.stringify(h.name)},"rev":${JSON.stringify(h.rev)},"createdAt":${h.createdAt},"expiresAt":${h.expiresAt},"fields":[${h.fields
    .map((f) => `{"name":${JSON.stringify(f.name)},"sensitive":${f.sensitive}}`)
    .join(",")}]}`

export const bodyText = (rev: string, values: Readonly<Record<string, string>>): string =>
  `{"rev":${JSON.stringify(rev)},"values":{${Object.keys(values)
    .sort()
    .map((k) => `${JSON.stringify(k)}:${JSON.stringify(values[k])}`)
    .join(",")}}}`

/** The bytes of an entry file from raw header and body text; `hlen` overrides the length line. */
export const rawEntry = (
  header: string | Buffer,
  body: string | Buffer,
  options: { readonly hlen?: string; readonly tail?: string } = {},
): Buffer => {
  const h = typeof header === "string" ? Buffer.from(header, "latin1") : header
  const len = options.hlen ?? h.length.toString(16).padStart(8, "0")
  return Buffer.concat([
    Buffer.from("SECRETS-STORE-1\n", "latin1"),
    Buffer.from(`${len}\n`, "latin1"),
    h,
    Buffer.from("\n", "latin1"),
    typeof body === "string" ? Buffer.from(body, "utf8") : body,
    Buffer.from(options.tail ?? "\n", "latin1"),
  ])
}

/** A well-formed entry for `name` with one field `value` (or `values`). */
export const goodEntry = (
  name: string,
  values: Readonly<Record<string, string>>,
  times: { readonly createdAt?: number; readonly lifeMs?: number; readonly rev?: string } = {},
): { readonly bytes: Buffer; readonly header: HeaderSpec } => {
  const createdAt = times.createdAt ?? Date.now()
  const rev = times.rev ?? newRev()
  const header: HeaderSpec = {
    name,
    rev,
    createdAt,
    expiresAt: createdAt + (times.lifeMs ?? HOUR),
    fields: Object.keys(values)
      .sort()
      .map((f) => ({ name: f, sensitive: true })),
  }
  return { bytes: rawEntry(headerText(header), bodyText(rev, values)), header }
}

/** Plant `bytes` as the entry file for `name` (or `file`) in `dir`, with `mode` (default 0600). */
export const plant = (
  dir: string,
  nameOrFile: string,
  bytes: Buffer | string,
  mode = 0o600,
): string => {
  const file =
    nameOrFile.endsWith(".secret") || nameOrFile.startsWith(".") ? nameOrFile : fileOf(nameOrFile)
  const path = join(dir, file)
  writeFileSync(path, bytes, { mode })
  chmodSync(path, mode)
  return path
}

// ---------------------------------------------------------------------------
// A recording, fault-injecting seam over node:fs
// ---------------------------------------------------------------------------

export interface Faults {
  /** Called before each operation with the path it acts on; throw to fail it. */
  readonly open?: (path: string, flags: number) => void
  readonly write?: (path: string) => number | undefined
  readonly fsync?: (path: string, isDir: boolean) => void
  readonly rename?: (from: string, to: string) => void
  readonly lstat?: (path: string, s: LocalStore.StoreStats) => LocalStore.StoreStats
  readonly fstat?: (path: string, s: LocalStore.StoreStats) => LocalStore.StoreStats
}

export interface ReadRecord {
  readonly path: string
  readonly position: number
  readonly bytes: number
  /** A copy of what was read (the store zeroes its own buffers). */
  readonly data: Buffer
}

export const recordingIo = (faults: Faults = {}) => {
  const paths = new Map<number, string>()
  const reads: Array<ReadRecord> = []
  const fsyncs: Array<{ path: string; isDir: boolean }> = []
  const opened: Array<{ path: string; flags: number }> = []
  const io: LocalStore.StoreIo = {
    ...LocalStore.nodeIo,
    lstat: (path) => {
      const s = LocalStore.nodeIo.lstat(path)
      return faults.lstat === undefined ? s : faults.lstat(path, s)
    },
    open: (path, flags, mode) => {
      faults.open?.(path, flags)
      const fd = LocalStore.nodeIo.open(path, flags, mode)
      paths.set(fd, path)
      opened.push({ path, flags })
      return fd
    },
    fstat: (fd) => {
      const s = LocalStore.nodeIo.fstat(fd)
      return faults.fstat === undefined ? s : faults.fstat(paths.get(fd) ?? "", s)
    },
    read: (fd, buffer, offset, length, position) => {
      const n = LocalStore.nodeIo.read(fd, buffer, offset, length, position)
      reads.push({
        path: paths.get(fd) ?? "",
        position,
        bytes: n,
        data: Buffer.from(buffer.subarray(offset, offset + Math.max(0, n))),
      })
      return n
    },
    write: (fd, buffer, offset, length) => {
      const forced = faults.write?.(paths.get(fd) ?? "")
      if (forced !== undefined) return forced
      return LocalStore.nodeIo.write(fd, buffer, offset, length)
    },
    fsync: (fd) => {
      const path = paths.get(fd) ?? ""
      const isDir = LocalStore.nodeIo.fstat(fd).isDirectory()
      faults.fsync?.(path, isDir)
      fsyncs.push({ path, isDir })
      LocalStore.nodeIo.fsync(fd)
    },
    close: (fd) => {
      paths.delete(fd)
      LocalStore.nodeIo.close(fd)
    },
    rename: (from, to) => {
      faults.rename?.(from, to)
      LocalStore.nodeIo.rename(from, to)
    },
  }
  return { io, reads, fsyncs, opened }
}

export const errno = (code: string) => (): never => {
  throw Object.assign(new Error(`${code}: injected`), { code })
}

// ---------------------------------------------------------------------------
// Running the store
// ---------------------------------------------------------------------------

export const storeDirOf = (parent: string): string => join(parent, "store")

export const openStore = (
  dir: string,
  io: LocalStore.StoreIo = LocalStore.nodeIo,
  maxEntries?: number,
): Effect.Effect<SecretProviderService, unknown> =>
  LocalStore.makeWithIo(
    {
      dir,
      uid: UID,
      ttl: LOCAL_EXPIRY_POLICY,
      ...(maxEntries === undefined ? {} : { maxEntries }),
    },
    io,
  )

/** Run `effect` with the clock at `now` (epoch ms, default the real time), as a `Result`. */
export const at = <A, E>(
  effect: Effect.Effect<A, E>,
  now: number = Date.now(),
): Promise<Result.Result<A, E>> =>
  Effect.runPromise(
    Effect.gen(function* () {
      yield* TestClock.setTime(now)
      return yield* Effect.result(effect)
    }).pipe(Effect.provide(TestClock.layer())),
  )

/** Like `at`, but fails the test on a failure. */
export const must = async <A, E>(effect: Effect.Effect<A, E>, now?: number): Promise<A> => {
  const r = await at(effect, now)
  if (Result.isFailure(r))
    throw new Error(`unexpected failure: ${String((r.failure as { _tag?: unknown })?._tag)}`)
  return r.success
}

/** A reference; for a name the schema refuses, a forged one (a cast, as a caller could forge it). */
export const ref = (name: string, field = "value"): SecretRef => {
  try {
    return new SecretRef({ name: name as SecretName, field: field as FieldName })
  } catch {
    return { name, field } as unknown as SecretRef
  }
}

export const tagOf = (r: Result.Result<unknown, unknown>): string | undefined =>
  Result.isFailure(r) ? String((r.failure as { _tag?: unknown })._tag) : undefined

/** Every string an error could show anyone: message, detail, JSON and `String()`. */
export const errorTexts = (r: Result.Result<unknown, unknown>): string => {
  if (!Result.isFailure(r)) return ""
  const e = r.failure as Record<string, unknown> & { message?: unknown }
  let json = ""
  try {
    json = JSON.stringify(e)
  } catch {}
  return [String(e.message), String(e), json].join("\n")
}

/** A sensitive put field. */
export const field = (name: string, value: string, sensitive = true) => ({
  name: name as FieldName,
  sensitive,
  value: Redacted.make(value),
})

export const resolveValue = async (
  store: SecretProviderService,
  name: string,
  now?: number,
  fieldName = "value",
): Promise<string> => {
  const listed = await must(store.list, now)
  const m = listed.find((s) => s.name === name)
  const r = await must(
    resolveOne(store, ref(name, fieldName), { link: null, revision: m?.revision ?? null }),
    now,
  )
  return Redacted.value(r.value)
}

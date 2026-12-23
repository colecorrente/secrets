/**
 * Verified Bun runtimes for the release build (supply chain).
 *
 * `bun build --compile --target=<other platform>` otherwise downloads that
 * platform's Bun runtime itself, unpinned and unverified, and embeds it in
 * the binary we ship. Instead, every target's runtime comes from the official
 * release zip, checked against the SHA-256 sums pinned in
 * `scripts/bun-runtimes.sha256` (zip and extracted binary), and is passed to
 * the compiler with `--compile-executable-path`.
 *
 * Downloads are cached under `dist/bun-runtimes/<version>/` and re-verified
 * on every use. The zip is read with a minimal extractor (stored or deflated
 * entries, no zip64), so the build needs no `unzip`.
 *
 * `bun-runtimes.sha256` is the one place that says which Bun version is
 * needed: CI installs it (`ci-install-bun.sh`), and every build here stops at
 * once with any other (`requirePinnedBun`).
 */
import { existsSync, mkdirSync, readFileSync, renameSync, writeFileSync } from "node:fs"
import { join } from "node:path"
import { inflateRawSync } from "node:zlib"
import { hostTarget, sha256 } from "./release-targets.ts"
import { repoRoot } from "./repo-root.ts"

export const PINS_FILE = join(repoRoot, "scripts", "bun-runtimes.sha256")

export interface Pins {
  readonly version: string
  /** file name (`bun-linux-x64.zip`, `bun-linux-x64/bun`) -> lowercase hex SHA-256 */
  readonly sums: ReadonlyMap<string, string>
}

export const readPins = (text = readFileSync(PINS_FILE, "utf8")): Pins => {
  const version = /^# version: (\d+\.\d+\.\d+)$/m.exec(text)?.[1]
  if (version === undefined) throw new Error("bun-runtimes.sha256 has no '# version: x.y.z' line")
  const sums = new Map<string, string>()
  for (const line of text.split("\n")) {
    if (line === "" || line.startsWith("#")) continue
    const m = /^([0-9a-f]{64}) {2}(bun-[a-z0-9-]+(?:\.zip|\/bun))$/.exec(line)
    if (m?.[1] === undefined || m[2] === undefined) throw new Error(`bad pin line: ${line}`)
    if (sums.has(m[2])) throw new Error(`duplicate pin: ${m[2]}`)
    sums.set(m[2], m[1])
  }
  return { version, sums }
}

/** The command Bun documents for installing one version (https://bun.com/docs/installation). */
export const installCommand = (version: string): string =>
  `curl -fsSL https://bun.com/install | bash -s "bun-v${version}"`

/**
 * Why Bun `running` cannot build this, in one line; `undefined` for the pinned
 * version. Another version bundles the form differently, and the build's own
 * checks (`ui-safety.ts`) compare what it writes with exact strings.
 */
export const bunVersionProblem = (running: string, pins = readPins()): string | undefined =>
  running === pins.version
    ? undefined
    : `this needs Bun ${pins.version}, not ${running}. To install it: ${installCommand(pins.version)}`

/** Ends `script` with that line, before it does anything, unless this Bun has the pinned version. */
export const requirePinnedBun = (script: string): void => {
  const problem = bunVersionProblem(Bun.version)
  if (problem === undefined) return
  console.error(`${script}: ${problem}`)
  process.exit(1)
}

/** `bun build --target` name -> release asset base name. */
export const assetFor = (bunTarget: string): string => {
  const m = /^bun-(linux|darwin)-(x64|arm64)$/.exec(bunTarget)
  if (m === null) throw new Error(`no pinned runtime for ${bunTarget}`)
  return `bun-${m[1]}-${m[2] === "arm64" ? "aarch64" : "x64"}`
}

/** Extract one entry from a zip (stored or deflate; no zip64, no encryption). */
export const unzipEntry = (zip: Uint8Array, name: string): Uint8Array => {
  const b = Buffer.from(zip.buffer, zip.byteOffset, zip.byteLength)
  let eocd = -1
  for (let i = b.length - 22; i >= Math.max(0, b.length - 22 - 65535); i--) {
    if (b.readUInt32LE(i) === 0x06054b50) {
      eocd = i
      break
    }
  }
  if (eocd < 0) throw new Error("not a zip file")
  const entries = b.readUInt16LE(eocd + 10)
  let off = b.readUInt32LE(eocd + 16)
  for (let n = 0; n < entries; n++) {
    if (b.readUInt32LE(off) !== 0x02014b50) throw new Error("bad zip central directory")
    const flags = b.readUInt16LE(off + 8)
    const method = b.readUInt16LE(off + 10)
    const compSize = b.readUInt32LE(off + 20)
    const size = b.readUInt32LE(off + 24)
    const nameLen = b.readUInt16LE(off + 28)
    const extraLen = b.readUInt16LE(off + 30)
    const commentLen = b.readUInt16LE(off + 32)
    const local = b.readUInt32LE(off + 42)
    const entryName = b.subarray(off + 46, off + 46 + nameLen).toString("utf8")
    off += 46 + nameLen + extraLen + commentLen
    if (entryName !== name) continue
    if ((flags & 1) !== 0) throw new Error("encrypted zip entry")
    if (b.readUInt32LE(local) !== 0x04034b50) throw new Error("bad zip local header")
    const start = local + 30 + b.readUInt16LE(local + 26) + b.readUInt16LE(local + 28)
    const data = b.subarray(start, start + compSize)
    const out = method === 0 ? Buffer.from(data) : method === 8 ? inflateRawSync(data) : undefined
    if (out === undefined) throw new Error(`unsupported zip method ${method}`)
    if (out.length !== size) throw new Error("zip entry has the wrong size")
    return out
  }
  throw new Error(`${name} is not in the zip`)
}

const expect = (pins: Pins, file: string): string => {
  const want = pins.sums.get(file)
  if (want === undefined) throw new Error(`no pinned SHA-256 for ${file}`)
  return want
}

/**
 * The verified runtime binary for `bunTarget`, downloading and checking it
 * if it is not cached. Throws (fixed text) on any mismatch.
 */
export const verifiedRuntime = async (bunTarget: string, pins = readPins()): Promise<string> => {
  const asset = assetFor(bunTarget)
  const wantBin = expect(pins, `${asset}/bun`)
  const dir = join(repoRoot, "dist", "bun-runtimes", pins.version, asset)
  const bin = join(dir, "bun")
  if (existsSync(bin) && sha256(readFileSync(bin)) === wantBin) return bin
  const url = `https://github.com/oven-sh/bun/releases/download/bun-v${pins.version}/${asset}.zip`
  const res = await fetch(url, { redirect: "follow" })
  if (!res.ok) throw new Error(`downloading ${asset}.zip failed (HTTP ${res.status})`)
  const zip = new Uint8Array(await res.arrayBuffer())
  const gotZip = sha256(zip)
  if (gotZip !== expect(pins, `${asset}.zip`)) {
    throw new Error(`${asset}.zip does not match its pinned SHA-256 (got ${gotZip})`)
  }
  const exe = unzipEntry(zip, `${asset}/bun`)
  if (sha256(exe) !== wantBin) throw new Error(`${asset}/bun does not match its pinned SHA-256`)
  mkdirSync(dir, { recursive: true })
  writeFileSync(`${bin}.tmp`, exe, { mode: 0o755 })
  renameSync(`${bin}.tmp`, bin)
  return bin
}

/**
 * Whether the Bun running this script is the pinned one for this machine
 * (it bundles our code, so it is part of what we ship).
 */
export const hostBunIsPinned = (pins = readPins()): boolean => {
  const host = hostTarget()
  if (Bun.version !== pins.version || host === undefined) return false
  const want = pins.sums.get(`${assetFor(`bun-${host}`)}/bun`)
  return want !== undefined && sha256(readFileSync(process.execPath)) === want
}

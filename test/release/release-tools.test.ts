/**
 * The release build's supply-chain and signing helpers: pinned Bun runtimes
 * (scripts/bun-runtimes.ts, scripts/bun-runtimes.sha256,
 * scripts/ci-install-bun.sh), Mach-O signature handling (scripts/macho.ts)
 * and the workflows that use them.
 */
import { createHash } from "node:crypto"
import { existsSync, readdirSync, readFileSync } from "node:fs"
import { join } from "node:path"
import { deflateRawSync } from "node:zlib"
import { describe, expect, it } from "vitest"
import { assetFor, readPins, unzipEntry } from "../../scripts/bun-runtimes.ts"
import { codeSignature, stripCodeSignature } from "../../scripts/macho.ts"

const ROOT = join(import.meta.dirname, "..", "..")
const read = (p: string) => readFileSync(join(ROOT, p), "utf8")

/** A zip with one entry, stored or deflated (what the extractor must read). */
const makeZip = (name: string, data: Buffer, deflate: boolean): Buffer => {
  const body = deflate ? deflateRawSync(data) : data
  const n = Buffer.from(name)
  const local = Buffer.alloc(30)
  local.writeUInt32LE(0x04034b50, 0)
  local.writeUInt16LE(deflate ? 8 : 0, 8)
  local.writeUInt32LE(body.length, 18)
  local.writeUInt32LE(data.length, 22)
  local.writeUInt16LE(n.length, 26)
  const central = Buffer.alloc(46)
  central.writeUInt32LE(0x02014b50, 0)
  central.writeUInt16LE(deflate ? 8 : 0, 10)
  central.writeUInt32LE(body.length, 20)
  central.writeUInt32LE(data.length, 24)
  central.writeUInt16LE(n.length, 28)
  central.writeUInt32LE(0, 42)
  const cdOffset = local.length + n.length + body.length
  const eocd = Buffer.alloc(22)
  eocd.writeUInt32LE(0x06054b50, 0)
  eocd.writeUInt16LE(1, 8)
  eocd.writeUInt16LE(1, 10)
  eocd.writeUInt32LE(central.length + n.length, 12)
  eocd.writeUInt32LE(cdOffset, 16)
  return Buffer.concat([local, n, body, central, n, eocd])
}

/** A minimal 64-bit Mach-O: __LINKEDIT + LC_CODE_SIGNATURE at the end of the file. */
const makeMachO = (sig: Buffer): Buffer => {
  const seg = Buffer.alloc(72)
  seg.writeUInt32LE(0x19, 0)
  seg.writeUInt32LE(72, 4)
  seg.write("__LINKEDIT", 8)
  const cs = Buffer.alloc(16)
  cs.writeUInt32LE(0x1d, 0)
  cs.writeUInt32LE(16, 4)
  const other = Buffer.alloc(16)
  other.writeUInt32LE(0x2, 0) // LC_SYMTAB-ish, after the signature command
  other.writeUInt32LE(16, 4)
  const header = Buffer.alloc(32)
  header.writeUInt32LE(0xfeedfacf, 0)
  header.writeUInt32LE(3, 16)
  header.writeUInt32LE(72 + 16 + 16, 20)
  const linkeditStart = 4096
  const pre = Buffer.alloc(linkeditStart + 100)
  Buffer.concat([header, seg, cs, other]).copy(pre)
  const dataoff = pre.length
  pre.writeBigUInt64LE(BigInt(linkeditStart), 32 + 40)
  pre.writeBigUInt64LE(BigInt(100 + sig.length), 32 + 48)
  pre.writeUInt32LE(dataoff, 32 + 72 + 8)
  pre.writeUInt32LE(sig.length, 32 + 72 + 12)
  return Buffer.concat([pre, sig])
}

describe("pinned Bun runtimes (supply chain)", () => {
  it("release: pins a zip and a binary SHA-256 for every release target, for the Bun version CI and package.json use", () => {
    const pins = readPins()
    for (const t of ["bun-linux-x64", "bun-linux-arm64", "bun-darwin-arm64", "bun-darwin-x64"]) {
      const asset = assetFor(t)
      expect(pins.sums.get(`${asset}.zip`), t).toMatch(/^[0-9a-f]{64}$/)
      expect(pins.sums.get(`${asset}/bun`), t).toMatch(/^[0-9a-f]{64}$/)
    }
    const types = read("package.json").match(/"@types\/bun": "([0-9.]+)"/)?.[1]
    expect(types).toBe(pins.version)
  })

  it("release: rejects malformed or duplicate pin lines", () => {
    const h = "a".repeat(64)
    expect(() =>
      readPins(`# version: 1.0.0\n${h}  bun-linux-x64.zip\n${h}  bun-linux-x64.zip\n`),
    ).toThrow(/duplicate/)
    expect(() => readPins(`# version: 1.0.0\n${h} bun-linux-x64.zip\n`)).toThrow(/bad pin/)
    expect(() => readPins(`${h}  bun-linux-x64.zip\n`)).toThrow(/version/)
  })

  it.each([false, true])("release: extracts the runtime from a zip (deflated: %s)", (deflate) => {
    const data = Buffer.from("#!/bin/sh\necho runtime\n".repeat(50))
    const zip = makeZip("bun-linux-x64/bun", data, deflate)
    expect(Buffer.from(unzipEntry(zip, "bun-linux-x64/bun")).equals(data)).toBe(true)
    expect(() => unzipEntry(zip, "bun-linux-x64/other")).toThrow(/not in the zip/)
  })

  it("release: no workflow downloads Bun unverified (no setup-bun; ci-install-bun.sh everywhere)", () => {
    for (const wf of ["ci.yml", "release.yml"]) {
      const text = read(`.github/workflows/${wf}`)
      expect(text, wf).not.toMatch(/uses:\s*oven-sh\/setup-bun/)
      expect(text, wf).toMatch(/sh scripts\/ci-install-bun\.sh/)
    }
    const installer = read("scripts/ci-install-bun.sh")
    expect(installer).toMatch(/--proto '=https'/)
    expect(installer).toContain("does not match the pinned")
  })

  it("release: the release build compiles against verified runtimes and signs/sums in the right order", () => {
    const build = read("scripts/release-build.ts")
    expect(build).toContain("--compile-executable-path=")
    expect(build).toContain("hostBunIsPinned")
    const release = read(".github/workflows/release.yml")
    // SHA256SUMS is written by the macOS sign job, after codesign.
    const sign = release.slice(release.indexOf("  sign:"), release.indexOf("  smoke:"))
    expect(sign).toMatch(/runs-on: macos-/)
    expect(sign.indexOf("release-sign.ts")).toBeGreaterThan(
      sign.indexOf("test ! -e dist/release/SHA256SUMS"),
    )
    expect(sign).toContain("codesign --verify --strict")
    expect(release).toMatch(/smoke:\n\s+needs: sign/)
  })
})

describe("third-party notices (the embedded fonts)", () => {
  const FONT_PACKAGES = ["@fontsource-variable/public-sans", "@fontsource-variable/roboto-mono"]

  it("release: THIRD_PARTY_NOTICES.md carries each embedded font's copyright line, pinned version and license text", () => {
    const notices = read("THIRD_PARTY_NOTICES.md")
    const pkg = JSON.parse(read("package.json")) as { devDependencies: Record<string, string> }
    for (const name of FONT_PACKAGES) {
      const license = read(`node_modules/${name}/LICENSE`)
      const [copyright, ...body] = license.split("\n")
      expect(notices, name).toContain(`\`${name}\` ${pkg.devDependencies[name]}`)
      expect(notices, name).toContain(copyright)
      // The OFL text itself, as the package ships it (from its first line of text).
      expect(notices, name).toContain(body.join("\n").trim())
    }
  })

  it("release: the notices ship beside the binaries, in SHA256SUMS, the attestation and the draft release", () => {
    expect(read("scripts/release-build.ts")).toContain(
      "copyFileSync(join(repoRoot, NOTICES_FILE), join(outDir, NOTICES_FILE))",
    )
    expect(read("scripts/release-targets.ts")).toMatch(
      /const lines = \[\.\.\.TARGETS\.map\([^\n]*\), NOTICES_FILE\]/,
    )
    const release = read(".github/workflows/release.yml")
    const attest = release.slice(release.indexOf("  attest:"), release.indexOf("  release:"))
    expect(attest).toContain("release/THIRD_PARTY_NOTICES.md")
    const publish = release.slice(release.indexOf("  release:"))
    expect(publish).toContain("release/THIRD_PARTY_NOTICES.md \\")
    expect(read("README.md")).toContain("[THIRD_PARTY_NOTICES.md](THIRD_PARTY_NOTICES.md)")
  })
})

describe("Mach-O signatures (release signing)", () => {
  it("release: strips a code signature at the end of the file and fixes the headers", () => {
    // An empty SuperBlob (magic, length, zero blobs), padded.
    const blob = Buffer.alloc(300)
    blob.writeUInt32BE(0xfade0cc0, 0)
    blob.writeUInt32BE(300, 4)
    const signed = makeMachO(blob)
    const before = codeSignature(signed)
    expect(before.signed).toBe(true)
    const out = stripCodeSignature(signed)
    expect(codeSignature(out)).toEqual({ signed: false })
    expect(out.length).toBe(signed.length - 300)
    expect(out.readUInt32LE(16)).toBe(2) // ncmds
    expect(out.readUInt32LE(20)).toBe(72 + 16) // sizeofcmds
    // The command after the signature moved up; __LINKEDIT shrank to its end.
    expect(out.readUInt32LE(32 + 72)).toBe(0x2)
    expect(Number(out.readBigUInt64LE(32 + 48))).toBe(100)
  })

  const rel = join(ROOT, "dist", "release")
  const darwin = existsSync(rel)
    ? readdirSync(rel).filter((f) => f.startsWith("secrets-darwin-"))
    : []
  it("release: built darwin binaries are either validly signed or (built off macOS) unsigned and listed in UNSIGNED, never with Bun's stale signature", ({
    skip,
  }) => {
    if (darwin.length === 0) {
      skip("no dist/release/secrets-darwin-* (only `bun run build:release` makes them)")
    }
    const unsigned = existsSync(join(rel, "UNSIGNED")) ? read("dist/release/UNSIGNED") : ""
    for (const f of darwin) {
      const sig = codeSignature(readFileSync(join(rel, f)))
      if (sig.signed) {
        expect(sig.valid, f).toBe(true)
        expect(sig.ident, f).not.toBe("bun")
      } else {
        expect(unsigned.split("\n"), f).toContain(f)
        expect(existsSync(join(rel, "SHA256SUMS"))).toBe(false)
      }
    }
    if (existsSync(join(rel, "SHA256SUMS"))) {
      for (const line of read("dist/release/SHA256SUMS").trim().split("\n")) {
        const [hash, file] = line.split("  ")
        expect(
          createHash("sha256")
            .update(readFileSync(join(rel, file as string)))
            .digest("hex"),
        ).toBe(hash)
      }
    }
  })
})

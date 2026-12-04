/**
 * Just enough Mach-O (64-bit, thin, little-endian) for the release build to
 * check and strip code signatures on any platform.
 *
 * `bun build --compile` for a darwin target copies the Bun runtime and
 * appends our code. For darwin-x64 the result keeps the runtime's own
 * Developer ID signature, which no longer matches the file (it does not
 * cover our code). macOS can only sign on macOS (`codesign`), so a Linux
 * build strips such a stale signature and leaves the binary unsigned;
 * `scripts/release-sign.ts` signs on macOS.
 */

import { createHash } from "node:crypto"

const MH_MAGIC_64 = 0xfeedfacf
const LC_SEGMENT_64 = 0x19
const LC_CODE_SIGNATURE = 0x1d
const CSMAGIC_CODEDIRECTORY = 0xfade0c02

export type Signature =
  | { readonly signed: false }
  | {
      readonly signed: true
      /** CodeDirectory identifier (`bun` for the runtime's own signature). */
      readonly ident: string
      readonly flags: number
      /** Page hashes that do not match the file. */
      readonly mismatched: number
      /** Bytes covered by the page hashes; equals sigOff for a whole-file signature. */
      readonly codeLimit: number
      readonly sigOff: number
      /** The signature covers the file and every page hash matches. */
      readonly valid: boolean
    }

const isMachO64 = (b: Buffer): boolean => b.length >= 32 && b.readUInt32LE(0) === MH_MAGIC_64

/** Find the code directory with SHA-256 hashes (hashType 2) in the superblob, else the first. */
const codeDirectory = (b: Buffer, sigOff: number): number => {
  const count = b.readUInt32BE(sigOff + 8)
  let first = -1
  for (let i = 0; i < count; i++) {
    const off = sigOff + b.readUInt32BE(sigOff + 12 + i * 8 + 4)
    if (b.readUInt32BE(off) !== CSMAGIC_CODEDIRECTORY) continue
    if (first < 0) first = off
    if (b.readUInt8(off + 37) === 2) return off
  }
  return first
}

export const codeSignature = (b: Buffer): Signature => {
  if (!isMachO64(b)) throw new Error("not a 64-bit Mach-O file")
  let off = 32
  let sigOff = -1
  for (let n = b.readUInt32LE(16); n > 0; n--) {
    if (b.readUInt32LE(off) === LC_CODE_SIGNATURE) sigOff = b.readUInt32LE(off + 8)
    off += b.readUInt32LE(off + 4)
  }
  if (sigOff < 0) return { signed: false }
  const cd = codeDirectory(b, sigOff)
  if (cd < 0)
    return { signed: true, ident: "", flags: 0, mismatched: -1, codeLimit: 0, sigOff, valid: false }
  const flags = b.readUInt32BE(cd + 12)
  const hashOffset = b.readUInt32BE(cd + 16)
  const identOffset = b.readUInt32BE(cd + 20)
  const nCode = b.readUInt32BE(cd + 28)
  const codeLimit = b.readUInt32BE(cd + 32)
  const hashSize = b.readUInt8(cd + 36)
  const hashType = b.readUInt8(cd + 37)
  const pageSize = 1 << b.readUInt8(cd + 39)
  const ident = b.subarray(cd + identOffset, b.indexOf(0, cd + identOffset)).toString()
  const algo = hashType === 2 ? "sha256" : hashType === 1 ? "sha1" : undefined
  let mismatched = algo === undefined ? -1 : 0
  if (algo !== undefined) {
    for (let i = 0; i < nCode; i++) {
      const page = b.subarray(i * pageSize, Math.min((i + 1) * pageSize, codeLimit))
      const want = b.subarray(cd + hashOffset + i * hashSize, cd + hashOffset + (i + 1) * hashSize)
      const got = createHash(algo).update(page).digest().subarray(0, hashSize)
      if (!got.equals(want)) mismatched++
    }
  }
  return {
    signed: true,
    ident,
    flags,
    mismatched,
    codeLimit,
    sigOff,
    valid: mismatched === 0 && codeLimit === sigOff,
  }
}

/**
 * Remove the code signature, as `codesign --remove-signature` does: drop the
 * LC_CODE_SIGNATURE load command, cut the signature off the end of the file
 * and shrink __LINKEDIT to match. Only for a signature at the very end of
 * the file (where the linker and codesign put it). Returns the new bytes.
 */
export const stripCodeSignature = (input: Buffer): Buffer => {
  if (!isMachO64(input)) throw new Error("not a 64-bit Mach-O file")
  const b = Buffer.from(input)
  const ncmds = b.readUInt32LE(16)
  const sizeofcmds = b.readUInt32LE(20)
  let off = 32
  let sigCmd = -1
  let linkedit = -1
  for (let n = 0; n < ncmds; n++) {
    const cmd = b.readUInt32LE(off)
    if (cmd === LC_CODE_SIGNATURE) sigCmd = off
    if (
      cmd === LC_SEGMENT_64 &&
      b
        .subarray(off + 8, off + 24)
        .toString()
        .replace(/\0+$/, "") === "__LINKEDIT"
    )
      linkedit = off
    off += b.readUInt32LE(off + 4)
  }
  if (sigCmd < 0) return b
  if (linkedit < 0) throw new Error("no __LINKEDIT segment")
  const dataoff = b.readUInt32LE(sigCmd + 8)
  const datasize = b.readUInt32LE(sigCmd + 12)
  if (dataoff + datasize !== b.length)
    throw new Error("the code signature is not at the end of the file")
  const leFileoff = Number(b.readBigUInt64LE(linkedit + 40))
  const leFilesize = Number(b.readBigUInt64LE(linkedit + 48))
  if (leFileoff + leFilesize !== b.length || dataoff < leFileoff) {
    throw new Error("__LINKEDIT does not end with the code signature")
  }
  b.writeBigUInt64LE(BigInt(dataoff - leFileoff), linkedit + 48)
  // Remove the 16-byte load command: shift the following commands up.
  const cmdsize = b.readUInt32LE(sigCmd + 4)
  const end = 32 + sizeofcmds
  b.copy(b, sigCmd, sigCmd + cmdsize, end)
  b.fill(0, end - cmdsize, end)
  b.writeUInt32LE(ncmds - 1, 16)
  b.writeUInt32LE(sizeofcmds - cmdsize, 20)
  return b.subarray(0, dataoff)
}

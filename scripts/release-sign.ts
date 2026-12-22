/**
 * Signs the macOS release binaries and writes SHA256SUMS. macOS only (needs
 * `codesign`); the release workflow runs it on a macOS runner after the Linux
 * build:
 *
 *   bun scripts/release-sign.ts [dir]      # default dist/release
 *
 * For each darwin binary:
 * 1. `codesign --remove-signature` (darwin-x64 carries the Bun runtime's own
 *    Developer ID signature, which does not cover our code; a Linux build
 *    has already stripped it).
 * 2. `codesign --force --sign - --identifier secrets --options runtime
 *    --entitlements scripts/entitlements.plist`: an ad-hoc signature with the
 *    hardened runtime, so a same-user debugger cannot take the task port and
 *    DYLD_* variables are ignored. scripts/entitlements.plist grants only
 *    what JavaScriptCore's JIT needs: `allow-jit` and
 *    `allow-unsigned-executable-memory`.
 * 3. `codesign --verify --strict`, and our own check (scripts/macho.ts) that
 *    the signature covers the whole file with matching page hashes.
 * Then SHA256SUMS is written over the final files (never before signing).
 *
 * `bun run install:local` (scripts/install-local.ts) signs a local build on
 * macOS the same way, with `signFile`.
 */
import { spawnSync } from "node:child_process"
import { readFileSync } from "node:fs"
import { basename, join } from "node:path"
import { codeSignature } from "./macho.ts"
import { DARWIN_FILES, outDir, writeSums } from "./release-targets.ts"
import { repoRoot } from "./repo-root.ts"

const ENTITLEMENTS = join(repoRoot, "scripts", "entitlements.plist")

const codesign = (args: ReadonlyArray<string>): void => {
  const r = spawnSync("codesign", args, { stdio: ["ignore", "inherit", "inherit"] })
  if (r.status !== 0)
    throw new Error(`codesign ${args.join(" ")} exited with ${r.status ?? r.signal}`)
}

/** Sign one darwin binary and verify it (throws on failure). */
export const signFile = (path: string): void => {
  if (process.platform !== "darwin") throw new Error("signing needs macOS (codesign)")
  spawnSync("codesign", ["--remove-signature", path], { stdio: "ignore" })
  codesign([
    "--force",
    "--sign",
    "-",
    "--identifier",
    "secrets",
    "--options",
    "runtime",
    "--entitlements",
    ENTITLEMENTS,
    path,
  ])
  codesign(["--verify", "--strict", "--verbose=2", path])
  const sig = codeSignature(readFileSync(path))
  if (!sig.signed || !sig.valid || sig.ident === "bun") {
    throw new Error(`${basename(path)}: the signature does not cover the file`)
  }
}

/** Sign every darwin binary in `dir` and verify it (throws on failure). */
export const signDarwin = (dir: string): void => {
  for (const file of DARWIN_FILES) signFile(join(dir, file))
}

if (import.meta.main) {
  const dir = process.argv[2] ?? outDir
  try {
    signDarwin(dir)
    process.stderr.write(writeSums(dir))
    console.error(`release-sign: signed ${DARWIN_FILES.join(", ")} and wrote SHA256SUMS in ${dir}`)
  } catch (error) {
    console.error(`release-sign: ${(error as Error).message}`)
    process.exit(1)
  }
}

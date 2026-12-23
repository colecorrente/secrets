/**
 * What the builds produce and how: the release targets, the compile flags
 * shared by `bun run build` (scripts/build.ts) and every release target
 * (scripts/release-build.ts), and the SHA256SUMS writer used by
 * scripts/release-build.ts and scripts/release-sign.ts.
 */
import { createHash } from "node:crypto"
import { readFileSync, rmSync, writeFileSync } from "node:fs"
import { join } from "node:path"
import { codeSignature } from "./macho.ts"
import { repoRoot } from "./repo-root.ts"

export const TARGETS = [
  { name: "linux-x64", bun: "bun-linux-x64" },
  { name: "linux-arm64", bun: "bun-linux-arm64" },
  { name: "darwin-arm64", bun: "bun-darwin-arm64" },
  { name: "darwin-x64", bun: "bun-darwin-x64" },
] as const

/**
 * Standalone Bun executables otherwise load `.env` and `bunfig.toml` from
 * the working directory at startup: a `.env` could change SECRETS_VAULT and
 * a `bunfig.toml` `preload` runs code inside the server before hardening.
 */
export const COMPILE_FLAGS = [
  "--compile",
  "--no-compile-autoload-dotenv",
  "--no-compile-autoload-bunfig",
  "--no-compile-autoload-tsconfig",
  "--no-compile-autoload-package-json",
] as const

export const DARWIN_FILES = TARGETS.filter((t) => t.name.startsWith("darwin-")).map(
  (t) => `secrets-${t.name}`,
)

export const outDir = join(repoRoot, "dist", "release")

/** The licenses of the Bun runtime in the binaries, written by scripts/runtime-notices.ts. */
export const RUNTIME_NOTICES_FILE = "THIRD_PARTY_NOTICES_RUNTIME.md"

/**
 * Shipped beside the binaries: the copyright notices and licenses of what
 * they contain (the packages and fonts of the intake form, the server's
 * packages, the Bun runtime), which those licenses require to accompany every
 * copy.
 */
export const NOTICES_FILES = ["THIRD_PARTY_NOTICES.md", RUNTIME_NOTICES_FILE] as const

/** Lowercase hex SHA-256. */
export const sha256 = (data: Uint8Array): string => createHash("sha256").update(data).digest("hex")

/** This machine as a target name (`linux-x64`, `darwin-arm64`, ...), or undefined. */
export const hostTarget = (): string | undefined => {
  const os = process.platform === "linux" || process.platform === "darwin" ? process.platform : ""
  const arch = process.arch === "x64" || process.arch === "arm64" ? process.arch : ""
  return os && arch ? `${os}-${arch}` : undefined
}

/**
 * Write SHA256SUMS for every target in `dir` and for `NOTICES_FILES`, refusing
 * (throws) unless every darwin binary carries a signature that covers the whole file with
 * matching page hashes, and none is still the Bun runtime's (`bun`).
 */
export const writeSums = (dir: string): string => {
  for (const file of DARWIN_FILES) {
    const sig = codeSignature(readFileSync(join(dir, file)))
    if (!sig.signed || !sig.valid || sig.ident === "bun") {
      throw new Error(`${file} is not validly signed; refusing to write SHA256SUMS`)
    }
  }
  const lines = [...TARGETS.map((t) => `secrets-${t.name}`), ...NOTICES_FILES]
    .sort()
    .map((file) => `${sha256(readFileSync(join(dir, file)))}  ${file}\n`)
  writeFileSync(join(dir, "SHA256SUMS"), lines.join(""))
  rmSync(join(dir, "UNSIGNED"), { force: true })
  return lines.join("")
}

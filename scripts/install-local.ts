/**
 * `bun run install:local`: builds this checkout and installs it with the real
 * installer, exactly as a release is installed (checksum, `--version`, atomic
 * move, refusal to replace another program):
 *
 * 1. `scripts/build.ts` builds `dist/secrets` for this machine, with the Bun
 *    version of the releases only (scripts/bun-runtimes.ts).
 * 2. `dist/local/` gets what a release holds for this machine: the binary
 *    under its asset name (`secrets-<os>-<arch>`) and `SHA256SUMS`. On macOS
 *    the copy is first signed as a release binary is (scripts/release-sign.ts):
 *    Bun leaves the x64 build with a signature that does not cover our code.
 * 3. `scripts/install.sh` runs with `SECRETS_DOWNLOAD_URL` naming that folder.
 *
 * It takes no arguments: install.sh's variables apply (`SECRETS_INSTALL_DIR`,
 * `SECRETS_OVERWRITE`, `SECRETS_VERSION`), except `SECRETS_DOWNLOAD_BASE`,
 * which would name another source.
 */
import { spawnSync } from "node:child_process"
import { chmodSync, copyFileSync, mkdirSync, readFileSync, rmSync, writeFileSync } from "node:fs"
import { join } from "node:path"
import { requirePinnedBun } from "./bun-runtimes.ts"
import { signFile } from "./release-sign.ts"
import { hostTarget, sha256 } from "./release-targets.ts"
import { repoRoot } from "./repo-root.ts"

/**
 * Lay `binary` out in `dir` (emptied first) the way a release holds it for
 * `target`. `sign` changes the file, so SHA256SUMS is written after it.
 */
export const stage = (
  binary: string,
  dir: string,
  target: string,
  sign?: (path: string) => void,
): void => {
  const asset = `secrets-${target}`
  const path = join(dir, asset)
  rmSync(dir, { recursive: true, force: true })
  mkdirSync(dir, { recursive: true })
  copyFileSync(binary, path)
  chmodSync(path, 0o755)
  sign?.(path)
  writeFileSync(join(dir, "SHA256SUMS"), `${sha256(readFileSync(path))}  ${asset}\n`)
}

const fail = (message: string): never => {
  console.error(`install-local: ${message}`)
  process.exit(1)
}

const run = (cmd: string, args: ReadonlyArray<string>, env: NodeJS.ProcessEnv): void => {
  const r = spawnSync(cmd, args, { cwd: repoRoot, env, stdio: "inherit" })
  if (r.status !== 0) fail(`${cmd} ${args.join(" ")} exited with ${r.status ?? r.signal}`)
}

const main = (): void => {
  requirePinnedBun("install-local")
  if (process.argv.length > 2) {
    fail("takes no arguments; its settings are the variables at the top of scripts/install.sh")
  }
  const target = hostTarget()
  if (target === undefined) return fail(`no build for ${process.platform} ${process.arch}`)

  run(process.execPath, ["scripts/build.ts"], process.env)

  const dir = join(repoRoot, "dist", "local")
  try {
    stage(
      join(repoRoot, "dist", "secrets"),
      dir,
      target,
      process.platform === "darwin" ? signFile : undefined,
    )
  } catch (error) {
    fail((error as Error).message)
  }

  const { SECRETS_DOWNLOAD_BASE: _otherSource, ...env } = process.env
  run("sh", ["scripts/install.sh"], { ...env, SECRETS_DOWNLOAD_URL: `file://${dir}` })
}

if (import.meta.main) main()

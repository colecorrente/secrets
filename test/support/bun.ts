/**
 * The one way every test, harness and support script finds the Bun binary.
 *
 * Vitest runs on Node, so anything that must run under Bun (the source
 * server, the Bun runner checks, the real `flock`/subreaper probes) spawns
 * Bun as a separate process. Locations, in order:
 *
 * 1. `SECRETS_E2E_BUN` (explicit override; must name an executable file),
 * 2. the first executable `bun` on `PATH` (CI installs the pinned Bun with
 *    `scripts/ci-install-bun.sh` into `$RUNNER_TEMP/bun` and puts that on
 *    `PATH`),
 * 3. `~/.bun/bin/bun` (the default install location of Bun's installer).
 *
 * No candidate: a thrown error naming what was tried, never a bare `bun`
 * that fails later with ENOENT.
 */
import { accessSync, constants, statSync } from "node:fs"
import { homedir } from "node:os"
import { delimiter, isAbsolute, join, resolve } from "node:path"

const isExecutableFile = (path: string): boolean => {
  try {
    if (!statSync(path).isFile()) return false
    accessSync(path, constants.X_OK)
    return true
  } catch {
    return false
  }
}

const onPath = (name: string): string | undefined => {
  for (const dir of (process.env.PATH ?? "").split(delimiter)) {
    // An empty or relative PATH entry means the cwd; never pick Bun up from there.
    if (dir === "" || !isAbsolute(dir)) continue
    const candidate = join(dir, name)
    if (isExecutableFile(candidate)) return candidate
  }
  return undefined
}

let cached: string | undefined

/** Absolute path of the Bun binary to run (see the module comment). */
export const bunExecutable = (): string => {
  if (cached !== undefined) return cached
  const override = process.env.SECRETS_E2E_BUN
  if (override !== undefined && override !== "") {
    const path = resolve(override)
    if (!isExecutableFile(path))
      throw new Error(
        `test: SECRETS_E2E_BUN is set to ${override}, which is not an executable file`,
      )
    cached = path
    return path
  }
  const home = join(homedir(), ".bun", "bin", "bun")
  const found = onPath("bun") ?? (isExecutableFile(home) ? home : undefined)
  if (found === undefined) {
    throw new Error(
      `test: cannot find Bun. Tried SECRETS_E2E_BUN (unset), an executable \`bun\` on PATH ` +
        `(${process.env.PATH ?? ""}) and ${home}. Install Bun or set SECRETS_E2E_BUN.`,
    )
  }
  cached = found
  return found
}

/**
 * A hash of everything the intake UI bundles are built from. The build writes
 * it, with the list of files the bundler actually read, into
 * `src/ui/generated/assets.ts`; `src/ui/assets.bun.test.ts` recomputes it and
 * fails when the generated documents are stale. Runs under Bun (build) and
 * Node (Vitest): `node:` imports only.
 *
 * Inputs:
 * - every `.ts`/`.css` file under `src/ui` and `src/domain` (so a new import
 *   from either changes the hash even before a rebuild records it);
 * - every file the bundler read for either bundle (`bundled`: the build's
 *   metafile inputs, including each `node_modules` file, so a patched or
 *   reinstalled dependency counts, not just a version bump);
 * - the build scripts, `package.json` and `bun.lock`;
 * - the Bun version that bundled them (passed in; the test asks `bun`).
 */
import { createHash } from "node:crypto"
import { existsSync, readdirSync, readFileSync, statSync } from "node:fs"
import { join, relative } from "node:path"
import { repoRoot } from "./repo-root.ts"

const INPUT_DIRS = ["src/ui", "src/domain"]
const INPUT_FILES = [
  "scripts/build-ui.ts",
  "scripts/ui-source-hash.ts",
  "scripts/repo-root.ts",
  "package.json",
  "bun.lock",
]

const isInput = (path: string) =>
  !path.includes(`${join("src", "ui", "generated")}`) &&
  !path.endsWith(".test.ts") &&
  /\.(ts|css)$/.test(path)

const walk = (dir: string): Array<string> =>
  readdirSync(dir).flatMap((entry) => {
    const path = join(dir, entry)
    return statSync(path).isDirectory() ? walk(path) : [path]
  })

/** Every input file, repo-relative and sorted, without duplicates. */
export const uiInputFiles = (bundled: ReadonlyArray<string>, root = repoRoot): Array<string> => {
  const files = new Set<string>([
    ...INPUT_DIRS.flatMap((dir) => walk(join(root, dir)))
      .filter(isInput)
      .map((path) => relative(root, path)),
    ...INPUT_FILES,
    ...bundled,
  ])
  return [...files].sort()
}

export const uiSourceHash = (
  bundled: ReadonlyArray<string>,
  bunVersion: string,
  root = repoRoot,
): string => {
  const hash = createHash("sha256")
  hash.update(`bun ${bunVersion}\0`)
  for (const file of uiInputFiles(bundled, root)) {
    hash.update(file)
    hash.update("\0")
    // A recorded input that disappeared hashes differently from any content.
    const path = join(root, file)
    hash.update(existsSync(path) ? readFileSync(path) : "\0missing\0")
    hash.update("\0")
  }
  return hash.digest("hex")
}

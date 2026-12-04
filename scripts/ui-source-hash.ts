/**
 * A hash of everything the intake UI bundles are built from. The build writes
 * it into `src/ui/generated/assets.ts`; `src/ui/assets.test.ts` recomputes it
 * and fails when the generated documents are stale. Runs under Bun (build)
 * and Node (Vitest): `node:` imports only.
 */
import { createHash } from "node:crypto"
import { readdirSync, readFileSync, statSync } from "node:fs"
import { join, relative } from "node:path"

export const repoRoot = join(import.meta.dirname, "..")

const INPUT_DIRS = ["src/ui", "src/domain"]
const INPUT_FILES = [
  "scripts/build-ui.ts",
  "scripts/ui-source-hash.ts",
  "node_modules/effect/package.json",
]

const isInput = (path: string) =>
  !path.includes(`${join("src", "ui", "generated")}`) &&
  !/\.test\.ts$/.test(path) &&
  /\.(ts|css)$/.test(path)

const walk = (dir: string): Array<string> =>
  readdirSync(dir).flatMap((entry) => {
    const path = join(dir, entry)
    return statSync(path).isDirectory() ? walk(path) : [path]
  })

export const uiInputFiles = (root = repoRoot): Array<string> =>
  [
    ...INPUT_DIRS.flatMap((dir) => walk(join(root, dir))).filter(isInput),
    ...INPUT_FILES.map((file) => join(root, file)),
  ]
    .map((path) => relative(root, path))
    .sort()

export const uiSourceHash = (root = repoRoot): string => {
  const hash = createHash("sha256")
  for (const file of uiInputFiles(root)) {
    hash.update(file)
    hash.update("\0")
    hash.update(readFileSync(join(root, file)))
    hash.update("\0")
  }
  return hash.digest("hex")
}

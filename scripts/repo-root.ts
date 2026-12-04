/**
 * The repository root, for scripts (and the tests that import them) that
 * address files by repo-relative path. Runs under Bun and Node: `node:`
 * imports only.
 */
import { join } from "node:path"

export const repoRoot = join(import.meta.dirname, "..")

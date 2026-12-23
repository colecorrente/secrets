/**
 * `bun run build`: the intake UI (scripts/build-ui.ts), then the standalone
 * binary dist/secrets for this machine, compiled with the same flags as
 * every release target (COMPILE_FLAGS in scripts/release-targets.ts). Only with
 * the Bun version of the releases (scripts/bun-runtimes.ts).
 *
 *   bun scripts/build.ts
 */
import { spawnSync } from "node:child_process"
import { requirePinnedBun } from "./bun-runtimes.ts"
import { COMPILE_FLAGS } from "./release-targets.ts"
import { repoRoot } from "./repo-root.ts"

const bun = (args: ReadonlyArray<string>): void => {
  const r = spawnSync(process.execPath, args, { cwd: repoRoot, stdio: "inherit" })
  if (r.status !== 0) {
    console.error(`build: bun ${args.join(" ")} exited with ${r.status ?? r.signal}`)
    process.exit(1)
  }
}

requirePinnedBun("build")
bun(["scripts/build-ui.ts"])
bun(["build", ...COMPILE_FLAGS, "src/bin.ts", "--outfile", "dist/secrets"])

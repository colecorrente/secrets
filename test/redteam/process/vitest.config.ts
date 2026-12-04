import { defineConfig } from "vitest/config"

/**
 * Red-team suite for process hardening, the provider/run lock, the stdout
 * guard, shutdown, configuration, the install script and the release build
 * (src/cli, src/process, src/guard, src/bin.ts, scripts/, .github/). Runs against the source
 * entrypoint by default and against the compiled binary with SECRETS_BIN.
 * Every e2e test gets the harness's transcript check (canary scan, JSON-RPC
 * only on stdout).
 */
export default defineConfig({
  test: {
    root: new URL("../../..", import.meta.url).pathname,
    include: ["test/redteam/process/**/*.test.ts"],
    setupFiles: ["test/support/e2e/setup.ts"],
    testTimeout: 60_000,
    hookTimeout: 60_000,
    // Several tests scan every process's /proc entries; running files in
    // parallel would let one file's servers show up in another's scan.
    fileParallelism: false,
  },
})

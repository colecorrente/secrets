/**
 * Fatal errors under Bun (src/cli/startup.ts): an uncaught exception or an
 * unhandled rejection is reported on stderr as fixed text, without its
 * message, and nothing reaches stdout (S1).
 *
 * It imports the source module under Bun directly and starts no `secrets`
 * server, so it does not depend on the server mode (source or SECRETS_BIN):
 * running it once is enough.
 */
import { spawnSync } from "node:child_process"
import { describe, expect, it } from "vitest"
import { makeCanary } from "../support/canary.ts"
import { bunExecutable, REPO_ROOT } from "../support/e2e/harness.ts"
import { scanForLeaks } from "../support/leak-scanner.ts"

describe("fatal errors (Bun, startup.ts)", () => {
  const runBun = (code: string) =>
    spawnSync(bunExecutable(), ["-e", code], {
      encoding: "utf8",
      cwd: REPO_ROOT,
      timeout: 20_000,
      env: { PATH: process.env.PATH ?? "" },
    })

  it.each([
    ["uncaught exception", "setTimeout(() => { throw new Error(V) }, 0)"],
    ["unhandled rejection", "Promise.reject(new Error(V))"],
  ])("S1: an %s is reported on stderr as fixed text without its message, exit 70", (kind, body) => {
    const value = makeCanary()
    const r = runBun(
      `const V = ${JSON.stringify(value)}; await import("./src/cli/startup.ts"); ${body}`,
    )
    expect(r.status).toBe(70)
    expect(r.stdout).toBe("")
    expect(r.stderr).toContain(`internal error (${kind}: Error)`)
    expect(scanForLeaks(r.stdout + r.stderr, [value])).toEqual([])
  })
})

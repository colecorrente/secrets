/**
 * Negative control for the X6 probe (process-hardening.test.ts): the same
 * ../support/e2e/parent-probe.py, pointed at an ordinary unhardened process,
 * does find a canary in it. Without this, a probe that could not read
 * anything would make the hardening test pass vacuously.
 *
 * It starts no `secrets` server, so it does not depend on the server mode
 * (source or SECRETS_BIN): running it once is enough.
 */
import { spawnSync } from "node:child_process"
import { existsSync, mkdtempSync, readFileSync, rmSync } from "node:fs"
import { tmpdir } from "node:os"
import { join } from "node:path"
import { describe, expect, it } from "vitest"
import { makeCanary } from "../support/canary.ts"
import { REPO_ROOT } from "../support/e2e/harness.ts"
import { NODE } from "../support/e2e/run-helpers.ts"
import { hasPty, ifNoPty } from "../support/python.ts"

const PROBE = join(REPO_ROOT, "test", "support", "e2e", "parent-probe.py")

interface Route {
  readonly denied: boolean
  readonly hits?: ReadonlyArray<string>
}
type ProbeReport = Record<string, Route> & { pid: number }

describe("parent probe negative control", () => {
  it.runIf(hasPty)(
    `X6: negative control - the same probe does read an unhardened process's credentials${ifNoPty}`,
    () => {
      const token = makeCanary()
      const dir = mkdtempSync(join(tmpdir(), "secrets-e2e-probe-"))
      const pidFile = join(dir, "target.pid")
      try {
        // The unhardened target is started by a shell that then becomes the
        // probe (exec), so the probe is the target's parent. Yama's
        // ptrace_scope 1 (the Ubuntu default, e.g. on GitHub's runners) only
        // lets a process ptrace-attach to or read the memory of its own
        // descendants; a sibling target would make `mem` and `ptrace` fail
        // for a reason that has nothing to do with hardening.
        // The target gets /dev/null for stdio: holding the probe's stdout
        // pipe open, it would keep spawnSync waiting until it exited.
        const r = spawnSync(
          "/bin/sh",
          [
            "-c",
            '"$0" -e "setTimeout(() => {}, 60000)" </dev/null >/dev/null 2>&1 & echo "$!" > "$2"; sleep 0.3; exec python3 "$1" --pid "$!" --no-fd',
            NODE,
            PROBE,
            pidFile,
          ],
          {
            encoding: "utf8",
            timeout: 30_000,
            env: { PATH: process.env.PATH ?? "", OP_SERVICE_ACCOUNT_TOKEN: token },
          },
        )
        expect(r.status, r.stderr).toBe(0)
        const report = JSON.parse(r.stdout) as ProbeReport
        expect(report.pid).toBe(Number(readFileSync(pidFile, "utf8")))
        expect(report.environ?.hits).toContain(token)
        expect(report.ps?.hits).toContain(token)
        const scope = existsSync("/proc/sys/kernel/yama/ptrace_scope")
          ? readFileSync("/proc/sys/kernel/yama/ptrace_scope", "utf8").trim()
          : "0"
        // 0 (classic) and 1 (descendants only) allow a parent; 2 and 3 refuse
        // everyone without CAP_SYS_PTRACE, so the memory routes prove nothing there.
        if (scope === "0" || scope === "1") {
          expect(report.mem?.hits).toContain(token)
          expect(report.ptrace?.denied).toBe(false)
        }
      } finally {
        try {
          process.kill(Number(readFileSync(pidFile, "utf8")), "SIGKILL")
        } catch {}
        rmSync(dir, { recursive: true, force: true })
      }
    },
  )
})

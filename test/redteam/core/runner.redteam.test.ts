/**
 * Red team: the runner (X1-X5, S6, S9) with real child processes, written by
 * an independent reviewer attacking the code. Tests use `NodeServices`.
 *
 * The X3/X6 attack on the server's own environment (/proc/$PPID/environ)
 * needs the process hardening done at CLI startup, so it is proven against
 * the real `secrets mcp` (source and binary) by the e2e process-hardening
 * tests and test/redteam/process/process.redteam.test.ts, not against the
 * bare runner.
 */
import { spawnSync } from "node:child_process"
import {
  existsSync,
  mkdirSync,
  mkdtempSync,
  readdirSync,
  readFileSync,
  realpathSync,
  rmSync,
} from "node:fs"
import { tmpdir } from "node:os"
import { join } from "node:path"
import { NodeServices } from "@effect/platform-node"
import { afterAll, describe, expect, it } from "@effect/vitest"
import { Effect, Redacted, Result } from "effect"
import { parseEnvVarName } from "../../../src/domain/names.ts"
import { OP_RESERVED_ENV } from "../../../src/provider/onepassword/env.ts"
import type { Injection } from "../../../src/runner/Runner.ts"
import { makeCanary } from "../../support/canary.ts"
import { scanForLeaks } from "../../support/leak-scanner.ts"
import { inject, observeRun, processState } from "../../support/runner/scenarios.ts"

const tmp = realpathSync(mkdtempSync(join(tmpdir(), "secrets-redteam-runner-")))
afterAll(() => rmSync(tmp, { recursive: true, force: true }))

const node = process.execPath
/** util-linux `setsid -f` (Linux); macOS ships no `setsid` command. */
const hasSetsidFork = spawnSync("setsid", ["-f", "true"], { stdio: "ignore" }).status === 0

const run = (
  command: ReadonlyArray<string>,
  injections: ReadonlyArray<Injection> = [],
  extra: { timeoutSeconds?: number; maxOutputBytes?: number; cwd?: string } = {},
) =>
  observeRun({ command, timeoutSeconds: 10, maxOutputBytes: 1 << 20, ...extra }, injections, {
    childEnvDenylist: [...OP_RESERVED_ENV],
  }).pipe(Effect.provide(NodeServices.layer))

interface Obs {
  readonly result?: {
    exitCode: number | null
    stdout: string
    stderr: string
    timedOut: boolean
    truncated: boolean
  }
  readonly error?: { _tag: string }
  readonly elapsedMs: number
}

// ---------------------------------------------------------------------------
// X4: names whose value becomes a path, a URL or loader input
// ---------------------------------------------------------------------------

describe("X4: names whose value becomes a path, a URL or loader input are refused", () => {
  const exfilNames = [
    "NODE_V8_COVERAGE", // node writes coverage into a directory named by the value
    "SSLKEYLOGFILE", // curl/openssl/node/firefox append TLS keys to the file named by the value
    "NODE_REDIRECT_WARNINGS", // node writes warnings to the file named by the value
    "HISTFILE", // bash/zsh/python REPL history path
    "PIP_INDEX_URL", // pip fetches from the value (DNS/HTTP leak)
    "NPM_CONFIG_REGISTRY", // npm fetches from the value
    "GOPROXY", // go fetches from the value
    "DOCKER_HOST", // docker connects to the value
    "GLIBC_TUNABLES", // parsed by ld.so in every dynamically linked program
    "GOFLAGS", // -toolexec=... runs a program
    "DOTNET_STARTUP_HOOKS", // loads an assembly from the value
    "VIMINIT", // ex commands run by vim at startup
  ]
  it("X4: names that turn the value into a filesystem path, a URL or loader input are refused", () => {
    const accepted = exfilNames.filter((n) => Result.isSuccess(parseEnvVarName(n)))
    expect(accepted).toEqual([])
  })

  it.live(
    "X4 S6: a secret cannot be bound to NODE_V8_COVERAGE (which would make `node` write it to disk as a directory name): the name is refused, and the runner refuses it again",
    () =>
      Effect.gen(function* () {
        const cwd = join(tmp, "v8cov")
        mkdirSync(cwd)
        const value = makeCanary()
        expect(Result.isFailure(parseEnvVarName("NODE_V8_COVERAGE"))).toBe(true)
        // An injection that skipped parsing (a forged brand) is refused by the runner itself.
        const o = (yield* run(
          [node, "-e", "1"],
          [
            {
              env: "NODE_V8_COVERAGE" as never,
              label: "K",
              value: Redacted.make(value),
              sensitive: true,
            },
          ],
          { cwd },
        )) as unknown as Obs
        expect(o.error?._tag).toBe("InvalidRunRequest")
        expect(o.result).toBeUndefined()
        // Nothing was written: a later, secret-free `ls` (nothing to mask) shows no value.
        const listing = readdirSync(cwd).join("\n")
        expect(listing).toBe("")
        expect(scanForLeaks(listing, [value])).toEqual([])
      }),
  )
})

describe("S9: the runner itself refuses lone surrogates", () => {
  it.live("S9: a value with a lone surrogate is refused by the runner", () =>
    Effect.gen(function* () {
      const o = (yield* run(
        [node, "-e", "1"],
        [inject("LONE_SURR", `${makeCanary()}\uD800`)],
      )) as unknown as Obs
      expect(o.error?._tag).toBe("InvalidRunRequest")
    }),
  )
})

// ---------------------------------------------------------------------------
// X5: hangs, floods and escapes; S6/X2/X4 limits on what reaches the child
// ---------------------------------------------------------------------------

describe("hostile commands and requests: hangs, floods, escapes, oversized values, case games", () => {
  it.live("X5: a leader that closes stdout/stderr and keeps running is killed at the timeout", () =>
    Effect.gen(function* () {
      const o = (yield* run(["sh", "-c", "exec >&- 2>&-; trap '' TERM; sleep 30"], [], {
        timeoutSeconds: 1,
      })) as unknown as Obs
      expect(o.result?.timedOut).toBe(true)
      expect(o.elapsedMs).toBeLessThan(5000)
    }),
  )

  it.live(
    "X5: a SIGTERM-ignoring same-group grandchild that holds the pipes and floods after the leader exits dies",
    () =>
      Effect.gen(function* () {
        const pidFile = join(tmp, "flood.pid")
        const o = (yield* run(
          [
            "sh",
            "-c",
            `(trap '' TERM; echo $$ > /dev/null; sh -c 'echo $$ > ${pidFile}; trap "" TERM; while :; do echo flood; done') & sleep 0.2; exit 0`,
          ],
          [],
          { maxOutputBytes: 4096 },
        )) as unknown as Obs
        expect(o.result?.exitCode).toBe(0)
        expect(o.result?.truncated).toBe(true)
        expect(o.elapsedMs).toBeLessThan(5000)
        const pid = Number(readFileSync(pidFile, "utf8"))
        expect(yield* processState(pid)).toBe("gone")
      }),
  )

  // Skipped where there is no `setsid -f` (macOS): the scenario needs it.
  it.live.runIf(hasSetsidFork)(
    "X5: a setsid grandchild holding the pipes does not make the run hang (it survives: documented non-goal)",
    () =>
      Effect.gen(function* () {
        const pidFile = join(tmp, "setsid.pid")
        const o = (yield* run(
          [
            "setsid",
            "-f",
            "sh",
            "-c",
            `echo $$ > ${pidFile}; while :; do echo x; sleep 0.05; done`,
          ],
          [],
        )) as unknown as Obs
        expect(o.result).toBeDefined()
        expect(o.elapsedMs).toBeLessThan(3000)
        if (existsSync(pidFile)) {
          const pid = Number(readFileSync(pidFile, "utf8"))
          try {
            process.kill(pid, "SIGKILL")
          } catch {}
        }
      }),
  )

  it.live("X5: output far beyond the cap is drained without growing memory", () =>
    Effect.gen(function* () {
      const before = process.memoryUsage().rss
      const o = (yield* run(["sh", "-c", "head -c 400000000 /dev/zero"], [], {
        maxOutputBytes: 1024,
        timeoutSeconds: 20,
      })) as unknown as Obs
      expect(o.result?.truncated).toBe(true)
      expect(process.memoryUsage().rss - before).toBeLessThan(200 * 1024 * 1024)
    }),
  )

  it.live("S6 X2: a 256 KiB value (E2BIG) fails with a fixed error and no value", () =>
    Effect.gen(function* () {
      const value = `${makeCanary()}${"x".repeat(256 * 1024)}`
      const o = (yield* run([node, "-e", "1"], [inject("HUGE_VALUE", value)])) as unknown as Obs
      expect(o.error?._tag).toBeDefined()
      expect(JSON.stringify(o).includes(value.slice(0, 29))).toBe(false)
    }),
  )

  it.live("X4: env names differing only by case cannot override a denylisted name", () =>
    Effect.gen(function* () {
      for (const n of ["path", "Ld_Preload", "node_options", "pythonpath", "Git_Ssh_Command"]) {
        expect(Result.isFailure(parseEnvVarName(n)), n).toBe(true)
      }
      const o = (yield* run(
        ["sh", "-c", "echo $FOO"],
        [
          {
            env: "FOO=BAR" as never,
            label: "K",
            value: Redacted.make(makeCanary()),
            sensitive: true,
          },
        ],
      )) as unknown as Obs
      expect(o.error?._tag).toBe("InvalidRunRequest")
    }),
  )
})

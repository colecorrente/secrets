/**
 * Red-team: the runner (X1-X5, S6, S9) with real child processes.
 *
 * Node-side tests use `NodeServices`; the X3 parent-environ attack runs the
 * runner under Bun (the shipped runtime) via `support/run-launcher.ts`, so the
 * provider credential sits in the real environment block of the process that
 * spawns the child, as it does in `secrets mcp`.
 */
import { spawn } from "node:child_process"
import {
  existsSync,
  mkdirSync,
  mkdtempSync,
  readdirSync,
  readFileSync,
  realpathSync,
  rmSync,
} from "node:fs"
import { homedir, tmpdir } from "node:os"
import { join, resolve } from "node:path"
import { NodeServices } from "@effect/platform-node"
import { afterAll, describe, expect, it } from "@effect/vitest"
import { Effect, Redacted, Result } from "effect"
import { parseEnvVarName } from "../../../src/domain/names.ts"
import { OP_CHILD_ENV_DENYLIST } from "../../../src/provider/onepassword/OnePassword.ts"
import type { Injection } from "../../../src/runner/Runner.ts"
import { makeCanary } from "../../support/canary.ts"
import { scanForLeaks } from "../../support/leak-scanner.ts"
import { inject, observeRun, processState } from "../../support/runner/scenarios.ts"

const tmp = realpathSync(mkdtempSync(join(tmpdir(), "secrets-redteam-runner-")))
afterAll(() => rmSync(tmp, { recursive: true, force: true }))

const node = process.execPath
const bun = (() => {
  const fromEnv = process.env.SECRETS_E2E_BUN
  if (fromEnv) return fromEnv
  const home = join(homedir(), ".bun", "bin", "bun")
  return existsSync(home) ? home : "bun"
})()

const run = (
  command: ReadonlyArray<string>,
  injections: ReadonlyArray<Injection> = [],
  extra: { timeoutSeconds?: number; maxOutputBytes?: number; cwd?: string } = {},
) =>
  observeRun({ command, timeoutSeconds: 10, maxOutputBytes: 1 << 20, ...extra }, injections, {
    childEnvDenylist: [...OP_CHILD_ENV_DENYLIST],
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
// Reproduced vulnerabilities (these FAIL today)
// ---------------------------------------------------------------------------

describe("X3: provider credentials reachable by the approved child", () => {
  it("X3: a child cannot read the server's OP_SERVICE_ACCOUNT_TOKEN / OP_SESSION_* from /proc/$PPID/environ", async () => {
    const token = makeCanary("ops")
    const session = makeCanary("session")
    const launcher = resolve(import.meta.dirname, "support/run-launcher.ts")
    const out = await new Promise<string>((done, fail) => {
      const child = spawn(bun, [launcher], {
        cwd: resolve(import.meta.dirname, "../../.."),
        // As configured in an MCP client: `"env": { "OP_SERVICE_ACCOUNT_TOKEN": ... }`.
        env: {
          PATH: process.env.PATH,
          HOME: process.env.HOME,
          OP_SERVICE_ACCOUNT_TOKEN: token,
          OP_SESSION_my: session,
        },
        stdio: ["pipe", "pipe", "inherit"],
      })
      let s = ""
      child.stdout.on("data", (d) => {
        s += d
      })
      child.on("error", fail)
      child.on("close", () => done(s))
      // What a prompt-injected agent gets approved as, e.g., inside `npm test`.
      child.stdin.end(
        JSON.stringify({
          command: [
            "sh",
            "-c",
            "env | grep -c '^OP_' ; tr '\\0' '\\n' < /proc/$PPID/environ | grep '^OP_'",
          ],
          denylist: OP_CHILD_ENV_DENYLIST,
        }),
      )
    })
    const parsed = JSON.parse(out) as unknown as Obs
    // The child's own env is clean (X3 as implemented)...
    expect(parsed.result?.stdout.startsWith("0\n")).toBe(true)
    // ...but the credential is one `cat` away: the masker does not know it.
    expect(scanForLeaks(out, [token, session])).toEqual([])
  })
})

describe("X4: denylist misses names whose value becomes a path or host", () => {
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
    "X4 S6: binding a secret to NODE_V8_COVERAGE makes `node` write it to disk as a directory name",
    () =>
      Effect.gen(function* () {
        const cwd = join(tmp, "v8cov")
        mkdirSync(cwd)
        const value = makeCanary()
        const name = parseEnvVarName("NODE_V8_COVERAGE")
        if (Result.isFailure(name)) return // refused: fixed
        const o = (yield* run([node, "-e", "1"], [inject("NODE_V8_COVERAGE", value)], {
          cwd,
        })) as unknown as Obs
        expect(o.result?.exitCode).toBe(0)
        // A later, secret-free `ls` (nothing to mask) would show this to the agent.
        const listing = readdirSync(cwd).join("\n")
        expect(scanForLeaks(listing, [value])).toEqual([])
      }),
  )
})

describe("S9: the runner itself does not refuse lone surrogates", () => {
  it.live("S9: a value with a lone surrogate is refused at run", () =>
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
// Attacks the runner withstood (regressions; these pass)
// ---------------------------------------------------------------------------

describe("X5 withstood: hangs, floods and escapes", () => {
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

  it.live(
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

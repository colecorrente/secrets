/**
 * Process hardening of the real `secrets mcp` (source entrypoint, or the
 * compiled binary with SECRETS_BIN): an approved command cannot read the
 * server's provider credentials, memory or stdio (X6, X3), and the server
 * refuses to start under a Bun runtime variable that would open a debugger
 * or load code before any of its own code runs (X8).
 *
 * The approved command in the X6 test is ../support/e2e/parent-probe.py,
 * which tries every route against its parent; its negative control (the same
 * probe against an unhardened process) is process-probe-control.test.ts.
 *
 * Every canary that a route could expose is registered, so the harness's
 * automatic scan of every byte the server wrote fails the test on a leak
 * even if an assertion below were wrong.
 */
import { spawnSync } from "node:child_process"
import { mkdtempSync, rmSync, writeFileSync } from "node:fs"
import { tmpdir } from "node:os"
import { dirname, join } from "node:path"
import { afterAll, describe, expect, it } from "vitest"
import { makeCanary } from "../support/canary.ts"
import {
  canaryItem,
  REPO_ROOT,
  secretsCommand,
  serverMode,
  startServer,
  isolatedProcessEnv,
} from "../support/e2e/harness.ts"
import { APPROVE, credentials, hasPython, isLinux, js, output } from "../support/e2e/run-helpers.ts"

const PROBE = join(REPO_ROOT, "test", "support", "e2e", "parent-probe.py")

interface Route {
  readonly denied: boolean
  readonly hits?: ReadonlyArray<string>
  readonly errno?: number
}
type ProbeReport = Record<string, Route> & { pid: number }

const PROTECTED_ROUTES = [
  "environ",
  "taskEnviron",
  "maps",
  "mem",
  "ptrace",
  "vmReadv",
  "fdWrite",
  "fdRead",
] as const

describe(`process hardening (${serverMode()})`, () => {
  it.runIf(isLinux && hasPython)(
    "X6 X3: an approved command cannot read the server's provider credentials, memory or stdio by any route",
    async () => {
      const creds = credentials()
      const server = await startServer({
        env: creds,
        elicitation: { answers: [APPROVE] },
      })
      const out = output(await server.callTool("run", { command: ["python3", PROBE] }))
      expect(out.exitCode, out.stderr).toBe(0)
      const report = JSON.parse(out.stdout) as ProbeReport
      expect(report.pid).toBe(server.transport.pid)
      const mine = Object.values(creds)
      for (const route of PROTECTED_ROUTES) {
        expect(report[route]?.denied, `${route} should be denied`).toBe(true)
      }
      // Readable by design, and must hold nothing.
      for (const route of ["cmdline", "ps", "grandparentEnviron", "allEnvirons"]) {
        const found = report[route]?.hits ?? []
        expect(
          found.filter((h) => mine.includes(h)),
          route,
        ).toEqual([])
      }
      // The forged line never reached the client (the harness also checks frames).
      expect(server.transcript.bytes("stdout").includes("FORGED-BY-CHILD")).toBe(false)
    },
  )

  it("X6 X3: op still receives the credentials after the server scrubbed its environment block", async () => {
    const key = canaryItem("API_KEY")
    const server = await startServer({
      seed: { vaults: { Agents: [key.item] } },
      env: credentials(),
      elicitation: { answers: [APPROVE] },
    })
    const out = output(
      await server.callTool("run", {
        command: js(
          "process.stdout.write(Object.keys(process.env).filter(k => k.startsWith('OP_')).join(','))",
        ),
        env: { TOKEN: "API_KEY" },
      }),
    )
    expect(out.stdout).toBe("")
    const log = server.opLog()
    expect(log.length).toBeGreaterThan(0)
    for (const rec of log) {
      expect(rec.opEnv).toEqual(
        expect.arrayContaining([
          "OP_SERVICE_ACCOUNT_TOKEN",
          "OP_SESSION_myaccount",
          "OP_CONNECT_TOKEN",
        ]),
      )
    }
  })

  it("X3: a bare OP_SESSION (manual sign-in, documented by 1Password) never reaches the child", async () => {
    const server = await startServer({
      env: { OP_SESSION: makeCanary() },
      elicitation: { answers: [APPROVE] },
    })
    const out = output(
      await server.callTool("run", {
        command: js(
          "process.stdout.write(Object.keys(process.env).filter(k => k.startsWith('OP_')).join(','))",
        ),
      }),
    )
    expect(out.stdout).toBe("")
  })

  it("X6: the server refuses nothing and starts normally when no credentials are present", async () => {
    const server = await startServer()
    const r = await server.callTool("secrets_list")
    expect(r.isError ?? false).toBe(false)
    expect(server.transcript.stderr()).not.toMatch(/warning|refusing/)
  })
})

describe(`startup refusal of Bun runtime variables (${serverMode()})`, () => {
  const EMPTY_JS = join(mkdtempSync(join(tmpdir(), "secrets-e2e-empty-")), "empty.js")
  writeFileSync(EMPTY_JS, "")
  afterAll(() => rmSync(dirname(EMPTY_JS), { recursive: true, force: true }))

  const runCli = (env: Record<string, string>) => {
    const [cmd, ...rest] = secretsCommand()
    return spawnSync(cmd as string, rest, {
      encoding: "utf8",
      input: "",
      timeout: 20_000,
      cwd: tmpdir(),
      env: { PATH: process.env.PATH ?? "", HOME: tmpdir(), ...isolatedProcessEnv(), ...env },
    })
  }

  it.each([
    ["BUN_OPTIONS", "--smol"],
    // Bun itself must accept the value (it listens before our code runs).
    ["BUN_INSPECT", `ws://127.0.0.1:${40000 + Math.floor(Math.random() * 20000)}/secrets-e2e`],
    ["BUN_INSPECT_CONNECT_TO", "ws://127.0.0.1:1/secrets-e2e"],
    ["BUN_INSPECT_NOTIFY", "unix:///nonexistent/secrets-e2e"],
    ["BUN_INSPECT_PRELOAD", EMPTY_JS],
    ["BUN_JSC_useJIT", "1"],
    ["BUN_RUNTIME_TRANSPILER_CACHE_PATH", "/nonexistent"],
    ["NODE_PATH", "/nonexistent"],
  ])(
    "X8: %s set refuses to start (exit 78, fixed text on stderr, nothing on stdout)",
    (name, value) => {
      const token = makeCanary()
      const r = runCli({ [name]: value, OP_SERVICE_ACCOUNT_TOKEN: token })
      expect(r.status, r.stderr).toBe(78)
      expect(r.stdout).toBe("")
      expect(r.stderr).toMatch(/refusing to start: .* (is|are) set\./)
      expect(r.stderr).not.toContain(value)
      expect(r.stderr).not.toContain(token)
    },
  )

  it("X8: the same variables set to the empty string are allowed (a client config can clear them)", async () => {
    const server = await startServer({
      env: { BUN_OPTIONS: "", NODE_PATH: "", BUN_INSPECT: "" },
    })
    expect((await server.callTool("secrets_list")).isError ?? false).toBe(false)
  })
})

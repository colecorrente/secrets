/**
 * Assertions on scenario observations, shared by the Node run
 * (`src/runner/Runner.test.ts`) and the Bun run (`Runner.bun.test.ts`).
 */
import { expect } from "@effect/vitest"
import { scanForLeaks } from "../leak-scanner.ts"
import { withoutOsInjected } from "../os-env.ts"
import type { Observation, ScenarioContext } from "./scenarios.ts"

interface Result {
  readonly exitCode: number | null
  readonly signal: string | null
  readonly stdout: string
  readonly stderr: string
  readonly timedOut: boolean
  readonly truncated: boolean
  readonly invalidUtf8: boolean
  readonly unmasked: ReadonlyArray<string>
}

const resultOf = (o: unknown): Result => {
  const obs = o as { result?: Result; error?: unknown }
  expect(obs.error, `unexpected error: ${JSON.stringify(obs.error)}`).toBeUndefined()
  return obs.result as Result
}

const errorOf = (o: unknown): { _tag: string; message: string } => {
  const obs = o as { error?: { _tag: string; message: string } }
  expect(obs.error, "expected an error").toBeDefined()
  return obs.error as { _tag: string; message: string }
}

const noLeaks = (o: unknown, ctx: ScenarioContext) =>
  expect(scanForLeaks(JSON.stringify(o), ctx.canaries)).toEqual([])

export const checks: Record<string, (o: Observation, ctx: ScenarioContext) => void> = {
  "X1-metacharacters": (o) => {
    const r = resultOf(o)
    expect(r.exitCode).toBe(0)
    expect(JSON.parse(r.stdout)).toEqual(o.args)
    expect(o.markerExists).toBe(false)
  },

  "S2-child-prints-secret": (o, ctx) => {
    const r = resultOf(o)
    noLeaks(o, ctx)
    expect(r.exitCode).toBe(0)
    const lines = r.stdout.trimEnd().split("\n")
    expect(lines).toHaveLength(6)
    for (const line of lines) expect(line).toMatch(/\[secret:API_TOKEN\]/)
    expect(lines[0]).toBe("[secret:API_TOKEN]")
    expect(r.stderr).toBe("err:[secret:API_TOKEN]\n")
  },

  "X3-env": (o, ctx) => {
    const r = resultOf(o)
    noLeaks(o, ctx)
    const names: Array<string> = JSON.parse(r.stdout)
    // Exactly the allowlisted, set names arrive. The only names ignored are the
    // ones the OS adds to every process by itself (../os-env.ts; macOS:
    // __CF_USER_TEXT_ENCODING); the scenario's synthetic parent env sets none
    // of them, so nothing of the server's environment can hide behind that.
    expect(withoutOsInjected(names, {})).toEqual([
      "HOME",
      "INJECTED_ONE",
      "KEEP_ME",
      "LANG",
      "LC_ALL",
      "PATH",
    ])
  },

  "X3-env-dump": (o, ctx) => {
    const r = resultOf(o)
    noLeaks(o, ctx)
    expect(r.stdout).toContain("DUMPED_SECRET=[secret:DUMPED_SECRET]\n")
    expect(r.stdout).not.toMatch(/^OP_/m)
  },

  "X5-stdin-closed": (o) => {
    const r = resultOf(o)
    expect(r.timedOut).toBe(false)
    expect(r.stdout).toBe("EOF 0\n")
  },

  "X5-timeout": (o) => {
    const r = resultOf(o)
    expect(r.timedOut).toBe(true)
    expect(r.exitCode).toBeNull()
    expect(r.signal).toBe("SIGTERM")
    expect(r.stdout).toBe("before\n")
    expect(o.elapsedMs as number).toBeLessThan(5000)
  },

  "X5-timeout-kills-group": (o) => {
    const r = resultOf(o)
    expect(r.timedOut).toBe(true)
    expect(r.signal).toBe("SIGKILL")
    expect(r.stdout).toBe("started\n")
    expect(o.child).toBe("gone")
    expect(o.grandchild).toBe("gone")
  },

  "X5-interrupt-kills-group": (o) => {
    expect(o.started).toBe(true)
    expect(o.child).toBe("gone")
    expect(o.grandchild).toBe("gone")
    expect(o.interruptMs as number).toBeLessThan(5000)
  },

  "X5-exit-kills-leftovers": (o) => {
    const r = resultOf(o)
    expect(r.exitCode).toBe(0)
    expect(r.timedOut).toBe(false)
    expect(o.grandchild).toBe("gone")
    expect(o.elapsedMs as number).toBeLessThan(5000)
  },

  "exit-and-signal": (o) => {
    const exit3 = resultOf(o.exit3)
    expect(exit3.exitCode).toBe(3)
    expect(exit3.signal).toBeNull()
    const killed = resultOf(o.killed)
    expect(killed.exitCode).toBeNull()
    expect(killed.signal).toBe("SIGKILL")
  },

  errors: (o, ctx) => {
    noLeaks(o, ctx)
    expect(errorOf(o.notFound)._tag).toBe("CommandNotFound")
    expect(errorOf(o.cwdMissing)).toMatchObject({
      _tag: "InvalidWorkingDirectory",
      message: "The working directory does not exist",
    })
    expect(errorOf(o.cwdIsFile)).toMatchObject({
      _tag: "InvalidWorkingDirectory",
      message: "The working directory is not a directory",
    })
    expect(errorOf(o.permissionDenied)._tag).toBe("CommandPermissionDenied")
    expect(errorOf(o.relativeCwd)._tag).toBe("InvalidRunRequest")
    expect(resultOf(o.cwdOk).stdout).toBe(ctx.tmp)
    for (const key of ["notFound", "cwdMissing", "cwdIsFile", "permissionDenied"]) {
      const message = errorOf(o[key]).message
      expect(message).not.toMatch(/PATH=|HOME=|ERR_SECRET|definitely-not|not-executable/)
    }
  },

  "S4-huge-output": (o, ctx) => {
    const r = resultOf(o)
    noLeaks(o, ctx)
    expect(r.truncated).toBe(true)
    const size = new TextEncoder().encode(r.stdout).length
    expect(size).toBeLessThanOrEqual(o.cap as number)
    expect(size).toBeGreaterThan((o.cap as number) - 100)
    // The cap fell inside the secret: the output ends before it, not inside it.
    expect(r.stdout.endsWith("x\n")).toBe(true)
  },

  "S5-policy": (o, ctx) => {
    noLeaks(o, ctx)
    expect(errorOf(o.refused)).toMatchObject({ _tag: "UnmaskableSecret" })
    expect(errorOf(o.refused).message).toContain("PIN")
    expect(errorOf(o.refused).message).not.toContain("1234")
    expect(o.refusedRan).toBe(false)
    const allowed = resultOf(o.allowed)
    expect(allowed.stdout).toBe("bob [secret:TOKEN_X]")
    expect(allowed.unmasked).toEqual(["USER_NAME"])
  },

  "invalid-utf8": (o, ctx) => {
    const r = resultOf(o)
    noLeaks(o, ctx)
    expect(r.invalidUtf8).toBe(true)
    expect(r.stdout).toBe("a\u{FFFD}\u{FFFD}[secret:UTF_SECRET]\u{FFFD}")
  },
}

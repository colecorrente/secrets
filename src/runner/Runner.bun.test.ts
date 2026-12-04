/**
 * The runner scenarios again, under the Bun runtime with `BunServices.layer`.
 *
 * The shipped binary runs on Bun, whose `node:child_process` is its own
 * implementation, so a green Node run proves nothing about process groups,
 * signals or env handling there. Vitest runs on Node, so this file launches
 * `test/support/runner/bun-checks.ts` with `bun` and asserts on its JSON.
 */
import { spawn } from "node:child_process"
import { existsSync, mkdtempSync, realpathSync, rmSync } from "node:fs"
import { homedir, tmpdir } from "node:os"
import { join, resolve } from "node:path"
import { afterAll, beforeAll, describe, expect, it } from "@effect/vitest"
import { makeCanary } from "../../test/support/canary.ts"
import { scanForLeaks } from "../../test/support/leak-scanner.ts"
import { checks } from "../../test/support/runner/checks.ts"
import {
  type Observation,
  type ScenarioContext,
  scenarios,
} from "../../test/support/runner/scenarios.ts"

const bunBinary = (): string => {
  const fromEnv = process.env.SECRETS_E2E_BUN
  if (fromEnv) return fromEnv
  const home = join(homedir(), ".bun", "bin", "bun")
  return existsSync(home) ? home : "bun"
}

const launcher = resolve(import.meta.dirname, "../../test/support/runner/bun-checks.ts")
const tmp = realpathSync(mkdtempSync(join(tmpdir(), "secrets-runner-bun-")))
const ctx: ScenarioContext = {
  node: process.execPath,
  tmp,
  canaries: [makeCanary(), makeCanary(), makeCanary(), makeCanary()],
}

let raw = { stdout: "", stderr: "", code: -1 as number | null }
let parsed: { runtime: string; version: string; results: Record<string, Observation> } | undefined

beforeAll(async () => {
  raw = await new Promise((done, fail) => {
    const child = spawn(bunBinary(), [launcher], {
      cwd: resolve(import.meta.dirname, "../.."),
      stdio: ["pipe", "pipe", "pipe"],
    })
    let stdout = ""
    let stderr = ""
    child.stdout.on("data", (d) => {
      stdout += d
    })
    child.stderr.on("data", (d) => {
      stderr += d
    })
    child.on("error", fail)
    child.on("close", (code) => done({ stdout, stderr, code }))
    child.stdin.end(JSON.stringify(ctx))
  })
  parsed = JSON.parse(raw.stdout)
}, 120_000)

afterAll(() => rmSync(tmp, { recursive: true, force: true }))

describe("Runner (Bun runtime, BunServices)", () => {
  it("S1: the Bun launcher ran on Bun and printed no canary anywhere", () => {
    expect(raw.code, raw.stderr).toBe(0)
    expect(parsed?.runtime).toBe("bun")
    expect(scanForLeaks(raw.stdout + raw.stderr, ctx.canaries)).toEqual([])
  })

  for (const name of Object.keys(scenarios)) {
    it(`${name} (Bun)`, () => {
      const observation = parsed?.results[name]
      expect(observation, `scenario ${name} did not run`).toBeDefined()
      expect((observation as { crash?: string }).crash).toBeUndefined()
      const check = checks[name]
      if (check === undefined) throw new Error(`no check for ${name}`)
      check(observation as Observation, ctx)
    })
  }
})
